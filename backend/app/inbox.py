"""Inbox scan: score the links found in emails (uploaded .eml files or the connected mailbox).

The raw email is decoded in memory, its links are extracted as text
(ml.email_links), and each http(s) link is parsed and scored by the chosen
model. The email link policy (ml.email_policy, "email-2") decides which
links are assessed and at which threshold; the raw result (every link at the
max-F1 threshold, as in the Scanner) is reported next to it. Nothing is
fetched, rendered, stored or logged. An email is "flagged" when at least one
assessed link reaches the threshold; the sender, wording and attachments are
not assessed.

Each flagged link carries plain-language reasons: the features that pushed its
score up the most (SHAP, ml.explain), computed locally with the model that
scored it. Each email also lists warning signs from ml.email_rules (failed
SPF/DKIM/DMARC, sender/link domain mismatch, lookalike domains, URL
shorteners, misleading link text, pressure wording). Warning signs explain;
they never change the verdict.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
from pathlib import Path

from backend.app import models as registry_mod
from backend.app.models import ServedModel
from backend.app.schemas import InboxAttachment, InboxEmailIn, InboxEmailResult, InboxLink, Reason
from ml.config import REPO_ROOT
from ml.email_links import ParsedEmail, parse_email
from ml.email_policy import POLICY_VERSION, decide, normalize_domain
from ml.email_rules import check as check_rules
from ml.parse import ParsedURL, URLRejected, parse_url

LIMITATION = ("PhishGuard checks only the links in each email, as text. The sender, the wording and attachments do not "
              "change the verdict (they can appear as warning signs), and it never opens a link. "
              "Click-tracking links that hide their destination cannot be assessed. "
              "\"Not flagged\" means no assessed link scored above the threshold, not that the email is safe.")
_HOSTLIKE = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|$)", re.IGNORECASE)


# ------------------------------------------------------------ trusted domains

def _trusted_path() -> Path:
    return Path(os.environ.get("PHISHGUARD_MAILBOX_DIR", REPO_ROOT / "data" / "mailbox")) / "trusted.json"


def trusted_domains() -> list[str]:
    try:
        return sorted(set(json.loads(_trusted_path().read_text(encoding="utf-8"))))
    except (OSError, json.JSONDecodeError, TypeError):
        return []


def set_trusted_domains(domains: list[str]) -> list[str]:
    clean = sorted({d for d in (normalize_domain(x) for x in domains) if d})
    p = _trusted_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(clean, indent=1), encoding="utf-8")
    return clean


# ---------------------------------------------------------------- scoring

def _anchor_host(text: str | None) -> str | None:
    if not text:
        return None
    m = _HOSTLIKE.match(text.strip())
    return m.group(1).lower() if m else None


def _strip_www(h: str) -> str:
    return h[4:] if h.startswith("www.") else h


def _mismatch(anchor: str | None, host: str | None) -> bool:
    shown = _anchor_host(anchor)
    if not shown or not host:
        return False
    shown, host = _strip_www(shown), _strip_www(host)
    return not (host == shown or host.endswith("." + shown) or shown.endswith("." + host))


def unreadable(filename: str) -> InboxEmailResult:
    return InboxEmailResult(filename=filename, status="unreadable", verdict="unreadable", verdict_raw="unreadable", links_total=0,
                            links_scored=0, links_flagged=0, links_truncated=False, anchor_mismatches=0, attachments=[], links=[])


def policy_threshold(model: ServedModel) -> float:
    return model.threshold_low_fpr if model.threshold_low_fpr is not None else model.threshold


def host_model(model: ServedModel) -> ServedModel:
    """The host-only model of the same family (lr/rf), or the model itself if none is available."""
    if model.mock:
        return model
    cid = model.configuration_id
    fam = cid.split("-", 1)[0]
    if fam == "blend":
        fam = "rf"  # The blend uses the Random Forest host-only fallback.
    # rf-full[-platform]-pop-trusted -> rf-host-only-pop-trusted; otherwise the M2 rf-host-only
    cands = [f"{fam}-host-only-pop-trusted"] if cid.endswith("-pop-trusted") else []
    if cid.endswith("-inbox"):
        cands = [f"{fam}-host-only-inbox"]
    for cand in (*cands, f"{fam}-host-only"):
        m = registry_mod.registry.get(cand)
        if m is not None and registry_mod.unavailable_reason(m) is None:
            return m
    return model


def scan_email(item: InboxEmailIn, model: ServedModel, trusted: set[str] | None = None,
               user_labels: dict[str, str] | None = None) -> InboxEmailResult:
    """user_labels: normalized URL key -> 'safe' | 'phishing' from the user's own labels (None loads them; {} ignores them).
    A labelled link keeps its scores but its result is the user's label."""
    try:
        raw = base64.b64decode(item.content_base64, validate=True)
        parsed = parse_email(raw)
    except (binascii.Error, ValueError, UnicodeError):
        return unreadable(item.filename)
    trusted = set(trusted_domains()) if trusted is None else trusted
    if user_labels is None:
        from backend.app.labels import label_keys

        user_labels = label_keys()
    labelled: list[tuple[int, str]] = []
    t_policy = policy_threshold(model)
    hmodel = host_model(model)
    t_host = policy_threshold(hmodel)
    rows: list[InboxLink] = []
    raw_targets, policy_targets, host_targets = [], [], []
    for link in parsed.links:
        try:
            p = parse_url(link.url, missing_scheme="reject")
        except URLRejected as exc:
            rows.append(InboxLink(url=link.url, source=link.source, anchor_text=link.anchor_text, anchor_mismatch=False,
                                  status="invalid", reason=exc.reason, policy="invalid"))
            continue
        d = decide(p, trusted, parsed.verified_sender_domain)
        rows.append(InboxLink(url=link.url, host=p.host, source=link.source, anchor_text=link.anchor_text,
                              anchor_mismatch=_mismatch(link.anchor_text, p.host), status="scored", policy=d.kind,
                              policy_note=d.note, destination=d.destination))
        raw_targets.append((len(rows) - 1, p))
        if p.normalized_key in user_labels:
            labelled.append((len(rows) - 1, user_labels[p.normalized_key]))
        if d.target is not None:
            (host_targets if d.host_only and hmodel is not model else policy_targets).append((len(rows) - 1, d.target))
    urls = [p for _, p in raw_targets] + [p for _, p in policy_targets]
    scores = list(model.score_many(urls)) if urls else []
    for (i, _), s in zip(raw_targets, scores[:len(raw_targets)], strict=True):
        rows[i].raw_score = round(float(s), 6)
        rows[i].raw_predicted_class = "phishing" if s >= model.threshold else "benign"
    for (i, _), s in zip(policy_targets, scores[len(raw_targets):], strict=True):
        rows[i].positive_score = round(float(s), 6)
        rows[i].predicted_class = "phishing" if s >= t_policy else "benign"
    hscores = list(hmodel.score_many([p for _, p in host_targets])) if host_targets else []
    for (i, _), s in zip(host_targets, hscores, strict=True):
        rows[i].positive_score = round(float(s), 6)
        rows[i].predicted_class = "phishing" if s >= t_host else "benign"
    assessed_by = {i: (model, t) for i, t in policy_targets} | {i: (hmodel, t) for i, t in host_targets}
    notes: set[str] = set()
    for i, (m, target) in assessed_by.items():
        if rows[i].predicted_class == "phishing":
            rows[i].reasons, note = _model_reasons(m, target)
            if note:
                notes.add(note)
    for i, lab in labelled:
        r = rows[i]
        r.policy, r.predicted_class = "labelled", ("phishing" if lab == "phishing" else "benign")
        r.policy_note = "You marked this link as phishing." if lab == "phishing" else "You marked this link as safe."
        r.reasons = [Reason(source="label", key="user_label", text="You marked this link as phishing.")] if lab == "phishing" else []
        if r.positive_score is None:
            r.positive_score = r.raw_score
    flagged = sum(r.predicted_class == "phishing" for r in rows)
    flagged_raw = sum(r.raw_predicted_class == "phishing" for r in rows)
    assessed = [r.positive_score for r in rows if r.positive_score is not None]
    n_raw = sum(r.raw_score is not None for r in rows)
    targets = {i: t for i, (_, t) in assessed_by.items()}
    hits = _rule_reasons(parsed, rows, targets, {i: p for i, p in raw_targets})
    rows.sort(key=lambda r: -(r.positive_score if r.positive_score is not None else (r.raw_score or 0) - 2))
    top = next((r for r in rows if r.predicted_class == "phishing"), None)
    return InboxEmailResult(
        filename=item.filename, status="ok", subject=parsed.subject, sender=parsed.sender, date=parsed.date,
        verdict="no_links" if not assessed else ("flagged" if flagged else "not_flagged"),
        verdict_raw="no_links" if not n_raw else ("flagged" if flagged_raw else "not_flagged"),
        max_score=max(assessed) if assessed else None, links_total=len(rows), links_scored=len(assessed), links_flagged=flagged,
        links_flagged_raw=flagged_raw, links_not_assessed=sum(r.policy in ("tracking", "trusted") for r in rows),
        links_truncated=parsed.links_truncated, anchor_mismatches=sum(r.anchor_mismatch for r in rows),
        attachments=[InboxAttachment(**a) for a in parsed.attachments], links=rows,
        reasons=[*(top.reasons if top else []), *hits], explanation_note=" ".join(sorted(notes)) or None)


def _model_reasons(model: ServedModel, target: ParsedURL) -> tuple[list[Reason], str | None]:
    contributions, note = model.explain(target)
    return [Reason(source="model", key=c.feature, text=c.text, weight=c.weight) for c in contributions], note


def _rule_reasons(parsed: ParsedEmail, rows: list[InboxLink], targets: dict[int, ParsedURL],
                  written: dict[int, ParsedURL]) -> list[Reason]:
    links = []
    for i, r in enumerate(rows):
        p = targets.get(i) or written.get(i)
        if p is None:
            continue
        links.append({"host": p.host, "is_ip": p.is_ip, "flagged": r.predicted_class == "phishing", "assessed": r.positive_score is not None,
                      "anchor_mismatch": r.anchor_mismatch, "anchor_host": _anchor_host(r.anchor_text)})
    hits = check_rules(subject=parsed.subject, text=parsed.text, from_domain=parsed.from_domain, auth_failed=parsed.auth_failed,
                       links=links)
    return [Reason(source="rule", key=h.key, text=h.text) for h in hits]


__all__ = ["LIMITATION", "POLICY_VERSION", "policy_threshold", "scan_email", "set_trusted_domains", "trusted_domains"]
