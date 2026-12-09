"""Inbox scan: score the links found in uploaded .eml files.

The raw email is decoded in memory, its links are extracted as text
(ml.email_links), and each http(s) link is parsed and scored by the chosen
model exactly as the Scanner would. Nothing is fetched, rendered, stored or
logged. An email is "flagged" when at least one of its links scores at or
above the model's threshold; the sender, wording and attachments are not
assessed.
"""

from __future__ import annotations

import base64
import binascii
import re

from backend.app.models import ServedModel
from backend.app.schemas import InboxAttachment, InboxEmailIn, InboxEmailResult, InboxLink
from ml.email_links import parse_email
from ml.parse import URLRejected, parse_url

LIMITATION = ("PhishGuard checks only the links in each email, as text. It does not judge the sender, the wording or "
              "attachments, and it never opens a link. \"Not flagged\" means no link scored above the model's threshold, "
              "not that the email is safe.")
_HOSTLIKE = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|$)", re.IGNORECASE)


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
    return InboxEmailResult(filename=filename, status="unreadable", verdict="unreadable", links_total=0, links_scored=0,
                            links_flagged=0, links_truncated=False, anchor_mismatches=0, attachments=[], links=[])


def scan_email(item: InboxEmailIn, model: ServedModel) -> InboxEmailResult:
    try:
        raw = base64.b64decode(item.content_base64, validate=True)
        parsed = parse_email(raw)
    except (binascii.Error, ValueError, UnicodeError):
        return unreadable(item.filename)
    rows, to_score = [], []
    for link in parsed.links:
        try:
            p = parse_url(link.url, missing_scheme="reject")
        except URLRejected as exc:
            rows.append(InboxLink(url=link.url, source=link.source, anchor_text=link.anchor_text, anchor_mismatch=False,
                                  status="invalid", reason=exc.reason))
            continue
        rows.append(InboxLink(url=link.url, host=p.host, source=link.source, anchor_text=link.anchor_text,
                              anchor_mismatch=_mismatch(link.anchor_text, p.host), status="scored"))
        to_score.append((len(rows) - 1, p))
    scores = model.score_many([p for _, p in to_score]) if to_score else []
    for (i, _), s in zip(to_score, scores, strict=True):
        rows[i].positive_score = round(float(s), 6)
        rows[i].predicted_class = "phishing" if s >= model.threshold else "benign"
    flagged = sum(r.predicted_class == "phishing" for r in rows)
    scored = [r.positive_score for r in rows if r.positive_score is not None]
    rows.sort(key=lambda r: -(r.positive_score if r.positive_score is not None else -1))
    return InboxEmailResult(
        filename=item.filename, status="ok", subject=parsed.subject, sender=parsed.sender, date=parsed.date,
        verdict="no_links" if not scored else ("flagged" if flagged else "not_flagged"),
        max_score=max(scored) if scored else None, links_total=len(rows), links_scored=len(scored), links_flagged=flagged,
        links_truncated=parsed.links_truncated, anchor_mismatches=sum(r.anchor_mismatch for r in rows),
        attachments=[InboxAttachment(**a) for a in parsed.attachments], links=rows)
