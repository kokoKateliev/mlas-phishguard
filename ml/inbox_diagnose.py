"""Diagnose Inbox false alarms on YOUR OWN connected mailbox, locally.

    python -m ml.inbox_diagnose [--limit 500] [--model rf-full]

Runs on the machine where the mailbox is connected (uses the settings in
data/mailbox/ and the app password from the OS keyring; never prints it).
Read-only: EXAMINE + BODY.PEEK. Writes data/mailbox/diagnose.json (git-ignored)
and prints an AGGREGATE summary: counts, registrable domains, link shapes and
feature averages. It prints no subjects, no addresses and no full URLs, so the
summary can be shared without exposing email content.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import statistics
import sys
from collections import Counter, defaultdict
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from backend.app import inbox, mailbox, models
from backend.app.schemas import InboxEmailIn
from ml.email_links import parse_email
from ml.email_policy import POLICY_VERSION
from ml.features import extract
from ml.groups import group_for_host
from ml.parse import parse_url

KEY_FEATURES = ["host_len", "host_subdomain_depth", "path_len", "path_depth", "path_max_segment_len", "path_entropy",
                "query_len", "query_params", "query_max_value_len", "host_keywords", "path_keywords", "query_keywords"]
_DKIM = re.compile(r"dkim=pass[^;]*?header\.(?:d|i)=@?([A-Za-z0-9.-]+)", re.IGNORECASE)


def _headers(raw: bytes) -> dict:
    msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    frm = parseaddr(str(msg.get("From") or ""))[1]
    auth = " ".join(str(h) for h in (msg.get_all("Authentication-Results") or [])[:1])
    return {"from_domain": group_for_host(frm.split("@")[-1].lower()) if "@" in frm else None,
            "dkim": {group_for_host(d.lower()) for d in _DKIM.findall(auth)},
            "bulk": bool(msg.get("List-Unsubscribe") or msg.get("List-Id"))}


def _shape(p) -> str:
    segs = [s for s in p.path.split("/") if s]
    longest = max((len(s) for s in segs), default=0)
    if longest >= 40 or len(p.query) >= 120:
        return "long opaque token"
    if "utm_" in p.query:
        return "campaign parameters (utm)"
    if re.search(r"unsub|optout|opt-out|preferences|manage", p.path + p.query, re.IGNORECASE):
        return "unsubscribe / preferences"
    if re.search(r"\.(png|jpe?g|gif|webp|svg)$", p.path, re.IGNORECASE):
        return "image"
    if len(segs) <= 1 and not p.query:
        return "short page"
    return "other"


def diagnose(limit: int, configuration_id: str) -> dict:
    models.registry.reload()
    model = models.registry.get(configuration_id)
    if model is None or models.unavailable_reason(model):
        raise SystemExit(f"model {configuration_id} is not available; run training first")
    mb = mailbox.mailbox
    conn = mb._open()
    uids = mailbox._search_uids(conn)[-limit:]
    sizes = mailbox._sizes(conn, uids)
    trusted = set(inbox.trusted_domains())
    t_raw, t_pol = model.threshold, inbox.policy_threshold(model)

    emails = Counter()
    links = []
    for batch, partial in mailbox._batches(uids, sizes):
        conn, raws = mb._fetch_retry(conn, batch, partial)
        for uid in batch:
            raw = raws.get(uid)
            if raw is None:
                emails["unreadable"] += 1
                continue
            h = _headers(raw)
            res = inbox.scan_email(InboxEmailIn(filename=str(uid), content_base64=base64.b64encode(raw).decode()), model, trusted, {})
            emails["total"] += 1
            emails["bulk"] += int(h["bulk"])
            emails["verified_sender"] += int(bool(parse_email(raw).verified_sender_domain))
            for r in res.links:
                if r.status != "scored":
                    continue
                p = parse_url(r.url, missing_scheme="reject")
                dom = group_for_host(p.host, p.is_ip)
                links.append({
                    "domain": dom, "kind": r.policy, "shape": _shape(p), "bulk": h["bulk"],
                    "aligned_from": dom == h["from_domain"], "aligned_dkim": dom in h["dkim"],
                    "raw_flag": r.raw_predicted_class == "phishing", "pol_flag": r.predicted_class == "phishing",
                    "raw_score": r.raw_score, "pol_score": r.positive_score,
                    "features": {k: v for k, v in extract(p).items() if k in KEY_FEATURES},
                })
            emails["flagged_raw"] += int(res.verdict_raw == "flagged")
            emails[f"flagged_{POLICY_VERSION}"] += int(res.verdict == "flagged")
    mailbox._logout(conn)

    flagged = [x for x in links if x["pol_flag"]]
    by_dom = defaultdict(list)
    for x in flagged:
        by_dom[x["domain"]].append(x)
    summary = {
        "model": model.version, "threshold_raw": t_raw, "threshold_policy": t_pol, "host_model": inbox.host_model(model).version, "emails": dict(emails),
        "policy": POLICY_VERSION,
        "links": {"total": len(links), "flagged_raw": sum(x["raw_flag"] for x in links), "flagged_policy": len(flagged),
                  "by_kind": dict(Counter(x["kind"] for x in links))},
        "flagged_policy_links": {
            "aligned_with_from_domain": sum(x["aligned_from"] for x in flagged),
            "aligned_with_dkim_domain": sum(x["aligned_dkim"] for x in flagged),
            "in_bulk_mail": sum(x["bulk"] for x in flagged),
            "by_shape": dict(Counter(x["shape"] for x in flagged).most_common()),
            "top_domains": [{"domain": d, "links": len(v), "aligned_dkim": sum(x["aligned_dkim"] for x in v),
                             "mean_score": round(statistics.mean(x["pol_score"] for x in v), 3)}
                            for d, v in sorted(by_dom.items(), key=lambda kv: -len(kv[1]))[:40]],
            "feature_means": {k: round(statistics.mean(x["features"][k] for x in flagged), 2) for k in KEY_FEATURES} if flagged else {},
        },
        "not_flagged_feature_means": {k: round(statistics.mean(x["features"][k] for x in links if not x["pol_flag"]), 2)
                                      for k in KEY_FEATURES} if len(flagged) < len(links) else {},
        "score_histogram_policy": dict(Counter(f"{int(x['pol_score'] * 10) / 10:.1f}" for x in links if x["pol_score"] is not None)),
    }
    out = mailbox._dir() / "diagnose.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"summary": summary, "links": links}, indent=1), encoding="utf-8")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, default=500)
    ap.add_argument("--model", default="rf-full")
    a = ap.parse_args(argv)
    print(json.dumps(diagnose(a.limit, a.model), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
