"""Propose "safe" labels for clear false alarms in YOUR OWN mailbox, locally (inbox-1 helper).

    python -m ml.propose_labels propose [--emails 1500 --skip 500]
    python -m ml.propose_labels apply [--exclude domain1,domain2]

Runs where the mailbox is connected. Read-only (EXAMINE + BODY.PEEK).

Rule, fixed before looking at any proposal. A link is proposed as SAFE only if
all of these hold:
  1. rf-full flags it (max-F1 threshold, no email policy), i.e. it is a false
     alarm candidate;
  2. its registrable domain is the email's DKIM-verified From domain (the
     topmost Authentication-Results header has dkim=pass for that domain), so
     the sender controls the domain the link points to;
  3. that domain is in the Tranco top 100,000 (frozen list, data/raw/tranco).
At most 20 links per domain (seeded choice), so one sender cannot dominate.
Nothing is ever proposed as phishing: uncertain links stay unlabelled.

Emails: the `--emails` messages that come BEFORE the newest `--skip` ones, so
the newest 500 (used by ml.inbox_diagnose for the before/after check) are not
used for labelling.

`propose` writes data/mailbox/label_proposals.json (git-ignored) and prints only
domains and counts. `apply` adds the proposals to data/mailbox/labels.json,
leaving out the excluded domains; existing labels are not overwritten.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import sys
from collections import defaultdict

from ml.config import load_config, repo_path
from ml.email_links import parse_email
from ml.groups import group_for_host
from ml.parse import URLRejected, parse_url
from ml.popularity import load_tranco

RULE_VERSION = "propose-1"
TOP_N = 100_000
PER_DOMAIN = 20
SEED = 20261210


def _proposals_path():
    from backend.app import mailbox

    return mailbox._dir() / "label_proposals.json"


def propose(n_emails: int, skip: int, configuration_id: str = "rf-full") -> dict:
    from backend.app import inbox, mailbox, models
    from backend.app.schemas import InboxEmailIn

    cfg = load_config(None)
    ranks = load_tranco(repo_path("data/raw/tranco/top-1m.csv"), TOP_N)
    models.registry.reload()
    model = models.registry.get(configuration_id)
    if model is None or models.unavailable_reason(model):
        raise SystemExit(f"model {configuration_id} is not available")
    mb = mailbox.mailbox
    conn = mb._open()
    uids = mailbox._search_uids(conn)
    uids = uids[max(0, len(uids) - skip - n_emails):max(0, len(uids) - skip)]
    sizes = mailbox._sizes(conn, uids)
    cands: dict[str, dict] = defaultdict(lambda: {"urls": {}, "emails": set()})
    seen = 0
    for batch, partial in mailbox._batches(uids, sizes):
        conn, raws = mb._fetch_retry(conn, batch, partial)
        for uid in batch:
            raw = raws.get(uid)
            if raw is None:
                continue
            seen += 1
            sender = parse_email(raw).verified_sender_domain
            if not sender or sender not in ranks:
                continue
            res = inbox.scan_email(InboxEmailIn(filename=str(uid), content_base64=base64.b64encode(raw).decode()), model, set(), {})
            for r in res.links:
                if r.status != "scored" or r.raw_predicted_class != "phishing":
                    continue
                try:
                    p = parse_url(r.url, missing_scheme="reject")
                except URLRejected:
                    continue
                if group_for_host(p.host, p.is_ip, cfg["split"]["psl_private_domains"]) != sender:
                    continue
                cands[sender]["urls"].setdefault(p.normalized_key, r.url)
                cands[sender]["emails"].add(uid)
    mailbox._logout(conn)

    rng = random.Random(SEED)
    out = {"rule": RULE_VERSION, "emails_read": seen, "domains": {}}
    for dom in sorted(cands):
        urls = sorted(cands[dom]["urls"].values())
        picked = sorted(rng.sample(urls, min(PER_DOMAIN, len(urls))))
        out["domains"][dom] = {"tranco_rank": ranks[dom], "emails": len(cands[dom]["emails"]), "flagged_links": len(urls),
                               "proposed": picked}
    p = _proposals_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=1), encoding="utf-8")
    return out


def summary(prop: dict) -> dict:
    """Domains and counts only (safe to share): no URLs, subjects or addresses."""
    doms = prop["domains"]
    return {"rule": prop["rule"], "emails_read": prop["emails_read"], "domains": len(doms),
            "links_proposed_safe": sum(len(d["proposed"]) for d in doms.values()),
            "by_domain": [{"domain": k, "tranco_rank": v["tranco_rank"], "emails": v["emails"], "flagged_links": v["flagged_links"],
                           "proposed_safe": len(v["proposed"])}
                          for k, v in sorted(doms.items(), key=lambda kv: -len(kv[1]["proposed"]))]}


def apply(exclude: set[str]) -> dict:
    from backend.app import labels

    prop = json.loads(_proposals_path().read_text(encoding="utf-8"))
    existing = labels.label_keys()
    items = []
    for dom, d in prop["domains"].items():
        if dom in exclude:
            continue
        for u in d["proposed"]:
            try:
                if parse_url(u, missing_scheme="reject").normalized_key not in existing:
                    items.append((u, "safe"))
            except URLRejected:
                continue
    changed, rejected = labels.set_labels(items)
    return {"added_safe": changed, "rejected": rejected, "excluded_domains": sorted(exclude), "totals": labels.counts()}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("propose")
    p.add_argument("--emails", type=int, default=1500)
    p.add_argument("--skip", type=int, default=500)
    a = sub.add_parser("apply")
    a.add_argument("--exclude", default="", help="comma-separated registrable domains to leave unlabelled")
    args = ap.parse_args(argv)
    if args.cmd == "propose":
        print(json.dumps(summary(propose(args.emails, args.skip)), indent=1))
    else:
        print(json.dumps(apply({d.strip().lower() for d in args.exclude.split(",") if d.strip()}), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
