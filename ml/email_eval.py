"""Measure the email link policy (email-1) against the raw model.

    python -m ml.email_eval            -> artifacts/inbox/email_policy_eval.json

Two measurements, both offline:
  1. False alarms on a SYNTHETIC benign email-link sample (seeded): click-tracking
     links of common email providers, redirect-wrapped links, newsletter links
     with campaign parameters, and unsubscribe links. The tokens are random;
     the shapes follow what these services put in real email. No real
     mailbox and no URL from anyone's email is used.
  2. Phishing recall on the REAL grouped test partition (PhishTank phishing),
     to show what the policy costs in missed phishing. The rules and the
     threshold were fixed without looking at these numbers; this is a
     post-hoc check added after the M3/M4 results were frozen, not a new
     pre-registered result.
Raw = every link scored as written at the max-F1 threshold (what the Inbox did
first). email-1 = ml.email_policy at the 1% validation FPR threshold.
"""

from __future__ import annotations

import random
import string
import sys
from collections import defaultdict

from ml.config import load_config, repo_path, write_json
from ml.email_policy import POLICY_VERSION, decide
from ml.parse import parse_url
from ml.scoring import load_manifest, load_scorer

SEED = 20261209
SITES = ["github.com", "wikipedia.org", "ua.pt", "booking.com", "spotify.com", "medium.com", "coursera.org",
         "netflix.com", "dropbox.com", "zoom.us", "airbnb.com", "nytimes.com", "theguardian.com", "udemy.com"]
WORDS = ["news", "weekly", "digest", "offer", "account", "update", "events", "blog", "product", "release", "welcome", "invoice"]


def _tok(rng: random.Random, n: int, alphabet: str = string.ascii_letters + string.digits + "-_") -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _hex(rng: random.Random, n: int) -> str:
    return _tok(rng, n, "0123456789abcdef")


def benign_email_links(n_per_kind: int = 60, seed: int = SEED) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    out: list[tuple[str, str]] = []
    for _ in range(n_per_kind):
        site, w = rng.choice(SITES), rng.choice(WORDS)
        dest = f"https://www.{site}/{w}/{_tok(rng, 8, string.ascii_lowercase)}?utm_source=newsletter&utm_medium=email"
        out += [
            ("esp_tracking", f"https://u{rng.randint(10**6, 10**8)}.ct.sendgrid.net/ls/click?upn={_tok(rng, rng.randint(180, 400))}"),
            ("esp_tracking", f"https://u{rng.randint(10**6, 10**8)}.ct.sendgrid.net/ss/c/{_tok(rng, 300)}/{_tok(rng, 3)}/{_tok(rng, 22)}/h{rng.randint(0, 9)}/{_tok(rng, 43)}"),  # noqa: E501
            ("esp_tracking", f"https://{w}{rng.randint(1, 99)}.us{rng.randint(1, 21)}.list-manage.com/track/click?u={_hex(rng, 25)}&id={_hex(rng, 10)}&e={_hex(rng, 10)}"),  # noqa: E501
            ("esp_tracking", f"https://{_tok(rng, 8, string.ascii_lowercase)}.hubspotlinks.com/Ctc/{_tok(rng, 2)}+113/{_tok(rng, 8)}/{_tok(rng, 160)}"),
            ("esp_tracking", f"https://{_tok(rng, 6, string.ascii_lowercase + string.digits)}.r.us-east-1.awstrack.me/L0/{_tok(rng, 90)}/1/{_tok(rng, 60)}=/{rng.randint(100, 999)}"),  # noqa: E501
            ("redirect_wrapped", f"https://www.google.com/url?q={dest.replace('&', '%26')}&sa=D&source=editors&ust={rng.randint(10**15, 10**16)}&usg={_tok(rng, 28)}"),  # noqa: E501
            ("redirect_wrapped", "https://eur0{}.safelinks.protection.outlook.com/?url={}&data={}&sdata={}&reserved=0".format(
                rng.randint(1, 5), dest.replace(":", "%3A").replace("/", "%2F").replace("?", "%3F").replace("&", "%26").replace("=", "%3D"),
                _tok(rng, 120), _tok(rng, 44))),
            ("newsletter", dest + f"&utm_campaign={w}_{rng.randint(2020, 2026)}_{_hex(rng, 6)}&utm_content={_tok(rng, 10)}"),
            ("newsletter", f"https://click.{site}/?qs={_hex(rng, 160)}"),
            ("unsubscribe", f"https://www.{site}/unsubscribe?email={_hex(rng, 32)}&token={_tok(rng, 48)}&list={rng.randint(1, 999)}"),
        ]
    return out


def _rates(flags: list[bool]) -> dict:
    n = len(flags)
    return {"n": n, "flagged": int(sum(flags)), "rate": (sum(flags) / n) if n else None}


def _real(sc, t_raw: float, t_pol: float, items: list, decs: list):
    sr = sc.score_many(items)
    idx = [i for i, d in enumerate(decs) if d.target is not None]
    st = dict(zip(idx, sc.score_many([decs[i].target for i in idx]), strict=True)) if idx else {}
    return ([bool(x >= t_raw) for x in sr], [bool(i in st and st[i] >= t_pol) for i in range(len(items))], len(items) - len(idx))


def evaluate(cfg: dict, configuration_ids=("lr-full", "rf-full")) -> dict:
    models_dir = repo_path(cfg["paths"]["artifacts_dir"]) / "models"
    sample = benign_email_links()
    parsed = [(k, parse_url(u, missing_scheme="reject")) for k, u in sample]
    decisions = [decide(p, set()) for _, p in parsed]

    from ml.data import load_split, resolve_split_id
    from ml.prepare import resolve_dataset_id
    ds = resolve_dataset_id(cfg, None)
    sid = resolve_split_id(cfg, ds, None)
    df = load_split(cfg, ds, sid)
    te = df[df["partition"] == "test"]
    phish = [parse_url(u, missing_scheme=cfg["parse"]["missing_scheme"]) for u in te.loc[te["label"] == 1, "raw_url"]]
    benign = [parse_url(u, missing_scheme=cfg["parse"]["missing_scheme"]) for u in te.loc[te["label"] == 0, "raw_url"]]
    ph_dec = [decide(p, set()) for p in phish]
    bn_dec = [decide(p, set()) for p in benign]

    results = {}
    for cid in configuration_ids:
        sc = load_scorer(models_dir, cid)
        m = load_manifest(models_dir, cid)
        t_raw, t_pol = sc.threshold, m["operating_points"]["val_fpr_target"]["threshold"]

        s_raw = sc.score_many([p for _, p in parsed])
        tgt_idx = [i for i, d in enumerate(decisions) if d.target is not None]
        s_tgt = dict(zip(tgt_idx, sc.score_many([decisions[i].target for i in tgt_idx]), strict=True))
        by_kind = defaultdict(lambda: {"raw": [], "policy": [], "not_assessed": 0})
        for i, (kind, _) in enumerate(parsed):
            by_kind[kind]["raw"].append(bool(s_raw[i] >= t_raw))
            by_kind[kind]["policy"].append(bool(i in s_tgt and s_tgt[i] >= t_pol))
            by_kind[kind]["not_assessed"] += int(i not in s_tgt)
        kinds = {k: {"raw": _rates(v["raw"]), "email_1": _rates(v["policy"]), "not_assessed": v["not_assessed"]}
                 for k, v in by_kind.items()}
        allr = [x for v in by_kind.values() for x in v["raw"]]
        allp = [x for v in by_kind.values() for x in v["policy"]]

        pr, pp, pna = _real(sc, t_raw, t_pol, phish, ph_dec)
        br, bp, bna = _real(sc, t_raw, t_pol, benign, bn_dec)
        results[cid] = {
            "threshold_raw": t_raw, "threshold_email_1": t_pol,
            "synthetic_benign_email_links": {"all": {"raw": _rates(allr), "email_1": _rates(allp),
                                                     "not_assessed": sum(v["not_assessed"] for v in by_kind.values())},
                                             "by_kind": kinds},
            "real_test_partition": {
                "phishing_recall": {"raw": _rates(pr), "email_1": _rates(pp), "not_assessed": pna},
                "benign_fpr": {"raw": _rates(br), "email_1": _rates(bp), "not_assessed": bna},
            },
        }
    return {
        "policy": POLICY_VERSION,
        "synthetic_sample": {"seed": SEED, "size": len(sample), "kinds": sorted({k for k, _ in sample}),
                             "note": "Synthetic benign email-link shapes with random tokens; not real email."},
        "dataset_id": ds, "split_id": sid,
        "note": "Post-hoc check added after M3/M4 were frozen. Rules and thresholds were fixed before these numbers were computed.",
        "models": results,
    }


def main() -> int:
    cfg = load_config(None)
    res = evaluate(cfg)
    out = repo_path(cfg["paths"]["artifacts_dir"]) / "inbox" / "email_policy_eval.json"
    write_json(out, res)
    for cid, r in res["models"].items():
        a = r["synthetic_benign_email_links"]["all"]
        rt = r["real_test_partition"]
        print(f"{cid}: synthetic benign email links flagged raw {a['raw']['flagged']}/{a['raw']['n']} -> "
              f"email-1 {a['email_1']['flagged']}/{a['email_1']['n']} (not assessed {a['not_assessed']}); "
              f"test phishing recall raw {rt['phishing_recall']['raw']['rate']:.3f} -> email-1 {rt['phishing_recall']['email_1']['rate']:.3f} "
              f"(not assessed {rt['phishing_recall']['not_assessed']}); test benign FPR raw {rt['benign_fpr']['raw']['rate']:.4f} -> "
              f"email-1 {rt['benign_fpr']['email_1']['rate']:.4f}")
        for k, v in r["synthetic_benign_email_links"]["by_kind"].items():
            print(f"   {k}: raw {v['raw']['flagged']}/{v['raw']['n']} -> email-1 {v['email_1']['flagged']} (not assessed {v['not_assessed']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
