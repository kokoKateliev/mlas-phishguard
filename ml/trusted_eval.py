"""Before/after comparison for the trusted-data experiment.

    python -m ml.trusted_eval [--config configs/experiment-trusted.json]

Scores the M2 baselines (lr-full, rf-full, trained on Kaggle + PhishTank) and
the models trained on the trusted dataset on the SAME records:

* test        the trusted dataset's test partition (M3 test groups plus new
              groups, none of them seen in training by any of the models);
* test_m3     its Kaggle + PhishTank rows only, i.e. the original M3 test set;
* benign FPR per source inside test (kaggle, commoncrawl, phiusiil);
* the synthetic benign email-link sample of ml.email_eval (raw model, no policy);
* OpenPhish recall, after removing URL and domain-group overlap with the
  trusted dataset (positive-only, never used for training or selection).

Each model is scored at its own two validation operating points (max F1 and
the 1% validation FPR threshold). Only aggregate counts are written
(artifacts/results/trusted_comparison.json); no URL leaves data/.
"""

from __future__ import annotations

import argparse
import sys

import numpy as np
import pandas as pd

from ml.config import load_config, repo_path, write_json
from ml.data import load_split, resolve_split_id
from ml.email_eval import benign_email_links
from ml.groups import group_for_host
from ml.metrics import binary_metrics
from ml.parse import parse_url, try_parse
from ml.popularity import lookup_rank
from ml.prepare import resolve_dataset_id
from ml.scoring import load_manifest, load_scorer

OPS = ("max_val_f1", "val_fpr_target")


def _rate(flags: np.ndarray) -> dict:
    n = int(len(flags))
    return {"n": n, "flagged": int(flags.sum()), "rate": round(float(flags.mean()), 6) if n else None}


def _thresholds(models_dir, cid: str) -> dict[str, float | None]:
    m = load_manifest(models_dir, cid)
    return {op: m["operating_points"][op]["threshold"] for op in OPS}


def openphish_eligible(cfg: dict, df: pd.DataFrame) -> list:
    from ml.acquire import snapshot_path, verify_snapshot

    if not snapshot_path(cfg, "openphish").exists():
        return []
    verify_snapshot(cfg, "openphish")
    lines = [ln.strip() for ln in repo_path(cfg["sources"]["openphish"]["file"]).read_text(encoding="utf-8").splitlines()]
    keys, groups = set(df["normalized_key"]), set(df["group_id"])
    uniq = {}
    for ln in filter(None, lines):
        p, _ = try_parse(ln, missing_scheme=cfg["parse"]["missing_scheme"], max_length=cfg["parse"]["max_length"])
        if p is not None:
            uniq.setdefault(p.normalized_key, p)
    private = cfg["split"]["psl_private_domains"]
    return [p for k, p in uniq.items() if k not in keys and group_for_host(p.host, p.is_ip, private) not in groups]


def popularity_coverage(df: pd.DataFrame, urls: list, table: dict[str, int]) -> dict:
    listed = np.array([lookup_rank(p, table) is not None for p in urls])
    out = {}
    for (src, lab), idx in df.groupby(["source", "label"]).indices.items():
        out[f"{src}/{'phishing' if lab else 'benign'}"] = _rate(listed[idx])
    return out


def compare(cfg: dict) -> dict:
    models_dir = repo_path(cfg["paths"]["artifacts_dir"]) / "models"
    ds = resolve_dataset_id(cfg, None)
    sid = resolve_split_id(cfg, ds, None)
    df = load_split(cfg, ds, sid)
    te = df[df["partition"] == "test"].reset_index(drop=True)
    policy, maxlen = cfg["parse"]["missing_scheme"], cfg["parse"]["max_length"]
    urls = [parse_url(u, missing_scheme=policy, max_length=maxlen) for u in te["raw_url"]]
    y = te["label"].to_numpy().astype(int)
    m3 = te["source"].isin(["kaggle", "phishtank"]).to_numpy()
    email = [parse_url(u, missing_scheme="reject") for _, u in benign_email_links()]
    op = openphish_eligible(cfg, df)

    t = cfg["trusted"]
    new_ids = [f"{fam}-{fs.replace('_', '-')}{t['model_id_suffix']}" for fs in t["feature_sets"] for fam in ("lr", "rf")]
    results, coverage = {}, None
    present = [b for b in t["baselines"] if (models_dir / b / "manifest.json").exists()]
    for cid in [*present, *new_ids]:
        sc = load_scorer(models_dir, cid)
        if sc.popularity is not None and coverage is None:
            coverage = popularity_coverage(te, urls, sc.popularity)
        th = _thresholds(models_dir, cid)
        s, s_email = sc.score_many(urls), sc.score_many(email)
        s_op = sc.score_many(op) if op else np.zeros(0)
        r = {}
        for name, thr in th.items():
            if thr is None:
                r[name] = None
                continue
            pred = (s >= thr).astype(int)
            r[name] = {
                "threshold": thr,
                "test": binary_metrics(y, pred, s),
                "test_m3": binary_metrics(y[m3], pred[m3], s[m3]),
                "test_benign_flagged_by_source": {src: _rate(pred[(te["source"] == src).to_numpy() & (y == 0)])
                                                  for src in sorted(te.loc[y == 0, "source"].unique())},
                "synthetic_benign_email_links_flagged": _rate(s_email >= thr),
                "openphish_detected": _rate(s_op >= thr) if op else None,
            }
        results[cid] = {"label": sc.label, "trained_on": load_manifest(models_dir, cid)["dataset_id"], "operating_points": r}
    return {
        "experiment": "trusted-data (Common Crawl + PhiUSIIL legitimate URLs, Tranco popularity feature)",
        "dataset_id": ds, "split_id": sid,
        "test_rows": {"all": int(len(te)), "m3_sources": int(m3.sum()), "phishing": int(y.sum()),
                      "benign_by_source": {k: int(v) for k, v in te.loc[y == 0, "source"].value_counts().items()}},
        "openphish_eligible": len(op),
        "test_popularity_coverage": coverage,
        "note": "Post-hoc experiment after M3/M4. Baselines were trained on the M1 dataset; their training groups are all "
                "in the train partition here too, so no test group was seen by any model.",
        "models": results,
    }


def _v(m: dict, key: str) -> str:
    x = m[key]["value"]
    return "n/a" if x is None else f"{x:.4f}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default="configs/experiment-trusted.json")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    res = compare(cfg)
    write_json(repo_path(cfg["paths"]["artifacts_dir"]) / "results" / "trusted_comparison.json", res)
    print(f"test rows {res['test_rows']}; OpenPhish eligible {res['openphish_eligible']}")
    for cid, r in res["models"].items():
        for op, x in r["operating_points"].items():
            if x is None:
                continue
            src = ", ".join(f"{k} {v['flagged']}/{v['n']}" for k, v in x["test_benign_flagged_by_source"].items())
            e, o = x["synthetic_benign_email_links_flagged"], x["openphish_detected"]
            print(f"{cid:24s} {op:15s} test F1 {_v(x['test'], 'f1')} rec {_v(x['test'], 'recall')} FPR {_v(x['test'], 'fpr')} | "
                  f"M3 F1 {_v(x['test_m3'], 'f1')} FPR {_v(x['test_m3'], 'fpr')} | benign flagged {src} | "
                  f"email {e['flagged']}/{e['n']} | OpenPhish {o['flagged'] if o else '-'}/{o['n'] if o else '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
