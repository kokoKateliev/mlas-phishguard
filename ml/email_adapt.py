"""Inbox model adapted to the user's own link labels ("inbox-1").

    python -m ml.email_adapt [--labels data/mailbox/labels.json]

The user marks links in the Inbox as safe or phishing. Those labels stay on
their machine (data/mailbox/labels.json, git-ignored) and are never committed.

Protocol (fixed before any labelled data was seen):
1. Base data: the M1 training partition (Kaggle + PhishTank), exactly as for
   rf-full, with rf-full's hyperparameters (no new search).
2. Labelled links are added to training with weight
   w = min(200, max(1, 0.05 * n_train / n_labels)), so all labels together
   weigh about 5% of the base data however many there are.
3. Thresholds are chosen on the M1 validation partition as in ml.train; the
   test partition is not used.
4. Held-out check: the labels are split into 5 folds grouped by registrable
   domain. For each fold, a model is trained without that fold's labels and
   scores them; rf-full scores them too. Reported: false alarms on links
   labelled safe and detections on links labelled phishing, at both models'
   strict (1% validation FPR) threshold, which the inbox policy uses. Grouping
   by domain means the estimate is for senders the model has not seen.
5. Final models use all labels: <family>-full-inbox and <family>-host-only-inbox
   (the latter for the email-2 host-only fallback). They are written to
   artifacts/models/ (git-ignored for *-inbox) with a manifest holding counts
   only, never URLs.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.base import clone

from ml.config import REPO_ROOT, load_config, repo_path
from ml.data import load_split, resolve_split_id
from ml.defenses import _baseline_estimator
from ml.features import FEATURE_NAMES, FEATURE_SETS, matrix
from ml.groups import group_for_host
from ml.parse import try_parse
from ml.prepare import resolve_dataset_id
from ml.train import FAMILY_LABELS, choose_threshold_fpr, feature_matrix, save_model

ADAPT_VERSION = "inbox-1"
MIN_LABELS = 20
FOLDS = 5
TARGET_SHARE = 0.05
MAX_WEIGHT = 200.0
LABEL_VALUES = {"safe": 0, "phishing": 1}


def default_labels_path() -> Path:
    import os

    return Path(os.environ.get("PHISHGUARD_MAILBOX_DIR", REPO_ROOT / "data" / "mailbox")) / "labels.json"


def load_labels(path: Path) -> list[tuple[str, int]]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [(v["url"], LABEL_VALUES[v["label"]]) for v in data.get("labels", {}).values() if v.get("label") in LABEL_VALUES]


def _parsed_labels(cfg: dict, labels: list[tuple[str, int]]):
    urls, y, groups, skipped = [], [], [], 0
    for url, lab in labels:
        p, _ = try_parse(url, missing_scheme="reject", max_length=cfg["parse"]["max_length"])
        if p is None:
            skipped += 1
            continue
        urls.append(p)
        y.append(lab)
        groups.append(group_for_host(p.host, p.is_ip, cfg["split"]["psl_private_domains"]))
    return urls, np.array(y, dtype=int), np.array(groups), skipped


def label_weight(n_train: int, n_labels: int) -> float:
    return float(min(MAX_WEIGHT, max(1.0, TARGET_SHARE * n_train / max(n_labels, 1))))


def _folds(groups: np.ndarray, k: int) -> np.ndarray:
    """Whole domain groups into k folds, largest first, each to the currently smallest fold (deterministic)."""
    uniq, counts = np.unique(groups, return_counts=True)
    order = np.lexsort((uniq, -counts))
    size = np.zeros(k, dtype=int)
    fold_of = {}
    for i in order:
        f = int(np.argmin(size))
        fold_of[uniq[i]] = f
        size[f] += counts[i]
    return np.array([fold_of[g] for g in groups])


def _rate(flags: np.ndarray) -> dict:
    n = int(len(flags))
    return {"n": n, "flagged": int(flags.sum()), "rate": round(float(flags.mean()), 4) if n else None}


def adapt(cfg: dict, labels: list[tuple[str, int]], families=("rf",), log=print) -> dict:
    urls, yl, groups, skipped = _parsed_labels(cfg, labels)
    if len(yl) < MIN_LABELS:
        raise ValueError(f"Need at least {MIN_LABELS} labelled links; have {len(yl)}.")
    ds = resolve_dataset_id(cfg, None)
    sid = resolve_split_id(cfg, ds, None)
    df = load_split(cfg, ds, sid)
    fpr_target = json.loads((repo_path(cfg["paths"]["artifacts_dir"]) / "splits" / f"{sid}.json").read_text())["fpr_target"]["effective"]
    y = df["label"].to_numpy().astype(int)
    part = df["partition"].to_numpy()
    tr, va = part == "train", part == "val"
    X_all = feature_matrix(cfg, ds, df)
    XL_all = matrix(urls)
    w = label_weight(int(tr.sum()), len(yl))
    folds = _folds(groups, min(FOLDS, len(np.unique(groups))))
    report = {"version": ADAPT_VERSION, "labels": {"safe": int((yl == 0).sum()), "phishing": int((yl == 1).sum()),
                                                  "domains": int(len(np.unique(groups))), "unparseable_skipped": skipped},
              "label_weight": w, "folds": int(folds.max() + 1), "models": {}}

    for family in families:
        params, est0, base = _baseline_estimator(cfg, family)
        label = FAMILY_LABELS[family][1]
        for fs, suffix in (("full", "full"), ("host_only", "host-only")):
            cols = [FEATURE_NAMES.index(n) for n in FEATURE_SETS[fs]]
            X, XL = X_all[:, cols], XL_all[:, cols]
            base_id = f"{family}-{suffix}"
            entry = {"base": base_id}
            if fs == "full":
                base_m = json.loads((repo_path(cfg["paths"]["artifacts_dir"]) / "models" / base_id / "manifest.json").read_text())
                # held-out check against the base model, at each model's strict threshold
                from ml.scoring import load_scorer

                bsc = load_scorer(repo_path(cfg["paths"]["artifacts_dir"]) / "models", base_id)
                t_base = base_m["operating_points"]["val_fpr_target"]["threshold"]
                s_base = bsc.estimator.predict_proba(XL)[:, 1]
                fa = np.zeros(len(yl), dtype=bool)
                for k in range(int(folds.max() + 1)):
                    t0 = time.perf_counter()
                    inn = folds != k
                    e = clone(est0)
                    e.fit(np.vstack([X[tr], XL[inn]]), np.r_[y[tr], yl[inn]],
                          sample_weight=np.r_[np.ones(int(tr.sum())), np.full(int(inn.sum()), w)])
                    t = choose_threshold_fpr(y[va], e.predict_proba(X[va])[:, 1], fpr_target)
                    fa[~inn] = e.predict_proba(XL[~inn])[:, 1] >= (t if t is not None else np.inf)
                    log(f"  {family} fold {k + 1}/{folds.max() + 1}: {time.perf_counter() - t0:.0f}s")
                fb = s_base >= t_base
                entry["held_out"] = {
                    "safe_flagged": {"before": _rate(fb[yl == 0]), "after": _rate(fa[yl == 0])},
                    "phishing_detected": {"before": _rate(fb[yl == 1]), "after": _rate(fa[yl == 1])},
                    "note": "each label scored by a model trained without its domain group; strict (1% val FPR) thresholds",
                }
            est = clone(est0)
            t0 = time.perf_counter()
            est.fit(np.vstack([X[tr], XL]), np.r_[y[tr], yl], sample_weight=np.r_[np.ones(int(tr.sum())), np.full(len(yl), w)])
            secs = round(time.perf_counter() - t0, 2)
            m = save_model(cfg, est, family, f"{family}-{suffix}-inbox", f"{label} ({fs.replace('_', ' ')} features, your inbox labels)", fs,
                           y[va], est.predict_proba(X[va])[:, 1], fpr_target, ds, sid, params,
                           {"rule": f"hyperparameters copied from {base['configuration_id']} ({base['version']})", "params": params},
                           {"rows": int(tr.sum()) + len(yl), "phishing": int(y[tr].sum() + yl.sum()), "fit_seconds": secs,
                            "convergence_warnings": []},
                           defense={"kind": "none", "adaptation": ADAPT_VERSION, "labels_safe": report["labels"]["safe"],
                                    "labels_phishing": report["labels"]["phishing"], "label_weight": w})
            entry["configuration_id"] = m["configuration_id"]
            entry["validation"] = {op: m["operating_points"][op]["validation"] for op in ("max_val_f1", "val_fpr_target")
                                   if m["operating_points"][op]["validation"]}
            report["models"][m["configuration_id"]] = entry
            log(f"{m['configuration_id']}: trained in {secs}s")
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--labels", default=None)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    path = Path(args.labels) if args.labels else default_labels_path()
    rep = adapt(cfg, load_labels(path))
    out = path.parent / "inbox_model_report.json"
    out.write_text(json.dumps(rep, indent=1), encoding="utf-8")
    for cid, e in rep["models"].items():
        h = e.get("held_out")
        if h:
            print(f"{cid}: held-out safe links flagged {h['safe_flagged']['before']['flagged']} -> {h['safe_flagged']['after']['flagged']} "
                  f"of {h['safe_flagged']['before']['n']}; phishing detected {h['phishing_detected']['before']['flagged']} -> "
                  f"{h['phishing_detected']['after']['flagged']} of {h['phishing_detected']['before']['n']}")
    print(f"report: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
