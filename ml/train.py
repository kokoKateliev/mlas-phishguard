"""Train Logistic Regression and Random Forest on the frozen grouped split.

    python -m ml.train [--config ...] [--models lr rf] [--feature-set full]

Protocol (PRD A2, fixed in configs/experiment.json before training):
1. Candidates: LR C in {0.1, 1, 10} (StandardScaler fitted inside each fold);
   RF 200 trees x max_depth {10, None} x min_samples_leaf {1, 5}.
   Candidates are listed simplest first.
2. 3-fold grouped CV inside train (cv_fold from the split). Select by mean F1
   at threshold 0.5; ties (within 1e-9) go to the simpler, earlier candidate.
3. Refit the chosen candidate on the whole training partition.
4. Choose the decision threshold on validation: maximum F1, ties to higher
   recall. Also record the operating point for the validation FPR target
   (BE-03): the lowest threshold whose validation FPR stays within the target.
5. The test partition is not touched here; ml.evaluate (M3) scores it once.

Outputs
    <artifacts_dir>/models/<configuration_id>/model.joblib   (git-ignored; trusted local artifact)
    <artifacts_dir>/models/<configuration_id>/manifest.json  (hash, feature order, class order, threshold, ...)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import warnings
from datetime import UTC, datetime

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.config import config_hash, load_config, repo_path, sha256_file, write_json
from ml.data import dataset_dir, load_split, resolve_split_id
from ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, FEATURE_SETS, matrix
from ml.metrics import binary_metrics
from ml.normalize import normalize
from ml.parse import parse_url
from ml.prepare import resolve_dataset_id

FAMILY_LABELS = {"lr": ("logistic_regression", "Logistic Regression"), "rf": ("random_forest", "Random Forest")}


# ------------------------------------------------------------------ features

def feature_matrix(cfg: dict, dataset_id: str, df: pd.DataFrame, normalization: str = "none") -> np.ndarray:
    """Full fs-1 matrix for df's records, cached per dataset, schema and normalization version."""
    suffix = "" if normalization == "none" else f"-{normalization}"
    cache = dataset_dir(cfg, dataset_id) / f"features-{FEATURE_SCHEMA_VERSION}{suffix}.npz"
    if cache.exists():
        z = np.load(cache, allow_pickle=False)
        ids, X = z["record_id"], z["X"]
        if list(z["names"]) == list(FEATURE_NAMES):
            pos = pd.Series(np.arange(len(ids)), index=ids)
            return X[pos.loc[df["record_id"].to_numpy()].to_numpy()]
    policy = cfg["parse"]["missing_scheme"]
    X = matrix(normalize(parse_url(u, missing_scheme=policy, max_length=cfg["parse"]["max_length"]), normalization)
               for u in df["raw_url"])
    np.savez_compressed(cache, record_id=df["record_id"].to_numpy(dtype=str), X=X, names=np.array(FEATURE_NAMES))
    return X


# ---------------------------------------------------------------- candidates

def candidates(family: str, cfg: dict) -> list[tuple[dict, object]]:
    m = cfg["models"][family]
    seed = cfg["seed"]
    out = []
    if family == "lr":
        for c in sorted(m["C"]):  # smaller C = stronger regularization = simpler
            est = Pipeline([("scale", StandardScaler()),
                            ("clf", LogisticRegression(C=c, max_iter=m["max_iter"], solver=m["solver"], random_state=seed))])
            out.append(({"C": c}, est))
    else:
        depths = sorted([d for d in m["max_depth"] if d is not None]) + [None] * (None in m["max_depth"])
        for depth in depths:
            for leaf in sorted(m["min_samples_leaf"], reverse=True):  # larger leaves = simpler
                for n in m["n_estimators"]:
                    est = RandomForestClassifier(n_estimators=n, max_depth=depth, min_samples_leaf=leaf,
                                                 n_jobs=m.get("n_jobs", -1), random_state=seed)
                    out.append(({"n_estimators": n, "max_depth": depth, "min_samples_leaf": leaf}, est))
    return out


def _fit(est, X, y):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ConvergenceWarning)
        t0 = time.perf_counter()
        est.fit(X, y)
        secs = time.perf_counter() - t0
    msgs = sorted({str(w.message).splitlines()[0] for w in caught if issubclass(w.category, ConvergenceWarning)})
    return secs, msgs


def grouped_cv(est, X, y, folds) -> dict:
    scores, secs, warns = [], [], []
    for k in sorted(set(folds[folds >= 0])):
        tr, va = folds != k, folds == k
        e = clone(est)
        s, w = _fit(e, X[tr], y[tr])
        scores.append(float(f1_score(y[va], (e.predict_proba(X[va])[:, 1] >= 0.5).astype(int), zero_division=0)))
        secs.append(round(s, 2))
        warns += w
    return {"fold_f1": [round(x, 6) for x in scores], "mean_f1": float(np.mean(scores)), "std_f1": float(np.std(scores)),
            "fit_seconds": secs, "convergence_warnings": sorted(set(warns))}


# ---------------------------------------------------------------- thresholds

def _sweep(y: np.ndarray, s: np.ndarray):
    """For each distinct score t (descending), counts when predicting s >= t."""
    order = np.argsort(-s, kind="mergesort")
    ys, ss = y[order], s[order]
    tp, fp = np.cumsum(ys), np.cumsum(1 - ys)
    last = np.r_[ss[1:] != ss[:-1], True]  # last index of each distinct score
    return ss[last], tp[last], fp[last], int(y.sum()), int((1 - y).sum())


def choose_threshold_f1(y, s) -> float:
    t, tp, fp, pos, _ = _sweep(np.asarray(y), np.asarray(s, dtype=float))
    fn = pos - tp
    f1 = np.where(2 * tp + fp + fn > 0, 2 * tp / np.maximum(2 * tp + fp + fn, 1), 0.0)
    best = f1.max()
    idx = np.flatnonzero(np.isclose(f1, best, rtol=0, atol=1e-12))
    return float(t[idx[-1]])  # ties: lowest threshold = highest recall


def choose_threshold_fpr(y, s, target: float) -> float | None:
    t, tp, fp, _, neg = _sweep(np.asarray(y), np.asarray(s, dtype=float))
    ok = np.flatnonzero(fp / max(neg, 1) <= target)
    return float(t[ok[-1]]) if len(ok) else None


# ---------------------------------------------------------------------- main

def train_family(cfg: dict, family: str, feature_set: str, dataset_id: str, split_id: str,
                 df: pd.DataFrame, X_full: np.ndarray, fpr_target: float) -> dict:
    names = FEATURE_SETS[feature_set]
    cols = [FEATURE_NAMES.index(n) for n in names]
    X = X_full[:, cols]
    y = df["label"].to_numpy().astype(int)
    part = df["partition"].to_numpy()
    folds = df["cv_fold"].to_numpy()
    tr, va = part == "train", part == "val"

    results = []
    for params, est in candidates(family, cfg):
        cv = grouped_cv(est, X[tr], y[tr], folds[tr])
        results.append({"params": params, **cv})
        print(f"  {family} {params}: CV F1 {cv['mean_f1']:.4f} ± {cv['std_f1']:.4f}", flush=True)
    best_i = 0
    for i, r in enumerate(results):
        if r["mean_f1"] > results[best_i]["mean_f1"] + 1e-9:
            best_i = i
    params, est = candidates(family, cfg)[best_i]
    fit_secs, fit_warns = _fit(est, X[tr], y[tr])

    fam_label = FAMILY_LABELS[family][1]
    config_id = f"{family}-{feature_set.replace('_', '-')}"
    return save_model(cfg, est, family, config_id, f"{fam_label} ({feature_set.replace('_', ' ')} features)", feature_set,
                      y[va], est.predict_proba(X[va])[:, 1], fpr_target, dataset_id, split_id, params,
                      {"rule": cfg["evaluation"]["cv_selection"], "chosen_index": best_i, "candidates": results},
                      {"rows": int(tr.sum()), "phishing": int(y[tr].sum()), "fit_seconds": round(fit_secs, 2),
                       "convergence_warnings": fit_warns})


def save_model(cfg: dict, est, family: str, config_id: str, label: str, feature_set: str, y_val, s_val, fpr_target: float,
               dataset_id: str, split_id: str, params: dict, selection: dict, training: dict,
               normalization: str = "none", defense: dict | None = None) -> dict:
    """Choose thresholds on validation, write model.joblib and manifest.json."""
    y_val = np.asarray(y_val)
    t_f1 = choose_threshold_f1(y_val, s_val)
    t_fpr = choose_threshold_fpr(y_val, s_val, fpr_target)
    fam_id = FAMILY_LABELS[family][0]
    names = FEATURE_SETS[feature_set]
    out = repo_path(cfg["paths"]["artifacts_dir"]) / "models" / config_id
    out.mkdir(parents=True, exist_ok=True)
    model_path = out / "model.joblib"
    joblib.dump(est, model_path, compress=3)
    digest = sha256_file(model_path)
    now = datetime.now(UTC).replace(microsecond=0)
    manifest = {
        "configuration_id": config_id,
        "family": fam_id,
        "label": label,
        "version": f"{config_id}@{digest[:10]}",
        "model_file": model_path.name,
        "model_sha256": digest,
        "trained_at_utc": now.isoformat().replace("+00:00", "Z"),
        "sklearn_version": sklearn.__version__,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_set": feature_set,
        "normalization": normalization,
        "defense": defense or {"kind": "none"},
        "feature_order": list(names),
        "class_order": [int(c) for c in est.classes_],
        "positive_class": 1,
        "threshold": t_f1,
        "threshold_rule": cfg["evaluation"]["threshold_rule"],
        "operating_points": {
            "max_val_f1": {"threshold": t_f1, "validation": binary_metrics(y_val, (s_val >= t_f1).astype(int), s_val)},
            "val_fpr_target": {
                "target": fpr_target,
                "threshold": t_fpr,
                "validation": None if t_fpr is None else binary_metrics(y_val, (s_val >= t_fpr).astype(int), s_val),
            },
        },
        "calibrated": False,
        "dataset_id": dataset_id,
        "split_id": split_id,
        "seed": cfg["seed"],
        "config_hash": config_hash(cfg),
        "params": params,
        "class_weight": None,
        "selection": selection,
        "training": training,
        "test_partition_used": False,
        "mock": False,
    }
    write_json(out / "manifest.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dataset-id", default=None)
    ap.add_argument("--split-id", default=None)
    ap.add_argument("--models", nargs="+", default=["lr", "rf"], choices=["lr", "rf"])
    ap.add_argument("--feature-set", default="full", choices=sorted(FEATURE_SETS))
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    ds = resolve_dataset_id(cfg, args.dataset_id)
    sid = resolve_split_id(cfg, ds, args.split_id)
    df = load_split(cfg, ds, sid)
    split_manifest = repo_path(cfg["paths"]["artifacts_dir"]) / "splits" / f"{sid}.json"
    fpr_target = json.loads(split_manifest.read_text())["fpr_target"]["effective"]
    t0 = time.perf_counter()
    X = feature_matrix(cfg, ds, df)
    print(f"features {FEATURE_SCHEMA_VERSION}: {X.shape} in {time.perf_counter() - t0:.1f}s", flush=True)
    for fam in args.models:
        m = train_family(cfg, fam, args.feature_set, ds, sid, df, X, fpr_target)
        v = m["operating_points"]["max_val_f1"]["validation"]
        print(f"{m['configuration_id']}: {m['params']} threshold {m['threshold']:.4f} "
              f"val F1 {v['f1']['value']} recall {v['recall']['value']} FPR {v['fpr']['value']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
