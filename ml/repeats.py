"""How much does the test score move when the split changes?

A single test score is one draw (slides 02_01: "report mean +- std over folds or seeds").
This script repeats the main experiment (full features, logistic regression and random
forest) with other split seeds and writes the mean and standard deviation. It also puts a
95% bootstrap interval around the main run, resampling whole domains (not single URLs),
because URLs of one domain are not independent.

    python -m ml.repeats --seeds 1 2 3        # about 10 minutes per seed
    python -m ml.repeats --bootstrap-only       # only the interval, uses the main run

Every seed gets its own folders (artifacts/repeats/seed-N, data/processed-repeats/seed-N),
so nothing of the main results is overwritten. Output: artifacts/results/repeats.md
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from ml.config import REPO_ROOT, load_config, repo_path, write_json

MODELS = ["lr-full", "rf-full"]
POINT = "max_val_f1"


def light_eval(cfg_path: Path) -> dict:
    """Score the frozen full-feature models once on the test partition (thresholds come from validation)."""
    from ml.data import load_split, resolve_split_id
    from ml.evaluate import config_id, load_model
    from ml.features import FEATURE_NAMES, FEATURE_SETS
    from ml.metrics import binary_metrics
    from ml.prepare import resolve_dataset_id
    from ml.train import feature_matrix

    cfg = load_config(cfg_path)
    ds = resolve_dataset_id(cfg, None)
    sid = resolve_split_id(cfg, ds, None)
    df = load_split(cfg, ds, sid)
    X = feature_matrix(cfg, ds, df)
    test = (df["partition"] == "test").to_numpy()
    y = df.loc[test, "label"].to_numpy().astype(int)
    cols = [FEATURE_NAMES.index(n) for n in FEATURE_SETS["full"]]
    out = {"dataset_id": ds, "split_id": sid, "test_rows": int(test.sum()), "test_phishing": int(y.sum())}
    for fam in ("lr", "rf"):
        cid = config_id(fam, "full")
        man, est = load_model(cfg, cid)
        s = est.predict_proba(X[test][:, cols])[:, list(est.classes_).index(1)]
        yp = (s >= man["operating_points"][POINT]["threshold"]).astype(np.int8)
        m = binary_metrics(y, yp, s)
        out[cid] = {k: m[k]["value"] for k in ("precision", "recall", "f1", "mcc", "average_precision")}
    return out


def run_seed(seed: int) -> dict:
    art = REPO_ROOT / "artifacts" / "repeats" / f"seed-{seed}"
    done = art / "test_metrics.json"
    if done.exists():
        return json.loads(done.read_text(encoding="utf-8"))
    cfg_path = art / "config.json"
    art.mkdir(parents=True, exist_ok=True)
    cfg = {
        "extends": str(REPO_ROOT / "configs" / "experiment.json"),
        "seed": seed,
        "paths": {
            "raw_dir": "data/raw",
            "processed_dir": f"data/processed-repeats/seed-{seed}",
            "artifacts_dir": f"artifacts/repeats/seed-{seed}",
        },
        "evaluation": {"feature_set_runs": ["full"]},
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    snap = art / "snapshots"
    if not snap.exists():
        shutil.copytree(REPO_ROOT / "artifacts" / "snapshots", snap)
    for step in (["prepare"], ["split"], ["train", "--feature-set", "full"]):
        if step[0] == "train" and (art / "models" / "rf-full" / "model.joblib").exists():
            continue
        cmd = [sys.executable, "-m", f"ml.{step[0]}", "--config", str(cfg_path), *step[1:]]
        print("::", " ".join(cmd[2:]), flush=True)
        subprocess.run(cmd, cwd=REPO_ROOT, check=True)
    res = light_eval(cfg_path)
    write_json(done, res)
    return res


def test_metrics(res: dict) -> dict:
    return {cid: res[cid] for cid in MODELS}


def test_metrics_from_run(run: dict) -> dict:
    out = {}
    for m in run["models"]:
        if m["configuration_id"] in MODELS:
            t = m["operating_points"][POINT]["test"]
            out[m["configuration_id"]] = {k: t[k]["value"] for k in ("precision", "recall", "f1", "mcc", "average_precision")}
    return out


def f1_from(y, pred) -> float:
    tp = int(((y == 1) & (pred == 1)).sum())
    fp = int(((y == 0) & (pred == 1)).sum())
    fn = int(((y == 1) & (pred == 0)).sum())
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0


def bootstrap(artifacts: Path, processed: Path, n_boot: int = 1000, seed: int = 0) -> dict:
    """95% interval of the test F1 when whole domains are resampled."""
    run_dir = sorted((artifacts / "runs").glob("*-eval-*"))[-1]
    pred = pd.read_csv(run_dir / "predictions.csv.gz")
    pred = pred[pred["partition"] == "test"]
    ds = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))["dataset_id"]
    rec = pd.read_csv(processed / ds / "records.csv.gz", usecols=["record_id", "group_id"])
    pred = pred.merge(rec, on="record_id", how="left")
    groups = pred["group_id"].to_numpy()
    uniq, inv = np.unique(groups, return_inverse=True)
    y = pred["y_true"].to_numpy()
    rng = np.random.default_rng(seed)
    out = {}
    for cid in MODELS:
        p = pred[f"{cid}__{POINT}"].to_numpy()
        tp = np.bincount(inv, weights=((y == 1) & (p == 1)), minlength=len(uniq))
        fp = np.bincount(inv, weights=((y == 0) & (p == 1)), minlength=len(uniq))
        fn = np.bincount(inv, weights=((y == 1) & (p == 0)), minlength=len(uniq))
        f1s = []
        for _ in range(n_boot):
            pick = rng.integers(0, len(uniq), len(uniq))
            a, b, c = tp[pick].sum(), fp[pick].sum(), fn[pick].sum()
            f1s.append(2 * a / (2 * a + b + c) if a else 0.0)
        out[cid] = {"f1": f1_from(y, p), "lo": float(np.percentile(f1s, 2.5)), "hi": float(np.percentile(f1s, 97.5))}
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, nargs="*", default=[1, 2, 3])
    ap.add_argument("--bootstrap-only", action="store_true")
    args = ap.parse_args(argv)
    cfg = load_config(None)
    main_art = repo_path(cfg["paths"]["artifacts_dir"])
    main_run = json.loads(sorted((main_art / "runs").glob("*-eval-*"))[-1].joinpath("run.json").read_text(encoding="utf-8"))

    results = {cfg["seed"]: test_metrics_from_run(main_run)}
    out_json = main_art / "results" / "repeats.json"
    if args.bootstrap_only and out_json.exists():
        prev = json.loads(out_json.read_text(encoding="utf-8"))
        results = {int(k): v for k, v in prev["seeds"].items()}
    elif not args.bootstrap_only:
        for s in args.seeds:
            results[s] = test_metrics(run_seed(s))

    ci = bootstrap(main_art, repo_path(cfg["paths"]["processed_dir"]))
    write_json(out_json, {"seeds": results, "bootstrap_main": ci, "point": POINT})

    L = ["# Repeats: does the score depend on the split?", "",
         f"Full features, operating point `{POINT}`, test partition. Seed {cfg['seed']} is the main run; the others only change the split and the CV folds.",
         "",
         "| Seed | LR precision | LR recall | LR F1 | RF precision | RF recall | RF F1 |", "|--:|:-:|:-:|:-:|:-:|:-:|:-:|"]
    for s, r in results.items():
        L.append(f"| {s} | " + " | ".join(f"{r[m][k]:.3f}" for m in MODELS for k in ("precision", "recall", "f1")) + " |")
    mean = {m: {k: np.mean([r[m][k] for r in results.values()]) for k in ("precision", "recall", "f1")} for m in MODELS}
    std = {m: {k: np.std([r[m][k] for r in results.values()], ddof=1) for k in ("precision", "recall", "f1")} for m in MODELS}
    L.append("| **mean +- std** | " + " | ".join(f"{mean[m][k]:.3f} +- {std[m][k]:.3f}" for m in MODELS for k in ("precision", "recall", "f1")) + " |")
    L += ["", "95% bootstrap interval of the test F1 in the main run (whole domains resampled, 1000 draws): "
          + ", ".join(f"{m} {ci[m]['f1']:.3f} [{ci[m]['lo']:.3f}, {ci[m]['hi']:.3f}]" for m in MODELS) + "."]
    (main_art / "results" / "repeats.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    sys.exit(main())
