"""Majority-class baseline (BE-02 context).

    python -m ml.baseline [--config ...] [--dataset-id ...] [--split-id ...]

The majority class is taken from the TRAINING labels only (ties go to
benign). Every record gets that class; its score is the training phishing
rate, so ranking metrics reflect a constant score. The run is evaluated on
validation and test and saved with per-record predictions (record IDs only,
no URLs):

    <artifacts_dir>/runs/<run_id>/run.json
    <artifacts_dir>/runs/<run_id>/predictions.csv.gz
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime

from ml.config import config_hash, load_config, repo_path, sha256_file, short_hash, write_json
from ml.data import load_split, resolve_split_id
from ml.metrics import binary_metrics
from ml.prepare import resolve_dataset_id


def run_baseline(cfg: dict, dataset_id: str, split_id: str) -> dict:
    df = load_split(cfg, dataset_id, split_id)
    train = df[df["partition"] == "train"]
    phish_rate = float(train["label"].mean())
    majority = 1 if phish_rate > 0.5 else 0

    now = datetime.now(UTC).replace(microsecond=0)
    run_id = f"run-{now:%Y%m%dT%H%M%SZ}-baseline-" + short_hash(f"{dataset_id}|{split_id}|{cfg['seed']}", 6)
    out_dir = repo_path(cfg["paths"]["artifacts_dir"]) / "runs" / run_id
    out_dir.mkdir(parents=True, exist_ok=True)

    held = df[df["partition"].isin(["val", "test"])].copy()
    held["score"] = round(phish_rate, 6)
    held["y_pred"] = majority
    preds = held[["record_id", "partition", "label", "score", "y_pred"]].rename(columns={"label": "y_true"})
    preds = preds.sort_values(["partition", "record_id"]).reset_index(drop=True)
    pred_path = out_dir / "predictions.csv.gz"
    preds.to_csv(pred_path, index=False)

    metrics = {p: binary_metrics(g["y_true"], g["y_pred"], g["score"]) for p, g in preds.groupby("partition")}
    run = {
        "run_id": run_id,
        "kind": "baseline",
        "model": {"id": "majority-class", "family": "majority", "majority_class": majority,
                  "training_phishing_rate": round(phish_rate, 6), "tie_rule": "ties go to benign (0)"},
        "dataset_id": dataset_id,
        "split_id": split_id,
        "protocol": "grouped (registrable domain) 70/15/15",
        "positive_class": 1,
        "seed": cfg["seed"],
        "config_hash": config_hash(cfg),
        "created_at_utc": now.isoformat().replace("+00:00", "Z"),
        "train_counts": {"urls": int(len(train)), "benign": int((train["label"] == 0).sum()),
                         "phishing": int((train["label"] == 1).sum())},
        "metrics": metrics,
        "predictions_file": pred_path.name,
        "predictions_sha256": sha256_file(pred_path),
        "measured": True,
    }
    write_json(out_dir / "run.json", run)
    return run


def format_table(run: dict) -> str:
    rows = ["| Split | N | Accuracy | Precision | Recall | F1 | MCC | FPR | ROC-AUC | AP |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for part in ("val", "test"):
        m = run["metrics"].get(part)
        if not m:
            continue
        cells = ["N/A" if m[k]["value"] is None else f"{m[k]['value']:.4f}" for k in (
            "accuracy", "precision", "recall", "f1", "mcc", "fpr", "roc_auc", "average_precision")]
        rows.append(f"| {part} | {m['n']} | " + " | ".join(cells) + " |")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dataset-id", default=None)
    ap.add_argument("--split-id", default=None)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    ds = resolve_dataset_id(cfg, args.dataset_id)
    run = run_baseline(cfg, ds, resolve_split_id(cfg, ds, args.split_id))
    print(f"{run['run_id']}: majority class = {run['model']['majority_class']}")
    print(format_table(run))
    return 0


if __name__ == "__main__":
    sys.exit(main())
