"""Frozen domain-grouped train/validation/test split.

    python -m ml.split [--config ...] [--dataset-id ds-...]

Each record's group (registrable domain or canonical IP via ml.groups) is
assigned as one unit into `n_buckets` class-balanced buckets (buckets 0-13
train, 14-16 val, 17-19 test -> ~70/15/15). The same rule assigns 3 grouped
CV folds inside train.

Fails if any canonical URL, normalized URL, host, or group crosses partitions.

Outputs:
    <processed_dir>/<dataset_id>/<split_id>.assignments.csv.gz  record_id, partition, cv_fold
    <artifacts_dir>/splits/<split_id>.json                       split manifest and overlap checks
"""

from __future__ import annotations

import argparse
import sys

import numpy as np
import pandas as pd

from ml.audit import group_hash
from ml.config import config_hash, load_config, repo_path, sha256_file, short_hash, write_json
from ml.data import assignments_path, dataset_dir, load_records
from ml.prepare import resolve_dataset_id

PARTITIONS = ("train", "val", "test")
SPLIT_METHOD_VERSION = "greedy-balanced-1"


def _bucket_assign(y: np.ndarray, groups: np.ndarray, n: int, seed: int) -> np.ndarray:
    """Deal whole groups into n buckets, balancing each class across buckets.

    Groups are visited largest first (ties in a seeded random order). Each goes
    to the bucket whose fullest class, after adding the group, would be the
    least full relative to its target, so class ratios stay close to the overall
    ratio. Deterministic for a given seed. (Same idea as sklearn's
    StratifiedGroupKFold, but linear time, which matters at ~400k rows.)
    """
    y = np.asarray(y).astype(int)
    codes, uniq = pd.factorize(pd.Series(groups), sort=True)
    counts = np.zeros((len(uniq), 2), dtype=np.int64)
    np.add.at(counts, (codes, y), 1)
    totals = np.maximum(counts.sum(axis=0), 1).astype(float)

    rng = np.random.default_rng(seed)
    tiebreak = rng.permutation(len(uniq))
    order = np.lexsort((tiebreak, -counts.sum(axis=1)))

    fill = np.zeros((n, 2), dtype=float)  # fraction of each class already in each bucket
    group_bucket = np.empty(len(uniq), dtype=np.int64)
    inc = counts / totals
    for g in order:
        add = inc[g]
        present = add > 0
        cost = (fill + add)[:, present].max(axis=1)
        b = int(np.argmin(cost))
        group_bucket[g] = b
        fill[b] += add
    return group_bucket[codes]


def assign_partitions(df: pd.DataFrame, split_cfg: dict, seed: int) -> pd.DataFrame:
    n = split_cfg["n_buckets"]
    tr = split_cfg["train_buckets"]
    va = split_cfg["val_buckets"]
    te = split_cfg["test_buckets"]
    if tr + va + te != n:
        raise SystemExit("train_buckets + val_buckets + test_buckets must equal n_buckets")
    n_groups = df["group_id"].nunique()
    if n_groups < n:
        raise SystemExit(f"Only {n_groups} groups; need at least {n} for the grouped split")
    bucket = _bucket_assign(df["label"].to_numpy(), df["group_id"].to_numpy(), n, seed)
    partition = np.where(bucket < tr, "train", np.where(bucket < tr + va, "val", "test"))
    out = pd.DataFrame({"record_id": df["record_id"], "partition": partition, "cv_fold": -1})

    train_mask = partition == "train"
    k = split_cfg["cv_folds"]
    tr_df = df[train_mask]
    if tr_df["group_id"].nunique() >= k:
        out.loc[train_mask, "cv_fold"] = _bucket_assign(
            tr_df["label"].to_numpy(), tr_df["group_id"].to_numpy(), k, seed + 1)
    return out


def inherit_partitions(df: pd.DataFrame, parent: pd.DataFrame, split_cfg: dict, seed: int) -> tuple[pd.DataFrame, dict]:
    """Keep the parent split's partition and CV fold for every group it already has; deal only new groups.

    parent holds group_id, partition, cv_fold for the parent dataset's records. New groups go through the
    same greedy rule (assign_partitions) on their own, so they are spread over train, val and test as usual.
    """
    known = parent.drop_duplicates("group_id").set_index("group_id")
    is_old = df["group_id"].isin(known.index)
    out = pd.DataFrame({"record_id": df["record_id"], "partition": "", "cv_fold": -1})
    out.loc[is_old, "partition"] = df.loc[is_old, "group_id"].map(known["partition"]).to_numpy()
    out.loc[is_old, "cv_fold"] = df.loc[is_old, "group_id"].map(known["cv_fold"]).to_numpy()
    new = df[~is_old]
    if len(new):
        if new["group_id"].nunique() < split_cfg["n_buckets"]:
            raise SystemExit("Too few new groups to deal into buckets")
        sub = assign_partitions(new, split_cfg, seed + 7)
        out.loc[~is_old, "partition"] = sub["partition"].to_numpy()
        out.loc[~is_old, "cv_fold"] = sub["cv_fold"].to_numpy()
    out["cv_fold"] = out["cv_fold"].astype(int)
    stats = {"inherited_records": int(is_old.sum()), "inherited_groups": int(df.loc[is_old, "group_id"].nunique()),
             "new_records": int(len(new)), "new_groups": int(new["group_id"].nunique())}
    return out, stats


def parent_assignments(cfg: dict) -> tuple[pd.DataFrame, dict]:
    inh = cfg["split"]["inherit"]
    pcfg = load_config(repo_path("configs") / inh["config"])
    if inh.get("processed_dir"):  # tests point at a temporary parent
        pcfg["paths"]["processed_dir"] = inh["processed_dir"]
    pds = resolve_dataset_id(pcfg, None)
    psid = (dataset_dir(pcfg, pds) / "LATEST_SPLIT").read_text().strip()
    rec = load_records(pcfg, pds)[["record_id", "group_id"]]
    asg = pd.read_csv(assignments_path(pcfg, pds, psid))
    return rec.merge(asg, on="record_id", validate="one_to_one"), {"dataset_id": pds, "split_id": psid}


def check_isolation(df: pd.DataFrame) -> dict[str, int]:
    """Number of canonical URLs, hosts and groups that occur in more than one partition."""
    result = {}
    for name, col in (("canonical_url", "canonical"), ("normalized_url", "normalized_key"), ("host", "host"),
                      ("group", "group_id")):
        result[name] = int((df.groupby(col)["partition"].nunique() > 1).sum())
    return result


def _partition_stats(g: pd.DataFrame) -> dict:
    sizes = g["group_id"].value_counts()
    return {
        "urls": int(len(g)),
        "benign": int((g["label"] == 0).sum()),
        "phishing": int((g["label"] == 1).sum()),
        "unique_hosts": int(g["host"].nunique()),
        "unique_groups": int(g["group_id"].nunique()),
        "phishing_groups": int(g.loc[g["label"] == 1, "group_id"].nunique()),
        "by_source": {str(k): int(v) for k, v in g["source"].value_counts().items()},
        "largest_group_share": round(float(sizes.iloc[0] / len(g)), 4) if len(g) else None,
        "top_groups": [{"group": group_hash(gid), "rows": int(n)} for gid, n in sizes.head(5).items()],
    }


def make_split(cfg: dict, dataset_id: str) -> dict:
    df = load_records(cfg, dataset_id)
    seed = cfg["seed"]
    inherit = None
    if cfg["split"].get("inherit"):
        parent, parent_ids = parent_assignments(cfg)
        asg, inherit_stats = inherit_partitions(df, parent, cfg["split"], seed)
        inherit = {**parent_ids, **inherit_stats}
    else:
        asg = assign_partitions(df, cfg["split"], seed)
    merged = df.merge(asg, on="record_id")
    overlap = check_isolation(merged)
    if any(overlap.values()):
        raise SystemExit(f"Partition overlap detected: {overlap}")

    split_id = "split-" + short_hash(f"{dataset_id}|{seed}|{SPLIT_METHOD_VERSION}|{sorted(cfg['split'].items())}")
    path = assignments_path(cfg, dataset_id, split_id)
    asg.to_csv(path, index=False)

    parts = {p: _partition_stats(merged[merged["partition"] == p]) for p in PARTITIONS}
    folds = []
    for k, g in merged[merged["cv_fold"] >= 0].groupby("cv_fold"):
        folds.append({"fold": int(k), "urls": int(len(g)), "benign": int((g["label"] == 0).sum()),
                      "phishing": int((g["label"] == 1).sum()), "groups": int(g["group_id"].nunique()),
                      "phishing_groups": int(g.loc[g["label"] == 1, "group_id"].nunique())})
    ev = cfg["evaluation"]
    val_benign = parts["val"]["benign"]
    fpr_target = ev["fpr_target"] if val_benign >= ev["fpr_fallback_if_val_benign_below"] else ev["fpr_target_fallback"]
    manifest = {
        "split_id": split_id,
        "dataset_id": dataset_id,
        "seed": seed,
        "config_hash": config_hash(cfg),
        "method_version": SPLIT_METHOD_VERSION,
        "method": "seeded class-balanced greedy assignment of whole registrable-domain groups to 20 buckets",
        "split_config": cfg["split"],
        "assignments_file": path.name,
        "assignments_sha256": sha256_file(path),
        "partitions": parts,
        "row_shares": {p: round(parts[p]["urls"] / len(merged), 4) for p in PARTITIONS},
        "overlap": overlap,
        **({"inherited_from": inherit} if inherit else {}),
        "cv_folds": folds,
        "cv_folds_usable": len(folds) == cfg["split"]["cv_folds"] and all(f["phishing_groups"] > 0 and f["benign"] > 0 for f in folds),
        "fpr_target": {
            "configured": ev["fpr_target"],
            "effective": fpr_target,
            "rule": f"use {ev['fpr_target_fallback']} if validation has fewer than "
                    f"{ev['fpr_fallback_if_val_benign_below']} benign URLs",
            "validation_benign": val_benign,
            "decided_before_test_evaluation": True,
        },
    }
    write_json(repo_path(cfg["paths"]["artifacts_dir"]) / "splits" / f"{split_id}.json", manifest)
    (dataset_dir(cfg, dataset_id) / "LATEST_SPLIT").write_text(split_id + "\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dataset-id", default=None)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    m = make_split(cfg, resolve_dataset_id(cfg, args.dataset_id))
    shares = ", ".join(f"{p} {m['partitions'][p]['urls']} ({100 * m['row_shares'][p]:.1f}%)" for p in PARTITIONS)
    print(f"{m['split_id']}: {shares}; overlap {m['overlap']}; FPR target {m['fpr_target']['effective']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
