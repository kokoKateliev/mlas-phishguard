"""Readers for prepared records and split assignments."""

from __future__ import annotations

import pandas as pd

from ml.config import repo_path

_BOOL = ["scheme_inferred", "is_ip", "has_fragment"]


def dataset_dir(cfg: dict, dataset_id: str):
    return repo_path(cfg["paths"]["processed_dir"]) / dataset_id


def load_records(cfg: dict, dataset_id: str) -> pd.DataFrame:
    df = pd.read_csv(dataset_dir(cfg, dataset_id) / "records.csv.gz",
                     dtype={"path": str, "query": str, "source_record_id": str, "registrable_domain": str},
                     keep_default_na=False, na_values={"port": [""], "label": [""]})
    for col in _BOOL:
        df[col] = df[col].astype(str).str.lower().eq("true")
    df["label"] = df["label"].astype(int)
    df["port"] = df["port"].astype("Int64")
    return df


def assignments_path(cfg: dict, dataset_id: str, split_id: str):
    return dataset_dir(cfg, dataset_id) / f"{split_id}.assignments.csv.gz"


def resolve_split_id(cfg: dict, dataset_id: str, split_id: str | None) -> str:
    if split_id:
        return split_id
    p = dataset_dir(cfg, dataset_id) / "LATEST_SPLIT"
    if not p.exists():
        raise SystemExit("No split yet. Run: python -m ml.split")
    return p.read_text().strip()


def load_split(cfg: dict, dataset_id: str, split_id: str) -> pd.DataFrame:
    """Records joined with their partition ("train"/"val"/"test") and cv_fold (train only, else -1)."""
    rec = load_records(cfg, dataset_id)
    asg = pd.read_csv(assignments_path(cfg, dataset_id, split_id))
    df = rec.merge(asg, on="record_id", how="inner", validate="one_to_one")
    if len(df) != len(rec):
        raise SystemExit(f"Split {split_id} does not cover dataset {dataset_id}")
    return df
