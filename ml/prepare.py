"""Build the deduplicated benchmark dataset from frozen Kaggle and PhishTank files.

    python -m ml.prepare [--config configs/experiment.json]

Steps:
1. Verify each source file against its frozen snapshot (ml.acquire).
2. Map labels: keep only Kaggle "benign" (0) since its "malicious" class mixes
   phishing/malware/defacement; keep only PhishTank verified=="yes" (1).
3. Parse every URL with ml.parse and log rejected rows with reasons.
4. Deduplicate on the prefix-normalized key and quarantine cross-label conflicts.
5. Assign host-family groups (ml.groups).

Outputs (raw URLs remain under git-ignored data/):
    <processed_dir>/<dataset_id>/records.csv.gz      prepared records
    <processed_dir>/<dataset_id>/rejections.csv.gz   excluded rows + reason
    <artifacts_dir>/datasets/<dataset_id>.json        dataset manifest (no URLs)
    <artifacts_dir>/audit/<dataset_id>.json           audit counts (no URLs)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

from ml import PREPARATION_VERSION
from ml.acquire import verify_snapshot
from ml.audit import build_data_audit
from ml.config import config_hash, load_config, repo_path, sha256_file, short_hash, write_json
from ml.groups import group_for_host, psl_version, registrable_domain
from ml.parse import try_parse

LABEL_MAP = {
    "kaggle": {"benign": 0},  # everything else in Kaggle is excluded
    "phishtank": {"verified=yes": 1},  # unverified rows are excluded
    # trusted-data experiment (configs/experiment-trusted.json)
    "commoncrawl": {"crawled": 0},  # URLs captured with HTTP 200 on Tranco top domains
    "phiusiil": {"label=1": 0},  # PhiUSIIL uses 1 = legitimate; its phishing rows (0) are excluded
}
DEFAULT_SOURCES = ("kaggle", "phishtank")

RECORD_COLUMNS = [
    "record_id", "source", "source_record_id", "raw_url", "original_label", "label",
    "observed_at_utc", "verified_at_utc", "snapshot_at_utc",
    "scheme", "scheme_inferred", "host", "is_ip", "port", "path", "query", "has_fragment",
    "canonical", "normalized_key", "registrable_domain", "group_id",
]


def _pick(df: pd.DataFrame, *names: str) -> str:
    lower = {c.lower().strip(): c for c in df.columns}
    for n in names:
        if n in lower:
            return lower[n]
    raise SystemExit(f"Expected one of the columns {names}, found {list(df.columns)}")


def load_kaggle(path: Path, snapshot_at: str) -> pd.DataFrame:
    raw = pd.read_csv(path, dtype=str, keep_default_na=False)
    url_col = _pick(raw, "url")
    label_col = _pick(raw, "label", "type", "class")
    original = raw[label_col].str.strip().str.lower()
    return pd.DataFrame({
        "record_id": [f"kaggle:{i}" for i in range(len(raw))],
        "source": "kaggle",
        "source_record_id": [str(i) for i in range(len(raw))],
        "raw_url": raw[url_col],
        "original_label": original,
        "label": original.map(LABEL_MAP["kaggle"]),
        "observed_at_utc": None,
        "verified_at_utc": None,
        "snapshot_at_utc": snapshot_at,
    })


def _utc(series: pd.Series) -> pd.Series:
    ts = pd.to_datetime(series.replace("", None), utc=True, errors="coerce", format="ISO8601")
    return ts.dt.strftime("%Y-%m-%dT%H:%M:%SZ").where(ts.notna(), None)


def load_phishtank(path: Path, snapshot_at: str) -> pd.DataFrame:
    raw = pd.read_csv(path, dtype=str, keep_default_na=False)
    url_col = _pick(raw, "url")
    id_col = _pick(raw, "phish_id")
    verified = raw[_pick(raw, "verified")].str.strip().str.lower()
    original = "verified=" + verified
    return pd.DataFrame({
        "record_id": "phishtank:" + raw[id_col].astype(str),
        "source": "phishtank",
        "source_record_id": raw[id_col].astype(str),
        "raw_url": raw[url_col],
        "original_label": original,
        "label": original.map(LABEL_MAP["phishtank"]),
        "observed_at_utc": _utc(raw[_pick(raw, "submission_time")]),
        "verified_at_utc": _utc(raw[_pick(raw, "verification_time")]),
        "snapshot_at_utc": snapshot_at,
    })


def load_commoncrawl(path: Path, snapshot_at: str) -> pd.DataFrame:
    raw = pd.read_csv(path, dtype=str, keep_default_na=False)
    ts = pd.to_datetime(raw["timestamp"], format="%Y%m%d%H%M%S", utc=True, errors="coerce")
    return pd.DataFrame({
        "record_id": [f"commoncrawl:{i}" for i in range(len(raw))],
        "source": "commoncrawl",
        "source_record_id": [str(i) for i in range(len(raw))],
        "raw_url": raw["url"],
        "original_label": "crawled",
        "label": 0,
        "observed_at_utc": ts.dt.strftime("%Y-%m-%dT%H:%M:%SZ").where(ts.notna(), None),
        "verified_at_utc": None,
        "snapshot_at_utc": snapshot_at,
    })


def load_phiusiil(path: Path, snapshot_at: str) -> pd.DataFrame:
    raw = pd.read_csv(path, dtype=str, keep_default_na=False, usecols=lambda c: c.strip().lower() in ("url", "label"))
    original = "label=" + raw[_pick(raw, "label")].str.strip()
    return pd.DataFrame({
        "record_id": [f"phiusiil:{i}" for i in range(len(raw))],
        "source": "phiusiil",
        "source_record_id": [str(i) for i in range(len(raw))],
        "raw_url": raw[_pick(raw, "url")],
        "original_label": original,
        "label": original.map(LABEL_MAP["phiusiil"]),
        "observed_at_utc": None,
        "verified_at_utc": None,
        "snapshot_at_utc": snapshot_at,
    })


LOADERS = {"kaggle": load_kaggle, "phishtank": load_phishtank, "commoncrawl": load_commoncrawl, "phiusiil": load_phiusiil}
LABEL_NOTES = {
    "kaggle": "label 'benign' -> 0; 'malicious' excluded (mixes phishing, malware, defacement)",
    "phishtank": "verified == 'yes' -> 1; other rows excluded",
    "commoncrawl": "every sampled URL -> 0 (HTTP 200 HTML capture on a Tranco top domain)",
    "phiusiil": "label 1 (legitimate) -> 0; label 0 (phishing) excluded",
}


def source_list(cfg: dict) -> tuple[str, ...]:
    return tuple(cfg.get("prepare", {}).get("sources", DEFAULT_SOURCES))


def parse_frame(df: pd.DataFrame, parse_cfg: dict, private: bool) -> pd.DataFrame:
    rows = []
    for url in df["raw_url"]:
        parsed, reason = try_parse(url, missing_scheme=parse_cfg["missing_scheme"], max_length=parse_cfg["max_length"])
        if parsed is None:
            rows.append({"parse_reason": reason})
            continue
        d = parsed.to_dict()
        d["registrable_domain"] = registrable_domain(parsed.host, parsed.is_ip, private)
        d["group_id"] = group_for_host(parsed.host, parsed.is_ip, private)
        d["parse_reason"] = None
        rows.append(d)
    parsed_df = pd.DataFrame(rows, index=df.index)
    return pd.concat([df, parsed_df], axis=1)


def deduplicate(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """df holds labelled, parsed rows in a stable order. Returns kept, dropped, stats."""
    df = df.copy()
    df["_raw_key"] = df["raw_url"].str.strip()
    stats: dict = {}

    exact_groups = df.groupby("_raw_key")["source"].agg(["size", "nunique"])
    exact_groups = exact_groups[exact_groups["size"] > 1]
    stats["exact_duplicate_keys"] = int(len(exact_groups))
    stats["exact_duplicate_keys_cross_source"] = int((exact_groups["nunique"] > 1).sum())
    stats["exact_duplicate_extra_rows"] = int((exact_groups["size"] - 1).sum())

    canon = df.groupby("canonical").agg(size=("source", "size"), sources=("source", "nunique"),
                                        labels=("label", "nunique"), raws=("_raw_key", "nunique"))
    multi = canon[canon["size"] > 1]
    stats["canonical_duplicate_keys"] = int(len(multi))
    stats["canonical_duplicate_keys_cross_source"] = int((multi["sources"] > 1).sum())
    stats["canonical_only_duplicate_keys"] = int((multi["raws"] > 1).sum())

    norm = df.groupby("normalized_key").agg(size=("source", "size"), sources=("source", "nunique"),
                                            labels=("label", "nunique"), canons=("canonical", "nunique"))
    nmulti = norm[norm["size"] > 1]
    stats["normalized_duplicate_keys"] = int(len(nmulti))
    stats["normalized_duplicate_keys_cross_source"] = int((nmulti["sources"] > 1).sum())
    stats["prefix_only_duplicate_keys"] = int((nmulti["canons"] > 1).sum())

    # Duplicates and conflicts are resolved on the prefix-normalized key, the strongest
    # equivalence the features will see (scheme and leading "www." ignored).
    conflict_keys = set(norm.index[norm["labels"] > 1])
    stats["label_conflict_keys"] = len(conflict_keys)
    stats["label_conflict_keys_canonical"] = int((canon["labels"] > 1).sum())
    is_conflict = df["normalized_key"].isin(conflict_keys)
    stats["label_conflict_rows"] = int(is_conflict.sum())

    conflicts = df[is_conflict].assign(reason="LABEL_CONFLICT", stage="dedup")
    rest = df[~is_conflict]
    first = rest.drop_duplicates("normalized_key", keep="first")
    dupes = rest[~rest.index.isin(first.index)]
    kept = first.set_index("normalized_key")
    kept_raw = kept["_raw_key"]
    kept_canon = kept["canonical"]
    kept_src = kept["source"]
    same_raw = dupes["_raw_key"] == dupes["normalized_key"].map(kept_raw)
    same_canon = dupes["canonical"] == dupes["normalized_key"].map(kept_canon)
    dup_reason = pd.Series(
        ["DUPLICATE_EXACT" if r else
          "DUPLICATE_CANONICAL" if c else "DUPLICATE_PREFIX" for r, c in zip(same_raw, same_canon, strict=True)],
        index=dupes.index, dtype=object)
    cross = dupes["source"] != dupes["normalized_key"].map(kept_src)
    dupes = dupes.assign(reason=dup_reason.where(~cross, dup_reason + "_CROSS_SOURCE"), stage="dedup")
    dropped = pd.concat([conflicts, dupes])
    return first.drop(columns="_raw_key"), dropped.drop(columns="_raw_key"), stats


def latest_pointer(cfg: dict) -> Path:
    return repo_path(cfg["paths"]["processed_dir"]) / "LATEST"


def resolve_dataset_id(cfg: dict, dataset_id: str | None) -> str:
    if dataset_id:
        return dataset_id
    p = latest_pointer(cfg)
    if not p.exists():
        raise SystemExit("No prepared dataset yet. Run: python -m ml.prepare")
    return p.read_text().strip()


def prepare(cfg: dict) -> dict:
    private = cfg["split"]["psl_private_domains"]
    sources = source_list(cfg)
    snapshots = {src: verify_snapshot(cfg, src) for src in sources}
    frames = [LOADERS[src](repo_path(cfg["sources"][src]["file"]), snapshots[src]["retrieved_at_utc"])
              for src in sources]
    raw = pd.concat(frames, ignore_index=True)

    rejected = []
    unlabeled = raw["label"].isna()
    rejected.append(raw[unlabeled].assign(reason="LABEL_EXCLUDED", stage="label"))
    labeled = raw[~unlabeled].copy()
    labeled["label"] = labeled["label"].astype(int)

    parsed = parse_frame(labeled, cfg["parse"], private)
    bad = parsed["parse_reason"].notna()
    rejected.append(parsed[bad].assign(reason=parsed.loc[bad, "parse_reason"], stage="parse"))
    ok = parsed[~bad].drop(columns="parse_reason")

    kept, dropped, dup_stats = deduplicate(ok)
    rejected.append(dropped)
    kept = kept[RECORD_COLUMNS].reset_index(drop=True)
    kept["port"] = kept["port"].astype("Int64")

    identity = {
        "preparation_version": PREPARATION_VERSION,
        "sources": {s: snapshots[s]["sha256"] for s in sources},
        "parse": cfg["parse"],
        "normalization": cfg["normalization"],
        "group": {"by": cfg["split"]["group_by"], "private": private, "psl": psl_version()},
    }
    dataset_id = "ds-" + short_hash(repr(sorted(identity.items())))
    out_dir = repo_path(cfg["paths"]["processed_dir"]) / dataset_id
    out_dir.mkdir(parents=True, exist_ok=True)
    kept.to_csv(out_dir / "records.csv.gz", index=False)
    rej = pd.concat(rejected, ignore_index=True)
    rej[["record_id", "source", "original_label", "stage", "reason"]].to_csv(out_dir / "rejections.csv.gz", index=False)

    audit = build_data_audit(dataset_id, raw, parsed, kept, rej, dup_stats)
    artifacts = repo_path(cfg["paths"]["artifacts_dir"])
    manifest = {
        "dataset_id": dataset_id,
        "preparation_version": PREPARATION_VERSION,
        "config_file": cfg["_config_file"],
        "config_hash": config_hash(cfg),
        "sources": {s: {k: snapshots[s][k] for k in (
            "name", "provider_url", "file_name", "sha256", "lines", "retrieved_at_utc", "terms", "redistribution")}
            for s in sources},
        "label_map": {**{s: LABEL_NOTES[s] for s in sources}, "classes": {"0": "benign", "1": "phishing"}},
        "parse_policy": cfg["parse"],
        "normalization": cfg["normalization"],
        "grouping": identity["group"],
        "counts": audit["totals"],
        "exclusions": audit["rejections_by_reason"],
        "records_file_sha256": sha256_file(out_dir / "records.csv.gz"),
    }
    write_json(artifacts / "datasets" / f"{dataset_id}.json", manifest)
    write_json(artifacts / "audit" / f"{dataset_id}.json", audit)
    latest_pointer(cfg).write_text(dataset_id + "\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    args = ap.parse_args(argv)
    m = prepare(load_config(args.config))
    t = m["counts"]
    print(f"{m['dataset_id']}: retained {t['retained']} of {t['raw']} rows "
          f"(benign {t['retained_benign']}, phishing {t['retained_phishing']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
