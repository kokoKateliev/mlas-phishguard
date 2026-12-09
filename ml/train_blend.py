"""Train the blended model (ml.blend) on the project data plus extra public lists.

    python -m ml.fetch_extra          # downloads into data/extra/
    python -m ml.train_blend

Extra training data: Hacker News links (legitimate) and Phishing.Database
(phishing). Only domains absent from the project's validation and test splits
are added, so those splits stay unseen. Thresholds come from validation only.
Exploratory: this model is not part of the frozen M3 results.

Output: <artifacts_dir>/models/blend/{model.joblib, manifest.json}
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import zipfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from ml.blend import BlendModel, numeric_rows, url_text
from ml.config import load_config, repo_path, sha256_file, write_json
from ml.data import load_split, resolve_split_id
from ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from ml.groups import group_for_host
from ml.metrics import binary_metrics
from ml.parse import ParsedURL, try_parse
from ml.prepare import resolve_dataset_id
from ml.train import choose_threshold_f1, choose_threshold_fpr


def _group(u: ParsedURL) -> str:
    return group_for_host(u.host, u.is_ip, True)  # tenants on shared hosts are separate sites


def _lines(path: Path) -> list[str]:
    return [x.strip() for x in path.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]


def load_ranks(path: Path) -> dict[str, int]:
    with zipfile.ZipFile(path) as z, z.open("top-1m.csv") as f:
        rows = (line.strip().split(",") for line in io.TextIOWrapper(f, "utf-8"))
        return {domain: int(rank) for rank, domain in rows}


def extra_rows(urls: list[str], label: int, per_site: int, limit: int, excluded: set[str], known: set[str],
               rng: np.random.Generator) -> list[tuple[ParsedURL, int, str]]:
    """(url, label, partition) rows, split 85/15 train/val by site."""
    seen: Counter = Counter()
    out = []
    for i in rng.permutation(len(urls)):
        u = try_parse(urls[i])[0]
        if u is None or u.normalized_key in known:
            continue
        site = _group(u)
        if site in excluded or seen[site] >= per_site:
            continue
        seen[site] += 1
        known.add(u.normalized_key)
        part = "val" if int(hashlib.sha256(site.encode()).hexdigest(), 16) % 100 < 15 else "train"
        out.append((u, label, part))
        if len(out) >= limit:
            break
    return out


def fit(train_urls: list[ParsedURL], train_y: np.ndarray, ranks: dict[str, int], *, trees: int = 150,
        min_df: int = 5, seed: int = 7) -> BlendModel:
    forest = RandomForestClassifier(n_estimators=trees, min_samples_leaf=2, n_jobs=-1, random_state=seed)
    forest.fit(numeric_rows(train_urls, ranks), train_y)
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=min_df, max_features=300_000,
                                 sublinear_tf=True, lowercase=False, dtype=np.float32)
    linear = LogisticRegression(C=5.0, solver="liblinear", max_iter=300)
    linear.fit(vectorizer.fit_transform([url_text(u) for u in train_urls]), train_y)
    return BlendModel(forest, vectorizer, linear, ranks)


def save(model: BlendModel, out: Path, y_val: np.ndarray, s_val: np.ndarray, fpr_target: float, info: dict) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    model_file = out / "model.joblib"
    joblib.dump(model, model_file, compress=3)
    t_f1 = choose_threshold_f1(y_val, s_val)
    t_fpr = choose_threshold_fpr(y_val, s_val, fpr_target)

    def at(t):
        return None if t is None else binary_metrics(y_val, (s_val >= t).astype(int), s_val)

    digest = sha256_file(model_file)
    manifest = {
        "configuration_id": "blend", "family": "blend", "label": "Blend (n-grams + features + popularity)",
        "version": f"blend@{digest[:10]}", "model_file": model_file.name, "model_sha256": digest,
        "trained_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "sklearn_version": sklearn.__version__,
        "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_set": "blend", "feature_order": list(FEATURE_NAMES),
        "normalization": "none", "defense": {"kind": "none"}, "class_order": [0, 1], "positive_class": 1,
        "threshold": t_f1, "threshold_rule": "max_val_f1_ties_to_higher_recall",
        "operating_points": {"max_val_f1": {"threshold": t_f1, "validation": at(t_f1)},
                             "val_fpr_target": {"target": fpr_target, "threshold": t_fpr, "validation": at(t_fpr)}},
        "calibrated": False, "mock": False, **info,
    }
    write_json(out / "manifest.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--legit", nargs="+", default=["data/extra/hackernews.txt"])
    ap.add_argument("--phishing", nargs="+", default=["data/extra/phishing_database.txt"])
    ap.add_argument("--tranco", default="data/extra/tranco.zip")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    ds = resolve_dataset_id(cfg, None)
    sid = resolve_split_id(cfg, ds, None)
    df = load_split(cfg, ds, sid)
    rng = np.random.default_rng(cfg["seed"])

    rows, test_rows = [], []
    for raw, label, part in zip(df["raw_url"], df["label"], df["partition"], strict=True):
        u = try_parse(raw, missing_scheme=cfg["parse"]["missing_scheme"])[0]
        if u is not None:
            (test_rows if part == "test" else rows).append((u, int(label), part))
    held_sites = {_group(u) for u, _, part in rows + test_rows if part != "train"}
    known = {u.normalized_key for u, _, _ in rows + test_rows}
    legit = extra_rows([x for p in args.legit for x in _lines(repo_path(p))], 0, 15, 80_000, held_sites, known, rng)
    phish = extra_rows([x for p in args.phishing for x in _lines(repo_path(p))], 1, 4, 60_000, held_sites, known, rng)
    print(f"project rows {len(rows)} (+{len(test_rows)} test), extra legit {len(legit)}, extra phishing {len(phish)}", flush=True)
    rows += legit + phish

    train = [(u, y) for u, y, p in rows if p == "train"]
    val = [(u, y) for u, y, p in rows if p == "val"]
    model = fit([u for u, _ in train], np.array([y for _, y in train]), load_ranks(repo_path(args.tranco)))
    y_val = np.array([y for _, y in val])
    s_val = model.score_urls([u for u, _ in val])
    split_manifest = repo_path(cfg["paths"]["artifacts_dir"]) / "splits" / f"{sid}.json"
    fpr_target = json.loads(split_manifest.read_text())["fpr_target"]["effective"]
    out = repo_path(cfg["paths"]["artifacts_dir"]) / "models" / "blend"
    manifest = save(model, out, y_val, s_val, fpr_target, {
        "dataset_id": ds, "split_id": sid,
        "training": {"rows": len(train), "extra_legit": len(legit), "extra_phishing": len(phish)}, "test_partition_used": False})

    s_test = model.score_urls([u for u, _, _ in test_rows])
    y_test = np.array([y for _, y, _ in test_rows])
    for name, t in (("normal", manifest["threshold"]), ("strict", manifest["operating_points"]["val_fpr_target"]["threshold"])):
        m = binary_metrics(y_test, (s_test >= t).astype(int), s_test)
        print(f"{name} threshold {t:.3f}: test recall {m['recall']['value']} FPR {m['fpr']['value']}", flush=True)
    print(f"saved {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
