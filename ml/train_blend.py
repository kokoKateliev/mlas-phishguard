"""Train the blended model (ml.blend) on the project data plus extra public lists.

    python -m ml.fetch_extra          # downloads into data/extra/
    python -m ml.train_blend

Extra training data: Hacker News links (legitimate), Phishing.Database and
JPCERT/CC (phishing), and PhreshPhish (both classes, 2024-25) when downloaded. Only domains absent from the project's validation and test
splits are added, so those splits stay unseen.

Served threshold: validation mixes project, Hacker News and phishing-list
domains, so its false-positive rate says little about links people meet day to
day. When data/extra/wikipedia_links.txt exists (external links of random
Wikipedia articles, sites not used in training), the served threshold flags 1%
of those; otherwise it falls back to max validation F1.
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
from ml.url_extras import TLDPrior, fit_extras


def _group(u: ParsedURL) -> str:
    return group_for_host(u.host, u.is_ip, True)  # tenants on shared hosts are separate sites


def _lines(path: Path) -> list[str]:
    return [x.strip() for x in path.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]


def load_ranks(path: Path) -> dict[str, int]:
    """rank,domain lines: data/extra/tranco.csv (fixed list), or the zip Tranco serves as top-1m.csv.zip."""
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z, z.open("top-1m.csv") as f:
            lines = list(io.TextIOWrapper(f, "utf-8"))
    else:
        lines = path.read_text(encoding="utf-8").splitlines()
    rows = (line.strip().split(",") for line in lines if line.strip())
    return {domain: int(rank) for rank, domain in rows}


def fingerprint(scores: np.ndarray) -> str:
    """Short hash of scores rounded to 6 decimals: two rebuilds that print the same value made the same model."""
    return hashlib.sha256(np.round(np.asarray(scores, dtype=np.float64), 6).tobytes()).hexdigest()[:16]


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
        min_df: int = 5, seed: int = 7, extras: bool = True, version: int = 3) -> BlendModel:
    v3 = extras and version >= 3
    found = fit_extras(train_urls, train_y, ranks, tld_prior=v3) if extras else []
    X = numeric_rows(train_urls, ranks, found, private=v3)
    if v3:  # the TLD prior is the last column; training rows get out-of-fold values
        X[:, -1] = TLDPrior.out_of_fold(train_urls, train_y, ranks)
    forest = RandomForestClassifier(n_estimators=trees, min_samples_leaf=2, n_jobs=-1, random_state=seed)
    forest.fit(X, train_y)
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=min_df, max_features=300_000,
                                 sublinear_tf=True, lowercase=False, dtype=np.float32)
    linear = LogisticRegression(C=5.0, solver="liblinear", max_iter=300)
    linear.fit(vectorizer.fit_transform([url_text(u) for u in train_urls]), train_y)
    return BlendModel(forest, vectorizer, linear, ranks, found, combine="logit" if v3 else "mean",
                      private_popularity=v3)


def calibration_threshold(model: BlendModel, urls: list[ParsedURL], rate: float = 0.01) -> float:
    """Score that flags `rate` of these legitimate links."""
    return float(np.quantile(model.score_urls(urls), 1 - rate))


def save(model: BlendModel, out: Path, y_val: np.ndarray, s_val: np.ndarray, fpr_target: float, info: dict,
         calibration: dict | None = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    model_file = out / "model.joblib"
    joblib.dump(model, model_file, compress=3)
    t_f1 = choose_threshold_f1(y_val, s_val)
    t_fpr = choose_threshold_fpr(y_val, s_val, fpr_target)

    def at(t):
        return None if t is None else binary_metrics(y_val, (s_val >= t).astype(int), s_val)

    ops = {"max_val_f1": {"threshold": t_f1, "validation": at(t_f1)},
           "val_fpr_target": {"target": fpr_target, "threshold": t_fpr, "validation": at(t_fpr)}}
    threshold, rule = t_f1, "max_val_f1_ties_to_higher_recall"
    if calibration:
        threshold, rule = calibration["threshold"], "flags_1pct_of_wikipedia_external_links"
        ops["realistic_fpr_target"] = {**calibration, "validation": at(calibration["threshold"])}
    digest = sha256_file(model_file)
    manifest = {
        "configuration_id": "blend", "family": "blend", "label": "Blend (n-grams + features + popularity)",
        "version": f"blend@{digest[:10]}", "model_file": model_file.name, "model_sha256": digest,
        "trained_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "sklearn_version": sklearn.__version__,
        "feature_schema_version": FEATURE_SCHEMA_VERSION, "feature_set": "blend", "feature_order": list(FEATURE_NAMES),
        "extra_features": model.extra_names,
        "normalization": "none", "defense": {"kind": "none"}, "class_order": [0, 1], "positive_class": 1,
        "threshold": threshold, "threshold_rule": rule, "operating_points": ops,
        # the inbox's strict point must not be looser than the served threshold
        "threshold_low_fpr": max(threshold, t_fpr) if t_fpr is not None else threshold,
        "calibrated": False, "mock": False, **info,
    }
    write_json(out / "manifest.json", manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--legit", nargs="+", default=["data/extra/hackernews.txt"])
    ap.add_argument("--phishing", nargs="+", default=["data/extra/phishing_database.txt"])
    ap.add_argument("--jpcert", nargs="*", default=["data/extra/jpcert.txt"])
    ap.add_argument("--phreshphish", nargs=2, default=["data/extra/phreshphish_phish.txt", "data/extra/phreshphish_legit.txt"],
                    metavar=("PHISH", "LEGIT"), help="skipped if the files are missing")
    ap.add_argument("--calibration", default="data/extra/wikipedia_links.txt",
                    help="legitimate links for the served threshold; skipped if the file is missing")
    ap.add_argument("--tranco", default="data/extra/tranco.csv")
    ap.add_argument("--out", default=None, help="model folder (default <artifacts_dir>/models/blend)")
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
    jp_paths = [repo_path(p) for p in args.jpcert if repo_path(p).exists()]
    jp = extra_rows([x for p in jp_paths for x in _lines(p)], 1, 3, 50_000, held_sites, known, rng)
    pp_ph, pp_lg = (repo_path(p) for p in args.phreshphish)
    pp = []
    if pp_ph.exists() and pp_lg.exists():
        pp = (extra_rows(_lines(pp_ph), 1, 4, 80_000, held_sites, known, rng)
              + extra_rows(_lines(pp_lg), 0, 10, 80_000, held_sites, known, rng))
    print(f"project rows {len(rows)} (+{len(test_rows)} test), extra legit {len(legit)}, "
          f"extra phishing {len(phish)} + JPCERT {len(jp)}, PhreshPhish {len(pp)}", flush=True)
    rows += legit + phish + jp + pp

    train = [(u, y) for u, y, p in rows if p == "train"]
    val = [(u, y) for u, y, p in rows if p == "val"]
    model = fit([u for u, _ in train], np.array([y for _, y in train]), load_ranks(repo_path(args.tranco)))
    y_val = np.array([y for _, y in val])
    s_val = model.score_urls([u for u, _ in val])
    calibration = None
    cal_path = repo_path(args.calibration)
    if cal_path.exists():
        used = {_group(u) for u, _, _ in rows + test_rows}
        cal = [u for u, _, _ in extra_rows(_lines(cal_path), 0, 3, 50_000, used, set(known), rng)]
        if len(cal) >= 500:
            calibration = {"target": 0.01, "threshold": calibration_threshold(model, cal), "links": len(cal),
                           "source": cal_path.name}
            print(f"served threshold {calibration['threshold']:.3f} from {len(cal)} Wikipedia links", flush=True)
    split_manifest = repo_path(cfg["paths"]["artifacts_dir"]) / "splits" / f"{sid}.json"
    fpr_target = json.loads(split_manifest.read_text())["fpr_target"]["effective"]
    out = repo_path(args.out) if args.out else repo_path(cfg["paths"]["artifacts_dir"]) / "models" / "blend"
    manifest = save(model, out, y_val, s_val, fpr_target, {
        "dataset_id": ds, "split_id": sid,
        "training": {"rows": len(train), "extra_legit": len(legit), "extra_phishing": len(phish),
                     "extra_phishing_jpcert": len(jp), "extra_phreshphish": len(pp)},
        "blend_version": 3, "score_fingerprint_validation": fingerprint(s_val),
        "test_partition_used": False}, calibration)

    s_test = model.score_urls([u for u, _, _ in test_rows])
    y_test = np.array([y for _, y, _ in test_rows])
    print(f"score fingerprint (validation) {fingerprint(s_val)}, (test) {fingerprint(s_test)}", flush=True)
    for name, t in (("normal", manifest["threshold"]), ("strict", manifest["operating_points"]["val_fpr_target"]["threshold"])):
        m = binary_metrics(y_test, (s_test >= t).astype(int), s_test)
        print(f"{name} threshold {t:.3f}: test recall {m['recall']['value']} FPR {m['fpr']['value']}", flush=True)
    print(f"saved {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
