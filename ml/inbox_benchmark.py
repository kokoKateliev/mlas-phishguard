"""Build and evaluate an offline Inbox benchmark without accessing a mailbox.

Case files are written under git-ignored data/. Reports contain only aggregate
counts. The public examples come from the frozen validation and test splits.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import html
import json
import random
from collections import Counter
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path

import numpy as np

from backend.app import inbox, models
from ml.config import load_config, repo_path, sha256_file, write_json
from ml.data import assignments_path, dataset_dir, load_split, resolve_split_id
from ml.email_eval import benign_email_links
from ml.email_links import parse_email
from ml.email_policy import POLICY_VERSION, decide
from ml.parse import ParsedURL, parse_url
from ml.prepare import resolve_dataset_id

BENCHMARK = "inbox-benchmark-1"
SEEDS = {"val": 2026121101, "test": 2026121102}
BUDGETS = (1, 5, 10, 25, 50)
PUBLIC_BENIGN = 2000
SYNTHETIC_BENIGN = 3000


@dataclass
class Case:
    kind: str
    urls: list[str]
    positive_url: str | None = None
    record_id: str | None = None


def build_cases(split, partition: str) -> list[Case]:
    rng = random.Random(SEEDS[partition])
    grouped = split[split["partition"].eq(partition)]
    ordinary = sorted(grouped.loc[grouped["label"].eq(0), "canonical"].tolist())
    rng.shuffle(ordinary)
    synthetic = benign_email_links(n_per_kind=SYNTHETIC_BENIGN, seed=SEEDS[partition])
    rng.shuffle(synthetic)
    cases = [Case("public_benign_link", [url]) for url in ordinary[:PUBLIC_BENIGN]]
    offset = 0
    for i in range(SYNTHETIC_BENIGN):
        n = (1, 3, 5)[i % 3]
        sample = synthetic[offset:offset + n]
        offset += n
        cases.append(Case("synthetic_" + sample[0][0], [url for _, url in sample]))
    if len(ordinary) <= PUBLIC_BENIGN:
        raise ValueError(f"{partition} needs more than {PUBLIC_BENIGN} benign public URL records")
    phishing = grouped[grouped["label"].eq(1)].sort_values("record_id")
    for idx, row in enumerate(phishing.itertuples()):
        urls = [row.canonical]
        if idx % 2:
            urls.append(ordinary[PUBLIC_BENIGN + idx % (len(ordinary) - PUBLIC_BENIGN)])
        cases.append(Case("public_phishing_link", urls, row.canonical, row.record_id))
    return cases


def prepare_cases(cases: list[Case]) -> tuple[list[ParsedURL], list[tuple[int, bool, bool]], Counter]:
    """Exercise the real email parser and link policy, then index scoreable links."""
    targets, index = [], []
    coverage = Counter()
    for i, case in enumerate(cases):
        msg = EmailMessage()
        msg.set_content(" ".join(f'<a href="{html.escape(url, quote=True)}">Reference</a>' for url in case.urls), subtype="html")
        parsed = parse_email(msg.as_bytes())
        positive_key = parse_url(case.positive_url).normalized_key if case.positive_url else None
        found = False
        for link in parsed.links:
            address = parse_url(link.url, missing_scheme="reject")
            positive = positive_key is not None and address.normalized_key == positive_key
            found |= positive
            d = decide(address, set(), parsed.verified_sender_domain)
            coverage["links"] += 1
            if d.target is None:
                coverage["not_assessed"] += 1
                coverage["phishing_not_assessed"] += int(positive)
                continue
            coverage["host_only"] += int(d.host_only)
            targets.append(d.target)
            index.append((i, d.host_only, positive))
        if positive_key and not found:
            coverage["phishing_not_extracted"] += 1
    return targets, index, coverage


def score_cases(cases: list[Case], prepared, model, host_model, cache: dict) -> np.ndarray:
    """Maximum score per email for each branch, plus maxima for known phishing links."""
    targets, index, _ = prepared
    rows = np.full((len(cases), 4), -np.inf)
    for is_host, scorer in ((False, model), (True, host_model)):
        subset = [(i, case_id, positive) for i, (case_id, host, positive) in enumerate(index) if host == is_host]
        for lo in range(0, len(subset), 2048):
            batch = subset[lo:lo + 2048]
            if not batch:
                continue
            key = scorer.configuration_id, is_host, lo
            if key not in cache:
                cache[key] = scorer.score_many([targets[i] for i, _, _ in batch])
            scores = cache[key]
            if not np.all(np.isfinite(scores)):
                raise ValueError(f"{scorer.configuration_id} returned a non-finite score")
            for (_, case_id, positive), score in zip(batch, scores, strict=True):
                col = int(is_host)
                rows[case_id, col] = max(rows[case_id, col], score)
                if positive:
                    rows[case_id, col + 2] = max(rows[case_id, col + 2], score)
    return rows


def margin(rows: np.ndarray, thresholds: tuple[float, float]) -> tuple[np.ndarray, np.ndarray]:
    return (rows[:, :2] - thresholds).max(axis=1), (rows[:, 2:] - thresholds).max(axis=1)


def budget_offset(negative_margins: np.ndarray, alerts_per_1000: int) -> float:
    """Lowest shared shift that meets the calibration budget; ties stay together."""
    allowed = alerts_per_1000 * len(negative_margins) // 1000
    next_blocked = np.sort(negative_margins)[::-1][allowed]
    # If too few messages have assessed links, include every finite score.
    return float(np.nextafter(next_blocked, np.inf)) if np.isfinite(next_blocked) else -2.0


def measure(cases: list[Case], rows: np.ndarray, thresholds: tuple[float, float], offset: float = 0.0) -> dict:
    alerted, culprit = margin(rows, thresholds)
    positive = np.array([case.positive_url is not None for case in cases])
    alert = alerted >= offset
    caught = culprit >= offset
    n_benign, n_phish = int((~positive).sum()), int(positive.sum())
    benign_alerts = int((alert & ~positive).sum())
    return {
        "benign_emails": n_benign,
        "false_alerts": benign_alerts,
        "false_alerts_per_1000": 1000 * benign_alerts / n_benign,
        "phishing_emails": n_phish,
        "phishing_caught": int(caught.sum()),
        "phishing_recall": float(caught.sum() / n_phish),
        "phishing_email_alerted_only_by_benign_link": int((alert & positive & ~caught).sum()),
        "benign_by_kind": {
            kind: {"emails": len(idx), "false_alerts": int(alert[idx].sum())}
            for kind in sorted({c.kind for c in cases if c.positive_url is None})
            if (idx := [i for i, c in enumerate(cases) if c.kind == kind])
        },
    }


def operating_points(cases, scores, deployed, max_f1) -> dict:
    points = {}

    def add(name: str, thresholds: tuple[float, float], shift: float = 0.0):
        points[name] = {
            "full_threshold": thresholds[0] + shift, "host_threshold": thresholds[1] + shift, "margin_offset": shift,
            **{k: measure(batch, scores[k], thresholds, shift) for k, batch in cases.items()},
        }

    add("inbox_default", deployed)
    add("manifest_max_f1", max_f1)
    negatives = np.array([c.positive_url is None for c in cases["val"]])
    margins, _ = margin(scores["val"], deployed)
    for budget in BUDGETS:
        add(f"budget_{budget}", deployed, budget_offset(margins[negatives], budget))
    return points


def load_source(cfg):
    ds = resolve_dataset_id(cfg, None)
    sid = resolve_split_id(cfg, ds, None)
    frame = load_split(cfg, ds, sid)
    return (ds, sid), frame, {
        "dataset_id": ds,
        "split_id": sid,
        "records_sha256": sha256_file(dataset_dir(cfg, ds) / "records.csv.gz"),
        "assignments_sha256": sha256_file(assignments_path(cfg, ds, sid)),
    }


def evaluate(output: Path, cases_dir: Path, requested: list[str] | None = None) -> dict:
    cfg = load_config()
    base, frame, source = load_source(cfg)
    sources = [source]
    lineages = {base}
    exclusions: dict[str, int] = {}
    trusted_cfg = load_config("configs/experiment-trusted.json")
    if (repo_path(trusted_cfg["paths"]["processed_dir"]) / "LATEST").is_file():
        trusted, extended, trust_source = load_source(trusted_cfg)
        public = frame[["normalized_key", "label", "partition"]].merge(
            extended[["normalized_key", "label", "partition"]], on=["normalized_key", "label"], validate="one_to_one",
        )
        matched = public[public["partition_x"].isin(SEEDS) & public["partition_x"].eq(public["partition_y"])]
        counts = matched.groupby(["partition_x", "label"]).size()
        if all(counts.get((part, 0), 0) > PUBLIC_BENIGN and counts.get((part, 1), 0) > 0 for part in SEEDS):
            heldout = frame[frame["partition"].isin(SEEDS)]
            dropped = heldout[~heldout["normalized_key"].isin(matched["normalized_key"])]
            exclusions = {f"{part}_{'phishing' if label else 'benign'}": int(n)
                          for (part, label), n in dropped.groupby(["partition", "label"]).size().items()}
            frame = heldout[heldout["normalized_key"].isin(matched["normalized_key"])]
            lineages.add(trusted)
            sources.append(trust_source)
            print(f"Common holdouts across base and trusted splits: excluded {len(dropped)} unmatched records.", flush=True)
        else:
            print("Insufficient common holdouts; skipping models trained on the trusted split.", flush=True)

    models.registry.reload()
    inventory = {m.configuration_id: m for m in models.registry.all() if not m.mock}
    manifests = models._artifacts_dir() / "models"
    skipped = {"blend": "No local artifact found"} if "blend" not in inventory and (not requested or "blend" in requested) else {}
    selected = []
    for cid in requested or list(inventory):
        model = inventory.get(cid)
        if model is None or (reason := models.unavailable_reason(model)):
            skipped[cid] = reason if model is not None else "No local artifact found"
            continue
        host = inbox.host_model(model)
        manifest, host_manifest = (json.loads((manifests / m.configuration_id / "manifest.json").read_text(encoding="utf-8"))
                                   for m in (model, host))
        if any((m.get("dataset_id"), m.get("split_id")) not in lineages for m in (manifest, host_manifest)):
            skipped[cid] = "Training split or host fallback cannot be matched to the audited holdouts"
            continue
        personalized = any("-inbox" in m.configuration_id for m in (model, host))
        selected.append((model, host, manifest, personalized))

    cases = {k: build_cases(frame, k) for k in SEEDS}
    cases_dir.mkdir(parents=True, exist_ok=True)
    metadata = {}
    prepared = {}
    for key, batch in cases.items():
        path = cases_dir / f"{key}.jsonl.gz"
        digest = hashlib.sha256()
        with path.open("wb") as target, gzip.GzipFile(filename="", fileobj=target, mode="wb", mtime=0) as writer:
            for case in batch:
                payload = (json.dumps(vars(case), sort_keys=True) + "\n").encode()
                digest.update(payload)
                writer.write(payload)
        prepared[key] = prepare_cases(batch)
        metadata[key] = {"cases": dict(Counter(c.kind for c in batch)), "coverage": dict(prepared[key][2]),
                         "case_file": path.name, "case_content_sha256": digest.hexdigest(), "seed": SEEDS[key]}
        print(f"{key}: {len(batch)} emails", flush=True)

    report = {"benchmark": BENCHMARK, "policy": POLICY_VERSION, "sources": sources, "common_split_exclusions": exclusions, "partitions": metadata,
              "budgets_per_1000": BUDGETS, "models": {}, "skipped": skipped, "validation_winners": {}}
    cache: dict[str, dict] = {k: {} for k in cases}
    for model, host, manifest, personalized in selected:
        scores = {k: score_cases(batch, prepared[k], model, host, cache[k]) for k, batch in cases.items()}
        deployed = (inbox.policy_threshold(model), inbox.policy_threshold(host))
        points = operating_points(cases, scores, deployed, (model.threshold, host.threshold))
        report["models"][model.configuration_id] = {"version": model.version, "host_model": host.configuration_id,
            "host_version": host.version, "sha256": manifest["model_sha256"], "personalized": personalized, "operating_points": points}
        print(f"{model.configuration_id}: default test {points['inbox_default']['test']['phishing_caught']} caught, "
              f"{points['inbox_default']['test']['false_alerts']} false alerts", flush=True)

    eligible = {cid: entry for cid, entry in report["models"].items() if not entry["personalized"]}
    for budget in BUDGETS:
        point = f"budget_{budget}"
        if eligible:
            def rank(cid, point=point):
                m = eligible[cid]["operating_points"][point]["val"]
                return (-m["phishing_caught"], m["false_alerts"], cid)

            report["validation_winners"][point] = min(eligible, key=rank)
    write_json(output, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", action="append", help="Repeat to limit the run to selected configuration IDs.")
    args = parser.parse_args()
    root = repo_path("data/inbox-benchmark")
    evaluate(repo_path("artifacts/inbox/threshold_benchmark.json"), root, args.model)


if __name__ == "__main__":
    main()
