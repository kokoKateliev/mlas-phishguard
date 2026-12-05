"""Frozen evaluation: one command that rebuilds the results table (BE-02 to BE-04, E1, E2).

    python -m ml.evaluate [--config ...]

It loads every configuration listed in configs/experiment.json
(evaluation.feature_set_runs x {lr, rf}) from artifacts/models/ and checks
each file against its manifest hash. The models and thresholds were fixed
on train and validation (ml.train); this script only scores the frozen models.
It writes:

    <artifacts_dir>/runs/<run_id>/run.json            metrics, curves, comparisons, error cases, provenance
    <artifacts_dir>/runs/<run_id>/predictions.csv.gz  per record: partition, label, score and 0/1 prediction
                                                      for every configuration and operating point (no URLs)
    <artifacts_dir>/results/results_table.md          the tables used in the report

Every count in run.json can be rebuilt from predictions.csv.gz (tests/test_evaluate.py).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import UTC, datetime

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import precision_recall_curve, roc_curve

from ml.config import config_hash, load_config, repo_path, sha256_file, short_hash, write_json
from ml.data import load_split, resolve_split_id
from ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION, FEATURE_SETS, extract
from ml.metrics import binary_metrics
from ml.parse import parse_url, try_parse
from ml.prepare import resolve_dataset_id
from ml.train import feature_matrix

FAMILIES = ("lr", "rf")
OPS = ("max_val_f1", "val_fpr_target")
OP_LABELS = {"max_val_f1": "max validation F1", "val_fpr_target": "validation FPR target"}
FPR_MISMATCH_PP = 0.5  # disclose when achieved test FPRs differ by more than 0.5 percentage points


def config_id(family: str, feature_set: str) -> str:
    return f"{family}-{feature_set.replace('_', '-')}"


def load_model(cfg: dict, cid: str):
    d = repo_path(cfg["paths"]["artifacts_dir"]) / "models" / cid
    man = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    path = d / man["model_file"]
    if not path.exists():
        raise SystemExit(f"{cid}: model file missing; run `python -m ml.train --feature-set {man['feature_set']}`")
    if sha256_file(path) != man["model_sha256"]:
        raise SystemExit(f"{cid}: model file does not match its manifest hash")
    if man["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        raise SystemExit(f"{cid}: trained with {man['feature_schema_version']}, evaluator uses {FEATURE_SCHEMA_VERSION}")
    return man, joblib.load(path)


def _curve(y, s, kind: str, max_points: int = 200) -> list[dict]:
    if len(np.unique(y)) < 2:
        return []
    if kind == "pr":
        p, r, _ = precision_recall_curve(y, s)
        pts = [{"recall": float(a), "precision": float(b)} for a, b in zip(r, p, strict=True)]
    else:
        fpr, tpr, _ = roc_curve(y, s)
        pts = [{"fpr": float(a), "tpr": float(b)} for a, b in zip(fpr, tpr, strict=True)]
    if len(pts) > max_points:
        idx = np.unique(np.linspace(0, len(pts) - 1, max_points).round().astype(int))
        pts = [pts[i] for i in idx]
    return [{k: round(v, 5) for k, v in pt.items()} for pt in pts]


def _pick(ids: pd.Series, seed: int) -> str | None:
    if ids.empty:
        return None
    return min(ids, key=lambda rid: hashlib.sha256(f"{rid}|{seed}".encode()).hexdigest())


_LONG = 24


def redact(raw_url: str, missing_scheme: str) -> str:
    """Non-clickable, redacted display form: defanged scheme and dots, query values and long segments hidden."""
    u = parse_url(raw_url, missing_scheme=missing_scheme)
    host = u.host.replace(".", "[.]")
    segs = [s if len(s) <= _LONG else s[:8] + "…" for s in u.path.split("/")]
    path = "/".join(segs)
    query = "&".join(p.split("=", 1)[0][:_LONG] + ("=…" if "=" in p else "") for p in u.query.split("&") if p)
    scheme = "hxxps" if u.scheme == "https" else "hxxp"
    return f"{scheme}://{host}{'' if u.port is None else f':{u.port}'}{path}{'?' + query if query else ''}"


def evaluate(cfg: dict, dataset_id: str, split_id: str) -> dict:
    t_start = time.perf_counter()
    ev = cfg["evaluation"]
    seed = cfg["seed"]
    art = repo_path(cfg["paths"]["artifacts_dir"])
    df = load_split(cfg, dataset_id, split_id)
    X_full = feature_matrix(cfg, dataset_id, df)
    held = df["partition"].isin(["val", "test"]).to_numpy()
    H = df[held].reset_index(drop=True)
    XH = X_full[held]
    y = H["label"].to_numpy().astype(int)
    parts = {p: (H["partition"] == p).to_numpy() for p in ("val", "test")}

    preds = H[["record_id", "partition", "label"]].rename(columns={"label": "y_true"}).copy()
    train = df[df["partition"] == "train"]
    rate = float(train["label"].mean())
    majority = 1 if rate > 0.5 else 0
    preds["baseline__pred"] = majority
    baseline = {"model": "majority-class", "majority_class": majority, "training_phishing_rate": round(rate, 6),
                "metrics": {p: binary_metrics(y[m], np.full(m.sum(), majority), np.full(m.sum(), rate))
                            for p, m in parts.items()}}

    models, loaded = [], {}
    for fs in ev["feature_set_runs"]:
        cols = [FEATURE_NAMES.index(n) for n in FEATURE_SETS[fs]]
        for fam in FAMILIES:
            cid = config_id(fam, fs)
            man, est = load_model(cfg, cid)
            if man["split_id"] != split_id or man["dataset_id"] != dataset_id:
                raise SystemExit(f"{cid} was trained on {man['dataset_id']}/{man['split_id']}, not {dataset_id}/{split_id}")
            if list(man["feature_order"]) != list(FEATURE_SETS[fs]):
                raise SystemExit(f"{cid}: feature order differs from the extractor")
            loaded[cid] = (man, est, cols)
            s = np.round(est.predict_proba(XH[:, cols])[:, list(est.classes_).index(1)], 6)
            preds[f"{cid}__score"] = s
            ops = {}
            for op in OPS:
                t = man["operating_points"][op]["threshold"]
                if t is None:
                    ops[op] = {"threshold": None, "note": "no validation threshold meets the target"}
                    continue
                yp = (s >= t).astype(np.int8)
                preds[f"{cid}__{op}"] = yp
                ops[op] = {"threshold": t, **{p: binary_metrics(y[m], yp[m], s[m]) for p, m in parts.items()}}
            sel = man["selection"]["candidates"][man["selection"]["chosen_index"]]
            models.append({
                "configuration_id": cid, "family": man["family"], "feature_set": fs, "label": man["label"],
                "version": man["version"], "params": man["params"], "n_features": len(cols),
                "cv": {"mean_f1": round(sel["mean_f1"], 6), "std_f1": round(sel["std_f1"], 6), "fold_f1": sel["fold_f1"]},
                "operating_points": ops,
                "fpr_target": man["operating_points"]["val_fpr_target"]["target"],
                "curves": {p: {"pr": _curve(y[m], s[m], "pr"), "roc": _curve(y[m], s[m], "roc")} for p, m in parts.items()},
            })

    by_id = {m["configuration_id"]: m for m in models}

    # BE-03: host-only vs full at the common validation FPR target
    be03 = []
    for fam in FAMILIES:
        for fs in ("full", "host_only"):
            m = by_id[config_id(fam, fs)]
            op = m["operating_points"]["val_fpr_target"]
            if op.get("threshold") is None:
                be03.append({"configuration_id": m["configuration_id"], "note": op["note"]})
                continue
            te, va = op["test"], op["val"]
            be03.append({"configuration_id": m["configuration_id"], "family": m["family"], "feature_set": fs,
                         "threshold": op["threshold"], "val_fpr": va["fpr"]["value"], "test_fpr": te["fpr"]["value"],
                         "test_recall": te["recall"]["value"], "test_precision": te["precision"]["value"],
                         "confusion": te["confusion"]})
    fprs = [r["test_fpr"] for r in be03 if r.get("test_fpr") is not None]
    be03_note = None
    if fprs and (max(fprs) - min(fprs)) * 100 > FPR_MISMATCH_PP:
        be03_note = (f"Achieved test FPRs range from {min(fprs):.2%} to {max(fprs):.2%} (more than {FPR_MISMATCH_PP} "
                     "points apart), so the recall comparison is not at an exactly equal alert burden.")

    # E2: ablation deltas at the primary operating point (test), relative to full
    ablation = []
    for fam in FAMILIES:
        base = by_id[config_id(fam, "full")]["operating_points"]["max_val_f1"]["test"]
        for fs in ev["feature_set_runs"]:
            te = by_id[config_id(fam, fs)]["operating_points"]["max_val_f1"]["test"]
            row = {"configuration_id": config_id(fam, fs), "family": fam, "feature_set": fs}
            for k in ("f1", "recall", "precision", "fpr", "mcc", "roc_auc", "average_precision"):
                v, b = te[k]["value"], base[k]["value"]
                row[k] = v
                row[f"delta_{k}"] = None if v is None or b is None else round(v - b, 6)
            ablation.append(row)

    # BE-04: redacted error cases, full models, primary operating point, test partition
    lr_id, rf_id = config_id("lr", "full"), config_id("rf", "full")
    T = preds[preds["partition"] == "test"]
    lr_p, rf_p = T[f"{lr_id}__max_val_f1"], T[f"{rf_id}__max_val_f1"]
    cases = {}
    for kind, label, wrong in (("missed_phishing", 1, 0), ("benign_false_alert", 0, 1)):
        pool = T["y_true"] == label
        both = T[pool & (lr_p == wrong) & (rf_p == wrong)]["record_id"]
        either = T[pool & ((lr_p == wrong) | (rf_p == wrong))]["record_id"]
        rid = _pick(both, seed) or _pick(either, seed)
        totals = {cid: {"errors": int(((T["y_true"] == label) & (T[f"{cid}__max_val_f1"] == wrong)).sum()),
                        "of": int(pool.sum())} for cid in (lr_id, rf_id)}
        if rid is None:
            cases[kind] = {"record_id": None, "totals": totals, "note": "no such error in the test partition"}
            continue
        rec = df.loc[df["record_id"] == rid].iloc[0]
        row = T.loc[T["record_id"] == rid].iloc[0]
        cases[kind] = {
            "record_id": rid, "source": rec["source"], "split": "test", "selected_from": "both" if rid in set(both) else "either",
            "eligible_both": int(len(both)), "eligible_either": int(len(either)),
            "redacted_url": redact(rec["raw_url"], cfg["parse"]["missing_scheme"]),
            "models": {cid: {"score": float(row[f"{cid}__score"]),
                             "threshold": by_id[cid]["operating_points"]["max_val_f1"]["threshold"],
                             "predicted_class": "phishing" if row[f"{cid}__max_val_f1"] else "benign"}
                       for cid in (lr_id, rf_id)},
            "totals": totals,
        }

    openphish = evaluate_openphish(cfg, df, loaded)

    now = datetime.now(UTC).replace(microsecond=0)
    run_id = f"run-{now:%Y%m%dT%H%M%SZ}-eval-" + short_hash(f"{dataset_id}|{split_id}|{seed}|{config_hash(cfg)}", 6)
    out = art / "runs" / run_id
    out.mkdir(parents=True, exist_ok=True)
    pred_path = out / "predictions.csv.gz"
    preds.sort_values(["partition", "record_id"]).to_csv(pred_path, index=False)

    dman = json.loads((art / "datasets" / f"{dataset_id}.json").read_text(encoding="utf-8"))
    sman = json.loads((art / "splits" / f"{split_id}.json").read_text(encoding="utf-8"))
    run = {
        "run_id": run_id,
        "kind": "evaluation",
        "measured": True,
        "created_at_utc": now.isoformat().replace("+00:00", "Z"),
        "dataset_id": dataset_id,
        "split_id": split_id,
        "seed": seed,
        "config_hash": config_hash(cfg),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "protocol": "grouped by registrable domain, 70/15/15; thresholds chosen on validation; test scored once",
        "positive_class": {"value": 1, "label": "phishing"},
        "dataset": {
            "sources": {k: {"name": v["name"], "sha256": v["sha256"], "retrieved_at_utc": v["retrieved_at_utc"]}
                        for k, v in dman["sources"].items()},
            "label_map": dman["label_map"], "normalization": dman.get("normalization"),
            "counts": dman["counts"], "exclusions": dman["exclusions"], "fingerprint": dman["records_file_sha256"],
            "group_definition": dman["grouping"],
            "partitions": {p: {k: v[k] for k in ("urls", "benign", "phishing", "unique_hosts", "unique_groups")}
                           for p, v in sman["partitions"].items()},
        },
        "operating_points": {op: OP_LABELS[op] for op in OPS},
        "baseline": baseline,
        "models": models,
        "comparisons": {"be03_host_vs_full": {"fpr_target": sman["fpr_target"]["effective"], "rows": be03, "note": be03_note},
                        "ablation": ablation},
        "error_cases": cases,
        "openphish": openphish,
        "predictions_file": pred_path.name,
        "predictions_sha256": sha256_file(pred_path),
        "elapsed_seconds": round(time.perf_counter() - t_start, 1),
    }
    write_json(out / "run.json", run)
    (art / "results").mkdir(parents=True, exist_ok=True)
    (art / "results" / "results_table.md").write_text(results_markdown(run), encoding="utf-8")
    return run


def evaluate_openphish(cfg: dict, df: pd.DataFrame, loaded: dict) -> dict:
    """Positive-only recall on the reserved OpenPhish snapshot, if one has been frozen."""
    from ml.acquire import snapshot_path, verify_snapshot

    if not snapshot_path(cfg, "openphish").exists():
        return {"status": "not_run", "reason": "No OpenPhish snapshot. Run `python -m ml.acquire fetch openphish`."}
    snap = verify_snapshot(cfg, "openphish")
    lines = [ln.strip() for ln in repo_path(cfg["sources"]["openphish"]["file"]).read_text(encoding="utf-8").splitlines()]
    lines = [ln for ln in lines if ln]
    from ml.groups import group_for_host
    parsed, invalid = [], 0
    for ln in lines:
        p, _ = try_parse(ln, missing_scheme=cfg["parse"]["missing_scheme"], max_length=cfg["parse"]["max_length"])
        if p is None:
            invalid += 1
        else:
            parsed.append(p)
    uniq = {p.normalized_key: p for p in parsed}
    bench_keys, bench_groups = set(df["normalized_key"]), set(df["group_id"])
    url_overlap = [p for p in uniq.values() if p.normalized_key in bench_keys]
    rest = [p for p in uniq.values() if p.normalized_key not in bench_keys]
    group_overlap = [p for p in rest if group_for_host(p.host, p.is_ip, cfg["split"]["psl_private_domains"]) in bench_groups]
    eligible = [p for p in rest if p not in group_overlap]
    result = {"status": "measured", "positive_only": True, "snapshot_sha256": snap["sha256"],
              "snapshot_retrieved_at_utc": snap["retrieved_at_utc"], "lines": len(lines), "invalid": invalid,
              "duplicates": len(parsed) - len(uniq), "removed_url_overlap": len(url_overlap),
              "removed_group_overlap": len(group_overlap), "eligible": len(eligible), "models": {}}
    def detect(urls):
        X = np.array([[extract(p)[n] for n in FEATURE_NAMES] for p in urls])
        out = {}
        for fam in FAMILIES:
            cid = config_id(fam, "full")
            man, est, cols = loaded[cid]
            s = est.predict_proba(X[:, cols])[:, list(est.classes_).index(1)]
            out[cid] = {op: {"threshold": man["operating_points"][op]["threshold"],
                             "detected": int((s >= man["operating_points"][op]["threshold"]).sum())
                             if man["operating_points"][op]["threshold"] is not None else None}
                        for op in OPS}
        return out

    if eligible:
        result["models"] = detect(eligible)
    # Secondary, separately labelled: URLs not in the benchmark but whose domain group is (mostly shared hosts
    # such as *.vercel.app, which form one group because PSL private suffixes are off). Their hosts were seen in training.
    if group_overlap:
        result["group_overlap_diagnostic"] = {"n": len(group_overlap), "models": detect(group_overlap),
                                              "note": "domain group also present in the benchmark; not an unseen-domain test"}
    return result


def _f(x, pct=False):
    if x is None:
        return "N/A"
    return f"{100 * x:.2f}%" if pct else f"{x:.3f}"


def _d(row: dict, key: str, pct: bool = False) -> str:
    v = row[f"delta_{key}"]
    if v is None:
        return "—"
    return f"{100 * v:+.2f}" if pct else f"{v:+.3f}"


def results_markdown(run: dict) -> str:
    L = [f"# Results: {run['run_id']}", "",
         f"Dataset `{run['dataset_id']}`, split `{run['split_id']}`, seed {run['seed']}, features {run['feature_schema_version']}. "
         "Test partition, thresholds fixed on validation.", "",
         "## E1: model comparison (test)", "",
         "| Model | Operating point | Threshold | Precision | Recall | F1 | MCC | FPR | ROC-AUC | AP | TP | FP | TN | FN |",
         "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    b = run["baseline"]["metrics"]["test"]
    c = b["confusion"]
    L.append(f"| Majority ({'phishing' if run['baseline']['majority_class'] else 'benign'}) | n/a | n/a | "
             + " | ".join(_f(b[k]["value"], k == "fpr") for k in ("precision", "recall", "f1", "mcc", "fpr", "roc_auc", "average_precision"))
             + f" | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} |")
    for m in run["models"]:
        if m["feature_set"] != "full":
            continue
        for op, o in m["operating_points"].items():
            if o.get("threshold") is None:
                continue
            t = o["test"]
            c = t["confusion"]
            L.append(f"| {m['label']} | {OP_LABELS[op]} | {o['threshold']:.3f} | "
                     + " | ".join(_f(t[k]["value"], k == "fpr") for k in ("precision", "recall", "f1", "mcc", "fpr", "roc_auc", "average_precision"))
                     + f" | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} |")
    be = run["comparisons"]["be03_host_vs_full"]
    L += ["", f"## BE-03: host-only vs full URL at a {be['fpr_target']:.0%} validation FPR target (test)", "",
          "| Configuration | Threshold | Validation FPR | Test FPR | Test recall | Test precision | TP | FP | TN | FN |",
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in be["rows"]:
        if "note" in r and "threshold" not in r:
            L.append(f"| {r['configuration_id']} | {r['note']} |||||||||")
            continue
        c = r["confusion"]
        L.append(f"| {r['configuration_id']} | {r['threshold']:.3f} | {_f(r['val_fpr'], True)} | {_f(r['test_fpr'], True)} | "
                 f"{_f(r['test_recall'])} | {_f(r['test_precision'])} | {c['tp']} | {c['fp']} | {c['tn']} | {c['fn']} |")
    if be["note"]:
        L += ["", f"Note: {be['note']}"]
    L += ["", "## E2: feature-group ablation (test, max validation F1 threshold; Δ vs full)", "",
          "| Configuration | F1 | ΔF1 | Recall | ΔRecall | FPR | ΔFPR | ROC-AUC | ΔROC-AUC |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in run["comparisons"]["ablation"]:
        L.append(f"| {r['configuration_id']} | {_f(r['f1'])} | {_d(r, 'f1')} | {_f(r['recall'])} | {_d(r, 'recall')} | "
                 f"{_f(r['fpr'], True)} | {_d(r, 'fpr', True)} | {_f(r['roc_auc'])} | {_d(r, 'roc_auc')} |")
    L += ["", "## BE-04: error cases (test, full models, max validation F1 threshold)", ""]
    for kind, cse in run["error_cases"].items():
        tot = "; ".join(f"{k}: {v['errors']} of {v['of']}" for k, v in cse["totals"].items())
        noun = "missed phishing" if kind == "missed_phishing" else "false alerts on benign"
        if cse["record_id"] is None:
            L.append(f"- **{kind}**: none. Totals ({noun}): {tot}.")
            continue
        sc = "; ".join(f"{k} score {v['score']:.3f} vs threshold {v['threshold']:.3f} → {v['predicted_class']}"
                       for k, v in cse["models"].items())
        L.append(f"- **{kind}** `{cse['redacted_url']}` (record {cse['record_id']}, {cse['source']}, "
                 f"wrong for {cse['selected_from']} model(s)): {sc}. Totals ({noun}): {tot}.")
    op = run["openphish"]
    L += ["", "## External check: OpenPhish (positive-only)", ""]
    if op["status"] != "measured":
        L.append(f"Not run: {op['reason']}")
    else:
        L.append(f"Snapshot {op['snapshot_retrieved_at_utc']}: {op['lines']} lines, {op['invalid']} invalid, "
                 f"{op['duplicates']} duplicates, "
                 f"{op['removed_url_overlap']} removed for URL overlap and {op['removed_group_overlap']} for group overlap → "
                 f"{op['eligible']} eligible phishing URLs.")
        for cid, ops in op["models"].items():
            L.append(f"- {cid}: " + "; ".join(f"{OP_LABELS[k]} detected {v['detected']} of {op['eligible']}" for k, v in ops.items()))
        diag = op.get("group_overlap_diagnostic")
        if diag:
            L += ["", f"Diagnostic, separately labelled: the {diag['n']} URLs removed for group overlap ({diag['note']}):"]
            for cid, ops in diag["models"].items():
                L.append(f"- {cid}: " + "; ".join(f"{OP_LABELS[k]} detected {v['detected']} of {diag['n']}" for k, v in ops.items()))
    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--dataset-id", default=None)
    ap.add_argument("--split-id", default=None)
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    ds = resolve_dataset_id(cfg, args.dataset_id)
    run = evaluate(cfg, ds, resolve_split_id(cfg, ds, args.split_id))
    print(f"{run['run_id']}: {len(run['models'])} configurations in {run['elapsed_seconds']}s")
    print(results_markdown(run))
    return 0


if __name__ == "__main__":
    sys.exit(main())
