"""Train the two M4 defenses for LR and RF (full feature set).

    python -m ml.defenses [--models lr rf] [--defenses norm aug]

norm  (<family>-norm): retrain with norm-1 URL normalization applied before
      feature extraction (ml.normalize). Hyperparameters are copied from the
      baseline <family>-full manifest (chosen by grouped CV in M2), so the
      only change is the normalization. The served model applies norm-1 too.
aug   (<family>-aug): add synthetic rows built ONLY from the "augment"
      partition of the lab suites (originals and their valid variants, with
      their scenario labels) to the training partition. The number of added
      rows is a ratio of the training rows, chosen from the configured list
      by validation F1; ties go to the smaller ratio. The lab's "eval"
      fixtures come from different template families and are never used.

Thresholds are chosen on validation exactly as in ml.train. The test
partition is not used here.
"""

from __future__ import annotations

import argparse
import json
import sys
import time

import numpy as np
from sklearn.base import clone

from ml.config import load_config, repo_path
from ml.data import load_split, resolve_split_id
from ml.features import FEATURE_NAMES, FEATURE_SETS, matrix
from ml.lab import load_suite, suite_ids, validate
from ml.metrics import binary_metrics
from ml.prepare import resolve_dataset_id
from ml.train import FAMILY_LABELS, _fit, candidates, choose_threshold_f1, feature_matrix, save_model


def _baseline_estimator(cfg: dict, family: str):
    m = json.loads((repo_path(cfg["paths"]["artifacts_dir"]) / "models" / f"{family}-full" / "manifest.json").read_text())
    for params, est in candidates(family, cfg):
        if params == m["params"]:
            return params, est, m
    raise SystemExit(f"{family}-full params {m['params']} are not in the configured candidate grid")


def augment_pool(cfg: dict) -> tuple[np.ndarray, np.ndarray, dict]:
    urls, labels, per_suite = [], [], {}
    for sid in suite_ids(cfg):
        suite = load_suite(cfg, sid)
        n = 0
        for f in suite["fixtures"]:
            if f["partition"] != "augment":
                continue
            for u in [f["url"], *(v["url"] for v in f["variants"])]:
                p, why = validate(u)
                if p is not None:
                    urls.append(p)
                    labels.append(f["scenario_label"])
                    n += 1
        per_suite[sid] = {"rows": n, "sha256": suite["_sha256"],
                          "families": sorted({f["family"] for f in suite["fixtures"] if f["partition"] == "augment"})}
    return matrix(urls), np.array(labels, dtype=int), per_suite


def train_defenses(cfg: dict, families=("lr", "rf"), defenses=("norm", "aug")) -> dict[str, dict]:
    out: dict[str, dict] = {}
    dcfg = cfg["lab"]["defenses"]
    ds = resolve_dataset_id(cfg, None)
    sid = resolve_split_id(cfg, ds, None)
    df = load_split(cfg, ds, sid)
    fpr_target = json.loads((repo_path(cfg["paths"]["artifacts_dir"]) / "splits" / f"{sid}.json").read_text())["fpr_target"]["effective"]
    y = df["label"].to_numpy().astype(int)
    part = df["partition"].to_numpy()
    tr, va = part == "train", part == "val"
    cols = [FEATURE_NAMES.index(n) for n in FEATURE_SETS["full"]]

    for family in families:
        params, est0, base = _baseline_estimator(cfg, family)
        label = FAMILY_LABELS[family][1]
        selection = {"rule": f"hyperparameters copied from {base['configuration_id']} ({base['version']})", "params": params}

        if "norm" in defenses:
            version = dcfg["normalization"]["version"]
            X = feature_matrix(cfg, ds, df, version)[:, cols]
            est = clone(est0)
            secs, warns = _fit(est, X[tr], y[tr])
            m = save_model(cfg, est, family, f"{family}-norm", f"{label} (full features, {version} normalization defense)", "full",
                           y[va], est.predict_proba(X[va])[:, 1], fpr_target, ds, sid, params, selection,
                           {"rows": int(tr.sum()), "phishing": int(y[tr].sum()), "fit_seconds": round(secs, 2),
                            "convergence_warnings": warns},
                           normalization=version, defense={"kind": "normalization", "version": version})
            out[m["configuration_id"]] = m
            v = m["operating_points"]["max_val_f1"]["validation"]
            print(f"{family}-norm: val F1 {v['f1']['value']:.4f} recall {v['recall']['value']:.4f} FPR {v['fpr']['value']:.4f}", flush=True)

        if "aug" in defenses:
            X = feature_matrix(cfg, ds, df, "none")[:, cols]
            Xp, yp, per_suite = augment_pool(cfg)
            Xp = Xp[:, cols]
            n_tr = int(tr.sum())
            search, best = [], None
            for ratio in sorted(dcfg["augmentation"]["ratios"]):
                k = int(round(ratio * n_tr))
                idx = np.random.default_rng(cfg["seed"]).integers(0, len(yp), size=k)
                est = clone(est0)
                t0 = time.perf_counter()
                est.fit(np.vstack([X[tr], Xp[idx]]), np.r_[y[tr], yp[idx]])
                s_val = est.predict_proba(X[va])[:, 1]
                t = choose_threshold_f1(y[va], s_val)
                f1 = binary_metrics(y[va], (s_val >= t).astype(int), s_val)["f1"]["value"]
                search.append({"ratio": ratio, "rows_added": k, "phishing_added": int(yp[idx].sum()), "val_f1": f1,
                               "threshold": t, "fit_seconds": round(time.perf_counter() - t0, 2)})
                print(f"  {family}-aug ratio {ratio}: +{k} rows, val F1 {f1:.4f}", flush=True)
                if best is None or f1 > best[0]["val_f1"] + 1e-9:
                    best = (search[-1], est, s_val)
            chosen, est, s_val = best
            m = save_model(cfg, est, family, f"{family}-aug", f"{label} (full features, augmentation defense)", "full",
                           y[va], s_val, fpr_target, ds, sid, params, selection,
                           {"rows": n_tr + chosen["rows_added"], "phishing": int(y[tr].sum()) + chosen["phishing_added"],
                            "real_rows": n_tr, "synthetic_rows": chosen["rows_added"], "fit_seconds": chosen["fit_seconds"],
                            "convergence_warnings": []},
                           defense={"kind": "augmentation", "ratio": chosen["ratio"], "rows_added": chosen["rows_added"],
                                    "pool_rows": int(len(yp)), "pool_phishing": int(yp.sum()), "source_partition": "augment",
                                    "suites": per_suite, "ratio_rule": dcfg["augmentation"]["ratio_rule"], "ratio_search": search})
            out[m["configuration_id"]] = m
            v = m["operating_points"]["max_val_f1"]["validation"]
            print(f"{family}-aug: ratio {chosen['ratio']} val F1 {v['f1']['value']:.4f} recall {v['recall']['value']:.4f} "
                  f"FPR {v['fpr']['value']:.4f}", flush=True)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--models", nargs="+", default=["lr", "rf"], choices=["lr", "rf"])
    ap.add_argument("--defenses", nargs="+", default=["norm", "aug"], choices=["norm", "aug"])
    args = ap.parse_args(argv)
    train_defenses(load_config(args.config), args.models, args.defenses)
    return 0


if __name__ == "__main__":
    sys.exit(main())
