"""Report figures, drawn only from committed artifacts (no data, no trained models needed).

    python -m ml.figures [--out docs/figures]

Reads the newest evaluation run in artifacts/runs/ and artifacts/lab/summary.json and writes four PNGs:

    confusion_matrix.png   RF (full features) on test at both operating points
    pr_curves.png          precision-recall curves on test, LR vs RF, with the majority-class baseline
    ablation.png           change in test F1 when one feature group is removed
    lab_asr.png            Offline Lab: attack success rate per suite for baseline, norm-1 and augmentation

Needs matplotlib (requirements-figures.txt); the rest of the project does not.
Colours: categorical slots 1-3 of the course palette check (blue, orange, aqua), validated for colour-blind separation;
every mark also carries its value as text, so colour never carries meaning alone.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

from ml.config import load_config, repo_path  # noqa: E402

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, GRID, BASE = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
SEQ = LinearSegmentedColormap.from_list("seq", ["#ffffff", "#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"])
FAMILY = {"lr": "Logistic regression", "rf": "Random forest"}
FAMILY_COLOR = {"lr": BLUE, "rf": ORANGE}
FEATURE_SET_LABEL = {"host_only": "host only", "no_keywords": "no keywords", "no_entropy": "no entropy",
                     "no_structure": "no structure"}

plt.rcParams.update({
    "figure.dpi": 100, "savefig.dpi": 160, "font.size": 10, "text.color": INK, "axes.labelcolor": MUTED,
    "axes.edgecolor": BASE, "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False,
    "axes.spines.right": False, "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlelocation": "left",
})


def latest_eval_run(cfg: dict) -> dict:
    runs = sorted((repo_path(cfg["paths"]["artifacts_dir"]) / "runs").glob("run-*-eval-*/run.json"))
    if not runs:
        raise SystemExit("No evaluation run in artifacts/runs/. Run `python -m ml.evaluate` first.")
    return json.loads(runs[-1].read_text(encoding="utf-8"))


def _model(run: dict, cid: str) -> dict:
    return next(m for m in run["models"] if m["configuration_id"] == cid)


def _save(fig, out: Path, name: str) -> Path:
    path = out / name
    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return path


# ------------------------------------------------------------------ figures

def confusion_matrix(run: dict, out: Path) -> Path:
    m = _model(run, "rf-full")
    fig, axes = plt.subplots(1, 2, figsize=(9, 4.1))
    titles = {"max_val_f1": "Max validation F1 threshold", "val_fpr_target": "1% validation FPR target"}
    for ax, op in zip(axes, ("max_val_f1", "val_fpr_target"), strict=True):
        o = m["operating_points"][op]
        c = o["test"]["confusion"]
        rows = [[c["tn"], c["fp"]], [c["fn"], c["tp"]]]
        for i, r in enumerate(rows):
            total = sum(r)
            for j, v in enumerate(r):
                share = v / total
                ax.add_patch(plt.Rectangle((j, 1 - i), 1, 1, facecolor=SEQ(share), edgecolor="white", linewidth=3))
                ax.text(j + 0.5, 1.5 - i, f"{v:,}\n{share:.1%} of row", ha="center", va="center", fontsize=10.5,
                        color="white" if share > 0.45 else INK)
        ax.set_xlim(0, 2)
        ax.set_ylim(0, 2)
        ax.set_xticks([0.5, 1.5], ["benign", "phishing"])
        ax.set_yticks([1.5, 0.5], ["benign", "phishing"])
        ax.tick_params(length=0)
        ax.set_xlabel("predicted")
        ax.set_ylabel("actual")
        for s in ax.spines.values():
            s.set_visible(False)
        ax.set_title(f"{titles[op]}\nthreshold {o['threshold']:.3f}", fontsize=10)
    fig.suptitle("Random forest, full features: confusion matrix on the test partition (56,474 URLs)",
                 x=0.01, ha="left", fontsize=11, fontweight="bold")
    fig.tight_layout()
    return _save(fig, out, "confusion_matrix.png")


def pr_curves(run: dict, out: Path) -> Path:
    fig, ax = plt.subplots(figsize=(6.2, 4.6))
    prevalence = run["baseline"]["metrics"]["test"]["average_precision"]["value"]
    ax.axhline(prevalence, color=MUTED, linestyle="--", linewidth=1)
    ax.text(0.01, prevalence + 0.015, f"majority-class baseline (precision = prevalence {prevalence:.3f})", ha="left",
            color=MUTED, fontsize=8.5)
    for fam in ("lr", "rf"):
        m = _model(run, f"{fam}-full")
        pts = m["curves"]["test"]["pr"]
        ax.plot([p["recall"] for p in pts], [p["precision"] for p in pts], color=FAMILY_COLOR[fam], linewidth=2,
                label=f"{FAMILY[fam]}  (AP {m['operating_points']['max_val_f1']['test']['average_precision']['value']:.3f})")
        for op, marker, name in (("max_val_f1", "o", "F1 point"), ("val_fpr_target", "s", "1% FPR point")):
            t = m["operating_points"][op]["test"]
            ax.scatter(t["recall"]["value"], t["precision"]["value"], s=60, marker=marker, color=FAMILY_COLOR[fam],
                       edgecolor="white", linewidth=1.5, zorder=3, label=f"{FAMILY[fam]}, {name}")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("recall")
    ax.set_ylabel("precision")
    ax.grid(color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_title("Precision-recall on the test partition (phishing = positive)")
    ax.legend(frameon=False, fontsize=8.5, loc="lower left", bbox_to_anchor=(0.0, 0.14))
    fig.tight_layout()
    return _save(fig, out, "pr_curves.png")


def ablation(run: dict, out: Path) -> Path:
    rows = {(r["family"], r["feature_set"]): r["delta_f1"] for r in run["comparisons"]["ablation"]}
    sets = ["host_only", "no_structure", "no_entropy", "no_keywords"]
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    h = 0.36
    for k, fam in enumerate(("lr", "rf")):
        ys = [i + (k - 0.5) * (h + 0.04) for i in range(len(sets))]
        vals = [rows[(fam, s)] for s in sets]
        ax.barh(ys, vals, height=h, color=FAMILY_COLOR[fam], label=FAMILY[fam])
        for y, v in zip(ys, vals, strict=True):
            ax.text(v - 0.006, y, f"{v:+.3f}", ha="right", va="center", fontsize=8.5, color=INK)
    ax.set_yticks(range(len(sets)), [FEATURE_SET_LABEL[s] for s in sets])
    ax.invert_yaxis()
    ax.axvline(0, color=BASE, linewidth=1)
    ax.set_xlim(-0.34, 0.01)
    ax.set_xlabel("change in test F1 vs full features (max validation F1 threshold)")
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.set_title("Feature-group ablation")
    ax.legend(frameon=False, fontsize=9, loc="lower left")
    fig.tight_layout()
    return _save(fig, out, "ablation.png")


def lab_asr(cfg: dict, out: Path) -> Path:
    summary = json.loads((repo_path(cfg["paths"]["artifacts_dir"]) / "lab" / "summary.json").read_text(encoding="utf-8"))
    titles = {"lexical-structure-v1": "lexical-structure-v1\n(subdomains, depth, hyphens)",
              "keyword-dependence-v1": "keyword-dependence-v1\n(sign-in words replaced)",
              "parser-normalization-v1": "parser-normalization-v1\n(equivalent encodings)"}
    kinds = (("full", "baseline", BLUE), ("norm", "norm-1 normalization", ORANGE), ("aug", "augmentation", AQUA))
    fig, axes = plt.subplots(1, 3, figsize=(11, 4.1), sharey=True)
    w = 0.26
    for ax, suite in zip(axes, summary["suites"], strict=True):
        by_id = {m["configuration_id"]: m for m in suite["models"]}
        for gi, fam in enumerate(("lr", "rf")):
            for ki, (kind, label, color) in enumerate(kinds):
                a = by_id[f"{fam}-{kind}"]["asr"]
                rate = a["evaded"] / a["eligible"] if a["eligible"] else 0
                x = gi + (ki - 1) * (w + 0.03)
                ax.bar(x, rate, width=w, color=color, label=label if gi == 0 else None)
                ax.text(x, rate + 0.02, f"{a['evaded']}/{a['eligible']}", ha="center", fontsize=8, color=INK)
        ax.set_xticks([0, 1], [FAMILY["lr"], FAMILY["rf"]])
        ax.set_ylim(0, 1.12)
        ax.set_title(titles[suite["suite_id"]], fontsize=9.5)
        ax.yaxis.grid(True, color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.tick_params(axis="x", length=0)
    axes[0].set_ylabel("attack success rate (synthetic)")
    axes[0].yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0))
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, frameon=False, fontsize=9, bbox_to_anchor=(0.5, -0.07))
    fig.suptitle("Offline Lab: scenario-phishing URLs that a variant pushes below the threshold (evaded / eligible)",
                 x=0.01, ha="left", y=1.04, fontsize=11, fontweight="bold")
    fig.tight_layout()
    return _save(fig, out, "lab_asr.png")


def build_all(cfg: dict, out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    run = latest_eval_run(cfg)
    return [confusion_matrix(run, out), pr_curves(run, out), ablation(run, out), lab_asr(cfg, out)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=None)
    ap.add_argument("--out", default="docs/figures")
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    for p in build_all(cfg, repo_path(args.out)):
        print(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
