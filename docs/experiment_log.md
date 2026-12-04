# Experiment log

One entry per run or protocol decision: question, configuration, run ID, outcome, interpretation. Newest last.

## 2026-12-04 · Protocol decisions before any data is seen

- **Question:** Which settings must be fixed before results exist?
- **Configuration:** `configs/experiment.json` (seed 20261204).
  - Grouping: registrable domain from the PSL snapshot bundled with `tldextract==5.4.0`; private suffixes off; IP literals grouped by canonical address; hosts without a public suffix grouped by their last two labels.
  - Split: whole groups dealt into 20 class-balanced buckets, 14/3/3 → train/val/test (≈70/15/15); 3 grouped CV folds inside train.
  - BE-03 false-positive-rate target: **1%** on validation, falling back to 2% only if validation has fewer than 1,000 benign URLs. The effective value is written into the split manifest before any model is trained.
  - Threshold rule: maximum validation F1, ties to higher recall. CV selection: mean F1 at 0.5, ties to the simpler configuration.
  - Missing scheme in source rows: `infer_http` (the row is kept, `http://` is assumed and `scheme_inferred` is recorded). Revisit after the BE-01 audit shows how often this happens per source; if it is concentrated in one class it is a shortcut and should be reported.
- **Outcome:** Pipeline verified on synthetic fixtures only. No measured results yet.
