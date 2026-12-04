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

## 2026-12-04 · Kaggle snapshot frozen, first look at the benign rows

- **Snapshot:** `urldata.csv`, 450,176 rows (345,738 benign, 104,438 malicious), SHA-256 in `artifacts/snapshots/kaggle.json`. Retrieval time recorded as the upload time to the project (17:18 UTC); the actual download may be slightly earlier.
- **Benign rows (string checks before preparation):** 0 exact duplicates; 36 rows rejected by the parser (unsupported scheme); 111,280 hosts in 89,366 registrable-domain groups; 85.0% have a path and 13.3% a query.
- **Source shortcut:** 99.99% of benign URLs start with `https://` and 99.8% with `https://www.`, while the Kaggle malicious rows are 6.2% `https://` and 13.0% `www.`. The prefix looks like it was added when the dataset was built, so scheme and a leading `www.` would separate the classes without saying anything about phishing. Handling to be decided before M2 features are fixed.
- **Pending:** the PhishTank snapshot, so the full BE-01 audit, split and baseline have not run yet.
