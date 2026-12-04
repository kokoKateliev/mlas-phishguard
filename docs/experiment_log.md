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

## 2026-12-04 · Decision: prefix normalization (prefix-1)

- **Question:** How do we handle the Kaggle `https://www.` prefix?
- **Decision (Koko):** normalize it for every source. The scheme and one leading `www.` are ignored by duplicate detection now and by the feature extractor from M2 (`configs/experiment.json` → `normalization`). The report will state the shortcut and may show a scheme-included diagnostic.

## 2026-12-04 · BE-01 audit, frozen split and majority baseline

- **Inputs:** Kaggle `urldata.csv` (sha256 `e40f2383fb35…`), PhishTank `verified_online.csv` (sha256 `caa13a8dd380…`, 42,208 verified rows submitted 2013-05-28 to 2026-12-04; retrieval time recorded as the upload time, 17:24 UTC).
- **Dataset `ds-b7710492a262`:** 387,262 retained of 492,384 raw rows: 345,573 benign and 41,689 phishing (10.8%), in 94,411 groups, 91 of which hold both classes. 104,438 Kaggle "malicious" rows are excluded by design. 586 prefix-normalized duplicate keys, 352 of them differing only by prefix; 2 cross-source label conflicts quarantined (4 rows). Tables: `artifacts/audit/ds-b7710492a262.md`.
- **Shortcut check:** `www.` host is 99.8% of benign vs 4.3% of phishing, flagged and removed by prefix-1. HTTPS is 100% vs 95.8%, which is under the 20-point flag but also removed. Path (85.1% vs 73.6%) and query (13.3% vs 18.0%) remain as real differences between the sources and are reported.
- **Split `split-4b075a1d1ab5`:** train 274,316 / val 56,472 / test 56,474 (70.8 / 14.6 / 14.6%), phishing 11.8% / 8.2% / 8.2% of each. Zero overlap in canonical URLs, normalized URLs, hosts and groups. The 3 CV folds each hold about 915 phishing groups, so grouped CV is usable. The largest group is 4.7% of train. The effective BE-03 FPR target is **1%** (51,834 benign URLs in validation).
- **Baseline `run-20261204T172732Z-baseline-092395`:** majority class = benign. On test: accuracy 0.918, recall 0, FPR 0, precision/F1/MCC N/A (no positive predictions), ROC-AUC 0.5, AP 0.082. Any model has to beat this, and accuracy alone says nothing here.
- **Interpretation:** the phishing class is concentrated: 15,708 hosts but only 5,117 registrable domains, with one group (hashed `g-d4c9d90273`) holding 4,930 phishing rows. Grouping keeps such shared hosts out of the held-out sets but makes the per-group phishing count small, which the M2 tuning has to respect.
