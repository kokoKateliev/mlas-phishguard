# Results: run-20261205T160639Z-eval-8d63a6

Dataset `ds-b7710492a262`, split `split-4b075a1d1ab5`, seed 20261204, features fs-1. Test partition, thresholds fixed on validation.

## E1: model comparison (test)

| Model | Operating point | Threshold | Precision | Recall | F1 | MCC | FPR | ROC-AUC | AP | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Majority (benign) | n/a | n/a | N/A | 0.000 | N/A | N/A | 0.00% | 0.500 | 0.082 | 0 | 0 | 51836 | 4638 |
| Logistic Regression (full features) | max validation F1 | 0.341 | 0.744 | 0.590 | 0.658 | 0.636 | 1.82% | 0.907 | 0.696 | 2737 | 944 | 50892 | 1901 |
| Logistic Regression (full features) | validation FPR target | 0.664 | 0.887 | 0.372 | 0.524 | 0.554 | 0.42% | 0.907 | 0.696 | 1724 | 219 | 51617 | 2914 |
| Random Forest (full features) | max validation F1 | 0.225 | 0.790 | 0.771 | 0.780 | 0.761 | 1.84% | 0.952 | 0.809 | 3577 | 952 | 50884 | 1061 |
| Random Forest (full features) | validation FPR target | 0.600 | 0.896 | 0.402 | 0.555 | 0.579 | 0.42% | 0.952 | 0.809 | 1863 | 217 | 51619 | 2775 |

## BE-03: host-only vs full URL at a 1% validation FPR target (test)

| Configuration | Threshold | Validation FPR | Test FPR | Test recall | Test precision | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| lr-full | 0.664 | 0.99% | 0.42% | 0.372 | 0.887 | 1724 | 219 | 51617 | 2914 |
| lr-host-only | 0.748 | 0.44% | 0.27% | 0.257 | 0.895 | 1192 | 140 | 51696 | 3446 |
| rf-full | 0.600 | 1.00% | 0.42% | 0.402 | 0.896 | 1863 | 217 | 51619 | 2775 |
| rf-host-only | 0.810 | 0.97% | 0.36% | 0.192 | 0.829 | 890 | 184 | 51652 | 3748 |

## E2: feature-group ablation (test, max validation F1 threshold; Δ vs full)

| Configuration | F1 | ΔF1 | Recall | ΔRecall | FPR | ΔFPR | ROC-AUC | ΔROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| lr-full | 0.658 | +0.000 | 0.590 | +0.000 | 1.82% | +0.00 | 0.907 | +0.000 |
| lr-host-only | 0.419 | -0.239 | 0.395 | -0.196 | 4.38% | +2.56 | 0.833 | -0.074 |
| lr-no-keywords | 0.636 | -0.022 | 0.558 | -0.033 | 1.76% | -0.07 | 0.902 | -0.006 |
| lr-no-entropy | 0.650 | -0.008 | 0.583 | -0.007 | 1.88% | +0.06 | 0.908 | +0.000 |
| lr-no-structure | 0.640 | -0.018 | 0.586 | -0.004 | 2.20% | +0.38 | 0.914 | +0.007 |
| rf-full | 0.780 | +0.000 | 0.771 | +0.000 | 1.84% | +0.00 | 0.952 | +0.000 |
| rf-host-only | 0.516 | -0.265 | 0.525 | -0.246 | 4.58% | +2.74 | 0.820 | -0.132 |
| rf-no-keywords | 0.768 | -0.012 | 0.719 | -0.052 | 1.37% | -0.47 | 0.948 | -0.004 |
| rf-no-entropy | 0.720 | -0.061 | 0.625 | -0.146 | 1.01% | -0.83 | 0.945 | -0.007 |
| rf-no-structure | 0.650 | -0.130 | 0.550 | -0.221 | 1.27% | -0.57 | 0.938 | -0.014 |

## BE-04: error cases (test, full models, max validation F1 threshold)

- **missed_phishing** `hxxps://www[.]formtools[.]com/f/info-1240` (record phishtank:6761829, phishtank, wrong for both model(s)): lr-full score 0.008 vs threshold 0.341 → benign; rf-full score 0.035 vs threshold 0.225 → benign. Totals (missed phishing): lr-full: 1901 of 4638; rf-full: 1061 of 4638.
- **benign_false_alert** `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt` (record kaggle:339900, kaggle, wrong for both model(s)): lr-full score 0.934 vs threshold 0.341 → phishing; rf-full score 0.385 vs threshold 0.225 → phishing. Totals (false alerts on benign): lr-full: 944 of 51836; rf-full: 952 of 51836.

## External check: OpenPhish (positive-only)

Snapshot 2026-12-05T16:05:15Z: 300 lines, 0 invalid, 2 duplicates, 0 removed for URL overlap and 269 for group overlap → 29 eligible phishing URLs.
- lr-full: max validation F1 detected 13 of 29; validation FPR target detected 11 of 29
- rf-full: max validation F1 detected 18 of 29; validation FPR target detected 12 of 29

Diagnostic, separately labelled: the 269 URLs removed for group overlap (domain group also present in the benchmark; not an unseen-domain test):
- lr-full: max validation F1 detected 149 of 269; validation FPR target detected 132 of 269
- rf-full: max validation F1 detected 236 of 269; validation FPR target detected 168 of 269
