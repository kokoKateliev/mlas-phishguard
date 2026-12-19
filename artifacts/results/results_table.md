# Results: run-20261219T052813Z-eval-570b27

Dataset `ds-6ccd706250e1`, split `split-b1ad49843d6a`, seed 20261204, features fs-1. Test partition, thresholds fixed on validation.

## Model comparison (test)

| Model | Operating point | Threshold | Precision | Recall | F1 | MCC | FPR | ROC-AUC | AP | TP | FP | TN | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Majority (benign) | n/a | n/a | N/A | 0.000 | N/A | N/A | 0.00% | 0.500 | 0.082 | 0 | 0 | 51835 | 4633 |
| Logistic Regression (full features) | max validation F1 | 0.285 | 0.630 | 0.554 | 0.590 | 0.557 | 2.91% | 0.906 | 0.618 | 2569 | 1506 | 50329 | 2064 |
| Logistic Regression (full features) | validation FPR target | 0.627 | 0.797 | 0.334 | 0.471 | 0.492 | 0.76% | 0.906 | 0.618 | 1548 | 394 | 51441 | 3085 |
| Random Forest (full features) | max validation F1 | 0.320 | 0.773 | 0.591 | 0.670 | 0.651 | 1.55% | 0.930 | 0.742 | 2739 | 806 | 51029 | 1894 |
| Random Forest (full features) | validation FPR target | 0.645 | 0.883 | 0.317 | 0.467 | 0.509 | 0.38% | 0.930 | 0.742 | 1470 | 195 | 51640 | 3163 |

## Host-only vs full URL at a 1% validation FPR target (test)

| Configuration | Threshold | Validation FPR | Test FPR | Test recall | Test precision | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| lr-full | 0.627 | 1.00% | 0.76% | 0.334 | 0.797 | 1548 | 394 | 51441 | 3085 |
| lr-host-only | 0.746 | 0.22% | 0.41% | 0.210 | 0.822 | 975 | 211 | 51624 | 3658 |
| rf-full | 0.645 | 1.00% | 0.38% | 0.317 | 0.883 | 1470 | 195 | 51640 | 3163 |
| rf-host-only | 0.812 | 0.97% | 0.42% | 0.176 | 0.790 | 814 | 217 | 51618 | 3819 |

## Feature-group ablation (test, max validation F1 threshold; Δ vs full)

| Configuration | F1 | ΔF1 | Recall | ΔRecall | FPR | ΔFPR | ROC-AUC | ΔROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| lr-full | 0.590 | +0.000 | 0.554 | +0.000 | 2.91% | +0.00 | 0.906 | +0.000 |
| lr-host-only | 0.343 | -0.247 | 0.343 | -0.212 | 5.86% | +2.95 | 0.787 | -0.118 |
| lr-no-keywords | 0.569 | -0.021 | 0.533 | -0.021 | 3.05% | +0.14 | 0.899 | -0.006 |
| lr-no-entropy | 0.583 | -0.007 | 0.551 | -0.004 | 3.02% | +0.12 | 0.906 | +0.000 |
| lr-no-structure | 0.529 | -0.061 | 0.417 | -0.138 | 1.43% | -1.48 | 0.904 | -0.002 |
| rf-full | 0.670 | +0.000 | 0.591 | +0.000 | 1.55% | +0.00 | 0.930 | +0.000 |
| rf-host-only | 0.447 | -0.223 | 0.620 | +0.029 | 10.31% | +8.75 | 0.830 | -0.100 |
| rf-no-keywords | 0.689 | +0.019 | 0.629 | +0.038 | 1.77% | +0.22 | 0.924 | -0.006 |
| rf-no-entropy | 0.645 | -0.024 | 0.538 | -0.053 | 1.16% | -0.40 | 0.943 | +0.012 |
| rf-no-structure | 0.566 | -0.103 | 0.453 | -0.138 | 1.31% | -0.24 | 0.912 | -0.018 |

## Error cases (test, full models, max validation F1 threshold)

- **missed_phishing** `hxxps://exploreuphold[.]zapier[.]app/` (record phishtank:9508247, phishtank, wrong for both model(s)): lr-full score 0.119 vs threshold 0.285 → benign; rf-full score 0.095 vs threshold 0.320 → benign. Totals (missed phishing): lr-full: 2064 of 4633; rf-full: 1894 of 4633.
- **benign_false_alert** `hxxps://www[.]berlin-north-dakota[.]apartmenthomeliving[.]com/` (record kaggle:7501, kaggle, wrong for both model(s)): lr-full score 0.555 vs threshold 0.285 → phishing; rf-full score 0.395 vs threshold 0.320 → phishing. Totals (false alerts on benign): lr-full: 1506 of 51835; rf-full: 806 of 51835.

## External check: OpenPhish (positive-only)

Not run: No OpenPhish snapshot. Run `python -m ml.acquire fetch openphish`.
