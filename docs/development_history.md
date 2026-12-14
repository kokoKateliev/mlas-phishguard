# Development history after the frozen results

Working notes moved out of `README.md` on 14 Dec 2026. They record, in order, every experiment after the frozen M3
results, with the numbers measured at each step. The report (`README.md`, sections 5 and 6) summarises them;
`docs/experiment_log.md` has the protocol decisions and dates.

Unless stated otherwise, none of this changes the frozen tables in the report: every model below was built after the
frozen test set had been scored. "Section 5" and "section 6" refer to the report's sections.

## Step 0 · Frozen baseline (4–5 Dec, reported in section 5)

Kaggle benign + PhishTank phishing, 387,262 URLs, split by registrable domain (train 274,316 / val 56,472 / test 56,474;
test has 4,638 phishing). Test results, max-validation-F1 threshold:

| Model | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|
| Majority class | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| LR, 45 features | 0.744 | 0.590 | 0.658 | 1.82% | 0.696 | 0.907 |
| RF, 45 features | 0.790 | 0.771 | 0.780 | 1.84% | 0.809 | 0.952 |

RF confusion matrix: TP 3,577, FN 1,061, FP 952, TN 50,884. At the strict 1% validation-FPR threshold RF recall falls to
0.402 (FPR 0.42%). OpenPhish external check: RF catches 18 of 29 unseen-domain URLs. Robustness lab: percent-encoding
one character changed almost every score; the `norm-1` defence removed all 320 invariance violations at a cost of
0.018 F1 for RF.

## Step 1 · The app in real use: inbox false alarms (9 Dec)

**Problem.** Scanning a real mailbox flagged almost every email. Links with a hash or long token
(`*.ct.sendgrid.net/ss/c/<token>`) look like PhishTank URLs because the Kaggle benign URLs are short. In 500 real emails
the raw RF flagged 477 and LR 488. This is a training/deployment distribution shift, and it is the main reason for
the steps below.

**What we discussed.** Whether to score only the domain, since the domain decides who controls the page. Answer: the
domain is the stronger signal for links in emails from known senders (path tokens are noise there), but for arbitrary
links the path still carries most of the signal (the host-only ablation loses 0.265 F1 for RF).

**What we built** (email rules, `ml/email_policy.py`; models unchanged):

| Policy | Idea | Flagged emails of 500 (RF) | RF recall on test | Benign FPR on test |
|:--|:--|:-:|:-:|:-:|
| none (raw) | – | 477 | 0.771 | 1.8% |
| `email-1` | unwrap redirectors, skip mail-provider tracking links, strict threshold | 382 | 0.397 | 0.42% |
| `email-2` | long-token links and DKIM-verified sender links judged by the host-only model | **59** | 0.378 | ~0.4% |

`email-2` is the Inbox default. The 500-email result is optimistic because the rule was designed on that mailbox.

## Step 2 · Platform (shared-hosting) features (9 Dec)

Five features describing the tenant on shared hosting (`abc123` in `abc123.github.io`). On a retrained split with a
newer PhishTank snapshot (not comparable with step 0): RF with `email-2`, test recall 59.1% → 69.5% and FPR
1.55% → 1.20%. When compared at a matched false-alarm rate on outside links, the gain disappeared, so these features
help mainly on the project's own data.

## Step 3 · Testing on large public link lists; blend v1 (9–11 Dec)

**Test.** Phishing from JPCERT/CC and OpenPhish (unseen domains) against legitimate links from Wikipedia citations and
Tranco homepages. Share of phishing caught at 1% false alarms:

| Model | vs Wikipedia links | vs Tranco homepages |
|:--|:-:|:-:|
| RF (project model) | 28.1% | 28.6% |
| **Blend v1** | **54.0%** | **62.3%** |

**Blend v1** (`ml/blend.py`, `ml/train_blend.py`): average of an RF on the 50 lexical features + Tranco popularity and a
logistic regression on character 3–5-grams, trained with extra data (Hacker News links as legitimate, Phishing.Database
as phishing, only on domains absent from validation and test). On the rebuilt project test: recall 80.0% at 0.95%
FPR (`rf-full`: 59.1% at 1.55%). Through the email rules it flagged 140 of 600 synthetic legitimate email links, so the
Inbox kept the RF. A problems report and a comparison with the teammate's branch were written; the combined version was
merged (pull requests #1, #2, #3 and #5). `dataset_links.md` lists every source.

## Step 4 · Teammate's work merged (9–12 Dec)

Tranco popularity feature, trusted legitimate data (Common Crawl, PhiUSIIL): on the M3 test rows RF F1 0.780 → 0.798
and FPR 1.84% → 0.60% (`rf-full-platform-pop-trusted`), but PhiUSIIL legitimate URLs are all bare homepages, a known
shortcut. Inbox model from the user's own labels (`inbox-1`): flagged emails 59 → 14 on the newest 500. Later:
"why was this flagged" explanations (SHAP), Outlook sign-in, UI redesign.

## Step 5 · Better detection of random links: blend v2 (12 Dec)

**Benchmark, fixed before any model was trained.** Phishing: JPCERT/CC July–Sept 2026, PhishTank entries added after
the 9 Dec snapshot, OpenPhish. Legitimate: external links of random Wikipedia articles in 7 languages. All sites used
in any training data removed; at most 3 URLs per site. Sites are hashed into a **dev half** (all choices) and a
**final half** (scored once), and 25% of Wikipedia sites (3,506 links) are kept apart to set the threshold.
Dev half: 2,892 phishing (2,540 JPCERT, 139 OpenPhish, 213 PhishTank) and 5,357 legitimate; final half: 2,879 and 5,420.

**Error analysis of blend v1** (dev half). Its served threshold flagged 11.1% of legitimate links. Misses were
random-string domains and paths (`zqlkf.com/press/qbvmhzeeva`), cheap TLDs (.cn, .top, .cfd) and Japanese brand names
in subdomains (`kuronekoyamato.<random>.cn`).

**Variants (dev half).** "Recall @1% FP" is recall averaged over the three phishing sources at a threshold that flags 1%
of the dev legitimate links (used to compare models). The other columns use the honest threshold set on the separate
calibration links (flags 1% of them); there, precision is high because legitimate links outnumber phishing only ~2:1,
and pooled recall is dominated by JPCERT.

| Variant | Recall @1% FP | PR-AUC | ROC-AUC | Precision | Recall | F1 | FPR | TP / FP / FN / TN |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| V0 blend v1 | 64.7% | 0.888 | 0.918 | 0.966 | 0.481 | 0.642 | 0.91% | 1390 / 49 / 1502 / 5308 |
| V1 + randomness features | 72.0% | 0.929 | 0.946 | 0.975 | 0.565 | 0.715 | 0.78% | 1634 / 42 / 1258 / 5315 |
| V2 + brand features | 67.2% | 0.888 | 0.919 | 0.971 | 0.478 | 0.641 | 0.77% | 1383 / 41 / 1509 / 5316 |
| V3 randomness + brand | 73.4% | 0.933 | 0.948 | 0.975 | 0.569 | 0.719 | 0.80% | 1646 / 43 / 1246 / 5314 |
| V4 + older JPCERT data | 73.6% | 0.961 | 0.974 | 0.983 | 0.678 | 0.803 | 0.63% | 1962 / 34 / 930 / 5323 |
| **V5 all three** | **80.0%** | **0.974** | **0.981** | 0.980 | 0.801 | **0.882** | 0.88% | 2317 / 47 / 575 / 5310 |
| V6 V5, gradient boosting | 76.3% | 0.974 | 0.983 | 0.981 | 0.754 | 0.853 | 0.78% | 2181 / 42 / 711 / 5315 |
| V7 V5, stacked | 81.3% | 0.973 | 0.981 | 0.986 | 0.778 | 0.870 | 0.62% | 2251 / 33 / 641 / 5324 |
| V8 V6, stacked | 78.6% | 0.974 | 0.984 | 0.979 | 0.759 | 0.855 | 0.86% | 2196 / 46 / 696 / 5311 |

V5 was chosen (V7 is 1.3 points better at 1% but worse at 3% and has a hard-to-explain threshold of 0.94).

**Final half, scored once:**

| Model | Recall @0.5% / 1% / 3% FP | PR-AUC | ROC-AUC | Precision | Recall | F1 | FPR | TP / FP / FN / TN |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| V0 blend v1 | 55.0 / 63.9 / 73.5% | 0.871 | 0.908 | 0.960 | 0.468 | 0.629 | 1.03% | 1347 / 56 / 1532 / 5364 |
| **V5 blend v2** | **68.4 / 75.0 / 83.2%** | **0.967** | **0.977** | 0.970 | 0.803 | **0.879** | 1.31% | 2312 / 71 / 567 / 5349 |

Per source at 1% FP: JPCERT 42% → 77%, PhishTank 73% → 75%, OpenPhish 77% → 73% (about 130 links, within noise).

**Project test set** (blend v2 trained end to end with `ml.train_blend`, 409,688 training rows; same rebuilt split as
blend v1, not the frozen split; 56,468 URLs, 4,633 phishing). PR-AUC 0.927, ROC-AUC 0.989.

| Threshold | Precision | Recall | F1 | FPR | TP / FP / FN / TN |
|:--|:-:|:-:|:-:|:-:|:-:|
| max validation F1 (0.427) | 0.882 | 0.831 | 0.856 | 1.00% | 3851 / 517 / 782 / 51318 |
| 1% validation FPR (0.470) | 0.917 | 0.756 | 0.829 | 0.61% | 3501 / 315 / 1132 / 51520 |
| served: 1% of Wikipedia links (0.667) | 0.979 | 0.496 | 0.658 | 0.10% | 2298 / 50 / 2335 / 51785 |

At 0.95% FPR blend v2 recalls 82.3% (blend v1: 80.0%). The served threshold is much stricter than this test needs,
because Kaggle legitimate URLs are far easier than real cited links; we chose to calibrate on the realistic links.

**What went into the code (pushed to master):** `ml/url_extras.py` (randomness features from a character-bigram model of
legitimate words; brand features learned from training phishing, 136 brands, none hand-listed), JPCERT training data,
the Wikipedia-calibrated threshold, and plain-language explanations for the new features.

## Step 6 · More methods (12 Dec, dev half, on top of V5)

Ideas came from three research passes: the literature (cross-dataset studies, URLNet/URLTran, DGA detection), new data
sources, and an error analysis of V5's 546 missed phishing links and 54 false alarms.

| Variant | Idea | Recall @1% FP | PR-AUC | F1 (calibrated) | Kept? |
|:--|:--|:-:|:-:|:-:|:-:|
| W0 | V5 (reference) | 80.0% | 0.974 | 0.882 | – |
| W1 | TLD phishing prior learned from training data | 78.6% | 0.966 | 0.850 | no |
| W2 | character model of Tranco site names + word segmentation | 79.1% | 0.973 | 0.880 | no |
| W3 | separate domain and path n-gram models | 80.0% | 0.974 | 0.873 | no (no gain) |
| W4 | domain-only n-gram model | 72.3% | 0.952 | 0.758 | no |
| W5 | average log-odds instead of probabilities | 82.4% | 0.975 | 0.882 | **yes** |
| W6 | score the link inside redirect URLs | 80.0% | 0.974 | 0.882 | no (no redirects in benchmark) |
| W7 | W1 + W2 | 78.3% | 0.966 | 0.847 | no |
| W8 | W5 + popularity of the tenant (`x.blogspot.com`), not the platform | 83.3% | 0.976 | 0.892 | **yes** |
| W9 | W5 + TLD prior measured against Tranco | 83.5% | 0.975 | 0.896 | **yes** |
| W10 | W5 + government/university domain flag | 82.0% | 0.975 | 0.882 | no |
| W11 | W5 + W8 + W9 + W10 | 84.4% | 0.976 | 0.892 | no |
| **W12** | **W5 + W8 + W9** | **84.7%** | **0.976** | **0.900** | **best so far** |

W12 at the calibrated threshold: precision 0.982, recall 0.830, F1 0.900, FPR 0.82% (TP 2400, FP 44, FN 492, TN 5313).
Rejected ideas only ever existed in the experiment scripts; W12 was combined with new data in step 8.

## Step 7 · Every method from the course slides and notebooks (12 Dec, dev half, W12 features, no new data)

The course repository was pulled and every method that applies to a binary text/tabular classifier was tested with
the course's own settings: classifiers, text representations, one-class anomaly detectors, imbalance handling,
ensembles and cascades, the threshold rules of `src/thresholds.py`, and McNemar and bootstrap tests (`malwlib.mcnemar`).
Not tested: fastText, Word2Vec, LLM embeddings and Keras CNNs (packages or the llama.cpp server not installed), and
PSO (taught as an optimiser and attack, not for feature selection). Adversarial training and normalisation were already
covered by the robustness lab (section 6).

**Single models** (calibrated-threshold columns as in step 5):

| Model | Recall @1% FP | PR-AUC | Precision | Recall | F1 | FPR |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|
| Random forest (ours, 150 trees) | 76.4% | 0.961 | 0.972 | 0.807 | 0.882 | 1.25% |
| Random forest (course: 200 trees) | 76.1% | 0.960 | 0.972 | 0.806 | 0.882 | 1.23% |
| Random forest, class_weight=balanced | 75.8% | 0.965 | 0.975 | 0.798 | 0.878 | 1.12% |
| Random forest, random undersampling | 75.7% | 0.964 | 0.972 | 0.790 | 0.872 | 1.21% |
| Random forest + anomaly scores as features | 75.3% | 0.958 | 0.971 | 0.790 | 0.871 | 1.27% |
| Extra trees | 74.3% | 0.954 | 0.978 | 0.761 | 0.856 | 0.93% |
| HistGradientBoosting (course: max_iter=200) | 70.4% | 0.959 | 0.971 | 0.707 | 0.818 | 1.12% |
| SVC RBF (15k-row subsample) | 62.1% | 0.937 | 0.952 | 0.631 | 0.759 | 1.72% |
| Char n-grams + word 1-2-gram tokens, LR | 52.4% | 0.920 | 0.965 | 0.528 | 0.683 | 1.03% |
| char_wb 2-5-grams (course), LR | 52.0% | 0.943 | 0.972 | 0.622 | 0.759 | 0.95% |
| Char n-grams, chi² top 50k, LR | 50.7% | 0.920 | 0.967 | 0.536 | 0.690 | 0.99% |
| Char 3-5-grams, LR C=5 (ours) | 48.3% | 0.925 | 0.964 | 0.561 | 0.709 | 1.12% |
| Char 3-5-grams, LR C=30 (course) | 48.0% | 0.923 | 0.972 | 0.544 | 0.697 | 0.86% |
| Char 3-5-grams, LinearSVC | 48.0% | 0.922 | 0.964 | 0.566 | 0.713 | 1.16% |
| Char 3-5-grams, LR balanced | 47.8% | 0.925 | 0.964 | 0.550 | 0.700 | 1.10% |
| Char 3-5-grams, multinomial NB (alpha=0.1) | 42.7% | 0.936 | 0.963 | 0.510 | 0.667 | 1.05% |
| MLP (128,), early stopping | 42.6% | 0.924 | 0.963 | 0.611 | 0.748 | 1.27% |
| Logistic regression on numeric features | 32.3% | 0.894 | 0.953 | 0.449 | 0.610 | 1.19% |
| Isolation Forest (legit only) | 7.2% | 0.508 | 0.711 | 0.067 | 0.123 | 1.47% |
| Gaussian mixture (legit only) | 4.3% | 0.544 | 0.686 | 0.068 | 0.124 | 1.68% |
| Mahalanobis, Ledoit-Wolf (legit only) | 0.6% | 0.560 | 0.294 | 0.003 | 0.007 | 0.45% |
| PCA reconstruction (legit only) | 0.4% | 0.549 | 0.590 | 0.042 | 0.078 | 1.57% |
| Decision tree* | 0.0% | 0.845 | 0.895 | 0.765 | 0.825 | 4.85% |
| Gaussian NB* | 0.0% | 0.642 | 0.721 | 0.372 | 0.491 | 7.78% |
| kNN k=5 (60k-row subsample)* | 0.0% | 0.847 | 0.932 | 0.554 | 0.695 | 2.18% |

\* Scores come in a few discrete values (kNN outputs 0, 0.2, …, 1), so no threshold flags exactly 1%: unusable at this
operating point. One-class detectors trained on legitimate URLs alone are near useless when labelled phishing exists
(as in the course's own anomaly notebook), and as extra forest features they cost 1.1 points.

**Ensembles** (best combining rule per member set; rules tried: soft voting, log-odds average, rank-mean
(`robustlib.RankEnsemble`), OR by rank-max, max of standardised scores (the spam OR ensemble), stacking):

| Members | Best rule | Recall @1% FP | F1 (calibrated) |
|:--|:--|:-:|:-:|
| **RF + char LR (= W12)** | **log-odds average** | **84.7%** | **0.900** |
| RF + gradient boosting + char LR | log-odds average | 83.7% | – |
| RF + char LR + word tokens | stacking | 83.4% | – |
| all numeric + all text models | stacking | 83.4% | – |
| RF + word-token model | log-odds / stacking | 83.3% | – |
| RF + char LR + multinomial NB | stacking | 82.4% | – |
| course spam OR set (NB, LR, SVM, word tokens) | stacking | 56.8% | – |

OR-style rules (rank-max, max-z) were 8–36 points worse: every member's false alarms add up. **Cascades** (a text model
decides, only its 0.1–0.9 band goes to W12) reached 43–65%, because the text models alone are too weak to decide first.
**Threshold rules** on the calibration links: `quantile` (ours) gives 0.82% FP and 82.8% recall; `sigma` and `mad` give
0.02% FP but only 22–23% recall; `isodata` and `otsu` flag 79% of legitimate links. **Significance** (paired bootstrap of
recall @1% FP and McNemar at calibrated thresholds): W12 vs V5 +1.1 to +7.1 points, p = 7·10⁻¹⁰; W12 vs W5 +0.5 to +4.1,
p = 1·10⁻¹²; W5 vs V5 −0.4 to +4.1, p = 0.88. W12's own 95% interval is 80.5–87.7%, so one-point differences between
single variants are noise. **Result: no course method beats W12; none was added to the code.**

## Step 8 · More training data and blend version 3 (12 Dec)

New sources (`dataset_links.md`): PhreshPhish (Hugging Face, CC-BY-4.0; 298k phishing / 362k legitimate, Jul 2024 – Sep
2025, only the url and label columns read), TweetFeed and Phishunt (CC0, December 2026 phishing) and GDELT news links
(legitimate). Each was added to V5's training rows (≤4 phishing / ≤10 legitimate per site, benchmark sites excluded):

| Training data added | Recall @0.5% / 1% / 3% FP | Calibrated FP / recall | Kept? |
|:--|:-:|:-:|:-:|
| none (V5) | 72.7 / 80.0 / 89.3% | 0.88% / 79.1% | – |
| GDELT news links | 74.2 / 80.2 / 90.1% | 0.77% / 77.8% | no |
| PhreshPhish + TweetFeed/Phishunt | 81.6 / 88.7 / 94.6% | 0.78% / 86.8% | no (fresh feeds add nothing) |
| **PhreshPhish** | 82.6 / 88.2 / 94.5% | 0.84% / 86.0% | **yes** |
| **PhreshPhish + W12 (= blend v3)** | **86.3 / 89.0 / 94.1%** | 0.86% / 88.2% | **yes** |

The December feeds came from the same weeks as the PhishTank/OpenPhish test links and added only 0.5 points, so they
were dropped (possible shared campaigns).

**Final half, scored once** (V0 and V5 rows from step 5):

| Model | Recall @0.5% / 1% / 3% FP | JPCERT / OpenPhish / PhishTank @1% | Calibrated FP / recall |
|:--|:-:|:-:|:-:|
| V0 blend v1 | 55.0 / 63.9 / 73.5% | 42 / 77 / 73% | 1.03% / 64.2% |
| V5 blend v2 | 68.4 / 75.0 / 83.2% | 77 / 73 / 75% | 1.31% / 78.0% |
| **blend v3** | **77.5 / 82.5 / 89.0%** | 78 / 83 / 86% | 1.37% / 84.9% |

**Project test set** (blend v3 trained end to end with `ml.train_blend`, 545,665 rows including 160,000 PhreshPhish;
same rebuilt split as steps 3 and 5). PR-AUC 0.929 (v2 0.927), ROC-AUC 0.988 (v2 0.989).

| Threshold | Precision | Recall | F1 | FPR | TP / FP / FN / TN |
|:--|:-:|:-:|:-:|:-:|:-:|
| max validation F1 (0.385) | 0.876 | 0.805 | 0.839 | 1.02% | 3730 / 529 / 903 / 51306 |
| 1% validation FPR (0.552) | 0.950 | 0.726 | 0.823 | 0.34% | 3363 / 176 / 1270 / 51659 |
| **served: 1% of Wikipedia links (0.670)** | 0.976 | **0.676** | **0.799** | 0.15% | 3132 / 77 / 1501 / 51758 |

At matched FPR against v2: 0.10% → recall 50.0% → 63.7%; 0.5% → 72.6% → 75.1%; 0.95% → 82.3% → 79.9% (v3 is 2.4 points
worse at the loosest point on this Kaggle-based test). At the served threshold F1 rises from 0.658 to 0.799.

**Pinned rebuild (13 Dec).** Step 9 pinned every download so the model can be rebuilt exactly (see "Reproducing the blend
model"). The pinned files differ a little from the 12 Dec downloads (fixed commits and Hugging Face revision, a fixed
Tranco list, Hacker News cut at 10 Dec, Wikipedia drawn from seeded page IDs), so the committed v3 model scores slightly
differently. Project test set: PR-AUC 0.938, ROC-AUC 0.991; recall 63.2 / 76.5 / 81.5% at 0.10 / 0.5 / 0.95% FPR.

| Threshold | Precision | Recall | F1 | FPR | TP / FP / FN / TN |
|:--|:-:|:-:|:-:|:-:|:-:|
| max validation F1 (0.416) | 0.900 | 0.802 | 0.848 | 0.79% | 3714 / 412 / 919 / 51423 |
| 1% validation FPR (0.549) | 0.950 | 0.729 | 0.825 | 0.34% | 3376 / 178 / 1257 / 51657 |
| **served: 1% of Wikipedia links (0.666)** | 0.974 | **0.674** | **0.797** | 0.16% | 3122 / 82 / 1511 / 51753 |

The benchmark rows above (dev and final halves) were measured on the 12 Dec build and were not rerun.

**In the code (blend version 3):** log-odds average of the two halves; Tranco popularity looked up on the PSL-private
site (tenants on shared hosting are unranked); TLD prior `tld_vs_tranco` (out-of-fold for training rows); PhreshPhish
in `ml.fetch_extra` (needs `pyarrow fsspec aiohttp`) and `ml.train_blend`. Version 1 and 2 model files still load.

**Remaining limits seen in the error analysis:** about 140 missed phishing links are plain `.com` homepages with clean
names (`china-drilling.com/`) that no URL-text model can catch; legitimate Japanese university and city sites are the
largest false-alarm group; the benchmark's legitimate side is only Wikipedia citations, not email links; JPCERT is mostly
Japanese brands, so part of the gain is regional.

## Step 9 · Reproducible blend build (13 Dec)

Goal: a teammate gets the same model from the repo plus download links. `ml.fetch_extra` now pins every source (commit,
list ID, dataset revision, end date or seed) and checks the files against SHA-256 hashes in `configs/extra_data.json`;
files are written with `\n` line ends so the hashes match on every OS. The base dataset gets its own config
(`configs/experiment-blend.json`) and snapshot records in `artifacts/blend/`, so the frozen M3 artifacts are untouched.
Training prints a score fingerprint (SHA-256 of the scores rounded to 6 decimals). Check: a clean rebuild downloaded
everything twice (all 7 files identical) and trained twice (same fingerprints `f9532e555e19a97f` / `75b2d6f9a86253d9`).
