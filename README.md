# PhishGuard: Lexical Phishing URL Detection with a Domain-Grouped Evaluation

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python](https://img.shields.io/badge/Python-3.12%2B-blue)

This `README.md` is our project report. All reported numbers come directly from the committed artifacts
(`artifacts/results/results_table.md`, `artifacts/lab/summary.json`), and `docs/experiment_log.md` tracks the protocol
decisions we made along the way.

## Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| Kaloyan Nikolaev Kateliev | 138018 | `<kaloyan>@ua.pt` |
| Oliver Masur | 138125 | `<oliver>@ua.pt` |
| Wouter Herman Meijers | 138209 | `<wouter>@ua.pt` |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: 138018-138125-138209.

## 1. Abstract

Phishing links are cheap to spin up and usually hit users well before blocklists catch up. In PhishGuard, we wanted to
see how far a classifier can get using **only the URL string**, without ever loading the page, and whether its accuracy
still holds up under an honest split. We combined 345,573 benign URLs (Kaggle) with 41,689 verified phishing URLs
(PhishTank), stripped out an obvious dataset shortcut (99.8% of the benign URLs started with `https://www.`), and
grouped the split by **registrable domain** so the same domain never shows up in both train and test. Using 45 lexical
features, we compared Logistic Regression and a Random Forest against a majority-class baseline, tuning thresholds on
validation and scoring the test set once. On the test split, the Random Forest hits an F1 of 0.780 (precision 0.790,
recall 0.771) at a 1.8% false-positive rate, drops to 0.402 recall under a strict 0.42% FPR target, and catches 18 of 29
phishing URLs on unseen domains from OpenPhish. Keeping the full URL beats host-only features by 0.24 to 0.27 F1. In our
offline robustness lab, percent-encoding a single unreserved character changes every baseline score and flips half of
LR's detections. Adding a normalization defense fixes those violations at a small cost to recall, while swapping sign-in
words for neutral synonyms bypasses every model on those synthetic URLs.

## 2. Introduction and Threat Model

* **Problem:** Classify a full URL (host, path, and query) as phishing or benign using only its text. The scanner never
  fetches, resolves, or logs submitted URLs, so it can run offline before a user clicks anything.
* **Who is attacked:** End users and email or browser filters that need a quick verdict on a link before opening the page.
* **Attacker:** A phishing operator who controls the URL string (subdomains, path depth, hyphens, query parameters, word
  choice, and equivalent encodings like `%61` for `a`) and can query the scanner with variants to read the verdict
  (black-box access; in our lab we allow up to 5 variants per URL). The attacker cannot touch the model weights or
  training data, so **data poisoning is out of scope**. We assume they know the detector is lexical, not its parameters.
* **Cost of errors:** Missing a phishing URL (false negative) sends a user straight to a credential-harvesting page, so
  recall is critical. On the flip side, flagging legitimate URLs creates alert fatigue—since phishing is relatively rare
  in real traffic (8.2% in our test split, and much lower in practice), even a 1% FPR generates a lot of noise. To reflect
  this trade-off, we report **two operating points**: the threshold maximizing validation F1, and the threshold capping
  validation FPR at 1% (fixed before training).
* **Out of scope:** Page HTML/DOM, DNS or WHOIS lookups, external reputation feeds, screenshots, and white-box attacks.
* **Objectives:** (1) a leak-free benchmark with a clear baseline, (2) two model families and four feature ablations
  evaluated on a single frozen split, (3) an external check on a feed the models never saw, (4) a measured evasion and
  defense experiment, and (5) a local web scanner backed by hash-verified model artifacts.

## 3. Related Work

* **Ma, Saul, Savage, and Voelker (KDD 2009)** combine lexical URL features with host-based metadata (WHOIS, DNS) to
  detect malicious sites. In PhishGuard we intentionally drop the network-dependent host lookups and focus strictly on
  what lexical features alone can do.
* **Sahoo, Liu, and Hoi (2017)** survey malicious-URL detection across classical and deep models. We stick to classical
  lexical features with a linear model and a tree ensemble rather than trying to replicate a specific paper's pipeline.
* **Kapoor and Narayanan (Patterns, 2023)** highlight how data leakage silently inflates ML benchmarks. That directly
  drove our choice to deduplicate normalized URLs, group splits by registrable domain, and audit for source shortcuts.

## 4. Data and Method

**Data.**

| Source | Role | Size used |
|---|---|---|
| [Kaggle: Malicious And Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | Benign URLs only (its "malicious" label mixes phishing, malware, and defacement, so we drop it) | 345,573 benign |
| [PhishTank verified online feed](https://phishtank.org/developer_info.php) | Verified phishing (`verified=yes`), submitted 2013-05-28 to 2026-12-04 | 41,689 phishing |
| [OpenPhish Community Feed](https://openphish.com/) | External positive-only check; never used for training or tuning. Excluded from repo due to feed terms | 300 lines, 29 eligible |

Out of 492,384 raw rows, we kept 387,262 URLs (104,438 Kaggle "malicious" rows were excluded by design; the rest were
duplicates, unsupported schemes, embedded credentials, etc., all broken down in `artifacts/audit/ds-b7710492a262.md`).
Phishing makes up 10.8% of the final benchmark. We freeze each input file with its SHA-256, byte size, and retrieval
timestamp, and `ml.prepare` refuses to run if a file changes later. Raw URLs stay local and are never committed.

**Source shortcut.** When auditing the raw data, we noticed 99.8% of benign URLs started with `https://www.` compared to
only 4.3% of phishing URLs. Without fixing that, any model could separate the classes just by checking the prefix. We
decided to ignore the scheme and one leading `www.` during deduplication and feature extraction (`prefix-1`). Two real
distributional differences still remain and are left as-is: 85.1% of benign URLs have a path vs 73.6% for phishing, and
13.3% vs 18.0% have a query string. Because the two classes come from separate sources, we cannot completely rule out
other subtle source artefacts (Section 7).

**Split (seed 20261204).** Whole registrable domains (using the Public Suffix List bundled with `tldextract`, and IP
literals grouped by address) are placed into 20 class-balanced buckets: 14 train, 3 validation, and 3 test, plus 3
grouped CV folds inside train. The split script aborts if any canonical URL, normalized URL, host, or domain group
crosses partitions; all four overlap counts are 0.

| Partition | URLs | Benign | Phishing | Phishing share | Domain groups |
|---|---:|---:|---:|---:|---:|
| train | 274,316 | 241,903 | 32,413 | 11.8% | 64,923 |
| validation | 56,472 | 51,834 | 4,638 | 8.2% | 14,742 |
| test | 56,474 | 51,836 | 4,638 | 8.2% | 14,746 |

**Features (schema fs-1, `ml/features.py`).** Both training and the API call the same extractor to produce 45 numerical
features from the URL string: structure (lengths, label count, subdomain depth, path depth, query parameters, IP host,
explicit port, punycode), character composition (digits, letters, special characters, ratios, uppercase count,
percent-encoding), Shannon entropy, and counts of 24 generic account/login words (no brand names). Every feature is
tagged by component (host, path, query) and group so our ablations can drop one group at a time.

**Models.**

* **Baseline:** Majority class (always predicts benign).
* **Logistic regression:** Standardized features, L2 regularization, `C` tuned over {0.1, 1, 10}; CV picked `C = 1`.
* **Random forest:** 200 trees, `max_depth` {10, unlimited}, `min_samples_leaf` {1, 5}; CV picked unlimited depth and leaf 1.
* Model selection uses mean F1 at threshold 0.5 across the 3 grouped CV folds (ties favor the simpler setup). Both models
  are refit on all of train, and operating thresholds are picked solely on validation. Phishing is class 1; no class
  weights were used.
* Fold F1 swings noticeably across CV folds (LR 0.61 / 0.21 / 0.81, RF 0.62 / 0.79 / 0.82) because phishing URLs cluster
  in a few huge domain groups (one group alone has 4,930 rows). We report this spread directly rather than pretending it
  is a tight confidence interval.

**System.** A FastAPI backend serves the trained models after verifying their SHA-256 against each `manifest.json`, and a
Next.js frontend provides a live Scanner, an Analytics dashboard for saved runs, and an Offline Lab page.

## 5. Results

Results below are on the **test partition** (56,474 URLs, 4,638 phishing), using thresholds frozen on validation and
scored once. Phishing is the positive class. Since the majority baseline already gets 0.918 accuracy, we focus on
precision, recall, F1, FPR, and ranking metrics instead of accuracy.

| Model | Operating point | Precision | Recall | F1 | FPR | PR-AUC (AP) | ROC-AUC |
|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| Majority class (benign) | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | max validation F1 | 0.744 | 0.590 | 0.658 | 1.82% | 0.696 | 0.907 |
| Logistic regression | 1% validation FPR target | 0.887 | 0.372 | 0.524 | 0.42% | 0.696 | 0.907 |
| **Random forest** | max validation F1 | 0.790 | 0.771 | **0.780** | 1.84% | **0.809** | **0.952** |
| Random forest | 1% validation FPR target | 0.896 | 0.402 | 0.555 | 0.42% | 0.809 | 0.952 |

Precision is N/A for the baseline because it never predicts phishing; its PR-AUC equals the test prevalence (0.082).
Full confusion counts, MCC, and detailed tables are saved in `artifacts/results/results_table.md`.

![Confusion matrices of the random forest on the test partition](docs/figures/confusion_matrix.png)

![Precision-recall curves on the test partition](docs/figures/pr_curves.png)

* **Host only vs full URL.** At the 1% FPR target, both models land around 0.27% to 0.42% test FPR, keeping alert volume
  comparable. Full URL features clearly beat host-only features on recall: LR jumps from 0.257 to 0.372, and RF jumps
  from 0.192 to 0.402.
* **Ablation.** Dropping path and query (`host_only`) causes the sharpest drop (LR −0.239 F1, RF −0.265 F1), showing
  that most lexical signal lives outside the hostname. Dropping structure hurts RF by 0.130 F1 and entropy by 0.061,
  while removing our 24 generic keywords barely moves either model (−0.012 RF, −0.022 LR). Since there are no brand
  names in the keyword list, brand matching is not driving the score.

![Change in test F1 when one feature group is removed](docs/figures/ablation.png)

* **External check (OpenPhish, positive only).** Out of 300 feed lines, 2 were duplicates and 0 matched a benchmark URL
  directly, but 269 shared a registrable domain with our benchmark (mostly shared hosting platforms like `*.vercel.app`,
  which collapse into one group when PSL private suffixes are disabled). That left **29 unseen-domain phishing URLs**.
  At the F1 threshold, RF catches 18/29 and LR catches 13/29; at the 1% FPR threshold, RF catches 12/29 and LR catches
  11/29. With only 29 samples and no benign set, this is a noisy sanity check that tells us nothing about false alarms.
  Separately, on the 269 domain-overlapping URLs, RF catches 236 and LR catches 149 at the F1 threshold—though those
  hosting domains were already seen during training.

### Error analysis

We picked example errors deterministically (smallest `sha256(record_id + seed)` among eligible test errors) instead of
cherry-picking, and show them defanged and redacted.

* **False negative (missed phishing):** `hxxps://www[.]formtools[.]com/f/info-1240` (PhishTank). A phishing form hosted
  on a legitimate form-builder domain—there is nothing suspicious in the URL text itself (LR score 0.008, RF 0.035). A
  lexical-only detector simply cannot inspect page content. Cost: a user hits a credential form with zero warning.
* **False positive (benign flagged):** `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt` (Kaggle).
  A long, digit-heavy path ending in a file extension, which looks structurally similar to many phishing URLs (LR 0.934,
  RF 0.385). Cost: a legitimate archive link gets flagged unnecessarily.
* **Totals at the F1 threshold:** RF misses 1,061 of 4,638 phishing URLs and raises 952 false alarms on 51,836 benign
  URLs; LR misses 1,901 and raises 944. At the 1% FPR target, RF misses 2,775 (60%) with 217 false alarms (~1 in 240
  benign URLs).

### Cost of the system

45 features per URL, computed purely from string operations with no network I/O. Final model training on the full
feature set took 2.1 s for LR and 17.3 s for RF (recorded in the manifests); `python -m ml.evaluate` took 18 s to score
all 10 configurations. Running `python -m ml.train` with 3-fold CV takes roughly 2 minutes on 4 cores, and `make train-all`
runs that across all five feature sets. *[Placeholder: add machine CPU/RAM specs and average per-URL `processing_ms`
from `POST /api/v1/predict` before zipping.]*

## 6. Attack or Defence

**Offline Robustness Lab.** We built three versioned suites of **synthetic** URLs using reserved `.test` and `.example`
domains (nothing is ever fetched). Each template family belongs strictly to either evaluation or augmentation training,
never both. Every original URL has 5 variants, and a hard budget cap (≤100 originals × 5 variants) is enforced before
any model runs.

| Suite | What changes | Originals evaluated |
|---|---|---:|
| `lexical-structure-v1` | Added subdomains, deeper path, hyphens removed, shorter path, query dropped | 84 |
| `keyword-dependence-v1` | Sign-in words swapped for neutral synonyms or removed; fictional brand token added to benign controls | 84 |
| `parser-normalization-v1` | Equivalent URL forms: case, default port, fragment, percent-encoded unreserved chars, `www`/scheme | 64 |

**Metric.** *Attack success rate* (ASR) = detected scenario-phishing originals where at least one valid variant drops
below threshold, divided by all detected originals. *Invariance violations* = variants tagged `same_score` whose model
score still changed.

**Defenses** (full features, keeping baseline hyperparameters and retuning thresholds on validation):
**norm-1** decodes RFC 3986 unreserved percent-encodings once, collapses `//`, and strips trailing `/` in both training
and inference; **augmentation** injects synthetic URLs from the held-out `augment` template families (0.5% of train size
for LR, 2% for RF, selected via validation F1).

| Model | Clean test F1 | Recall | FPR | Structure ASR | Keyword ASR | Parser violations | Parser ASR |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| LR baseline | 0.658 | 0.590 | 1.8% | 0 / 48 | 56 / 56 | 64 / 320 | 16 / 32 |
| LR norm-1 | 0.604 | 0.505 | 1.5% | 0 / 48 | 56 / 56 | **0 / 320** | **0 / 32** |
| LR augmentation | 0.656 | 0.590 | 1.9% | 0 / 48 | 56 / 56 | 64 / 320 | 0 / 32 |
| RF baseline | 0.780 | 0.771 | 1.8% | 0 / 48 | 56 / 56 | 62 / 320 | 0 / 32 |
| RF norm-1 | 0.762 | 0.719 | 1.5% | 8 / 48 | 49 / 49 | **0 / 320** | 0 / 32 |
| RF augmentation | 0.776 | 0.735 | 1.4% | 5 / 47 | 52 / 52 | 63 / 320 | 3 / 32 |

![Attack success rate per suite, baseline vs defended models](docs/figures/lab_asr.png)

* **Equivalent encodings (parser suite).** Percent-encoding just one unreserved character (like `%61` for `a`) shifted the
  score on **all 64** variants for LR and 62/64 for RF, flipping half of LR's detected originals to benign (16/32 ASR).
  Case, default ports, fragments, and `www`/scheme changes had 0 violations because the parser and `prefix-1` already
  handle them. **norm-1 wipes out all violations (0/320) and drops LR's ASR to 0**, though it costs clean recall
  (LR −0.085, RF −0.052) and F1 (LR −0.054, RF −0.018), alongside a lower FPR (1.8% → 1.5%). Augmentation fails to
  fix the underlying invariance violations (64/320 for LR, 63/320 for RF).
* **Keyword dependence.** Swapping sign-in keywords for neutral synonyms breaks **every** model on every detected
  synthetic phishing URL (100% ASR across the board), regardless of defense. On these sparse synthetic templates there
  is little signal outside keywords, whereas on real data dropping keywords only costs 0.012–0.022 F1. Adding the
  fictional brand token (`zentrabank`) to benign paths caused 0 false positives for baselines, but triggered 8/140 false
  positives on augmented LR.
* **Trade-offs.** Neither baseline RF nor LR is evaded on the structure suite, yet both defended RFs develop structural
  evasions (8/48 for norm-1, 5/47 for augmentation) alongside lower clean recall.
* Note that these lab numbers only measure how our models react to synthetic `.example`/`.test` mutations, not real-world
  evasion against live campaigns.

## 7. Conclusion and Future Work

Using a domain-grouped, deduplicated split gives a much more realistic view than a standard random split. The Random
Forest solidly outperforms Logistic Regression and the majority baseline (F1 0.780 vs 0.658; PR-AUC 0.809 vs 0.696), full
URL features carry much more signal than hostnames alone, and the detector catches 18 of 29 unseen-domain OpenPhish URLs.
Still, at a strict false-alarm budget (0.42% FPR) it misses ~60% of phishing, and purely lexical features are blind to
phishing hosted on clean domains (like compromised sites or legitimate form builders).

**Limits.**

* **No time split.** PhishTank includes submission timestamps, but the Kaggle benign set has none, forcing us to split by
  domain rather than chronologically. Performance on newer phishing campaigns may be lower than reported here.
* **Two separate sources.** Pulling benign and phishing URLs from different collections leaves residual distributional
  differences (like path/query frequency) that we could not strip cleanly the way we stripped `https://www.`.
* **Small external check & non-adaptive lab.** Only 29 eligible OpenPhish URLs (with no benign side), and synthetic
  single-step mutations rather than an adaptive attacker or poisoning tests.
* **Shared hosting collapse.** Disabling PSL private domains puts all `*.vercel.app` or `*.blogspot.com` URLs in one
  bucket—good for zero leakage, but it leaves us unable to evaluate generalization across tenants on free hosting.
* High fold-to-fold variance in CV; we do not compute formal confidence intervals.

**With six more months:** We would collect time-stamped benign URLs for a proper chronological split, test character
n-gram or lightweight neural models alongside host-based features (to compare directly with Ma et al.), add probability
calibration and adaptive search-based adversarial training, and split shared-hosting domains by tenant.

## Development history after the frozen results (draft, to be edited into the report)

> **Status: working notes.** This section records, in order, everything done after the frozen M3 results, with the
> numbers measured at each step, so it can later be turned into sections 5–7 (or a separate file). Details and dates are
> in `docs/experiment_log.md`. Unless stated otherwise, none of this changes the frozen tables above: every model below
> is exploratory and was built after the test set had been scored.

### Step 0 · Frozen baseline (4–5 Dec, reported in section 5)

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

### Step 1 · The app in real use: inbox false alarms (9 Dec)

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

### Step 2 · Platform (shared-hosting) features (9 Dec)

Five features describing the tenant on shared hosting (`abc123` in `abc123.github.io`). On a retrained split with a
newer PhishTank snapshot (not comparable with step 0): RF with `email-2`, test recall 59.1% → 69.5% and FPR
1.55% → 1.20%. When compared at a matched false-alarm rate on outside links, the gain disappeared, so these features
help mainly on the project's own data.

### Step 3 · Testing on large public link lists; blend v1 (9–11 Dec)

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

### Step 4 · Teammate's work merged (9–12 Dec)

Tranco popularity feature, trusted legitimate data (Common Crawl, PhiUSIIL): on the M3 test rows RF F1 0.780 → 0.798
and FPR 1.84% → 0.60% (`rf-full-platform-pop-trusted`), but PhiUSIIL legitimate URLs are all bare homepages, a known
shortcut. Inbox model from the user's own labels (`inbox-1`): flagged emails 59 → 14 on the newest 500. Later:
"why was this flagged" explanations (SHAP), Outlook sign-in, UI redesign.

### Step 5 · Better detection of random links: blend v2 (12 Dec)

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

### Step 6 · More methods (12 Dec, dev half, on top of V5)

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

### Step 7 · Every method from the course slides and notebooks (12 Dec, dev half, W12 features, no new data)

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

### Step 8 · More training data and blend version 3 (12 Dec)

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

### Step 9 · Reproducible blend build (13 Dec)

Goal: a teammate gets the same model from the repo plus download links. `ml.fetch_extra` now pins every source (commit,
list ID, dataset revision, end date or seed) and checks the files against SHA-256 hashes in `configs/extra_data.json`;
files are written with `\n` line ends so the hashes match on every OS. The base dataset gets its own config
(`configs/experiment-blend.json`) and snapshot records in `artifacts/blend/`, so the frozen M3 artifacts are untouched.
Training prints a score fingerprint (SHA-256 of the scores rounded to 6 decimals). Check: a clean rebuild downloaded
everything twice (all 7 files identical) and trained twice (same fingerprints `f9532e555e19a97f` / `75b2d6f9a86253d9`).

## Installation

Python 3.12 or higher (CI runs 3.12) and, for the web interface, Node 20.9+.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # pinned deps; requirements.lock has the full pip freeze
cd frontend && npm ci && cd ..     # only needed for the Next.js UI
pip install -r requirements-figures.txt   # only needed to regenerate the PNG plots
```

## Dataset Setup

Raw URLs are excluded from the repository (see `configs/sources.json` for links and terms).

* **Kaggle:** Sign in to Kaggle, download `urldata.csv`, and put it in `data/raw/kaggle/`.
* **PhishTank:** Run `python -m ml.acquire fetch phishtank` (or place `verified_online.csv` in `data/raw/phishtank/`).
* **OpenPhish (optional external check):** Run `python -m ml.acquire fetch openphish`. Do not commit or include it in the submission zip.

## Usage and Reproducing the Results

Seed is fixed at `20261204` in `configs/experiment.json`. On Windows without `make`, run the Python module commands directly.
*[Placeholder: add total end-to-end reproduction runtime after running from a clean venv.]*

```bash
python -m ml.acquire snapshot kaggle --retrieved-at <UTC time>
python -m ml.acquire snapshot phishtank --retrieved-at <UTC time>
python -m ml.prepare       # label mapping, parsing, dedup, conflicts -> artifacts/datasets, artifacts/audit
python -m ml.split         # grouped 70/15/15 split + overlap check   -> artifacts/splits
python -m ml.audit         # render audit markdown tables
python -m ml.baseline      # majority-class baseline
make train-all             # LR + RF for full, host_only, no_keywords, no_entropy, no_structure (~2 min each)
python -m ml.evaluate      # score frozen models once -> artifacts/results/results_table.md (~20 s)
make lab                   # train defenses + run all 3 lab suites -> artifacts/lab/summary.json
make figures               # regenerate docs/figures/*.png from saved JSONs (no raw data needed)
```

`make train-all` loops over `python -m ml.train --feature-set <name>`. Trained `.joblib` binaries (`artifacts/models/*/model.joblib`,
~40 MB for RF) are git-ignored, while their manifests and SHA-256 hashes are committed and verified by the API at startup.

To launch the web app and run tests/linters:

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000     # make api
cd frontend && npm run dev                                     # make web (http://localhost:3000)
pytest && ruff check . && cd frontend && npm run lint && npm run typecheck
```

The API loads any model in `artifacts/models/` whose `.joblib` matches its manifest SHA-256 and marks others as
unavailable. After editing `backend/app/schemas.py`, regenerate the OpenAPI schema and TS types with `make openapi`.

### Reproducing the blend model (v3)

The blend (the app's default model) is trained on the project split plus public lists. Every list is pinned, so the
same inputs give the same model. You need about 300 MB of disk and one hour.

1. **Install** the normal requirements plus the PhreshPhish download packages:
   `pip install -r requirements.txt -r requirements-blend.txt`.
2. **Base data (manual).** Put Kaggle's `urldata.csv` in `data/raw/kaggle/` (sha256 `e40f2383…`). The blend uses the
   PhishTank feed of **9 December 2026**, which PhishTank no longer serves: get `verified_online.csv` from a team member
   (not through git; PhishTank's terms forbid redistribution) and put it in `data/raw/phishtank-2026-12-09/`
   (sha256 `a1d17c8152a0…`, 42,163 lines). The frozen M3 results keep using `data/raw/phishtank/` (4 December).
3. **Download the public lists** (about 30 minutes, ~130 MB into `data/extra/`):
   ```bash
   python -m ml.fetch_extra           # make blend-fetch; ends by comparing every file with configs/extra_data.json
   ```
   Sources, all fixed: Phishing.Database at commit `bd042bb`, Tranco list `GQ5JK`, JPCERT/CC at commit `e19b194`
   (2025-01 to 2026-09), PhreshPhish at Hugging Face revision `eca603e`, Hacker News stories before 10 Dec 2026, and
   Wikipedia external links from seeded page IDs. Links and licences are in `dataset_links.md`. Hacker News and Wikipedia
   are live APIs: if points or articles changed since 13 Dec, the check prints `DIFFERENT` for those files and the
   served threshold moves slightly; everything else must print `same`.
4. **Build and train** (about 30 minutes):
   ```bash
   make blend
   # without make:
   python -m ml.acquire --config configs/experiment-blend.json verify
   python -m ml.prepare --config configs/experiment-blend.json   # -> ds-6ccd706250e1
   python -m ml.split --config configs/experiment-blend.json     # -> split-b1ad49843d6a
   python -m ml.fetch_extra --check
   python -m ml.train_blend --config configs/experiment-blend.json --out artifacts/models/blend
   ```
5. **Check** the last lines it prints. A matching build gives:
   ```
   served threshold 0.666 from 3967 Wikipedia links
   score fingerprint (validation) f9532e555e19a97f, (test) 75b2d6f9a86253d9
   normal threshold 0.666: test recall 0.673861 FPR 0.001582
   ```
   The model's `model_sha256` can differ from the committed manifest (pickles are not byte-stable across machines); the
   fingerprints are the check. Different scikit-learn or NumPy versions than `requirements.lock` can change them.

### Why an email was flagged

Each flagged email in the Inbox, and each mailbox alert, lists plain-language reasons. They are computed on your PC; nothing
from the mailbox is sent anywhere.

1. **Model reasons** (`ml/explain.py`). For every flagged link, the three URL features that pushed its score up the most,
   measured with SHAP on the model that scored the link: exact TreeSHAP for Random Forests and the exact linear SHAP value
   (coefficient times standardized value) for Logistic Regression. For the blend, only its Random Forest half is broken down.
   Each feature becomes a sentence that states the fact the model weighed, such as "The domain name contains 2 hyphens".
   The email shows the reasons of its highest-scoring flagged link.
2. **Warning signs** (`ml/email_rules.py`). Separate checks on the email: SPF, DKIM or DMARC failures in the receiving
   server's Authentication-Results header, a flagged link on a different domain from the sender, a lookalike of a
   well-known brand (paypa1.com, paypal-secure.com), a URL shortener, link text that shows a different site, and pressure
   wording such as "verify your account". They explain; they never change a verdict or a score.

Reasons need `shap` (in `requirements.txt`). Run `pip install -r requirements.txt` again after pulling this change.

### Outlook sign-in setup

1. In [Microsoft Entra app registrations](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade), create a registration for PhishGuard. Choose **Accounts in any organizational directory and personal Microsoft accounts** if you want to support both work and personal Outlook accounts.
2. Under **Authentication**, add the **Mobile and desktop applications** platform and register `http://localhost:3000/inbox` as a custom redirect URI. Enable **Allow public client flows**. If your local frontend uses a different port, use the same localhost origin in `PHISHGUARD_FRONTEND_ORIGIN` and the registered redirect URI.
3. If you configure permissions in the portal, add the delegated **Office 365 Exchange Online** permission `IMAP.AccessAsUser.All`. PhishGuard requests this scope and `offline_access` during sign-in. A work or school account may need administrator consent.
4. Copy the registration's **Application (client) ID**. In the shell where you launch the backend, set it and start the API. In PowerShell:

   ```powershell
   $env:PHISHGUARD_OUTLOOK_CLIENT_ID = "your-application-client-id"
   .venv/Scripts/python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
   ```

5. [Enable IMAP in Outlook.com](https://support.microsoft.com/en-us/outlook/settings-for-imap4-access-to-microsoft-personal-email-accounts) if it is disabled. Start the frontend, open `http://localhost:3000/inbox`, select **Outlook**, enter your email address and choose **Sign in with Outlook**. Use that same account on Microsoft's sign-in page. Work and school mailboxes need IMAP enabled by the organization.

PhishGuard opens the Inbox read-only. It keeps the refresh token in your system credential store, or in memory until the API exits if no credential store is available. The registration requires a client ID and no client secret. [Microsoft's OAuth for IMAP guide](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth)

Project layout: `ml/` (data prep, features, training, evaluation, defenses, lab, plotting), `backend/` (FastAPI),
`frontend/` (Next.js), `configs/`, `fixtures/` (`.example`/`.test` synthetic data), `artifacts/` (manifests, audits,
runs, and lab results), `tests/`, `docs/` (logs and figures), `data/` (git-ignored).

## Use of AI Assistants and References

We used Claude Code as a coding and drafting assistant while building PhishGuard—mainly for scaffolding the data pipeline,
URL parser, split/audit utilities, FastAPI backend, Next.js frontend, lab runner, unit tests, and initial drafts of this
README and the logs. All protocol decisions (prefix normalization, the 1% FPR target, domain-grouped splitting, feature
ablations, and lab defenses) were decided, checked, and documented by us in `docs/experiment_log.md` and `docs/contribution_log.md`.

**Data:**
* Kaggle "Malicious And Benign URLs" (`siddharthkumar25`; license listed as *Unknown* on 2026-12-09, so raw data is not redistributed; collected from public sources such as PhishTank).
* PhishTank verified online feed.
* OpenPhish Community Feed (academic use only, not redistributed).

**Papers:**
* J. Ma, L. K. Saul, S. Savage, G. M. Voelker. *Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs.* KDD 2009.
* D. Sahoo, C. Liu, S. C. H. Hoi. *Malicious URL Detection using Machine Learning: A Survey.* arXiv:1701.07179, 2017.
* S. Kapoor, A. Narayanan. *Leakage and the reproducibility crisis in machine-learning-based science.* Patterns 4(9), 2023.

**Tools:** scikit-learn, pandas, NumPy, `tldextract` (bundled Public Suffix List), FastAPI, Next.js, matplotlib.

## License

MIT License, see [LICENSE](LICENSE).
