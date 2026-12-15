# PhishGuard: Lexical Phishing URL Detection with a Domain-Grouped Evaluation

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)

This `README.md` is our project report. The frozen results come from the committed artifacts
(`artifacts/results/results_table.md`, `artifacts/lab/summary.json`), `docs/experiment_log.md` records the protocol
decisions in order, and `docs/development_history.md` holds the full notes of every experiment after the frozen results.

## Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| Kaloyan Nikolaev Kateliev | 138018 | kkateliev@ua.pt |
| Oliver Masur | 138125 | oliver.masur@ua.pt |
| Wouter Herman Meijers | 138209 | w.h.meijers@ua.pt |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: 138018-138125-138209.

## 1. Abstract

We wanted this project to be more than just a university assignment. Our goal was to create something with a practical, real-world application.
In our workplaces, we receive numerous emails containing links every day. However, we need to be extremely careful, as clicking on a malicious link could compromise sensitive company information and lead to serious security issues.
Many companies organise cybersecurity awareness training to educate their employees on how to recognise and prevent such threats. For example, at Accedia, where Kaloyan works, simulated phishing campaigns are conducted periodically. Employees intentionally receive suspicious links to evaluate their cybersecurity awareness and how well they follow security practices.
This is why we decided to develop PhishGuard — an additional layer of protection designed to identify potentially malicious links and prevent phishing attacks.
The idea is to provide protection in two different ways: allowing users to manually submit suspicious URLs to our platform for security analysis, while also enabling automated background detection that proactively warns users about potential threats.
Ultimately, our goal is to make cybersecurity more accessible, efficient, and proactive, rather than relying solely on employees' ability to recognise phishing attempts.

Phishing links are cheap to create and usually reach users before blocklists catch up. PhishGuard classifies a URL as
phishing or benign from its text alone, without loading the page, and tests whether that accuracy survives an honest
evaluation. We combined 345,573 benign URLs (Kaggle) with 41,689 verified phishing URLs (PhishTank), removed a dataset
shortcut (99.8% of the benign URLs started with `https://www.`), deduplicated, and split by **registrable domain** so
that no domain appears in two partitions. On this frozen split, a Random Forest on 45 lexical features reaches an F1 of
0.780 (precision 0.790, recall 0.771, 1.8% false-positive rate), against 0.658 for logistic regression and a
majority-class baseline that detects nothing. The same forest caught only 28% of phishing from other feeds at a 1%
false-alarm rate and flagged 477 of 500 real emails, so we built a second model for the app: a **blend** of a Random
Forest (66 features, adding randomness, brand and site-popularity signals) and a character n-gram logistic regression,
trained with extra public phishing and legitimate lists. On an external benchmark of sites absent from all training
data, scored once, the blend catches 82.5% of phishing at 1% false alarms (its first version: 63.9%). In an offline
robustness lab, percent-encoding a single character flips half of the logistic regression's detections; URL
normalisation removes every such violation, while replacing sign-in words with neutral synonyms evades all models.

## 2. Introduction and Threat Model

* **Problem:** Classify a full URL (host, path and query) as phishing or benign using only its text. The scanner never
  fetches, resolves or logs submitted URLs, so it can run offline before a user clicks anything.
* **Who is attacked:** End users, and the email or browser filters that need a quick verdict on a link before the page
  is opened.
* **Attacker:** A phishing operator who controls the URL string (subdomains, path depth, hyphens, query parameters, word
  choice, and equivalent encodings such as `%61` for `a`) and can query the scanner with variants to read the verdict
  (black-box access; our lab allows up to 5 variants per URL). The attacker cannot touch the model weights or the
  training data, so **data poisoning is out of scope**. We assume the attacker knows the detector is lexical, not its
  parameters.
* **Cost of errors:** A missed phishing URL (false negative) sends a user straight to a credential-harvesting page, so
  recall matters most. False alarms cause alert fatigue, and because phishing is rare in real traffic (8.2% of our test
  split, far less in a mailbox) even a 1% false-positive rate produces many alerts. We therefore report **two operating
  points** fixed on validation before the test set was scored: the threshold maximising validation F1, and the threshold
  capping validation FPR at 1%. The app's blend uses a third, stricter threshold that flags 1% of realistic legitimate
  links (Wikipedia citations).
* **Out of scope:** Page HTML/DOM, DNS or WHOIS lookups, external reputation feeds, screenshots and white-box attacks.
* **Objectives:** (1) a leak-free benchmark with a clear baseline; (2) two model families and four feature ablations on
  one frozen split; (3) external checks on sources never used for training; (4) a measured evasion and defence
  experiment, plus the shift from benchmark URLs to real email; (5) a local app (web Scanner, read-only Inbox scanner
  for Gmail and Outlook with explanations, and a Chrome extension for alerts) served from hash-verified model artifacts.

## 3. Related Work

* **Ma, Saul, Savage and Voelker (KDD 2009)** combine lexical URL features with host-based metadata (WHOIS, DNS) to
  detect malicious sites. We deliberately drop the network lookups and measure what the URL text alone can do.
* **Le, Pham, Sahoo and Hoi (URLNet, 2018)** learn character- and word-level representations of the URL with
  convolutional networks. The blend's character 3–5-gram logistic regression is a cheap, CPU-only stand-in for URLNet's
  character branch; we did not train a deep model.
* **Kapoor and Narayanan (Patterns, 2023)** show how data leakage silently inflates ML benchmarks. This drove our choices
  to deduplicate normalised URLs, split by registrable domain, and audit the sources for shortcuts.

## 4. Data and Method

**Data.** One pipeline (`ml.prepare`, `ml.split`) builds two datasets: the **frozen benchmark** behind the main results,
and a rebuild with a newer PhishTank snapshot on which the app's **blend** is trained. All sources and licences are in
`dataset_links.md`.

| Source | Role | Size used |
|---|---|---|
| [Kaggle: Malicious And Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | Benign URLs only (its "malicious" label mixes phishing, malware and defacement, so we drop it) | 345,573 benign |
| [PhishTank verified feed](https://phishtank.org/developer_info.php), 4 Dec 2026 | Phishing for the frozen benchmark (`verified=yes`, submitted 2013-05-28 to 2026-12-04) | 41,689 phishing |
| PhishTank verified feed, 9 Dec 2026 | Phishing for the blend's rebuilt split | 41,616 phishing |
| [OpenPhish Community Feed](https://openphish.com/) | External positive-only check; never used for training or tuning, not redistributed | 300 lines, 29 eligible |
| Extra training lists for the blend | [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), [JPCERT/CC](https://github.com/JPCERTCC/phishurl-list) Jan 2025–Jun 2026, [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish), [Hacker News](https://hn.algolia.com/api) links (legitimate); [Tranco](https://tranco-list.eu) for site popularity | 60,000 + 49,224 phishing, 160,000 PhreshPhish (half phishing), 49,806 legitimate |
| External benchmark (never trained on) | Phishing: JPCERT/CC Jul–Sep 2026, PhishTank entries added after 9 Dec, OpenPhish. Legitimate: external links of random Wikipedia articles in 7 languages | 5,771 phishing, 10,777 legitimate |

Out of 492,384 raw rows in the frozen benchmark we kept 387,262 URLs (104,438 Kaggle "malicious" rows were excluded by
design; the rest were duplicates, unsupported schemes, embedded credentials and similar, all broken down in
`artifacts/audit/ds-b7710492a262.md`). Phishing is 10.8% of the benchmark. Every input file is frozen with its SHA-256,
size and retrieval time, and `ml.prepare` refuses to run if a file changes. Raw URLs are never committed.

**Source shortcut.** 99.8% of the benign URLs started with `https://www.`, against 4.3% of the phishing URLs, so any model
could separate the classes from the prefix alone. Deduplication and feature extraction therefore ignore the scheme and
one leading `www.` (`prefix-1`). Two real differences remain and are left as they are: 85.1% of benign URLs have a path
against 73.6% of phishing URLs, and 13.3% against 18.0% have a query string. Because the classes come from separate
collections, other subtle source artefacts cannot be ruled out (Section 7).

**Split (seed 20261204).** Whole registrable domains (Public Suffix List bundled with `tldextract`; IP literals grouped by
address) go into 20 class-balanced buckets: 14 train, 3 validation and 3 test, plus 3 grouped CV folds inside train. The
split script aborts if any canonical URL, normalised URL, host or domain group crosses partitions; all four overlap
counts are 0.

| Partition (frozen, `split-4b075a1d1ab5`) | URLs | Benign | Phishing | Phishing share | Domain groups |
|---|---:|---:|---:|---:|---:|
| train | 274,316 | 241,903 | 32,413 | 11.8% | 64,923 |
| validation | 56,472 | 51,834 | 4,638 | 8.2% | 14,742 |
| test | 56,474 | 51,836 | 4,638 | 8.2% | 14,746 |

The blend's split (`split-b1ad49843d6a`) uses the same procedure and seed on the 9 December snapshot: 274,250 / 56,471 /
56,468 URLs with 32,348 / 4,635 / 4,633 phishing, again with zero overlap. Extra lists are kept only for sites absent
from its validation and test partitions (at most 3–15 URLs per site) and are divided 85/15 by site between training
and validation; its test partition holds project rows only. The external benchmark excludes every site in any training list, keeps at
most 3 URLs per site, and hashes sites into a **dev half** (all model choices) and a **final half** (scored once).

**Features.** Training and the API call the same extractor (`ml/features.py`, schema fs-1), which turns the URL string
into 45 numbers: structure (lengths, label count, subdomain depth, path depth, query parameters, IP host, explicit port,
punycode), character composition (digits, letters, special characters, ratios, uppercase, percent-encoding), Shannon
entropy, and counts of 24 generic account and login words (no brand names). Each feature is tagged by URL component and
group, so the ablations can drop one group at a time. The blend's forest adds 21 inputs, for 66 in total: 5 on the
registered label and shared-hosting platforms (the tenant `abc123` in `abc123.github.io`), 15 from `ml/url_extras.py`
(how word-like the host and path tokens are, from a character-bigram model of legitimate words; 136 brand names learned
from training phishing, none listed by hand; a TLD prior measured against Tranco), and the Tranco rank of the site
(looked up per tenant on shared hosting). The blend's second half reads the URL as TF-IDF character 3–5-grams
(300,000 features).

**Models.**

* **Baseline:** majority class (always predicts benign).
* **Logistic regression:** standardised features, L2 regularisation, `C` tuned over {0.1, 1, 10}; CV picked `C = 1`.
* **Random forest:** 200 trees, `max_depth` {10, unlimited}, `min_samples_leaf` {1, 5}; CV picked unlimited depth and
  leaf 1.
* Model selection uses mean F1 at threshold 0.5 over the 3 grouped CV folds (ties favour the simpler setting). Both models
  are refit on all of train, and thresholds are chosen on validation only. Phishing is class 1; no class weights.
* Fold F1 varies a lot (LR 0.61 / 0.21 / 0.81, RF 0.62 / 0.79 / 0.82) because phishing clusters in a few very large
  domain groups (one group alone has 4,930 rows). We report this spread instead of a confidence interval.
* **Blend (deployed):** a Random Forest (150 trees, `min_samples_leaf` 2) on the 66 inputs and a logistic regression
  (`C` = 5) on the character n-grams; the app averages their log-odds. It was chosen on the external benchmark's dev
  half (Section 5.2), never on a test set.

**System.** A FastAPI backend serves only models whose SHA-256 matches their `manifest.json`. The Next.js frontend has a
Scanner for single links and an Inbox that reads Gmail or Outlook over read-only IMAP, applies the email policy of
Section 6.2, and explains every flag (SHAP reasons for the forest and rule-based warning signs such as SPF/DKIM failures
or lookalike brands). A Chrome extension (`extension/`) shows desktop alerts for suspicious new mail. `SETUP.md` explains
how to run it.

## 5. Results

### 5.1 Frozen benchmark (main results table)

**Test partition** of the frozen split (56,474 URLs, 4,638 phishing), thresholds fixed on validation, scored once.
Phishing is the positive class. The majority baseline already reaches 0.918 accuracy, so we report precision, recall,
F1, FPR and ranking metrics instead.

| Model | Operating point | Precision | Recall | F1 | FPR | PR-AUC (AP) | ROC-AUC |
|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| Majority class (benign) | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | max validation F1 | 0.744 | 0.590 | 0.658 | 1.82% | 0.696 | 0.907 |
| Logistic regression | 1% validation FPR target | 0.887 | 0.372 | 0.524 | 0.42% | 0.696 | 0.907 |
| **Random forest** | max validation F1 | 0.790 | 0.771 | **0.780** | 1.84% | **0.809** | **0.952** |
| Random forest | 1% validation FPR target | 0.896 | 0.402 | 0.555 | 0.42% | 0.809 | 0.952 |

Precision is N/A for the baseline because it never predicts phishing; its PR-AUC equals the test prevalence. Confusion
counts and MCC are in `artifacts/results/results_table.md` (RF at max validation F1: TP 3,577, FN 1,061, FP 952,
TN 50,884).

![Confusion matrices of the random forest on the test partition](docs/figures/confusion_matrix.png)

![Precision-recall curves on the test partition](docs/figures/pr_curves.png)

* **Host only against full URL.** At the 1% FPR target both feature sets land at 0.27–0.42% test FPR, so alert volume is
  comparable, and the full URL clearly wins on recall: LR 0.257 → 0.372, RF 0.192 → 0.402.
* **Ablation.** Dropping path and query (`host_only`) costs the most (LR −0.239 F1, RF −0.265 F1): most lexical signal
  lies outside the hostname. Dropping structure costs RF 0.130 F1 and entropy 0.061, while removing the 24 generic
  keywords barely matters (RF −0.012, LR −0.022). The keyword list holds no brand names, so brand matching does not drive
  the score.

![Change in test F1 when one feature group is removed](docs/figures/ablation.png)

* **External check (OpenPhish, positive only).** Of 300 feed lines, 2 were duplicates and none matched a benchmark URL,
  but 269 shared a registrable domain with the benchmark (mostly shared hosting such as `*.vercel.app`), leaving **29
  unseen-domain phishing URLs**. At the F1 threshold RF catches 18/29 and LR 13/29; at the 1% FPR threshold 12/29 and
  11/29. With 29 samples and no benign side, this is only a sanity check.

### 5.2 Deployed model: the blend

The frozen forest did not hold up outside its benchmark: on a first outside test (JPCERT/CC and OpenPhish phishing against
Wikipedia citations and Tranco homepages) it caught 28% of phishing at 1% false alarms. The blend was developed after the
frozen test had been scored, so it is evaluated on two sets that played no part in choosing it.

**External benchmark (final half, scored once).** Fixed before any blend was trained. Dev half: 2,892 phishing and 5,357
legitimate links; final half: 2,879 and 5,420; 3,506 further Wikipedia links set the served threshold. Recall is
averaged over the three phishing sources, at a threshold that flags 0.5, 1 or 3% of the legitimate links.

| Model | Recall @0.5% FP | Recall @1% FP | Recall @3% FP | JPCERT / OpenPhish / PhishTank @1% |
|:--|:-:|:-:|:-:|:-:|
| Blend v1: forest + character n-grams, extra lists | 55.0% | 63.9% | 73.5% | 42 / 77 / 73% |
| Blend v2: + randomness and brand features, older JPCERT data | 68.4% | 75.0% | 83.2% | 77 / 73 / 75% |
| **Blend v3**: + log-odds average, tenant popularity, TLD prior, PhreshPhish | **77.5%** | **82.5%** | **89.0%** | 78 / 83 / 86% |

At its served threshold, blend v3 flagged 1.37% of the final half's legitimate links and caught 84.9% of its phishing.
On the dev half we also tried every applicable method from the course material (single classifiers from decision
trees to SVMs and MLPs, one-class detectors, class weighting and undersampling, voting, stacking and OR ensembles,
cascades, and the course's threshold rules). None beat the blend's feature set before PhreshPhish was added: the best
single model (a Random Forest) reached 76.4% at 1% FP against the blend's 84.7%. A paired bootstrap and a McNemar test
put that feature set 1.1 to 7.1 points above v2 (p = 7·10⁻¹⁰); its own 95% interval is 80.5–87.7%, so one-point
differences between variants are noise. Each step is documented in
`docs/development_history.md`.

**Project test set** (blend's split, 56,468 URLs, 4,633 phishing; not the frozen split, because the blend uses the newer
snapshot and extra lists). Rerunning the committed model reproduces these numbers and its score fingerprint
`75b2d6f9a86253d9`.

| Model | Threshold | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC | TP / FP / FN / TN |
|:--|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Majority class (benign) | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 | 0 / 0 / 4,633 / 51,835 |
| Blend v3 | max validation F1 (0.416) | 0.900 | 0.802 | 0.848 | 0.79% | 0.938 | 0.991 | 3,714 / 412 / 919 / 51,423 |
| Blend v3 | 1% validation FPR (0.549) | 0.950 | 0.729 | 0.825 | 0.34% | 0.938 | 0.991 | 3,376 / 178 / 1,257 / 51,657 |
| **Blend v3** | **served: flags 1% of Wikipedia links (0.666)** | 0.974 | 0.674 | 0.797 | 0.16% | 0.938 | 0.991 | 3,122 / 82 / 1,511 / 51,753 |

The served threshold is stricter than this test needs, because Kaggle's benign URLs are far easier than links people
actually click; we calibrate on the realistic links instead.

### Error analysis

Example errors are picked deterministically (smallest `sha256(record_id + seed)` among eligible test errors), not
cherry-picked, and shown defanged.

* **False negative (missed phishing), frozen models:** `hxxps://www[.]formtools[.]com/f/info-1240` (PhishTank). A phishing
  form on a legitimate form-builder domain; nothing in the URL text is suspicious (LR score 0.008, RF 0.035). A
  lexical detector cannot see page content. Cost: a user reaches a credential form with no warning.
* **False positive (benign flagged), frozen models:** `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt`
  (Kaggle). A long, digit-heavy path ending in a file extension, structurally similar to many phishing URLs (LR 0.934,
  RF 0.385). Cost: a legitimate archive link is flagged.
* **Totals.** At the F1 threshold RF misses 1,061 of 4,638 phishing URLs and raises 952 false alarms on 51,836 benign
  URLs; LR misses 1,901 and raises 944. At the 1% FPR target RF misses 2,775 (60%) with 217 false alarms (1 in 240
  benign URLs). The blend at its served threshold misses 1,511 of 4,633 (33%) with 82 false alarms (1 in 630).
* **Blend errors on the external benchmark.** About 140 missed phishing links are plain `.com` homepages with clean names
  (such as `china-drilling.com/`) that no URL-text model can catch, and legitimate Japanese university and city sites are
  the largest group of false alarms.

### Cost of the system

The frozen models compute 45 features per URL with string operations only, without network I/O. Their final fits took
2.1 s (LR) and 17.3 s (RF), `python -m ml.train` with 3-fold CV about 2 minutes per feature set on 4 cores, and
`python -m ml.evaluate` 18 s for all 10 configurations. The blend computes 66 forest inputs plus a sparse vector over
300,000 character n-grams; its model file is 115 MB. Measured on an AMD Ryzen 5 PRO 7535U (6 cores, 31 GB RAM,
Windows 11, Python 3.12.5): loading the model takes 29 s at API start, scoring takes 1.0 ms per URL in batches of
2,000 and 60 ms for a single URL (the forest call dominates), so an email's links are scored in one batch. Building
the blend takes about 30 minutes, plus about 30 minutes of downloads.

## 6. Attack or Defence

### 6.1 Evasion and hardening in an offline robustness lab

We built three versioned suites of **synthetic** URLs on the reserved `.test` and `.example` domains (nothing is
fetched). Each template family belongs either to evaluation or to augmentation training, never both. Every original URL
gets 5 variants, and a budget cap (at most 100 originals × 5 variants) is enforced before any model runs.

| Suite | What changes | Originals evaluated |
|---|---|---:|
| `lexical-structure-v1` | Added subdomains, deeper path, hyphens removed, shorter path, query dropped | 84 |
| `keyword-dependence-v1` | Sign-in words swapped for neutral synonyms or removed; fictional brand token added to benign controls | 84 |
| `parser-normalization-v1` | Equivalent URL forms: case, default port, fragment, percent-encoded unreserved characters, `www`/scheme | 64 |

**Metrics.** *Attack success rate* (ASR) = detected phishing originals for which at least one valid variant drops below
the threshold, divided by all detected originals. *Invariance violations* = variants that should keep the same score
(`same_score`) but whose score changed.

**Defences** (full features, baseline hyperparameters, thresholds retuned on validation): **norm-1** decodes RFC 3986
unreserved percent-encodings once, collapses `//` and strips a trailing `/`, in training and in inference;
**augmentation** adds synthetic URLs from the held-out `augment` template families (0.5% of the training size for LR,
2% for RF, chosen on validation F1).

| Model | Clean test F1 | Recall | FPR | Structure ASR | Keyword ASR | Parser violations | Parser ASR |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| LR baseline | 0.658 | 0.590 | 1.8% | 0 / 48 | 56 / 56 | 64 / 320 | 16 / 32 |
| LR norm-1 | 0.604 | 0.505 | 1.5% | 0 / 48 | 56 / 56 | **0 / 320** | **0 / 32** |
| LR augmentation | 0.656 | 0.590 | 1.9% | 0 / 48 | 56 / 56 | 64 / 320 | 0 / 32 |
| RF baseline | 0.780 | 0.771 | 1.8% | 0 / 48 | 56 / 56 | 62 / 320 | 0 / 32 |
| RF norm-1 | 0.762 | 0.719 | 1.5% | 8 / 48 | 49 / 49 | **0 / 320** | 0 / 32 |
| RF augmentation | 0.776 | 0.735 | 1.4% | 5 / 47 | 52 / 52 | 63 / 320 | 3 / 32 |

![Attack success rate per suite, baseline against defended models](docs/figures/lab_asr.png)

* **Equivalent encodings.** Percent-encoding a single unreserved character (`%61` for `a`) changed the score of **all 64**
  variants for LR and 62 of 64 for RF, and flipped half of LR's detected originals to benign (ASR 16/32). Case, default
  ports, fragments and `www`/scheme caused no violations, because the parser and `prefix-1` already handle them.
  **norm-1 removes all violations (0/320) and brings LR's ASR to 0**, at a cost in clean recall (LR −0.085, RF −0.052)
  and F1 (LR −0.054, RF −0.018), with a lower FPR (1.8% → 1.5%). Augmentation does not fix the violations.
* **Keyword dependence.** Swapping sign-in words for neutral synonyms evades **every** model on every detected synthetic
  phishing URL (100% ASR), with or without a defence. These sparse templates carry little signal besides the keywords,
  whereas on real data dropping the keywords costs only 0.012–0.022 F1. The fictional brand token (`zentrabank`) in
  benign paths caused no false positives for the baselines but 8/140 for augmented LR.
* **Trade-off.** Neither baseline is evaded on the structure suite, yet both defended forests are (8/48 with norm-1, 5/47
  with augmentation), alongside lower clean recall.
* These numbers measure reactions to synthetic `.example`/`.test` mutations, not evasion by live campaigns.

### 6.2 Distribution shift: from benchmark URLs to real email

Scanning a real mailbox with the frozen forest flagged **477 of 500 emails** (LR: 488). Newsletter and tracking links
carry long tokens (`*.ct.sendgrid.net/ss/c/<token>`) and look more like PhishTank URLs than Kaggle's short benign URLs.
The Inbox therefore applies an email policy (`ml/email_policy.py`, `email-2`): it unwraps redirectors, skips
mail-provider tracking links, and judges long-token links and links from DKIM-verified senders with the host-only model.
This cut flagged emails to 59 of 500, at a cost of recall on the test URLs (RF 0.771 → 0.378 at about 0.4% FPR); the
figure is optimistic because the rule was designed on that mailbox. A model refit on the user's own labels (`inbox-1`)
flagged 14 of the newest 500. On a held-out benchmark (`ml.inbox_benchmark`: 5,000 benign cases, of which 3,000 are
synthetic emails with newsletter, tracking and redirect links, and 4,637 emails carrying a PhishTank test URL), a forest with Tranco
popularity and trusted legitimate data (`rf-full-pop-trusted`), with thresholds set on a separate calibration set,
caught 45.1% of the phishing at 2.2 false alerts per 1,000 benign emails, against 35.5% and 15.8 per 1,000 for the frozen
forest (`artifacts/inbox/threshold_benchmark.md`).

## 7. Conclusion and Future Work

A deduplicated, domain-grouped split gives a far more realistic picture than a random split. On it, the Random Forest
clearly beats logistic regression and the majority baseline (F1 0.780 against 0.658; PR-AUC 0.809 against 0.696), and
the full URL carries much more signal than the hostname. That benchmark still overstates real-world performance: the
same forest caught 28% of outside phishing at 1% false alarms and flagged almost every real email. More varied training
data, randomness, brand and popularity features, and a character n-gram model (the blend) raised recall at 1% false
alarms on unseen sites to 82.5%, and a threshold calibrated on realistic links keeps the app at 0.16% FPR on the project
test set with 67.4% recall. Normalisation fixes the encoding evasions, but keyword swaps still evade every model.

**Limits.**

* **No time split.** PhishTank has submission dates but the Kaggle benign set has none, so we split by domain. Newer
  campaigns may score lower.
* **Daily-changing feed.** PhishTank does not publish old versions of its list. We include our 9 December file, but the
  4 December version behind Section 5.1 is lost, so that table reruns with somewhat different numbers.
* **Separate sources per class.** Benign and phishing come from different collections, which leaves differences (path
  and query frequency) that we could not remove as cleanly as `https://www.`.
* **External benchmark.** Its legitimate side is only Wikipedia citations, not email links, and JPCERT is mostly
  Japanese brands, so part of the gain is regional. The scripts that built it are exploratory and not part of this
  repository, so those tables cannot be rerun from the submission.
* **Lexical blind spot.** Phishing on a clean domain (compromised sites, form builders, plain `.com` homepages) cannot
  be caught from the URL text.
* **Small checks and a non-adaptive lab.** Only 29 eligible OpenPhish URLs with no benign side, and single-step
  synthetic mutations instead of an adaptive attacker or poisoning tests.
* **Shared hosting.** In the split, all `*.vercel.app` or `*.blogspot.com` URLs share one group: no leakage, but no
  measure of generalisation across tenants.
* High fold-to-fold variance in CV; no formal confidence intervals for the frozen models.

**With six more months** we would collect time-stamped benign URLs, including links from real emails, for a
chronological split and a realistic threshold; add host-based features to compare directly with Ma et al.; train a
character-level neural model such as URLNet; add probability calibration; train against an adaptive, search-based
attacker; and split shared hosting by tenant.

## Installation

Python 3.12 or higher (CI runs 3.12) and, for the web interface, Node 20.9+.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # pinned dependencies; requirements.lock has the full pip freeze
pip install -r requirements-blend.txt     # only to download PhreshPhish for the blend
pip install -r requirements-figures.txt   # only to regenerate the PNG figures
cd frontend && npm ci && cd ..     # only for the Next.js interface
```

## Dataset Setup

Raw URLs are not in the git repository. The submission zip includes only our PhishTank file; every other source is
linked or downloaded by a script. `dataset_links.md` and `configs/sources.json` list every source and its terms.

* **Kaggle:** sign in to Kaggle, download `urldata.csv` and put it in `data/raw/kaggle/` (SHA-256 `e40f2383…`).
* **PhishTank (included in the zip):** PhishTank publishes only its current list, which changes every day, and does not
  offer old versions. The zip therefore includes our 9 December file (SHA-256 `a1d17c8152a0…`, 42,163 lines, 8 MB) in
  `data/raw/phishtank/` with its `snapshot.json`, and a copy in `data/raw/phishtank-2026-12-09/` for the blend. The
  4 December version behind Section 5.1 (`caa13a8d…`) is no longer available, so that table reruns on the 9 December
  file and **differs somewhat from the one in this report**. To use today's feed instead, move `data/raw/phishtank/`
  away and run `python -m ml.acquire fetch phishtank`; the numbers will then differ somewhat as well.
* **OpenPhish (optional external check):** `python -m ml.acquire fetch openphish`. Its terms forbid redistribution, so it
  is not in the repository or the submission.
* **Blend extra lists:** `python -m ml.fetch_extra` downloads pinned versions into `data/extra/` (see below).

## Usage and Reproducing the Results

The seed is `20261204` (`configs/experiment.json`). On Windows without `make`, run the Python commands directly. These
commands rebuild the main results table (Section 5.1) into `artifacts/results/results_table.md`. They use the included
9 December PhishTank file, because the 4 December version is no longer available, so the new table will differ
somewhat from ours (see Dataset Setup).

```bash
python -m ml.acquire snapshot kaggle --retrieved-at <UTC time>   # after placing urldata.csv
python -m ml.acquire verify  # checks Kaggle and the included PhishTank file against their hashes
python -m ml.prepare       # label mapping, parsing, dedup, conflicts -> artifacts/datasets, artifacts/audit
python -m ml.split         # grouped 70/15/15 split + overlap check   -> artifacts/splits
python -m ml.audit         # audit tables in Markdown
python -m ml.baseline      # majority-class baseline
make train-all             # LR + RF for full, host_only, no_keywords, no_entropy, no_structure (about 2 min each)
python -m ml.evaluate      # score the frozen models once -> artifacts/results/results_table.md (about 20 s)
make lab                   # defences + all 3 lab suites -> artifacts/lab/summary.json (Section 6.1)
make figures               # docs/figures/*.png from the saved JSON files (no raw data needed)
```

`make train-all` loops over `python -m ml.train --feature-set <name>`. Trained `.joblib` files
(`artifacts/models/*/model.joblib`, about 40 MB for RF) are git-ignored; their manifests and SHA-256 hashes are
committed and checked by the API at startup.

### Reproducing the blend model (v3)

The blend is the app's default model. Its PhishTank file is included and every other input is pinned, so the same
inputs give the same model. You need about 300 MB of disk and one hour.

1. **Install** `requirements.txt` and `requirements-blend.txt` (see Installation).
2. **Base data.** Kaggle's `urldata.csv` in `data/raw/kaggle/`, and the included 9 December PhishTank file in
   `data/raw/phishtank-2026-12-09/` (SHA-256 `a1d17c8152a0…`). A newer feed, fetched as in Dataset Setup and copied
   there, works too but gives a somewhat different model.
3. **Download the public lists** (about 30 minutes, about 130 MB into `data/extra/`):
   ```bash
   python -m ml.fetch_extra           # make blend-fetch; ends by comparing every file with configs/extra_data.json
   ```
   All sources are fixed: Phishing.Database at commit `bd042bb`, Tranco list `GQ5JK`, JPCERT/CC at commit `e19b194`
   (2025-01 to 2026-09), PhreshPhish at Hugging Face revision `eca603e`, Hacker News stories before 10 Dec 2026, and
   Wikipedia external links from seeded page IDs. Hacker News and Wikipedia are live APIs: if points or articles changed
   since 13 Dec, the check prints `DIFFERENT` for those files and the served threshold moves slightly; every other file
   must print `same`.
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
5. **Check** the last lines it prints. With our 9 December PhishTank file, a matching build gives:
   ```
   served threshold 0.666 from 3967 Wikipedia links
   score fingerprint (validation) f9532e555e19a97f, (test) 75b2d6f9a86253d9
   normal threshold 0.666: test recall 0.673861 FPR 0.001582
   ```
   Equal fingerprints mean equal scores, and therefore the Section 5.2 project-test table. With a newer PhishTank feed
   the split, fingerprints and numbers differ somewhat. The `model_sha256` can differ
   from the committed manifest (pickles are not byte-stable across machines); the fingerprints are the check. Other
   scikit-learn or NumPy versions than `requirements.lock` can change them.

### Running the app and the tests

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000     # make api
cd frontend && npm run dev                                     # make web (http://localhost:3000)
pytest && ruff check . && cd frontend && npm run lint && npm run typecheck
```

The API loads every model in `artifacts/models/` whose `.joblib` matches its manifest SHA-256 and marks the others as
unavailable. `SETUP.md` covers demo mode, connecting Gmail or Outlook, the Chrome extension, and how flagged emails are
explained. After editing `backend/app/schemas.py`, regenerate the OpenAPI schema and TypeScript types with
`make openapi`.

Project layout: `ml/` (data preparation, features, training, evaluation, blend, defences, lab, figures), `backend/`
(FastAPI), `frontend/` (Next.js), `extension/` (Chrome extension), `configs/`, `fixtures/` (synthetic `.example`/`.test`
data), `artifacts/` (manifests, audits, runs, lab results), `tests/`, `docs/` (logs and figures), `data/` (git-ignored).

## Use of AI Assistants and References

We used Claude Code as a coding and writing assistant: for scaffolding the data pipeline, URL parser, split and audit
utilities, unit tests, the blend experiments. The protocol decisions (prefix normalisation, the 1% FPR target, domain-grouped
splitting, the ablations, the external benchmark design and the lab defences) were made, checked and documented by us
in `docs/experiment_log.md` and `docs/contribution_log.md`. Tested also with personal emails and prepared for future use in
the working practice as our main goal is.

**Data:**

* Kaggle "Malicious And Benign URLs" (`siddharthkumar25`; licence listed as *Unknown* on 2026-12-09, so the raw data is
  not redistributed).
* PhishTank verified online feed; OpenPhish Community Feed (academic use, not redistributed).
* Phishing.Database; JPCERT/CC phishing URL list; PhreshPhish (Hugging Face, CC-BY-4.0); Hacker News via the Algolia
  API; Tranco top-1M list; Wikipedia external links via the MediaWiki API.
* PhiUSIIL Phishing URL Dataset (UCI) and the Common Crawl URL index, for the trusted-data models of Section 6.2.

**Tools:** scikit-learn, pandas, NumPy, `tldextract` (bundled Public Suffix List), SHAP, FastAPI, Next.js, matplotlib.
