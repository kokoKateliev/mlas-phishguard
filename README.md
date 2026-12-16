# PhishGuard: Lexical Phishing URL Detection with a Domain-Grouped Evaluation

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)

This README is also our project report. The numbers for the main results come from files in the repo
(`artifacts/results/results_table.md` and `artifacts/lab/summary.json`). If you want to know why we set things up the
way we did, look at `docs/experiment_log.md`. Everything we tried after the main results were frozen is written up in
`docs/development_history.md`.

## Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| Kaloyan Nikolaev Kateliev | 138018 | kkateliev@ua.pt |
| Oliver Masur | 138125 | oliver.masur@ua.pt |
| Wouter Herman Meijers | 138209 | w.h.meijers@ua.pt |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: 138018-138125-138209.

## 1. Abstract

We wanted to make something we could also use outside of university. At work we get emails with links in them all day,
and one wrong click can leak company data. Companies try to deal with this by training their staff. At Accedia, where
Kaloyan works, employees get fake phishing emails every now and then to see who clicks. That helps, but it still comes
down to a person noticing that something is off, so we wanted a tool that checks too. PhishGuard can be used in two ways:
you paste a link you don't trust, or you let it watch your inbox and warn you.

The model only looks at the text of the URL and never opens the page. We trained on 345,573 benign URLs from Kaggle and
41,689 verified phishing URLs from PhishTank. Before that we had to fix a problem in the data (99.8% of the benign URLs
started with `https://www.`), remove duplicates, and split by registrable domain so the same domain is never in both
train and test. On that split a Random Forest with 45 features gets an F1 of 0.780 (precision 0.790, recall 0.771, 1.8%
false positive rate). Logistic regression gets 0.658, and always answering "benign" catches nothing.

That looked good until we tried it on other data. The same forest caught 28% of phishing from other feeds at a 1% false
alarm rate, and it flagged 477 of 500 real emails. So the app uses a second model, which we call the blend: a bigger
Random Forest (66 features, including randomness, brand names and site popularity) combined with a logistic regression
on character n-grams, trained on more public data. On sites it had never seen it catches 82.5% of phishing at 1% false
alarms (our first version of it got 63.9%). We also tried to evade our own models. Percent-encoding one character was
enough to get past logistic regression half of the time. Normalising URLs fixes that, but replacing words like "login"
with neutral ones still gets past all of them.

## 2. Introduction and Threat Model

* **Problem.** Given a full URL (host, path and query), decide if it is phishing using only the text. The scanner doesn't
  fetch, resolve or log what you submit, so it can run offline before anyone clicks.
* **Who is attacked.** Normal users, and the email or browser filters that have to decide about a link before the page
  is opened.
* **Attacker.** Someone running a phishing campaign. They choose the URL, so they control the subdomains, path, hyphens,
  query parameters, wording and encoding (`%61` instead of `a`). They can also send variants to the scanner and see the
  verdict (black-box, up to 5 variants per URL in our lab). They know the detector is lexical but don't know its
  parameters, and they can't touch the weights or the training data. Data poisoning is out of scope.
* **Cost of errors.** A false negative can send someone to a page that steals their password, so recall matters most.
  But false alarms matter too, because people stop reading warnings. Phishing is rare (8.2% of our test split, and much
  less in a real mailbox), so even a 1% false positive rate is a lot of alerts. We report two thresholds, both picked on
  validation before we scored the test set: one that maximises F1 and one that caps the FPR at 1%. The blend in the app
  uses a third, stricter one, set so that it flags 1% of realistic legitimate links (Wikipedia citations).
* **Out of scope.** Page HTML, DNS or WHOIS lookups, external reputation feeds, screenshots, white-box attacks.
* **Objectives.**
  1. A benchmark without leakage, with a clear baseline.
  2. Two model families and four feature ablations on the same frozen split.
  3. Checks on sources we never trained on.
  4. An evasion and defence experiment, and a look at what happens when we go from benchmark URLs to real email.
  5. A local app: a web scanner, a read-only inbox scanner for Gmail and Outlook that explains its flags, and a Chrome
     extension for alerts. It only serves models whose hash matches.

## 3. Related Work

* Ma, Saul, Savage and Voelker (KDD 2009) detect malicious sites by combining lexical URL features with host information
  such as WHOIS and DNS. We leave out all the network lookups, partly to see how far the URL text gets on its own.
* Le, Pham, Sahoo and Hoi (URLNet, 2018) use convolutional networks on the characters and words of the URL. We didn't
  train a deep model. The character 3–5-gram logistic regression in our blend is a cheap version of the same idea that
  runs on a CPU.
* Kapoor and Narayanan (Patterns, 2023) show how often data leakage inflates ML results. This is the main reason we
  deduplicate normalised URLs, split by domain and checked our sources for shortcuts.

## 4. Data and Method

### Data

We build two datasets with the same scripts (`ml.prepare` and `ml.split`): the frozen benchmark behind our main results,
and a rebuild with a newer PhishTank snapshot that the blend is trained on. Sources and licences are in
`dataset_links.md`.

| Source | Role | Size used |
|---|---|---|
| [Kaggle: Malicious And Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | Benign URLs only (its "malicious" label mixes phishing, malware and defacement, so we drop it) | 345,573 benign |
| [PhishTank verified feed](https://phishtank.org/developer_info.php), 4 Dec 2026 | Phishing for the frozen benchmark (`verified=yes`, submitted 2013-05-28 to 2026-12-04) | 41,689 phishing |
| PhishTank verified feed, 9 Dec 2026 | Phishing for the blend's rebuilt split | 41,616 phishing |
| [OpenPhish Community Feed](https://openphish.com/) | External positive-only check; never used for training or tuning, not redistributed | 300 lines, 29 eligible |
| Extra training lists for the blend | [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), [JPCERT/CC](https://github.com/JPCERTCC/phishurl-list) Jan 2025–Jun 2026, [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish), [Hacker News](https://hn.algolia.com/api) links (legitimate); [Tranco](https://tranco-list.eu) for site popularity | 60,000 + 49,224 phishing, 160,000 PhreshPhish (half phishing), 49,806 legitimate |
| External benchmark (never trained on) | Phishing: JPCERT/CC Jul–Sep 2026, PhishTank entries added after 9 Dec, OpenPhish. Legitimate: external links of random Wikipedia articles in 7 languages | 5,771 phishing, 10,777 legitimate |

The frozen benchmark started as 492,384 rows and we kept 387,262 URLs. 104,438 rows were Kaggle's "malicious" ones, and
the rest of what we dropped was duplicates, unsupported schemes, URLs with credentials in them and similar
(`artifacts/audit/ds-b7710492a262.md` has the full breakdown). 10.8% of what is left is phishing. We store the SHA-256,
size and download time of every input file, and `ml.prepare` won't run if a file has changed. Raw URLs are never
committed.

### The `https://www.` problem

99.8% of the benign URLs started with `https://www.`, and only 4.3% of the phishing URLs did. A model could get almost
perfect scores by looking at the prefix and nothing else. So we ignore the scheme and one leading `www.`, both when
deduplicating and when extracting features (`prefix-1` in the code). Two smaller differences are still there: 85.1% of
benign URLs have a path against 73.6% of phishing URLs, and 13.3% against 18.0% have a query string. The two classes
come from different collections, so there may be other artefacts we haven't spotted (see Section 7).

### Split

We group URLs by registrable domain (using the Public Suffix List that comes with `tldextract`, and by address for IP
literals) and put whole groups into 20 class-balanced buckets: 14 for train, 3 for validation, 3 for test. Inside train
there are 3 grouped CV folds. The seed is 20261204. The split script aborts if a canonical URL, normalised URL, host or
domain group ends up in more than one partition. All four overlap counts are 0.

| Partition (frozen, `split-4b075a1d1ab5`) | URLs | Benign | Phishing | Phishing share | Domain groups |
|---|---:|---:|---:|---:|---:|
| train | 274,316 | 241,903 | 32,413 | 11.8% | 64,923 |
| validation | 56,472 | 51,834 | 4,638 | 8.2% | 14,742 |
| test | 56,474 | 51,836 | 4,638 | 8.2% | 14,746 |

The blend's split (`split-b1ad49843d6a`) is made the same way, with the same seed, from the 9 December snapshot. It has
274,250 / 56,471 / 56,468 URLs, of which 32,348 / 4,635 / 4,633 are phishing, again with no overlap. From the extra
lists we only keep sites that don't appear in its validation or test partitions (at most 3–15 URLs per site), and divide
those 85/15 by site between training and validation. Its test partition only contains project data. The external
benchmark excludes every site that is in any training list and keeps at most 3 URLs per site. Its sites are hashed into
a dev half, which we used for all model choices, and a final half, which we scored once.

### Features

Training and the API use the same extractor (`ml/features.py`, schema fs-1). It turns a URL into 45 numbers:

* structure: lengths, number of labels, subdomain depth, path depth, query parameters, IP host, explicit port, punycode
* characters: digits, letters, special characters, ratios, uppercase, percent-encoding
* Shannon entropy
* counts of 24 general account and login words (no brand names)

Every feature is tagged with its URL component and group, which is how we drop one group at a time in the ablations.

The blend's forest gets 21 more, so 66 in total. 5 describe the registered label and shared hosting (the `abc123` in
`abc123.github.io`). 15 come from `ml/url_extras.py`: how much the host and path look like real words (from a character
bigram model of legitimate words), 136 brand names that it learned from the training phishing, and a prior per TLD
measured against Tranco. The last one is the site's Tranco rank, looked up per tenant on shared hosting. The other half
of the blend reads the URL as TF-IDF character 3–5-grams (300,000 features).

### Models

* Baseline: majority class, which always predicts benign.
* Logistic regression: standardised features, L2 regularisation, `C` tuned over {0.1, 1, 10}. CV picked `C = 1`.
* Random forest: 200 trees, `max_depth` {10, unlimited}, `min_samples_leaf` {1, 5}. CV picked unlimited depth and leaf 1.
* Blend (the one in the app): a Random Forest (150 trees, `min_samples_leaf` 2) on the 66 inputs and a logistic
  regression (`C` = 5) on the n-grams. The app averages their log-odds. We picked it on the dev half of the external
  benchmark (Section 5.2), never on a test set.

For LR and RF we select on mean F1 at threshold 0.5 over the 3 folds (if it's a tie, the simpler model wins), refit on
all of train and choose thresholds on validation. Phishing is class 1 and we don't use class weights. The folds differ a
lot (LR 0.61 / 0.21 / 0.81, RF 0.62 / 0.79 / 0.82), because a lot of the phishing sits in a few huge domain groups. One
group alone has 4,930 rows. We report that spread and no confidence interval.

### The app

The backend is FastAPI and only loads a model if its SHA-256 matches its `manifest.json`. The frontend is Next.js. It has
a Scanner for single links and an Inbox that reads Gmail or Outlook over read-only IMAP, applies the email rules from
Section 6.2 and says why it flagged something (SHAP values from the forest, plus checks like SPF/DKIM failures and
lookalike brand domains). There is also a Chrome extension in `extension/` for desktop alerts. How to run all of it is
in `SETUP.md`.

## 5. Results

### 5.1 Frozen benchmark (main results table)

These are on the test partition of the frozen split (56,474 URLs, 4,638 phishing), scored once, with thresholds fixed on
validation. We don't lead with accuracy because the majority baseline already gets 0.918.

| Model | Operating point | Precision | Recall | F1 | FPR | PR-AUC (AP) | ROC-AUC |
|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| Majority class (benign) | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | max validation F1 | 0.744 | 0.590 | 0.658 | 1.82% | 0.696 | 0.907 |
| Logistic regression | 1% validation FPR target | 0.887 | 0.372 | 0.524 | 0.42% | 0.696 | 0.907 |
| **Random forest** | max validation F1 | 0.790 | 0.771 | **0.780** | 1.84% | **0.809** | **0.952** |
| Random forest | 1% validation FPR target | 0.896 | 0.402 | 0.555 | 0.42% | 0.809 | 0.952 |

The baseline has no precision because it never predicts phishing, and its PR-AUC is just the test prevalence. Confusion
counts and MCC are in `artifacts/results/results_table.md`. For RF at max validation F1 they are TP 3,577, FN 1,061,
FP 952, TN 50,884.

![Confusion matrices of the random forest on the test partition](docs/figures/confusion_matrix.png)

![Precision-recall curves on the test partition](docs/figures/pr_curves.png)

**Host only vs. full URL.** At the 1% FPR target both feature sets end up at 0.27–0.42% test FPR, so we can compare
recall directly. The full URL is much better: recall goes from 0.257 to 0.372 for LR and from 0.192 to 0.402 for RF.

**Ablation.** Removing path and query (`host_only`) hurts most, −0.239 F1 for LR and −0.265 for RF, so most of the signal
is not in the hostname. Without the structure features RF loses 0.130, and without entropy 0.061. Removing the 24
keywords hardly does anything (RF −0.012, LR −0.022). There are no brand names in that list, so the score doesn't come
from matching brands.

![Change in test F1 when one feature group is removed](docs/figures/ablation.png)

**OpenPhish.** We also tried the models on the OpenPhish feed, which only has phishing. Of its 300 lines, 2 were
duplicates and none were in our benchmark as URLs, but 269 were on a domain that was (mostly shared hosting like
`*.vercel.app`). That leaves 29 URLs on unseen domains. At the F1 threshold RF catches 18 and LR 13, and at the 1% FPR
threshold 12 and 11. 29 URLs and no benign ones is too little to conclude much from.

### 5.2 Deployed model: the blend

The frozen forest did badly outside its own benchmark. In a first outside test (JPCERT/CC and OpenPhish phishing against
Wikipedia citations and Tranco homepages) it caught 28% of the phishing at 1% false alarms. We built the blend after the
frozen test set had already been scored, so we evaluate it on two sets that weren't used to choose it.

**External benchmark, final half.** We fixed this benchmark before training any blend. The dev half has 2,892 phishing
and 5,357 legitimate links, the final half has 2,879 and 5,420, and another 3,506 Wikipedia links were used to set the
threshold the app uses. Recall below is averaged over the three phishing sources, at thresholds that flag 0.5, 1 or 3%
of the legitimate links.

| Model | Recall @0.5% FP | Recall @1% FP | Recall @3% FP | JPCERT / OpenPhish / PhishTank @1% |
|:--|:-:|:-:|:-:|:-:|
| Blend v1: forest + character n-grams, extra lists | 55.0% | 63.9% | 73.5% | 42 / 77 / 73% |
| Blend v2: + randomness and brand features, older JPCERT data | 68.4% | 75.0% | 83.2% | 77 / 73 / 75% |
| **Blend v3**: + log-odds average, tenant popularity, TLD prior, PhreshPhish | **77.5%** | **82.5%** | **89.0%** | 78 / 83 / 86% |

At the app's threshold, v3 flagged 1.37% of the legitimate links in the final half and caught 84.9% of the phishing.

On the dev half we also tried whatever from the course applied: single classifiers from decision trees to SVMs and MLPs,
one-class detectors, class weighting, undersampling, voting, stacking, OR ensembles, cascades and the threshold rules
from class. Before we added PhreshPhish, none of them beat the blend's feature set. The best single model was a Random
Forest at 76.4% recall at 1% FP, against 84.7% for the blend. A paired bootstrap and a McNemar test put that feature set
1.1 to 7.1 points above v2 (p = 7·10⁻¹⁰). Its own 95% interval is 80.5–87.7%, so we wouldn't read anything into a
one-point difference between variants. Each step is in `docs/development_history.md`, and the scripts are in
`experiments/external_benchmark/`.

**Project test set.** This is the test partition of the blend's split (56,468 URLs, 4,633 phishing). It is not the frozen
split, since the blend uses the newer snapshot and the extra lists. Running the committed model again gives these
numbers and the same score fingerprint, `75b2d6f9a86253d9`.

| Model | Threshold | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC | TP / FP / FN / TN |
|:--|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Majority class (benign) | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 | 0 / 0 / 4,633 / 51,835 |
| Blend v3 | max validation F1 (0.416) | 0.900 | 0.802 | 0.848 | 0.79% | 0.938 | 0.991 | 3,714 / 412 / 919 / 51,423 |
| Blend v3 | 1% validation FPR (0.549) | 0.950 | 0.729 | 0.825 | 0.34% | 0.938 | 0.991 | 3,376 / 178 / 1,257 / 51,657 |
| **Blend v3** | **served: flags 1% of Wikipedia links (0.666)** | 0.974 | 0.674 | 0.797 | 0.16% | 0.938 | 0.991 | 3,122 / 82 / 1,511 / 51,753 |

For this test set alone the served threshold is stricter than it would need to be. Kaggle's benign URLs are much easier
than the links people actually click, so we set the threshold on the realistic ones.

### Error analysis

So that we don't pick flattering examples, the two below are chosen by a fixed rule (smallest `sha256(record_id + seed)`
among the test errors). The URLs are defanged.

* **A false negative from the frozen models:** `hxxps://www[.]formtools[.]com/f/info-1240`, from PhishTank. It's a
  phishing form hosted on a normal form builder, and nothing in the URL is suspicious (LR 0.008, RF 0.035). You would
  have to look at the page to catch it. Here a user would get to the form without any warning.
* **A false positive from the frozen models:** `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt`,
  from Kaggle. It has a long path full of digits and ends in a file extension, which is what a lot of phishing URLs look
  like (LR 0.934, RF 0.385). Here a perfectly fine archive link gets flagged.

In total, RF at the F1 threshold misses 1,061 of 4,638 phishing URLs and gives 952 false alarms on 51,836 benign URLs.
LR misses 1,901 with 944 false alarms. At the 1% FPR target RF misses 2,775 (60%) with 217 false alarms, or 1 in 240
benign URLs. The blend at its served threshold misses 1,511 of 4,633 (33%) with 82 false alarms, 1 in 630.

On the external benchmark, about 140 of the phishing links the blend misses are plain `.com` homepages with normal
looking names, like `china-drilling.com/`. We don't think any model can catch those from the URL. The largest group of
false alarms is legitimate websites of Japanese universities and cities.

### Cost of the system

The frozen models only do string operations to get their 45 features, no network. The final fit took 2.1 s for LR and
17.3 s for RF. `python -m ml.train` with 3-fold CV takes about 2 minutes per feature set on 4 cores, and
`python -m ml.evaluate` takes 18 s for all 10 configurations.

The blend is heavier: 66 forest inputs, a sparse vector over 300,000 n-grams and a 115 MB model file. On an AMD Ryzen 5
PRO 7535U (6 cores, 31 GB RAM, Windows 11, Python 3.12.5) it takes 29 s to load when the API starts, 1.0 ms per URL in
batches of 2,000 and 60 ms for a single URL (mostly the forest), so we score all links in an email as one batch.
Building it takes about 30 minutes, plus about 30 minutes of downloading.

## 6. Attack or Defence

### 6.1 Evasion and hardening in an offline robustness lab

We made three suites of synthetic URLs on the reserved `.test` and `.example` domains, so nothing real is involved and
nothing is fetched. A template family is used either for evaluation or for augmentation training, never for both. Each
original URL gets 5 variants, and there is a cap of 100 originals × 5 variants that is checked before any model runs.

| Suite | What changes | Originals evaluated |
|---|---|---:|
| `lexical-structure-v1` | Added subdomains, deeper path, hyphens removed, shorter path, query dropped | 84 |
| `keyword-dependence-v1` | Sign-in words swapped for neutral synonyms or removed; fictional brand token added to benign controls | 84 |
| `parser-normalization-v1` | Equivalent URL forms: case, default port, fragment, percent-encoded unreserved characters, `www`/scheme | 64 |

We measure two things. The attack success rate (ASR) is the share of detected phishing originals where at least one valid
variant drops below the threshold. An invariance violation is a variant that should get exactly the same score as the
original but doesn't.

We tried two defences, both with full features, the baseline hyperparameters and thresholds retuned on validation:

* **norm-1** decodes percent-encoded unreserved characters (RFC 3986) once, collapses `//` and strips a trailing `/`, in
  training and at inference.
* **augmentation** adds synthetic URLs from the `augment` template families to the training data (0.5% of the training
  size for LR and 2% for RF, chosen on validation F1).

| Model | Clean test F1 | Recall | FPR | Structure ASR | Keyword ASR | Parser violations | Parser ASR |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| LR baseline | 0.658 | 0.590 | 1.8% | 0 / 48 | 56 / 56 | 64 / 320 | 16 / 32 |
| LR norm-1 | 0.604 | 0.505 | 1.5% | 0 / 48 | 56 / 56 | **0 / 320** | **0 / 32** |
| LR augmentation | 0.656 | 0.590 | 1.9% | 0 / 48 | 56 / 56 | 64 / 320 | 0 / 32 |
| RF baseline | 0.780 | 0.771 | 1.8% | 0 / 48 | 56 / 56 | 62 / 320 | 0 / 32 |
| RF norm-1 | 0.762 | 0.719 | 1.5% | 8 / 48 | 49 / 49 | **0 / 320** | 0 / 32 |
| RF augmentation | 0.776 | 0.735 | 1.4% | 5 / 47 | 52 / 52 | 63 / 320 | 3 / 32 |

![Attack success rate per suite, baseline against defended models](docs/figures/lab_asr.png)

The encoding result surprised us the most. Writing one character as `%61` instead of `a` changed the score of all 64
variants for LR and 62 of 64 for RF, and for LR it turned half of the detected URLs benign (16/32). Case, default ports,
fragments and `www`/scheme did nothing, since the parser and `prefix-1` already take care of those. norm-1 gets the
violations to 0/320 and LR's ASR to 0. It isn't free: recall drops by 0.085 for LR and 0.052 for RF, and F1 by 0.054 and
0.018, while the FPR goes from 1.8% to 1.5%. Augmentation doesn't fix the violations.

Keywords are the weak spot. Swapping sign-in words for neutral synonyms got every detected synthetic phishing URL past
every model, with or without a defence. To be fair, these templates are short and have little else going on. On the real
data, dropping the keywords only costs 0.012–0.022 F1. Putting a made-up brand name (`zentrabank`) in benign paths gave
no false positives on the baselines, but 8/140 on augmented LR.

The defences can also make other things worse. Neither baseline could be evaded on the structure suite, but both
defended forests could (8/48 with norm-1, 5/47 with augmentation), on top of the lower recall. And all of this is about
synthetic `.example`/`.test` URLs. It doesn't tell you how the models hold up against a real campaign.

### 6.2 Distribution shift: from benchmark URLs to real email

When we pointed the frozen forest at a real mailbox it flagged 477 of 500 emails (LR flagged 488). Newsletters are full
of tracking links with long tokens (`*.ct.sendgrid.net/ss/c/<token>`), and those look a lot more like PhishTank URLs than
like Kaggle's short benign ones.

So the Inbox applies some rules first (`ml/email_policy.py`, `email-2`). It unwraps redirects, skips tracking links from
mail providers, and judges long-token links and links from DKIM-verified senders with the host-only model. That brought
it down to 59 of 500, but it costs recall on the test URLs (RF goes from 0.771 to 0.378, at about 0.4% FPR), and 59 is
optimistic because we designed the rules on that same mailbox. A model refit on the user's own labels (`inbox-1`)
flagged 14 of the newest 500.

We also have a held-out benchmark (`ml.inbox_benchmark`) with 5,000 benign cases, 3,000 of them synthetic emails with
newsletter, tracking and redirect links, and 4,637 emails containing a PhishTank test URL. A forest with Tranco
popularity and trusted legitimate data (`rf-full-pop-trusted`), with thresholds set on a separate calibration set, caught
45.1% of the phishing at 2.2 false alerts per 1,000 benign emails. The frozen forest caught 35.5% at 15.8 per 1,000.
Details are in `artifacts/inbox/threshold_benchmark.md`.

## 7. Conclusion and Future Work

On a deduplicated split grouped by domain, the Random Forest clearly beats logistic regression and the baseline (F1 0.780
against 0.658, PR-AUC 0.809 against 0.696), and the full URL tells you much more than the hostname. But even this
benchmark was too easy: the same forest caught 28% of outside phishing at 1% false alarms and flagged almost all of a
real inbox. More varied data, extra features and the n-gram model got us to 82.5% recall at 1% false alarms on unseen
sites, and with the threshold set on realistic links the app has a 0.16% FPR and 67.4% recall on the project test set.
Normalising URLs fixes the encoding tricks. We didn't solve keyword swapping.

### Limits

* We have no time split. PhishTank has submission dates but the Kaggle URLs have no dates at all, so we split by domain.
  Newer campaigns might score lower.
* PhishTank changes its list every day and doesn't keep old versions. We include our 9 December file, but we no longer
  have the 4 December one behind Section 5.1, so that table comes out somewhat different if you rerun it.
* Benign and phishing come from different sources. We fixed `https://www.`, but the differences in how often URLs have a
  path or query are still there.
* The legitimate side of the external benchmark is only Wikipedia citations and no email links, and JPCERT is mostly
  Japanese brands, so part of the improvement is probably regional. The scripts we used are in
  `experiments/external_benchmark/`, but the lists came from live feeds and aren't included, so a rerun gives a
  different benchmark and somewhat different numbers.
* Phishing on a clean-looking domain (hacked sites, form builders, plain `.com` homepages) can't be caught from the URL.
* The OpenPhish check is only 29 URLs, and the lab uses single-step synthetic mutations. We didn't test an adaptive
  attacker or poisoning.
* All `*.vercel.app` or `*.blogspot.com` URLs are in one group. That avoids leakage, but it means we don't measure how
  well we generalise from one tenant to another.
* CV varies a lot between folds, and we have no formal confidence intervals for the frozen models.

### With six more months

We would collect benign URLs with timestamps, including links from real emails, so we could split by time and set a
realistic threshold. After that: host-based features to compare properly with Ma et al., a character-level network like
URLNet, probability calibration, an attacker that actually searches for evasions, and splitting shared hosting by
tenant.

## Installation

You need Python 3.12 or higher (CI runs 3.12), and Node 20.9+ if you want the web interface.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # pinned dependencies; requirements.lock has the full pip freeze
pip install -r requirements-blend.txt     # only to download PhreshPhish for the blend
pip install -r requirements-figures.txt   # only to regenerate the PNG figures
cd frontend && npm ci && cd ..     # only for the Next.js interface
```

## Dataset Setup

The raw URLs are not in git. The submission zip has our PhishTank file in it, and everything else you download yourself
or with a script. All sources and their terms are in `dataset_links.md` and `configs/sources.json`.

* **Kaggle:** log in to Kaggle, download `urldata.csv` and put it in `data/raw/kaggle/` (SHA-256 `e40f2383…`).
* **PhishTank:** already in the zip. It's our 9 December file (SHA-256 `a1d17c8152a0…`, 42,163 lines, 8 MB), in
  `data/raw/phishtank/` with its `snapshot.json` and again in `data/raw/phishtank-2026-12-09/` for the blend. We don't
  have the 4 December file behind Section 5.1 (`caa13a8d…`) anymore, so **that table will come out somewhat different
  from the one above**. If you'd rather use today's feed, move `data/raw/phishtank/` away and run
  `python -m ml.acquire fetch phishtank`. That also changes the numbers a bit.
* **OpenPhish** (optional): `python -m ml.acquire fetch openphish`. We're not allowed to redistribute it, so it's not in
  the repo or the zip.
* **Extra lists for the blend:** `python -m ml.fetch_extra` downloads pinned versions into `data/extra/` (see below).

## Usage and Reproducing the Results

### Running the app

In one terminal:

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000     # make api
```

In another:

```bash
cd frontend && npm run dev                                     # make web
```

Then open http://localhost:3000. If port 8000 is already taken (it was on one of our Windows laptops), start the API
with another `--port` and set `NEXT_PUBLIC_API_BASE`, for example `http://127.0.0.1:8017`, before starting the frontend.

The API loads every model in `artifacts/models/` that has a `.joblib` matching its manifest and shows the others as
unavailable. `SETUP.md` explains demo mode, connecting Gmail or Outlook and the Chrome extension.

Tests and linting:

```bash
pytest && ruff check . && cd frontend && npm run lint && npm run typecheck
```

### Reproducing the main results

These commands rebuild the table from Section 5.1 into `artifacts/results/results_table.md`, with seed `20261204`
(`configs/experiment.json`). On Windows without `make`, run the Python commands directly. Remember that they use the
9 December PhishTank file, so the numbers will be a bit different from ours.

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

`make train-all` is a loop over `python -m ml.train --feature-set <name>`. The trained `.joblib` files
(`artifacts/models/*/model.joblib`, about 40 MB for RF) are git-ignored. Their manifests and hashes are committed, and
the API checks them at startup.

### Reproducing the blend model (v3)

This is the model the app uses by default. All its inputs are included or pinned, so the same inputs give the same
model. You need about 300 MB of disk and an hour.

1. Install `requirements.txt` and `requirements-blend.txt`.
2. Put Kaggle's `urldata.csv` in `data/raw/kaggle/`. The 9 December PhishTank file should already be in
   `data/raw/phishtank-2026-12-09/` (SHA-256 `a1d17c8152a0…`). A newer feed copied there works too, but you'll get a
   somewhat different model.
3. Download the public lists (about 30 minutes, about 130 MB into `data/extra/`):
   ```bash
   python -m ml.fetch_extra           # make blend-fetch; ends by comparing every file with configs/extra_data.json
   ```
   These are pinned: Phishing.Database at commit `bd042bb`, Tranco list `GQ5JK`, JPCERT/CC at commit `e19b194`
   (2025-01 to 2026-09), PhreshPhish at Hugging Face revision `eca603e`, Hacker News stories before 10 Dec 2026, and
   Wikipedia external links from seeded page IDs. Hacker News and Wikipedia are live APIs, so if points or articles have
   changed since 13 Dec the check prints `DIFFERENT` for those files and the served threshold moves slightly. All other
   files should print `same`.
4. Build and train (about 30 minutes):
   ```bash
   make blend
   # without make:
   python -m ml.acquire --config configs/experiment-blend.json verify
   python -m ml.prepare --config configs/experiment-blend.json   # -> ds-6ccd706250e1
   python -m ml.split --config configs/experiment-blend.json     # -> split-b1ad49843d6a
   python -m ml.fetch_extra --check
   python -m ml.train_blend --config configs/experiment-blend.json --out artifacts/models/blend
   ```
5. Compare the last lines it prints with ours. With our 9 December PhishTank file you should see:
   ```
   served threshold 0.666 from 3967 Wikipedia links
   score fingerprint (validation) f9532e555e19a97f, (test) 75b2d6f9a86253d9
   normal threshold 0.666: test recall 0.673861 FPR 0.001582
   ```
   If the fingerprints match, the scores match, and so does the project test table in Section 5.2. Check the
   fingerprints and not `model_sha256`, since pickles aren't byte-for-byte the same across machines. Other scikit-learn
   or NumPy versions than the ones in `requirements.lock` can also change them.

### Project layout

* `ml/` data preparation, features, training, evaluation, the blend, defences, lab, figures
* `backend/` FastAPI
* `frontend/` Next.js
* `extension/` Chrome extension
* `experiments/` the exploratory benchmark scripts
* `configs/` configs
* `fixtures/` synthetic `.example`/`.test` data
* `artifacts/` manifests, audits, runs, lab results
* `tests/` tests
* `docs/` logs and figures
* `data/` git-ignored

After changing `backend/app/schemas.py`, run `make openapi` to regenerate the OpenAPI schema and TypeScript types.

## Use of AI Assistants and References

We used Claude Code as a coding and writing assistant, for scaffolding the data pipeline, URL parser, split and audit
utilities, unit tests and the blend experiments. We made and checked the protocol decisions ourselves (prefix
normalisation, the 1% FPR target, splitting by domain, the ablations, the external benchmark design and the lab
defences), and they are documented in `docs/experiment_log.md` and `docs/contribution_log.md`. We also tested it on our
personal email, and we'd like to keep developing it into something we can use at work.

**Data:**

* Kaggle "Malicious And Benign URLs" (`siddharthkumar25`; licence listed as *Unknown* on 2026-12-09, so we don't
  redistribute the raw data).
* PhishTank verified online feed, and the OpenPhish Community Feed (academic use, not redistributed).
* Phishing.Database, the JPCERT/CC phishing URL list, PhreshPhish (Hugging Face, CC-BY-4.0), Hacker News via the Algolia
  API, the Tranco top-1M list, and Wikipedia external links via the MediaWiki API.
* The PhiUSIIL Phishing URL Dataset (UCI) and the Common Crawl URL index, for the trusted-data models in Section 6.2.

**Tools:** scikit-learn, pandas, NumPy, `tldextract` (bundled Public Suffix List), SHAP, FastAPI, Next.js, matplotlib.
