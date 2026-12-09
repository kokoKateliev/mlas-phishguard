# PhishGuard: Lexical Phishing URL Detection with a Domain-Grouped Evaluation

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python](https://img.shields.io/badge/Python-3.12%2B-blue)

This `README.md` is the report of the project. All numbers below are read from the committed artifacts
(`artifacts/results/results_table.md`, `artifacts/lab/summary.json`); `docs/experiment_log.md` records every protocol
decision in the order it was made.

<!-- TODO(team): search this file for "TODO(team)" before submitting. Delete these comments and the italic hints. -->

## Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| TODO(team): Student A (app: backend API and frontend) | TODO | TODO@ua.pt |
| TODO(team): Student B (data and ML) | TODO | TODO@ua.pt |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: TODO(team): student number.

## 1. Abstract

Phishing links are cheap to create and reach users faster than blocklists update. PhishGuard asks how much a classifier can
decide from the **text of a URL alone**, without visiting the page, and whether that result survives an honest evaluation.
We combine 345,573 benign URLs (Kaggle) with 41,689 verified phishing URLs (PhishTank), remove a collection shortcut
(99.8% of the benign URLs start with `https://www.`), and split by **registrable domain** so that no domain appears in two
partitions. Logistic regression and a random forest on 45 lexical features are compared with a majority-class baseline;
thresholds are chosen on validation and the test partition is scored once. On the test partition the random forest reaches
F1 0.780 (precision 0.790, recall 0.771) at a 1.8% false-positive rate, but only recall 0.402 at a strict 0.42% FPR, and it
detects 18 of 29 phishing URLs on domains never seen in the benchmark (OpenPhish). Full-URL features beat host-only
features by 0.24 to 0.27 F1. An offline robustness lab with synthetic URLs shows that percent-encoding alone changes every
baseline score and flips half of LR's detections, that a normalization defense removes this at a cost in recall, and that
replacing sign-in words with neutral synonyms evades every model, with or without a defense.

## 2. Introduction and Threat Model

<!-- TODO(team): this section is a draft written from what the code does and measures. Confirm or edit every bullet; it is graded. -->

* **Problem:** classify a full URL (host, path and query) as phishing or benign from its characters only. The scanner
  never fetches, resolves or logs a submitted URL, so it can run before any click and without network access.
* **Who is attacked:** users and mail or browser filters that see a URL and must decide before the page is loaded.
* **Attacker:** a phishing operator who chooses the URL string (subdomains, path depth, hyphens, query, word choice, and
  equivalent encodings such as `%61` for `a`) and can submit variants to the scanner and read the verdict (black-box
  queries; the lab uses at most 5 variants per URL). They cannot change the model or its training data: **poisoning is out of
  scope**. They are assumed to know that the detector is lexical, not its weights.
* **Cost of errors:** a missed phishing URL (false negative) lets a victim reach a credential-stealing page, so recall
  matters. A false alert on a legitimate URL blocks or warns a user for nothing, and because phishing is rare in real
  traffic (8.2% of our test partition, far less in practice) even a 1% false-positive rate produces many alerts. We therefore
  report **two operating points**: the threshold with the highest validation F1, and the threshold that keeps the validation
  FPR at or under 1% (fixed before any model was trained).
* **Out of scope:** page content, DNS or WHOIS data, reputation feeds, images, and attackers who know the model.
* **Objectives:** (1) a leak-free benchmark with a documented baseline, (2) two models and four feature-set ablations
  compared on one split, (3) an external check on a feed the models never saw, (4) a measured evasion and hardening
  experiment, and (5) a local scanner app that serves exactly the frozen, hash-checked models.

## 3. Related Work

<!-- TODO(team): written from memory by an AI assistant. Open each reference and check the title, year and what it says before submitting. -->

* **Ma, Saul, Savage and Voelker (KDD 2009)** classify URLs from lexical features plus host-based features (such as WHOIS
  and DNS data). PhishGuard keeps only the lexical side, which needs no network lookups, and measures how far that goes.
* **Sahoo, Liu and Hoi (2017)** survey malicious-URL detection: feature families, classical and deep models, and open problems.
  We use the classical lexical family with a linear and a tree model, and do not replicate any single system.
* **Kapoor and Narayanan (Patterns, 2023)** document how data leakage inflates machine-learning results. This motivates our
  group split by registrable domain, the removal of near-duplicate URLs before splitting, and the shortcut audit.

## 4. Data and Method

**Data.**

| Source | Role | Size used |
|---|---|---|
| [Kaggle: Malicious And Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | benign rows only (its "malicious" class mixes phishing, malware and defacement, so it is excluded) | 345,573 benign |
| [PhishTank verified online feed](https://phishtank.org/developer_info.php) | verified phishing (`verified=yes`), submitted 2013-05-28 to 2026-12-04 | 41,689 phishing |
| [OpenPhish Community Feed](https://www.openphish.com/phishing_feeds.html) | external, positive-only check; never used for training or tuning. Its terms forbid redistribution, so it is not in this repository | 300 lines, 29 eligible |

387,262 URLs were kept of 492,384 raw rows (104,438 Kaggle "malicious" rows were excluded by design; the rest were duplicates,
unsupported schemes, embedded credentials and similar, each counted by reason in `artifacts/audit/ds-b7710492a262.md`).
Phishing is 10.8% of the benchmark. Each source file is frozen with its SHA-256, size and retrieval time, and preparation
refuses to run if a file changes afterwards. Raw URLs are never committed.

**Source shortcut.** 99.8% of the benign URLs start with `https://www.` against 4.3% of the phishing URLs, which would
separate the classes without saying anything about phishing. We ignore the scheme and one leading `www.` for duplicate
detection and in the features ("prefix-1"). Two real differences remain and are reported, not removed: a path is present in
85.1% of benign vs 73.6% of phishing URLs, and a query in 13.3% vs 18.0%. Because the two classes come from different
sources, some residual source artefact cannot be excluded (see Section 7).

**Split (seed 20261204).** Whole registrable domains (public-suffix list bundled with `tldextract`, IP literals by address) are
dealt into 20 class-balanced buckets: 14 for train, 3 for validation, 3 for test, plus 3 grouped CV folds inside train. The
split fails if any URL, normalized URL, host or domain group occurs in two partitions; all four counts are 0.

| Partition | URLs | Benign | Phishing | Phishing share | Domain groups |
|---|---:|---:|---:|---:|---:|
| train | 274,316 | 241,903 | 32,413 | 11.8% | 64,923 |
| validation | 56,472 | 51,834 | 4,638 | 8.2% | 14,742 |
| test | 56,474 | 51,836 | 4,638 | 8.2% | 14,746 |

**Features (schema fs-1, `ml/features.py`).** 45 numbers computed from the URL string with one shared extractor used by
training and the API: structure (lengths, label count, subdomain depth, path depth, parameter count, IP host, port,
punycode), character composition (digits, letters, special characters, ratios, upper case, percent-encoding), Shannon
entropy, and counts of 24 generic account or sign-in words (no brand names). Each feature belongs to host, path or query and
to one of four groups, which the ablations remove one group at a time.

**Models.**

* **Baseline:** majority class (always benign).
* **Logistic regression:** standardized features, L2, C chosen from {0.1, 1, 10}; selected C = 1.
* **Random forest:** 200 trees, depth {10, unlimited}, minimum leaf {1, 5}; selected unlimited depth, leaf 1.
* Selection by mean F1 at 0.5 over the 3 grouped CV folds (ties go to the simpler model). Both models are refit on all of train,
  and the decision threshold is chosen on validation only. Phishing is the positive class. No class weighting.
* Fold F1 varies a lot (LR 0.61 / 0.21 / 0.81, RF 0.62 / 0.79 / 0.82) because phishing is concentrated in a few large
  domain groups (one group holds 4,930 phishing rows). We report this as descriptive spread, not a confidence interval.

**System.** A FastAPI backend serves the frozen models (it refuses a model whose file does not match its manifest hash) and a
Next.js frontend offers a Scanner, an Analytics page with the saved results and an Offline Lab page.

## 5. Results

Main results on the **test partition** (56,474 URLs, 4,638 phishing), grouped split above, thresholds fixed on validation, test
scored once. Phishing is the positive class. Accuracy of the majority baseline is 0.918, which is why accuracy is not reported
for the models.

| Model | Operating point | Precision | Recall | F1 | FPR | PR-AUC (AP) | ROC-AUC |
|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| Majority class (benign) | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | max validation F1 | 0.744 | 0.590 | 0.658 | 1.82% | 0.696 | 0.907 |
| Logistic regression | 1% validation FPR target | 0.887 | 0.372 | 0.524 | 0.42% | 0.696 | 0.907 |
| **Random forest** | max validation F1 | 0.790 | 0.771 | **0.780** | 1.84% | **0.809** | **0.952** |
| Random forest | 1% validation FPR target | 0.896 | 0.402 | 0.555 | 0.42% | 0.809 | 0.952 |

Precision is N/A for the baseline because it makes no positive predictions. PR-AUC is average precision; for the baseline it
equals the phishing prevalence. Confusion counts, MCC and the other tables are in `artifacts/results/results_table.md`.

![Confusion matrices of the random forest on the test partition](docs/figures/confusion_matrix.png)

![Precision-recall curves on the test partition](docs/figures/pr_curves.png)

* **Host only vs full URL.** At the 1% FPR target both models reach a test FPR of 0.27 to 0.42%, so the alert burden is similar.
  Recall with the full URL vs host only: LR 0.372 vs 0.257, RF 0.402 vs 0.192.
* **Ablation.** Host-only features cost the most F1 (LR −0.239, RF −0.265), so path and query carry real signal. Removing the
  structure group costs RF 0.130, entropy 0.061, keywords only 0.012 (LR: 0.018, 0.008, 0.022). The keyword list has no brand names,
  so a brand shortcut cannot explain the result.

![Change in test F1 when one feature group is removed](docs/figures/ablation.png)

* **External check (OpenPhish, positive only).** Of 300 lines, 2 are duplicates and 0 match a benchmark URL, but 269 share a
  registrable domain with the benchmark (almost all on shared hosting such as `*.vercel.app`, which forms one group because we do
  not split public-suffix private domains). That leaves **29 phishing URLs on unseen domains**. At the F1 threshold RF detects
  18 and LR 13; at the 1% FPR threshold RF detects 12 and LR 11. With n = 29 this is a weak, noisy check and it has no benign
  side, so it says nothing about false alarms. As a separately labelled diagnostic, on the 269 group-overlapping URLs RF detects
  236 and LR 149 at the F1 threshold; their hosting domains were seen in training, so this is **not** an unseen-domain result.

### Error analysis

Examples are chosen by a rule fixed in advance (smallest `sha256(record_id + seed)` among the eligible errors), not by browsing,
and are shown defanged and redacted.

* **False negative (missed phishing):** `hxxps://www[.]formtools[.]com/f/info-1240` (PhishTank). A form-builder page on a legitimate
  domain; nothing in the string looks suspicious (LR score 0.008, RF 0.035). A lexical model cannot see that the *content* of the
  page is the attack. Cost: a victim reaches a credential form with no warning.
* **False positive (benign flagged):** `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt` (Kaggle). A long,
  digit-heavy path with a file extension, the structure phishing URLs often have (LR 0.934, RF 0.385). Cost: a legitimate
  archive page is flagged.
* **Totals at the F1 threshold:** RF misses 1,061 of 4,638 phishing URLs and raises 952 false alerts on 51,836 benign URLs; LR
  misses 1,901 and raises 944. At the 1% FPR target RF misses 2,775 (60%) with 217 false alerts, i.e. about 1 false alert in 240
  benign URLs.

### Cost of the system

45 features per URL, computed from the string alone with no network access. Final model fit (full features, recorded in the
manifests): LR 2.1 s, RF 17.3 s; `python -m ml.evaluate` rescoring all 10 configurations took 18 s. `python -m ml.train`
(LR and RF with grouped CV, full features) takes about 2 minutes on 4 cores, and `make train-all` repeats it for the five
feature sets. <!-- TODO(team): measure inference time per URL (the API returns processing_ms) and state the machine used for all timings. -->

## 6. Attack or Defence

**Offline Robustness Lab.** Three versioned suites of **synthetic** URLs on reserved `.test` and `.example` hosts (nothing is
fetched or opened), each template family used either for evaluation or for the augmentation defense, never both. Each original
has 5 variants; the budget (≤100 originals × 5 variants) is checked before any model is called.

| Suite | What changes | Originals evaluated |
|---|---|---:|
| `lexical-structure-v1` | added subdomains, deeper path, hyphens, longer path, query removed | 84 |
| `keyword-dependence-v1` | sign-in words replaced by neutral synonyms, keywords removed; a fictional brand token added to benign controls | 84 |
| `parser-normalization-v1` | forms that must score identically: case, default port, fragment, percent-encoded unreserved characters, `www`/scheme | 64 |

**Metric.** *Attack success rate* (ASR) = scenario-phishing originals that the model detects and for which at least one valid
variant scores below the threshold, divided by those detected originals. *Invariance violations* = variants declared "same
score" whose score still changed.

**Defenses** (full features, same hyperparameters as the baseline, thresholds again chosen on validation):
**norm-1** decodes percent-encoded unreserved characters once, collapses `//` and drops a trailing `/`, in training and at
inference; **augmentation** adds synthetic rows from the unused template families (0.5% of train rows for LR, 2% for RF, chosen
by validation F1).

| Model | Clean test F1 | Recall | FPR | Structure ASR | Keyword ASR | Parser violations | Parser ASR |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| LR baseline | 0.658 | 0.590 | 1.8% | 0 / 48 | 56 / 56 | 64 / 320 | 16 / 32 |
| LR norm-1 | 0.604 | 0.505 | 1.5% | 0 / 48 | 56 / 56 | **0 / 320** | **0 / 32** |
| LR augmentation | 0.656 | 0.590 | 1.9% | 0 / 48 | 56 / 56 | 64 / 320 | 0 / 32 |
| RF baseline | 0.780 | 0.771 | 1.8% | 0 / 48 | 56 / 56 | 62 / 320 | 0 / 32 |
| RF norm-1 | 0.762 | 0.719 | 1.5% | 8 / 48 | 49 / 49 | **0 / 320** | 0 / 32 |
| RF augmentation | 0.776 | 0.735 | 1.4% | 5 / 47 | 52 / 52 | 63 / 320 | 3 / 32 |

![Attack success rate per suite, baseline vs defended models](docs/figures/lab_asr.png)

* **Equivalent encodings (parser suite).** Percent-encoding one unreserved character (for example `%61` for `a`) changed the
  score of **every** one of the 64 such variants for LR and 62 for RF. For LR this flipped the decision on half of the detected
  originals (ASR 16 / 32). Case, default port, fragment and `www`/scheme changes caused no violations, because the parser and
  prefix-1 already remove them. **norm-1 removes all violations (0 / 320 for both models) and brings LR's ASR to 0**, but costs
  clean recall (LR −0.085, RF −0.052) and F1 (LR −0.054, RF −0.018), with a lower FPR (1.8% → 1.5%). Augmentation does not remove the violations (64 / 320 for LR, 63 / 320 for RF), although it happens to leave LR's ASR at 0.
* **Keyword dependence.** Replacing the sign-in words with neutral synonyms evades **every** model on every detected original
  (ASR 100%); neither defense changes that. This is a result about synthetic URLs that carry little signal besides the keywords.
  On the real data, removing the keyword group costs only 0.012 to 0.022 F1, so the models do not lean on keywords there; we did
  not test an attacker who also changes structure on real phishing URLs. The fictional brand token in benign paths raised no false
  positives for the baselines (0 / 140) but did for the augmented LR (8 / 140).
* **Defenses are not free.** On the lexical-structure suite no baseline model is evaded, but the *defended* random forests are
  (ASR 8 / 48 for norm-1, 5 / 47 for augmentation); we did not investigate why. norm-1 also lowers recall on real data.
* These are synthetic offline results about these models and these generated URLs. They are **not** evidence about real attackers.

## 7. Conclusion and Future Work

A grouped, leak-checked benchmark changes the picture a random split would give. The random forest clearly beats the baseline
and logistic regression (F1 0.780 vs 0.658; PR-AUC 0.809 vs 0.696), full URLs beat host-only features, and the model
generalizes partly to unseen domains (18 of 29). But at a strict false-alarm budget (0.42% FPR) it still misses about 60% of
phishing, and it cannot see attacks whose URL looks ordinary, such as a form on a legitimate domain.

**Limits.**

* **No time split.** PhishTank rows have dates but the Kaggle benign rows have none, so the split is by domain, not by time. A
  model trained on older phishing may do worse on newer campaigns; we did not measure it.
* **Two sources.** Benign and phishing come from different collections, so a residual source artefact (such as the path and
  query rates above) may help the models without being about phishing. The prefix shortcut was the one we could find and remove.
* **Small external set** (29 URLs, positive only) and **synthetic attacks** (no adaptive attacker, no poisoning).
* **Shared hosting** forms one large domain group because private public-suffix domains are not split; this keeps it out of
  the held-out sets but also means we say little about phishing on free hosting platforms.
* Fold-to-fold F1 spread is large; we give no confidence intervals.

**With six more months:** a time-based evaluation with fresh benign data; character n-gram or neural models; host-based features
for comparison with Ma et al.; an adaptive, search-based attacker with adversarial training; calibrated scores; and splitting
shared-hosting domains by tenant.

## Installation

Python 3.12 or higher (CI uses 3.12) and, for the web app only, Node 20.9+. Use a virtual environment.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt    # pinned; requirements.lock is the full pip freeze that produced the results
cd frontend && npm ci && cd ..     # only for the web app
pip install -r requirements-figures.txt   # only to redraw the figures
```

## Dataset Setup

Raw rows are not in the repository. Sources and terms are in `configs/sources.json`.

* **Kaggle:** download `urldata.csv` while signed in and place it in `data/raw/kaggle/` (Kaggle needs a login, so this step is manual).
* **PhishTank:** `python -m ml.acquire fetch phishtank` (or save the feed as `data/raw/phishtank/verified_online.csv`).
* **OpenPhish (optional external check):** `python -m ml.acquire fetch openphish`. Never commit or package it.

## Usage and Reproducing the Results

The seed is 20261204 (`configs/experiment.json`). On Windows without `make`, run the Python commands shown.

```bash
python -m ml.acquire snapshot kaggle --retrieved-at <UTC time you downloaded it>
python -m ml.acquire snapshot phishtank --retrieved-at <UTC time>
python -m ml.prepare       # labels, parsing, duplicates, conflicts  -> artifacts/datasets, artifacts/audit
python -m ml.split         # grouped 70/15/15 split with zero-overlap checks -> artifacts/splits
python -m ml.audit         # audit tables
python -m ml.baseline      # majority-class baseline
make train-all             # LR + RF for full, host_only, no_keywords, no_entropy, no_structure (about 2 min per feature set)
python -m ml.evaluate      # scores the frozen models once -> artifacts/results/results_table.md (about 20 s)
make lab                   # defenses + three lab suites -> artifacts/lab/summary.json
make figures               # redraws docs/figures from the saved results (no data needed)
```

`make train-all` is a loop over `python -m ml.train --feature-set <name>`. Trained model files (`artifacts/models/*/model.joblib`,
about 40 MB for RF) are not committed; their manifests are, with the SHA-256 the API checks before loading.
<!-- TODO(team): from a fresh clone and a clean venv, run every command above and confirm the table matches Section 5; write the total time. -->

Run the app and the checks:

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000     # make api
cd frontend && npm run dev                                     # make web, then http://localhost:3000
pytest && ruff check . && cd frontend && npm run lint && npm run typecheck
```

The API serves every model in `artifacts/models/` whose file matches its manifest hash, lists the others as unavailable with a
reason, and never fetches, resolves or logs submitted URLs. After changing `backend/app/schemas.py`, run `make openapi`.

Layout: `ml/` (acquire, parse, prepare, split, features, train, evaluate, defenses, lab, figures), `backend/` (FastAPI),
`frontend/` (Next.js), `configs/`, `fixtures/` (synthetic files, `.example`/`.test` only), `artifacts/` (manifests, audits, runs and
predictions, never raw URLs), `tests/`, `docs/` (experiment log, contribution log, figures), `data/` (git-ignored).

## Use of AI Assistants and References

<!-- TODO(team): confirm this wording is accurate and complete; the course asks which parts an AI assistant helped with. -->

An AI assistant (Claude Code) helped write the data pipeline, parser, split, feature extractor, training and evaluation scripts,
the backend and frontend, the lab and its fixtures, the tests, and the drafts of `docs/` and of this report. Protocol decisions
(such as normalizing the `https://www.` prefix, the FPR target, and which configurations to run) were taken by the students and
are recorded in `docs/experiment_log.md`; `docs/contribution_log.md` lists who did what. Students are responsible for checking
and defending all results.

**Data:** Kaggle "Malicious And Benign URLs" (siddharthkumar25); PhishTank verified online feed; OpenPhish Community Feed.
<!-- TODO(team): record the Kaggle dataset licence shown on its page at download time. -->

**Papers (verify before submitting):**
J. Ma, L. K. Saul, S. Savage, G. M. Voelker. *Beyond Blacklists: Learning to Detect Malicious Web Sites from Suspicious URLs.* KDD 2009.
D. Sahoo, C. Liu, S. C. H. Hoi. *Malicious URL Detection using Machine Learning: A Survey.* arXiv:1701.07179, 2017.
S. Kapoor, A. Narayanan. *Leakage and the reproducibility crisis in machine-learning-based science.* Patterns 4(9), 2023.

**Tools:** scikit-learn, pandas, NumPy, `tldextract` (public-suffix list), FastAPI, Next.js, matplotlib.

## License

MIT License. <!-- TODO(team): add a LICENSE file with the authors' names; the repository does not contain one yet. -->
