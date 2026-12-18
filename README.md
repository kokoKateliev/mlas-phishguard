# PhishGuard: Lexical Phishing URL Detection with a Domain-Grouped Evaluation

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python](https://img.shields.io/badge/Python-3.12%2B-blue)

## Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| Kaloyan Nikolaev Kateliev | 138018 | kkateliev@ua.pt |
| Oliver Masur | 138125 | oliver.masur@ua.pt |
| Wouter Herman Meijers | 138209 | w.h.meijers@ua.pt |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: 138018-138125-138209.

This `README.md` is the report of the project.

**In short.** Phishing links are hard to spot by eye, so PhishGuard checks a link from the text of its URL alone, without
opening the page. We trained on 345,573 benign URLs from Kaggle and 41,689 phishing URLs from PhishTank, split so that
no website appears in both the training and the test data. Our best model on that test set is a Random Forest with 45
URL features: it finds 77.1% of the phishing URLs, 79.0% of the URLs it flags really are phishing, and its F1 score is
0.780. A second model, the blend, trained on more data, catches 82.5% of phishing at 1% false alarms on a separate set
of sites it has never seen (a different benchmark, so not directly comparable with the 0.780).

**How to read the numbers.** *Precision* is the share of flagged URLs that really are phishing. *Recall* is the share of
all phishing URLs that get flagged. *F1* combines the two into one number (their harmonic mean, 1.0 is perfect), so a
model can't score well by flagging everything or almost nothing. *FPR* (false-positive rate) is the share of benign URLs
that get flagged by mistake.

## 1. Our View of the Problem

At work we get emails with links all day, and one wrong click can leak company data. At Accedia, where Kaloyan works,
they even send employees fake phishing emails to see who clicks. We wanted something that checks the links for you, so
we built PhishGuard. You can paste a link into it or let it watch your inbox.

It only looks at the text of the URL and never opens the page. We trained on 345,573 benign URLs from Kaggle and 41,689
phishing URLs from PhishTank, removed duplicates and split by domain so the same site is never in both train and test.

Our best model on that split is a Random Forest with 45 features: F1 0.780, precision 0.790, recall 0.771. Logistic
regression gets 0.658. On public link lists the forest did much worse (28% of phishing caught at 1% false alarms), so we
trained a second model, the blend. It combines a Random Forest on more features (66 instead of 45) and more training
data with a model on character n-grams, and catches 82.5% at 1% false alarms on sites it has never seen. The 28% and the
82.5% come from different benchmarks, so they show the direction of the gain, not its exact size. In the app the blend
is an option: by default the Scanner's verdict comes from the 45-feature forest, and the Inbox uses a forest adapted to
the user's own mailbox when one has been trained.

We also tried to evade our models. Percent-encoding one character fooled logistic regression half of the time, which
URL normalisation fixes. Replacing words like "login" still fools all of them.

## 2. Introduction and Threat Model

**Problem.** Decide if a URL is phishing from the text alone, so it can be checked before anyone clicks.

**Threat model.** The attacker runs a phishing campaign and picks the URL: subdomains, path, words, encoding. They can
try variants against the scanner and see the verdict, and they know we only look at the URL. They can't change our
model or training data, so poisoning is out of scope.

A false negative is worse, because someone might type their password into a fake page. False positives still matter:
if we warn all the time people stop reading the warnings. So we report one threshold that maximises F1 and one that caps
false positives at 1%, both picked on validation.

**What we built.**

* A benchmark without leakage, with logistic regression and a Random Forest against a baseline
* An evasion test with two defences
* A web scanner, an inbox scanner for Gmail and Outlook, and a Chrome extension for alerts

## 3. Data and Method

### Data

| Source | Used for | Size |
|:--|:--|--:|
| [Kaggle](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | benign URLs | 345,573 |
| [PhishTank](https://phishtank.org/), 4 Dec 2026 | phishing, main results | 41,689 |
| PhishTank, 9 Dec 2026 | phishing, blend model | 41,616 |
| [OpenPhish](https://openphish.com/) | external check only | 29 usable |
| Phishing.Database, JPCERT/CC, PhreshPhish, Hacker News, Tranco | extra data for the blend model | see [dataset_links.md](dataset_links.md) |

Every source, with its link, licence and local file, is listed in [dataset_links.md](dataset_links.md).

10.8% of the main dataset is phishing. We don't use Kaggle's "malicious" rows, because they mix phishing with malware
and defacement.

One thing almost ruined the dataset: 99.8% of the benign URLs started with `https://www.` and only 4.3% of the phishing
URLs did. A model could just learn the prefix, so we strip the scheme and `www.` before deduplicating and extracting
features.

### Split

We split by registrable domain with seed 20261204. The split script checks that no URL, host or domain is in more than
one partition.

| Partition | URLs | Benign | Phishing |
|:--|--:|--:|--:|
| train | 274,316 | 241,903 | 32,413 |
| validation | 56,472 | 51,834 | 4,638 |
| test | 56,474 | 51,836 | 4,638 |

### Features

`ml/features.py` turns a URL into 45 numbers. Training and the app use the same code.

* **Structure:** length, subdomains, path depth, query parameters, IP address as host, port, punycode
* **Characters:** digits, letters, special characters, uppercase, percent-encoding
* **Entropy:** random-looking strings like `x7kq2p9` score high
* **Keywords:** counts of 24 words like `login` and `account`, no brand names

The blend model adds 21 more, for example the site's popularity on Tranco, brand names in the wrong place and whether the
domain looks like real words. It also reads the URL as character 3–5-grams (TF-IDF, 300,000 features).

### Models

* **Baseline:** always predict benign.
* **Logistic regression:** simple and easy to interpret. `C = 1`, picked with 3-fold grouped CV.
* **Random forest:** can combine features, like a long path *and* a login word. 200 trees, no depth limit, same CV.
* **Blend (optional in the app):** a Random Forest (150 trees) on the 66 features and a logistic regression on the
  n-grams, with their log-odds averaged, trained on the main data plus the extra sources in the data table.

**Which model the app uses.** The Scanner scores a link with every available model and bases its verdict on the
45-feature forest (`rf-full`). The Inbox uses `rf-full-inbox` (the forest retrained with the user's own labels) if it
exists, otherwise `rf-full-platform`, otherwise `rf-full`. The blend is only used when it is picked.

## 4. Results

Test set of the split above, scored once, thresholds picked on validation.

| Model | Threshold | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC |
|:--|:--|:-:|:-:|:-:|:-:|:-:|:-:|
| Baseline | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | max F1 | 0.744 | 0.590 | 0.658 | 1.82% | 0.696 | 0.907 |
| Logistic regression | 1% FPR | 0.887 | 0.372 | 0.524 | 0.42% | 0.696 | 0.907 |
| **Random forest** | max F1 | 0.790 | 0.771 | **0.780** | 1.84% | **0.809** | **0.952** |
| Random forest | 1% FPR | 0.896 | 0.402 | 0.555 | 0.42% | 0.809 | 0.952 |

The forest wins. Accuracy isn't in the table because the baseline already gets 0.918.

In plain words: at its best threshold the forest finds 77% of phishing URLs while wrongly flagging 1.8% of benign ones,
clearly ahead of logistic regression; with the stricter 1% FPR threshold both models raise far fewer false alarms but
miss more than half of the phishing.

![Confusion matrices of the random forest on the test partition](docs/figures/confusion_matrix.png)

![Precision-recall curves on the test partition](docs/figures/pr_curves.png)

We also removed feature groups one at a time. Removing path and query hurts most (−0.265 F1 for the forest), so most of
the signal is not in the domain. Removing the keywords barely matters (−0.012).

![Change in test F1 when one feature group is removed](docs/figures/ablation.png)

### The blend model

The forest looked good here but flagged 477 of 500 emails in a real mailbox, and on public link lists it caught only
28% of phishing at 1% false alarms. That's why we trained the blend. It has its own split (newer PhishTank file), so
don't compare these numbers one to one with the table above.

| Blend | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|
| max F1 threshold | 0.900 | 0.802 | 0.848 | 0.79% | 0.938 | 0.991 |
| strict threshold (1% of Wikipedia links) | 0.974 | 0.674 | 0.797 | 0.16% | 0.938 | 0.991 |

In plain words: with the strict threshold the blend almost never raises a false alarm (0.16% of benign URLs) and 97% of
what it flags is phishing, but about a third of the phishing gets through; the max-F1 threshold catches 80% at the cost
of more false alarms.

The strict threshold is the one the app applies when the blend is picked. We set it to flag 1% of links from Wikipedia
citations, which look more like normal links than Kaggle's URLs do. On 2,879 phishing and 5,420 legitimate links from
sites it had never seen, it catches 82.5% of phishing at 1% false alarms.

Two caveats on that 82.5%. It was measured on the 12 December build of the blend; the committed model is a pinned
rebuild from 13 December that scores slightly differently and was not rerun on this benchmark. And the 28% for the
forest comes from a different benchmark (a different sample of phishing links, and Tranco homepages as well as Wikipedia
links), so the
two numbers should not be compared directly.

### Errors

* **False negative:** `hxxps://www[.]formtools[.]com/f/info-1240`. A phishing form on a normal form builder. Nothing in
  the URL is suspicious (forest score 0.035), so the user gets no warning and might fill it in.
* **False positive:** `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt`. Just a file on
  archive.org, but the path is long and full of digits (LR score 0.934). The user gets warned about a safe link.

In total the forest misses 1,061 of 4,638 phishing URLs and gives 952 false alarms on 51,836 benign ones.

### Speed

On a Ryzen 5 PRO 7535U the blend takes 29 s to load, then 60 ms for a single URL or 1.0 ms per URL in batches of 2,000.

## 5. Attack or Defence

We generated synthetic phishing URLs on `.test` and `.example` domains, made 5 variants of each and checked whether a
variant gets past a model that caught the original. We tried three kinds of changes: structure (extra subdomains, other
paths), keywords (swapping words like "login" for neutral ones) and encoding (`%61` instead of `a`).

Then we tried two defences: normalising the URL first (norm-1) and adding synthetic URLs to the training data
(augmentation). The last three columns show how many URLs got past.

| Model | Clean F1 | Structure | Keywords | Encoding |
|:--|:-:|:-:|:-:|:-:|
| LR | 0.658 | 0 / 48 | 56 / 56 | 16 / 32 |
| LR + norm-1 | 0.604 | 0 / 48 | 56 / 56 | 0 / 32 |
| LR + augmentation | 0.656 | 0 / 48 | 56 / 56 | 0 / 32 |
| RF | 0.780 | 0 / 48 | 56 / 56 | 0 / 32 |
| RF + norm-1 | 0.762 | 8 / 48 | 49 / 49 | 0 / 32 |
| RF + augmentation | 0.776 | 5 / 47 | 52 / 52 | 3 / 32 |

In plain words: without a defence no model is fooled by structure changes, every model is fooled by keyword swaps, and
the encoding trick mainly works on plain logistic regression, where both defences stop it.

![Attack success rate per suite, baseline against defended models](docs/figures/lab_asr.png)

* Encoding one character was enough to get half of the detected URLs past LR. norm-1 fixes that, but LR's F1 drops from
  0.658 to 0.604.
* Swapping the keywords beats every model, with or without a defence. These synthetic URLs are short, so the keywords
  are most of what the model has to go on.
* The defences aren't free. Both defended forests can be evaded with structure changes, and the normal forest couldn't.

## 6. Limitations

* **Dataset bias.** Benign and phishing URLs come from different sources, so the model might partly learn the source
  instead of phishing. Kaggle's benign URLs are short and clean, unlike real email links with long tracking tokens,
  which is why the forest flagged 477 of 500 real emails. Expect our test numbers to be better than real use.
* **The `www.` shortcut.** 99.8% of benign URLs started with `https://www.` against 4.3% of phishing. We strip it, but
  other differences between the sources remain (for example how often a URL has a path or a query string), and there
  may be shortcuts we didn't find.
* **Small test behind the blend numbers.** The 82.5% comes from 2,879 phishing and 5,420 legitimate links. Most of the
  phishing is from JPCERT/CC (mostly Japanese brands), only about 130 links are from OpenPhish, and the legitimate side
  is only Wikipedia citations, not email links. Differences of a point or two between models are noise there.
* **No time split,** because the Kaggle URLs have no dates. Newer campaigns might score worse.
* **Clean-looking hosts.** Phishing on a normal-looking or hacked site can't be caught from the URL.
* **Synthetic evasion tests.** The lab uses synthetic URLs and an attacker that doesn't adapt.

## 7. Conclusion and Future Work

A Random Forest on 45 URL features gets an F1 of 0.780 without any leakage, but that didn't carry over to real emails.
More varied data and the n-gram model helped a lot. Keyword swaps are still an open problem.

With six more months we would collect benign links with dates from real emails, add WHOIS and DNS features and test
against an attacker that searches for evasions.

## Installation

Python 3.12 or higher, and Node 20.9+ for the web interface.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -r requirements-blend.txt     # only for the blend
pip install -r requirements-figures.txt   # only for the figures
cd frontend && npm ci && cd ..     # only for the web interface
```

## Dataset Setup

Step-by-step download instructions, links and the final folder layout are in [dataset_links.md](dataset_links.md). In
short, all data goes under `data/` (ignored by git):

1. **Kaggle (required):** sign in to Kaggle, download the
   [dataset](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls), unzip it and put
   `urldata.csv` in `data/raw/kaggle/`.
2. **PhishTank (required):** `python -m ml.acquire fetch phishtank` downloads the current feed into
   `data/raw/phishtank/`; to retrain the blend, copy the file to `data/raw/phishtank-2026-12-09/` as well. PhishTank only
   serves today's feed and we can't share ours, so **the numbers will be a bit different from the report**.
3. **OpenPhish (optional, we can't redistribute it):** `python -m ml.acquire fetch openphish` saves it to
   `data/raw/openphish/feed.txt`.
4. **Extra lists (only to retrain the blend):** `python -m ml.fetch_extra` downloads them into `data/extra/` and checks
   their hashes.

## Usage and Reproducing the Results

### Main results

Seed `20261204`. Training takes about 2 minutes per feature set on 4 cores, evaluation about 20 s. Without `make`, run
the Python commands from the Makefile directly.

```bash
python -m ml.acquire snapshot kaggle --retrieved-at <UTC time>
python -m ml.acquire verify
python -m ml.prepare
python -m ml.split
python -m ml.audit
python -m ml.baseline
make train-all
python -m ml.evaluate      # -> artifacts/results/results_table.md
make lab                   # Section 5 -> artifacts/lab/summary.json
make figures               # -> docs/figures/
```

### The app model

About 30 minutes of downloading and 30 minutes of training.

```bash
python -m ml.fetch_extra
make blend
```

With our 9 December PhishTank file the test fingerprint it printed was `75b2d6f9a86253d9`; with a newly downloaded
file it will differ. Hacker News and Wikipedia are live
sources, so the threshold can move slightly.

### Running the app

Backend:

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Frontend, in a second terminal:

```bash
cd frontend && npm run dev
```

Open http://localhost:3000. If port 8000 is taken, use another `--port` and set `NEXT_PUBLIC_API_BASE` to that address
before starting the frontend. Gmail, Outlook and the Chrome extension are explained in [SETUP.md](SETUP.md).

Tests: `pytest`

More detail on everything we tried is in `docs/experiment_log.md` and `docs/development_history.md`.

## Use of AI Assistants and References

We used Claude Code for a lot of the code. Our decisions on the method are logged in `docs/experiment_log.md`.

**Datasets:** Kaggle Malicious And Benign URLs, PhishTank, OpenPhish, Phishing.Database, JPCERT/CC phishing URL list,
PhreshPhish, Hacker News (Algolia API), Wikipedia external links, Tranco, PhiUSIIL, Common Crawl. Links and licences are
in [dataset_links.md](dataset_links.md).

**Papers:**

* J. Ma, L. K. Saul, S. Savage, G. M. Voelker. *Beyond Blacklists: Learning to Detect Malicious Web Sites from
  Suspicious URLs.* KDD 2009.
* H. Le, Q. Pham, D. Sahoo, S. C. H. Hoi. *URLNet: Learning a URL Representation with Deep Learning for Malicious URL
  Detection.* arXiv:1802.03162, 2018.
* S. Kapoor, A. Narayanan. *Leakage and the reproducibility crisis in machine-learning-based science.* Patterns 4(9), 2023.
* V. Le Pochat, T. Van Goethem, S. Tajalizadehkhoob, M. Korczyński, W. Joosen. *Tranco: A Research-Oriented Top Sites
  Ranking Hardened Against Manipulation.* NDSS 2019.

**Tools:** scikit-learn, pandas, NumPy, tldextract, SHAP, FastAPI, Next.js, matplotlib.

## License

MIT License, see [LICENSE](LICENSE).
