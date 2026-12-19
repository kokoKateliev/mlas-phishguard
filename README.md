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

## 1. Abstract

Phishing links are hard to spot by eye, and one wrong click can give away a password. PhishGuard checks a link from the
text of its URL alone, without opening the page, so it can warn you before you click. We trained on 345,573 benign URLs
from Kaggle and 41,616 phishing URLs from PhishTank, and split them by website so that no site appears in both the
training and the test data. We compare an "always benign" baseline, logistic regression and a Random Forest. The best
model is a Random Forest with 45 URL features. On our main test set it finds 59.1% of the phishing URLs, 77.3% of the
URLs it flags really are phishing, and its F1 score is 0.670. That number depends a lot on which websites end up in the
test set: over four different splits the forest gets F1 0.722 ± 0.036 and logistic regression 0.568 ± 0.023, so the
forest wins every time. The forest didn't work well on real emails, so we trained a second model (the blend) on more
and newer data. On the same test set it gets F1 0.848, and it catches 82.5% of phishing at 1% false alarms on a
separate set of sites it has never seen. We also tested evasion: changing one character with percent-encoding fools logistic regression half of
the time (URL normalisation fixes this), but swapping words like "login" still fools every model. We also built a web scanner and an inbox scanner.

**How to read the numbers.** *Precision* is the share of flagged URLs that really are phishing. *Recall* is the share of
all phishing URLs that get flagged. *F1* combines the two into one number (their harmonic mean, 1.0 is perfect), so a
model can't score well by flagging everything or almost nothing. *FPR* (false-positive rate) is the share of benign URLs
that get flagged by mistake.

## 2. Introduction and Threat Model

### Why we did this

At work we get emails with links all day, and one wrong click can leak company data. At Accedia, where Kaloyan works,
they even send employees fake phishing emails to see who clicks. We wanted something that checks the links for you, so
we built PhishGuard. You can paste a link into it or let it watch your inbox.

It only looks at the text of the URL and never opens the page. We trained on 345,573 benign URLs from Kaggle and 41,616
phishing URLs from PhishTank, removed duplicates and split by domain so the same site is never in both train and test.

Our best model on that split is a Random Forest with 45 features: F1 0.670, precision 0.773, recall 0.591. Logistic
regression gets 0.590. On public link lists the forest did much worse (28% of phishing caught at 1% false alarms), so we
trained a second model, the blend. It combines a Random Forest on more features (66 instead of 45) and more training
data with a model on character n-grams, and catches 82.5% at 1% false alarms on sites it has never seen. The 28% and the
82.5% come from a benchmark that is different from the main test set, so they show the direction of the gain, not its exact size. In the app the blend
is an option: by default the Scanner's verdict comes from the 45-feature forest, and the Inbox uses a forest adapted to
the user's own mailbox when one has been trained.

We also tried to evade our models. Percent-encoding one character fooled logistic regression half of the time, which
URL normalisation fixes. Replacing words like "login" still fools all of them.

### Problem and threat model

**Problem.** Decide if a URL is phishing from the text alone, so it can be checked before anyone clicks.

**Threat model.** The attacker runs a phishing campaign and picks the URL: subdomains, path, words, encoding. They can
try variants against the scanner and see the verdict, and they know we only look at the URL. They can't change our
model or training data, so poisoning is out of scope.

A false negative is worse, because someone might type their password into a fake page. False positives still matter:
if we warn all the time people stop reading the warnings. So we report one threshold that maximises F1 and one that caps
false positives at 1%, both picked on validation.

**Objectives (what we built).**

* A benchmark without leakage, with logistic regression and a Random Forest against a baseline
* An evasion test with two defences
* A web scanner, an inbox scanner for Gmail and Outlook, and a Chrome extension for alerts

## 3. Related Work

* **Ma et al. (KDD 2009)** were among the first to classify URLs without looking at the page, using words in the URL
  and host information. We use the same idea but only lexical features, since we don't want to do WHOIS or DNS lookups
  for every link.
* **URLNet (Le et al., 2018)** learns the URL straight from its characters and words with a neural network. We didn't
  train a neural network, but our blend has a similar part: a model on character n-grams.
* **Kapoor and Narayanan (2023)** show how leakage makes ML results look better than they are. That's why we split by
  domain and strip `https://www.` before looking at any feature.

## 4. Data and Method

### Data

| Source | Used for | Size | Date of the data |
|:--|:--|--:|:--|
| [Kaggle](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | benign URLs | 345,573 | downloaded 4 Dec 2026, the file has no dates itself |
| [PhishTank](https://phishtank.org/) (live feed) | phishing, main results and blend model | 41,616 | feed of 9 Dec 2026 (the feed changes daily, see Usage) |
| [OpenPhish](https://openphish.com/) | external check only | 29 usable | feed of 5 Dec 2026 |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | phishing, blend model | see [dataset_links.md](dataset_links.md) | file last changed 22 Dec 2025 |
| [JPCERT/CC phishurl-list](https://github.com/JPCERTCC/phishurl-list) | phishing, blend model | see [dataset_links.md](dataset_links.md) | monthly files, Jan 2025 to Jun 2026 for training |
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) | phishing and benign, blend model | see [dataset_links.md](dataset_links.md) | Jul 2024 to Sep 2025 |
| [Hacker News API](https://hn.algolia.com/api) | benign, blend model | see [dataset_links.md](dataset_links.md) | links submitted before 10 Dec 2026 |
| [Wikipedia API](https://en.wikipedia.org/w/api.php) | benign, blend threshold and test | see [dataset_links.md](dataset_links.md) | fetched Dec 2026 (live, so it changes) |
| [Tranco](https://tranco-list.eu/list/GQ5JK) | popularity feature | top 1M domains | list `GQ5JK`, downloaded 9 Dec 2026 |

The Common Crawl index (crawl `CC-MAIN-2026-47`) and PhiUSIIL were only used in an experiment that we didn't keep, so
they aren't in the table. They are in [dataset_links.md](dataset_links.md).

Every source, with its link, licence and local file, is listed in [dataset_links.md](dataset_links.md).

10.7% of the main dataset is phishing. We don't use Kaggle's "malicious" rows, because they mix phishing with malware
and defacement.

One thing almost ruined the dataset: 99.8% of the benign URLs started with `https://www.` and only 4.3% of the phishing
URLs did. A model could just learn the prefix, so we strip the scheme and `www.` before deduplicating and extracting
features.

### Split

We split by registrable domain with seed 20261204 (70/15/15). The split script checks that no URL, host or domain is in
more than one partition.

| Partition | URLs | Benign | Phishing |
|:--|--:|--:|--:|
| train | 274,250 | 241,902 | 32,348 |
| validation | 56,471 | 51,836 | 4,635 |
| test | 56,468 | 51,835 | 4,633 |

Slide 02_01 says a single test score is one draw and should come with a mean ± std over seeds or folds. So we repeated
the experiment with three more split seeds (see Section 5) and put a bootstrap interval on the main test score.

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

## 5. Results

Test set of the split above (seed 20261204), scored once, thresholds picked on validation. Section 5.1 shows how much
these numbers move with other splits.

| Model | Threshold | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC |
|:--|:--|:-:|:-:|:-:|:-:|:-:|:-:|
| Baseline | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | max F1 | 0.630 | 0.554 | 0.590 | 2.91% | 0.619 | 0.906 |
| Logistic regression | 1% FPR | 0.797 | 0.334 | 0.471 | 0.76% | 0.619 | 0.906 |
| **Random forest** | max F1 | 0.773 | 0.591 | **0.670** | 1.55% | **0.742** | **0.930** |
| Random forest | 1% FPR | 0.883 | 0.317 | 0.467 | 0.38% | 0.742 | 0.930 |

The forest wins. Accuracy isn't in the table because the baseline already gets 0.918.

In plain words: at its best threshold the forest finds 59% of phishing URLs while wrongly flagging 1.6% of benign ones,
clearly ahead of logistic regression; with the stricter 1% FPR threshold both models raise fewer false alarms but miss
about two thirds of the phishing. The 1% FPR threshold is picked on validation, so on the test set the real FPR is
0.4% (forest) and 0.8% (logistic regression).

![Confusion matrices of the random forest on the test partition](docs/figures/confusion_matrix.png)

![Precision-recall curves on the test partition](docs/figures/pr_curves.png)

We also removed feature groups one at a time. Using only the host, so without path and query, hurts most (−0.223 F1 for
the forest, −0.247 for logistic regression), so most of the signal is not in the domain. Removing the structure features
costs −0.103 (forest), removing the entropy features −0.024. Removing the keywords changes the forest by +0.019 and
logistic regression by −0.021, which is inside the noise of Section 5.1, so we can't say the keywords help.

![Change in test F1 when one feature group is removed](docs/figures/ablation.png)

### 5.1 How much does the split matter?

The main split gives the forest F1 0.670, but that is one draw. We repeated split, training and evaluation with three
more seeds (`python -m ml.repeats`, full features, max-F1 threshold, test partition):

| Seed | LR precision | LR recall | LR F1 | RF precision | RF recall | RF F1 |
|--:|:-:|:-:|:-:|:-:|:-:|:-:|
| 20261204 (main) | 0.630 | 0.554 | 0.590 | 0.773 | 0.591 | 0.670 |
| 1 | 0.795 | 0.453 | 0.577 | 0.759 | 0.728 | 0.743 |
| 2 | 0.781 | 0.408 | 0.536 | 0.826 | 0.688 | 0.750 |
| 3 | 0.771 | 0.452 | 0.570 | 0.794 | 0.666 | 0.724 |
| **mean ± std** | 0.744 ± 0.077 | 0.467 ± 0.062 | 0.568 ± 0.023 | 0.788 ± 0.029 | 0.668 ± 0.057 | **0.722 ± 0.036** |

The forest beats logistic regression on every split, but the size of the gap and the F1 itself move a lot. The main seed
happens to be the hardest of the four for the forest. A bootstrap over whole domains (1000 draws) puts a 95% interval of
[0.590, 0.736] around the forest's 0.670 and [0.476, 0.682] around the 0.590 of logistic regression. This is also why
the grouped cross-validation scores vary so much between folds (forest F1 0.36, 0.79 and 0.82 at threshold 0.5): a few
big domains and platforms end up together in one fold. Because of this, differences of a few points between models on one
split, like the keyword ablation, shouldn't be trusted.

### The blend model

The forest looked good here but flagged 477 of 500 emails in a real mailbox, and on public link lists it caught only
28% of phishing at 1% false alarms. That's why we trained the blend. It is scored on the same test set as the table above (same data and split), after
training on the same training partition plus extra links from other sources (only from domains that are not in the
validation or test partition). So these numbers can be compared directly with the table above.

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

* **False negative:** `hxxps://exploreuphold[.]zapier[.]app/`. A phishing page on a builder platform. The URL is short
  and clean (forest score 0.095, threshold 0.32), so the user gets no warning and might fill it in. Builder and hosting
  platforms are where our models miss the most.
* **False positive:** `hxxps://www[.]berlin-north-dakota[.]apartmenthomeliving[.]com/`. A normal home page, but the host
  has a long hyphenated subdomain (forest score 0.395, LR 0.555). The user gets warned about a safe link.

In total the forest misses 1,894 of 4,633 phishing URLs and gives 806 false alarms on 51,835 benign ones.

### Speed

On a Ryzen 5 PRO 7535U the blend takes 29 s to load, then 60 ms for a single URL or 1.0 ms per URL in batches of 2,000.

## 6. Attack or Defence

We generated synthetic phishing URLs on `.test` and `.example` domains, made 5 variants of each and checked whether a
variant gets past a model that caught the original. We tried three kinds of changes: structure (extra subdomains, other
paths), keywords (swapping words like "login" for neutral ones) and encoding (`%61` instead of `a`).

Then we tried two defences: normalising the URL first (norm-1) and adding synthetic URLs to the training data
(augmentation). The last three columns show how many URLs got past.

| Model | Clean F1 | Structure | Keywords | Encoding |
|:--|:-:|:-:|:-:|:-:|
| LR | 0.590 | 0 / 48 | 56 / 56 | 16 / 32 |
| LR + norm-1 | 0.551 | 1 / 48 | 56 / 56 | 0 / 32 |
| LR + augmentation | 0.588 | 0 / 48 | 56 / 56 | 16 / 32 |
| RF | 0.670 | 15 / 48 | 21 / 21 | 7 / 32 |
| RF + norm-1 | 0.669 | 7 / 48 | 42 / 42 | 0 / 32 |
| RF + augmentation | 0.711 | 2 / 48 | 51 / 51 | 0 / 32 |

The numbers are "got past / detected before the change", so the bottom of the fraction differs: the forest only detects
21 of the 56 keyword originals to start with.

In plain words: without a defence structure changes only fool the forest (15 of 48), every model is fooled by keyword
swaps, and encoding fools logistic regression half of the time and the forest a bit (7 of 32). Both defences fix the
encoding problem of the forest, but augmentation doesn't help logistic regression.

![Attack success rate per suite, baseline against defended models](docs/figures/lab_asr.png)

* Encoding one character was enough to get half of the detected URLs past LR. norm-1 fixes that (0 of 32), but LR's F1
  drops from 0.590 to 0.551. For the forest norm-1 costs nothing (0.670 to 0.669) and stops all encoding tricks.
* Swapping the keywords beats every model, with or without a defence. These synthetic URLs are short, so the keywords
  are most of what the model has to go on.
* Augmentation helps the forest most: structure evasions go from 15 to 2 of 48 and the clean F1 even goes up to 0.711.
  It does nothing for logistic regression's encoding problem.
* The defences aren't free for logistic regression: norm-1 loses 0.039 F1 and lets one structure variant through.

## 7. Limitations

* **Dataset bias.** Benign and phishing URLs come from different sources, so the model might partly learn the source
  instead of phishing. Kaggle's benign URLs are short and clean, unlike real email links with long tracking tokens,
  which is why the forest flagged 477 of 500 real emails. Expect our test numbers to be better than real use.
* **The `www.` shortcut.** 99.8% of benign URLs started with `https://www.` against 4.3% of phishing. We strip it, but
  other differences between the sources remain (for example how often a URL has a path or a query string), and there
  may be shortcuts we didn't find.
* **Small test behind the blend numbers.** The 82.5% comes from 2,879 phishing and 5,420 legitimate links. Most of the
  phishing is from JPCERT/CC (mostly Japanese brands), only about 130 links are from OpenPhish, and the legitimate side
  is only Wikipedia citations, not email links. Differences of a point or two between models are noise there.
* **One split decides a lot.** The main split gives the forest F1 0.670 and the other three give 0.72 to 0.75
  (Section 5.1). We report the main seed because we fixed it before looking at any result, not because it is typical.
* **No time split,** because the Kaggle URLs have no dates. Newer campaigns might score worse.
* **Clean-looking hosts.** Phishing on a normal-looking or hacked site can't be caught from the URL.
* **Synthetic evasion tests.** The lab uses synthetic URLs and an attacker that doesn't adapt.

## 8. Conclusion and Future Work

A Random Forest on 45 URL features gets an F1 of 0.670 on our main split (0.722 ± 0.036 over four splits) without any
leakage, but that didn't carry over to real emails.
More varied data and the n-gram model helped a lot. Keyword swaps are still an open problem.

With six more months we would collect benign links with dates from real emails, add WHOIS and DNS features and test
against an attacker that searches for evasions.

## Quick start

Short version, the details are in the sections below. There is no data in this repository: you download it yourself
(links in [dataset_links.md](dataset_links.md)). You need Python 3.12+, Node 20.9+ and a Kaggle login.

1. **Install:** make a venv, run `pip install -r requirements.txt`, and run `npm ci` in `frontend/`.
2. **Get the data:** download Kaggle's `urldata.csv` by hand into `data/raw/kaggle/`, then run
   `python -m ml.acquire fetch phishtank` for the phishing URLs.
3. **Train the models:** run `ml.acquire snapshot kaggle`, `ml.prepare`, `ml.split` and `python -m ml.train
   --feature-set full` (about 10 minutes). The other feature sets and the blend model are only needed for the tables.
4. **Use it:** start the backend and the frontend (see "Running the app"), open http://localhost:3000 and paste a link
   into the Scanner.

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
   `data/raw/phishtank/` and records its hash. PhishTank only serves today's feed and its terms don't allow us to
   share a copy, so every download is a bit different (see "What you should see" below). To retrain the blend, copy the
   file to `data/raw/phishtank-2026-12-09/` as well.
3. **OpenPhish (optional):** `python -m ml.acquire fetch openphish` saves it to
   `data/raw/openphish/feed.txt`.
4. **Extra lists (only to retrain the blend):** `python -m ml.fetch_extra` downloads them into `data/extra/` and checks
   their hashes.

## Usage and Reproducing the Results

### Main results

Seed `20261204`. Training takes about 5 minutes per feature set on our laptops (25 minutes for all five), evaluation
about 25 s. On Windows, run `set PYTHONIOENCODING=utf-8` first, otherwise the evaluation crashes while printing the Δ
sign (the results file is still written). Without `make`, run
the Python commands from the Makefile directly.

```bash
python -m ml.acquire snapshot kaggle --retrieved-at 2026-12-04T17:18:50Z
python -m ml.acquire verify
python -m ml.prepare
python -m ml.split
python -m ml.audit
python -m ml.baseline
make train-all                 # without make: python -m ml.train --feature-set full (then host_only, no_keywords,
                               # no_entropy, no_structure)
python -m ml.evaluate      # -> artifacts/results/results_table.md
make lab                   # Section 6 -> artifacts/lab/summary.json (about 6 minutes more; needs make, or
                               # run python -m ml.defenses and python -m ml.lab summary)
make figures               # -> docs/figures/
```

**What you should see.** The Kaggle file is fixed (sha256 starts with `e40f2383fb35`, `ml.acquire verify` checks it).
PhishTank is not: it is a live feed, so a new download has different phishing URLs (today's feed shares about 96% of
its URLs with our 9 Dec file), a different split and different numbers. Section 5 is from our 9 Dec download. We ran the
same commands from a fresh clone on three different downloads, full features, max-F1 threshold, test partition:

| PhishTank feed | Phishing URLs kept | RF F1 | LR F1 |
|:--|--:|:-:|:-:|
| 4 Dec 2026 | 41,689 | 0.780 | 0.658 |
| 9 Dec 2026 (Section 5) | 41,616 | 0.670 | 0.590 |
| 19 Dec 2026 | 41,034 | 0.771 | 0.623 |

So with a new download expect a forest F1 between about 0.67 and 0.78 and logistic regression between 0.59 and 0.66,
with the forest ahead, which is the same spread as in Section 5.1. With the same input files the pipeline gives the
same output: we trained the models twice on the 9 Dec data and got files with the same SHA-256, and the pinned versions
are in `requirements.txt` (another CPU or Python version can move the last digits of a score). `artifacts/` has the
results of our run for comparison.

**Split seeds (Section 5.1).** This trains the full-feature models on three more splits, about 10 minutes per seed. The
output is `artifacts/results/repeats.md`:

```bash
python -m ml.repeats --seeds 1 2 3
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

The app is the main part of the project: you paste a link and it scores it with the trained models. Do this from the
repository root, with the venv active and `npm ci` done in `frontend/`.

1. **Train at least the full-feature models** (see above), otherwise the app only shows demo scores. For a quick look
   without training you can start the backend in demo mode: `PHISHGUARD_ENABLE_MOCK=1` (PowerShell:
   `$env:PHISHGUARD_ENABLE_MOCK = "1"`). Demo scores are fake and only show the interface.
2. **Backend:**

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

3. **Frontend,** in a second terminal:

```bash
cd frontend && npm run dev
```

4. Open http://localhost:3000, type a link in the **Scanner** (for example `https://example.com`) and press **Analyze**.
   You get a verdict and the score of every model that is trained. The **Inbox** page scans the links in an email
   (upload a `.eml` file) or in a mailbox you connect, and the **Extension** page explains the Chrome extension that
   warns about suspicious emails. Gmail, Outlook and the extension are explained in [SETUP.md](SETUP.md).

If port 8000 is taken, use another `--port` and set `NEXT_PUBLIC_API_BASE` to that address before starting the
frontend. Keep the frontend on port 3000, because the backend only allows that address.

Tests: `pytest`

More detail on everything we tried is in `docs/experiment_log.md` and `docs/development_history.md`.

## Use of AI Assistants and References

We used an AI assistant (Claude Code) for a lot of the code: the data pipeline, the training and evaluation scripts, the
backend, the web interface, the Chrome extension and the tests, and it helped with drafting the README. We chose the
topic, the split, the models and the experiments ourselves, ran everything, and checked the numbers in this README
against the files in `artifacts/`. Who did which part, and where the AI helped, is in `docs/contribution_log.md`. Our
reasons for the method choices are in `docs/experiment_log.md`.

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
