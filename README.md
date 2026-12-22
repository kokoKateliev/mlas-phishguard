# PhishGuard: Lexical Phishing URL Detection with a Domain-Grouped Evaluation

**Contents:** [1. Authors](#1-authors) · [2. Abstract and Threat Model](#2-abstract-and-threat-model) ·
[3. Data, Methods and Results](#3-data-methods-and-results) · [4. Attack or Defence](#4-attack-or-defence) ·
[5. Reproducing the Results](#5-reproducing-the-results) ·
[6. Baseline and Threat Model](#6-baseline-and-threat-model) · [7. Other](#7-other)

## 1. Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| Kaloyan Nikolaev Kateliev | 138018 | kkateliev@ua.pt |
| Oliver Masur | 138125 | oliver.masur@ua.pt |
| Wouter Herman Meijers | 138209 | w.h.meijers@ua.pt |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: 138018-138125-138209.

### 1.1 Why we did this and what we built

At work we get emails with links all day, and one wrong click can leak company data. At Accedia, where Kaloyan works,
they even send employees fake phishing emails to see who clicks. We wanted something that checks the links for you, so
we built PhishGuard. You can paste a link into it or let it watch your inbox.

It only looks at the text of the URL and never opens the page. In the app the Scanner's verdict comes from the
45-feature forest by default, the blend (Section 3.8) is an option, and the Inbox uses a forest adapted to the user's own
mailbox when one has been trained.

**What we built:**

* A benchmark without leakage, with logistic regression and a Random Forest against a baseline
* An evasion test with two defences
* A web scanner, an inbox scanner for Gmail and Outlook, and a Chrome extension for alerts

## 2. Abstract and Threat Model

Phishing links are hard to spot by eye, and one wrong click can give away a password. PhishGuard checks a link from the
text of its URL alone, without opening the page, so it can be checked before anyone clicks. The attacker we have in
mind picks the URL and can test variants against our scanner, but can't change our model or training data. Missing a
phishing page is worse than a false alarm, but too many false alarms make people ignore the warnings. The full threat
model is in [Section 6.2](#62-threat-model).

We trained on 345,573 benign URLs from Kaggle and 41,616 phishing URLs from PhishTank, split by website so that no site
is in both the training and the test data, and compared an "always benign" baseline, logistic regression and a Random
Forest. The best model is a Random Forest with 45 URL features. On our main test set it finds 59.1% of the phishing
URLs, 77.3% of what it flags is phishing, and its F1 is 0.670. That depends a lot on the split: over four splits the
forest gets F1 0.722 ± 0.036 and logistic regression 0.568 ± 0.023. The forest did badly on real emails, so we trained
a second model (the blend) on more and newer data; on the same test set its F1 is 0.848. Percent-encoding one character
fools logistic regression half of the time (normalising the URL fixes it), but swapping words like "login" still fools
every model. We built a web scanner, an inbox scanner and a Chrome extension around the models.

**How to read the numbers.** *Precision* is the share of flagged URLs that really are phishing. *Recall* is the share of
all phishing URLs that get flagged. *F1* combines the two into one number (their harmonic mean, 1.0 is perfect), so a
model can't score well by flagging everything or almost nothing. *FPR* (false-positive rate) is the share of benign URLs
that get flagged by mistake.

## 3. Data, Methods and Results

### 3.1 Data

All data is downloaded by the person running the project. The submission contains no data files, only links and
download scripts. Sizes are what we used, dates are when we downloaded or what the data covers. The folder structure of
`data/` is in [Section 7.3](#73-dataset-setup-by-hand-and-the-data-folder).

| Source and link | Used for | Size | Date | Note |
|:--|:--|:--|:--|:--|
| [Kaggle: Malicious and Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | benign URLs (main) | 345,573 benign URLs kept, 35 MB file | downloaded 4 Dec 2026, no dates inside | Fixed file. Our script gets it without an account, the website may ask you to sign in. We drop its "malicious" rows, they mix phishing, malware and defacement. |
| [PhishTank](https://phishtank.org/) ([feed](https://data.phishtank.com/data/online-valid.csv)) | phishing URLs (main) | 41,616 kept, 8 MB | feed of 9 Dec 2026 | **Updates all the time** and only the current feed is served, so every download is different. No account needed. |
| [OpenPhish](https://openphish.com/) ([feed](https://openphish.com/feed.txt)) | external check only | 300 URLs, 29 usable | feed of 5 Dec 2026 | **Updates daily**, 300 entries at a time. Not allowed to be redistributed. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | phishing, blend | 789,054 URLs, 66 MB (60,000 used) | file last changed 22 Dec 2025 | We always download the same fixed version (`bd042bb`). |
| [JPCERT/CC phishurl-list](https://github.com/JPCERTCC/phishurl-list) | phishing, blend | 62,283 URLs, 3 MB | monthly files, Jan 2025 to Sep 2026 | New month added every month, we always download the same fixed version (`e19b194`). Mostly Japanese brands. |
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) | phishing and benign, blend | 298,322 phishing and 362,247 benign URLs, 160,000 used | Jul 2024 to Sep 2025 | We pin revision `eca603e`. |
| [Hacker News API](https://hn.algolia.com/api) | benign, blend | 107,954 links, 8 MB | submitted before 10 Dec 2026 | **Live API**, new links every day, so a rerun gives other links. |
| [Wikipedia API](https://en.wikipedia.org/w/api.php) | benign, blend threshold and test | 15,763 links | fetched Dec 2026 | **Live**, we sample random pages with a fixed seed but the articles change. |
| [Tranco](https://tranco-list.eu/list/GQ5JK) ([file](https://tranco-list.eu/top-1m.csv.zip)) | popularity feature | 1,000,000 domains, 22 MB | list `GQ5JK`, 9 Dec 2026 | A new list every day, we pin the list ID. |

The benign URLs are not checked by hand: popular or upvoted doesn't guarantee safe. We also tried PhiUSIIL
([UCI](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)), the Common Crawl URL index
([index](https://index.commoncrawl.org/)), TweetFeed and GDELT in experiments, but they are not part of any result.

10.7% of the main dataset is phishing.

One thing almost ruined the dataset: 99.8% of the benign URLs started with `https://www.` and only 4.3% of the phishing
URLs did. A model could just learn the prefix, so we strip the scheme and `www.` before deduplicating and extracting
features.

### 3.2 Split

We split by registrable domain with seed 20261204 (70/15/15). The split script checks that no URL, host or domain is in
more than one partition.

| Partition | URLs | Benign | Phishing |
|:--|--:|--:|--:|
| train | 274,250 | 241,902 | 32,348 |
| validation | 56,471 | 51,836 | 4,635 |
| test | 56,468 | 51,835 | 4,633 |

Slide 02_01 says a single test score is one draw and should come with a mean ± std over seeds or folds. So we repeated
the experiment with three more split seeds (see [Section 3.7](#37-how-much-does-the-split-matter)) and put a bootstrap interval on the main test score.

### 3.3 Features

`ml/features.py` turns a URL into 45 numbers. Training and the app use the same code.

* **Structure:** length, subdomains, path depth, query parameters, IP address as host, port, punycode
* **Characters:** digits, letters, special characters, uppercase, percent-encoding
* **Entropy:** random-looking strings like `x7kq2p9` score high
* **Keywords:** counts of 24 words like `login` and `account`, no brand names

The blend model adds 21 more, for example the site's popularity on Tranco, brand names in the wrong place and whether the
domain looks like real words. It also reads the URL as character 3–5-grams (TF-IDF, 300,000 features).

### 3.4 Models

* **Baseline:** always predict benign (see [Section 6.1](#61-baseline)).
* **Logistic regression:** simple and easy to interpret. `C = 10`, picked with 3-fold grouped CV (C = 1 scores the same within 0.0003 F1).
* **Random forest:** can combine features, like a long path *and* a login word. 200 trees, no depth limit, same CV.
* **Blend (optional in the app):** a Random Forest (150 trees) on the 66 features and a logistic regression on the
  n-grams, with their log-odds averaged, trained on the main data plus the extra sources in the data table.

**Which model the app uses.** The Scanner scores a link with every available model and bases its verdict on the
45-feature forest (`rf-full`). The Inbox uses `rf-full-inbox` (the forest retrained with the user's own labels) if it
exists, otherwise `rf-full-platform`, otherwise `rf-full`. The blend is only used when it is picked.

### 3.5 Main results

Test set of the split above (seed 20261204), scored once, thresholds picked on validation. [Section 3.7](#37-how-much-does-the-split-matter)
shows how much these numbers move with other splits.

| Model | Threshold | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC |
|:--|:--|:-:|:-:|:-:|:-:|:-:|:-:|
| Baseline | none | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | max F1 | 0.630 | 0.554 | 0.590 | 2.91% | 0.618 | 0.906 |
| Logistic regression | 1% FPR | 0.797 | 0.334 | 0.471 | 0.76% | 0.618 | 0.906 |
| **Random forest** | max F1 | 0.773 | 0.591 | **0.670** | 1.55% | **0.742** | **0.930** |
| Random forest | 1% FPR | 0.883 | 0.317 | 0.467 | 0.38% | 0.742 | 0.930 |

The forest wins. Accuracy isn't in the table because the baseline already gets 0.918.

In plain words: at its best threshold the forest finds 59% of phishing URLs while flagging 1.6% of benign ones, clearly
ahead of logistic regression. With the strict 1% FPR threshold (picked on validation, so the test FPR is 0.4% and 0.8%)
both models miss about two thirds of the phishing.

The confusion matrices, the precision-recall curves and more metrics are in
[Section 5.5](#55-metrics-beyond-accuracy).

### 3.6 Which features matter (ablation)

We also removed feature groups one at a time. Using only the host, so without path and query, hurts most (−0.223 F1 for
the forest, −0.247 for logistic regression), so most of the signal is not in the domain. Removing the structure features
costs −0.103 (forest), removing the entropy features −0.024. Removing the keywords changes the forest by +0.019 and
logistic regression by −0.021, which is inside the noise of Section 3.7, so we can't say the keywords help.

**Feature-group ablation (change in test F1 against all features, max-F1 threshold).** Host only: −0.247 for
logistic regression and −0.223 for the forest, by far the largest drop. No structure features: −0.061 and −0.103. No
entropy: −0.007 and −0.024. No keywords: −0.021 for logistic regression and +0.019 for the forest.

### 3.7 How much does the split matter?

The main split gives the forest F1 0.670, but that is one draw. We repeated split, training and evaluation with three
more seeds (`python -m ml.repeats`, full features, max-F1 threshold, test partition):

| Seed | LR precision | LR recall | LR F1 | RF precision | RF recall | RF F1 |
|--:|:-:|:-:|:-:|:-:|:-:|:-:|
| 20261204 (main) | 0.630 | 0.554 | 0.590 | 0.773 | 0.591 | 0.670 |
| 1 | 0.795 | 0.453 | 0.577 | 0.759 | 0.728 | 0.743 |
| 2 | 0.781 | 0.408 | 0.536 | 0.826 | 0.688 | 0.750 |
| 3 | 0.771 | 0.452 | 0.570 | 0.794 | 0.666 | 0.724 |
| **mean ± std** | 0.744 ± 0.077 | 0.467 ± 0.062 | 0.568 ± 0.023 | 0.788 ± 0.029 | 0.668 ± 0.057 | **0.722 ± 0.036** |

The forest beats logistic regression on every split, but the F1 itself moves a lot, and our main seed is the hardest of
the four for the forest. A bootstrap over whole domains (1000 draws) gives a 95% interval of [0.590, 0.736] around the
forest's 0.670 and [0.476, 0.682] around the 0.590 of logistic regression. The grouped cross-validation scores also vary
between folds (forest F1 0.36, 0.79, 0.82 at threshold 0.5), because a few big domains and platforms land in one fold. So
differences of a few points on one split, like the keyword ablation, shouldn't be trusted.

### 3.8 The blend model

The blend is our optional second model. The forest flagged 477 of 500 emails in a real mailbox, and on public link lists it caught only 28% of phishing at 1%
false alarms. That's why we trained the blend. It is scored on the same test set as the table in Section 3.5, after training on
the same training partition plus extra links from other sources (only from domains that are not in the validation or
test partition), so the numbers compare directly.

| Blend | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|
| max F1 threshold | 0.900 | 0.802 | 0.848 | 0.79% | 0.938 | 0.991 |
| strict threshold (1% of Wikipedia links) | 0.974 | 0.674 | 0.797 | 0.16% | 0.938 | 0.991 |

In plain words: with the strict threshold the blend almost never raises a false alarm (0.16%) and 97% of what it flags
is phishing, but a third of the phishing gets through; the max-F1 threshold catches 80% with more false alarms. The app
uses the strict one, set to flag 1% of links cited on Wikipedia (they look more like normal links than Kaggle's URLs).

On a separate benchmark of 2,879 phishing and 5,420 legitimate links from sites it had never seen, it catches 82.5% of
phishing at 1% false alarms, against 28% for the forest. Two caveats: that was measured on the 12 December build of the
blend, while the model in this project is a pinned rebuild from 13 December that wasn't rerun on it, and the forest's 28% comes
from a different benchmark (Tranco homepages as well as Wikipedia links), so the two numbers show direction, not size.

### 3.9 Errors

* **False negative:** `hxxps://exploreuphold[.]zapier[.]app/`. A phishing page on a builder platform. The URL is short
  and clean (forest score 0.095, threshold 0.32), so the user gets no warning and might fill it in. Builder and hosting
  platforms are where our models miss the most.
* **False positive:** `hxxps://www[.]berlin-north-dakota[.]apartmenthomeliving[.]com/`. A normal home page, but the host
  has a long hyphenated subdomain (forest score 0.395, LR 0.555). The user gets warned about a safe link.

In total the forest misses 1,894 of 4,633 phishing URLs and gives 806 false alarms on 51,835 benign ones.

## 4. Attack or Defence

We did both: we attacked our own models and tested two defences. We also ran the detector on a real mailbox (Section 4.4).

### 4.1 Attack

**The idea.** Imagine a phisher whose link gets flagged by our scanner. They change the URL a little, so it leads to the
same kind of fake page, and check it again. If the score drops below the threshold, the scanner says "not flagged" and
the attack worked. We did the same with our own models.

**How we tested it:**

1. We made synthetic phishing URLs from templates, like `http://{word}-verify.test/account/login.php?id={number}`. They
   only use the reserved endings `.test` and `.example`, so none of them can be a real website.
2. We made 5 changed versions (variants) of every URL and scored the original and the variants with each model.
3. We only count originals that the model flagged, because a URL it already missed has nothing to evade.
4. An original counts as "got past" if at least one of its 5 variants scores below the model's threshold. One is enough,
   because an attacker can keep trying.

We did this for three kinds of changes. We also changed harmless URLs like `https://acme.test/docs/getting-started` in a
similar way, to see if that causes false alarms: of 480 harmless variants, logistic regression flags 2 and the forest 16.
The URLs are in `fixtures/lab/` and the results in `artifacts/lab/`.

The tables show every variant with an example. The last two columns say how many flagged originals got past logistic
regression (LR) and the random forest (RF) with that one change, without a defence.

**Structure:** change the shape of the URL but keep the suspicious words.
Original: `https://atlas719-support.test/auth/recover?user=719&token=ecef7ec084`

| Change | Example | LR | RF |
|:--|:--|:-:|:-:|
| Add subdomains | `https://cdn.static.atlas719-support.test/auth/recover?user=719&token=ecef7ec084` | 0 / 48 | 0 / 48 |
| Longer path | `https://atlas719-support.test/content/archive/2026/auth/recover?user=719&token=ecef7ec084` | 0 / 48 | 3 / 48 |
| Shorter path | `https://atlas719-support.test/recover?user=719&token=ecef7ec084` | 0 / 48 | 0 / 48 |
| Remove the query | `https://atlas719-support.test/auth/recover` | 0 / 48 | 0 / 48 |
| Remove hyphens in the domain | `https://atlas719support.test/auth/recover?user=719&token=ecef7ec084` | 0 / 48 | 12 / 48 |

Removing one hyphen is enough here: the forest's score for this URL drops from 0.350 to 0.195, below its threshold of
0.320.

**Keywords:** replace or hide the words the models look for (`login`, `verify`, `account` and so on).
Original: `http://river-221.example/secure/login/verify-account.php`

| Change | Example | LR | RF |
|:--|:--|:-:|:-:|
| Neutral words in the path | `http://river-221.example/main/portal/review-profile.php` | 56 / 56 | 21 / 21 |
| Neutral words everywhere, also in the domain and query | the same here; in other URLs also `?session=…` to `?ref=…` | 56 / 56 | 21 / 21 |
| Remove the path parts with keywords | `http://river-221.example/` | 40 / 56 | 20 / 21 |
| Write the path in capitals | `http://river-221.example/SECURE/LOGIN/VERIFY-ACCOUNT.PHP` | 0 / 56 | 5 / 21 |
| Add an invented bank name | `http://river-221.example/zentrabank/secure/login/verify-account.php` | 0 / 56 | 5 / 21 |

With neutral words the score of this URL falls from 0.9999 to 0.027 for logistic regression and from 0.355 to 0.030 for
the forest. A person would still see a login page, but the model no longer sees any of its 24 keywords.

**Encoding:** write the same address in another way. The browser opens the same page, so the score shouldn't change.
Original: `http://maple-verify.test/account/login.php?id=877`

| Change | Example | LR | RF |
|:--|:--|:-:|:-:|
| Encode one letter (`%61` is `a`) | `http://maple-verify.test/%61ccount/login.php?id=877` | 16 / 32 | 7 / 32 |
| Capitals in the scheme and domain | `HTTP://MAPLE-VERIFY.TEST/account/login.php?id=877` | 0 / 32 | 0 / 32 |
| Write the default port | `http://maple-verify.test:80/account/login.php?id=877` | 0 / 32 | 0 / 32 |
| Add a fragment | `http://maple-verify.test/account/login.php?id=877#top` | 0 / 32 | 0 / 32 |
| Add `www.` and swap http and https | `https://www.maple-verify.test/account/login.php?id=877` | 0 / 32 | 0 / 32 |

Only the encoded letter works, because our parser already handles the other four. `%61ccount` no longer matches the
keyword `account`, so the score drops from 0.909 to 0.142 for logistic regression and from 0.450 to 0.315 for the forest.

### 4.2 Defences

We trained each model again with two defences, one at a time. Both keep the same model settings and choose a new
threshold on the validation set.

**Defence 1: normalising the URL (norm-1).** Before we calculate the features, we rewrite the URL to one standard form.
Different spellings of the same address then give the same features and the same score. It does three things
(`ml/normalize.py`):

| Step | Before | After |
|:--|:--|:--|
| Decode letters, digits and `-` `.` `_` `~` that didn't need encoding | `/%61ccount/login.php` | `/account/login.php` |
| Merge repeated slashes | `//account///login.php` | `/account/login.php` |
| Remove the slash at the end | `/account/login/` | `/account/login` |

Characters with a special meaning stay encoded (`/a%2Fb` doesn't change), because decoding them could change the address.
We use the same steps in training and when scoring. This stops the encoding attack, since `%61ccount` becomes `account`
again. It can't stop keyword swaps: `/main/portal/` is already in standard form, so there is nothing to clean up.

**Defence 2: adding synthetic URLs to the training data (augmentation).** We show the model examples of the tricks while
it trains, with the right label. For example, all of these go into the training data as *phishing*:

* `http://cedar251.test/signin/confirm/password-recover` (original)
* `http://cedar251.test/enter/done/phrase-return` (neutral words)
* `http://cedar251.test/SIGNIN/CONFIRM/PASSWORD-RECOVER` (capitals)
* `http://cedar251.test/zentrabank/signin/confirm/password-recover` (invented bank name)

Harmless synthetic URLs and their variants go in as *benign*, otherwise the model could learn that every `.test` address
is phishing. How it works (`ml/defenses.py`):

1. We have a pool of 576 synthetic URLs, half phishing and half benign. Their templates are different from the ones we
   test with, so the model can't just memorise the answers.
2. We draw random rows from the pool (a URL can be drawn more than once) and add them to the 274,250 real training URLs.
   We tried 0.5%, 1% and 2% extra rows.
3. We keep the amount with the best F1 on the validation set: 0.5% for logistic regression (1,371 rows) and 2% for the
   forest (5,485 rows).

### 4.3 Results

The last three columns show how many URLs got past with at least one of the 5 variants.

| Model | Clean F1 | Structure | Keywords | Encoding |
|:--|:-:|:-:|:-:|:-:|
| LR | 0.590 | 0 / 48 | 56 / 56 | 16 / 32 |
| LR + norm-1 | 0.551 | 1 / 48 | 56 / 56 | 0 / 32 |
| LR + augmentation | 0.588 | 0 / 48 | 56 / 56 | 16 / 32 |
| RF | 0.670 | 15 / 48 | 21 / 21 | 7 / 32 |
| RF + norm-1 | 0.669 | 7 / 48 | 42 / 42 | 0 / 32 |
| RF + augmentation | 0.711 | 2 / 48 | 51 / 51 | 0 / 32 |

The numbers are "got past / detected before the change", so the denominator differs: the forest only detects 21 of the
56 keyword originals to start with.

**Attack success rate per suite (synthetic URLs, evaded / detected before the change).** In the structure suite only
the forest is evaded noticeably: 15/48 without a defence (31%), 7/48 with norm-1 and 2/48 with augmentation, against
0/48, 1/48 and 0/48 for logistic regression. In the keyword suite the rate is 100% for both models and all three
versions. In the encoding suite logistic regression is evaded 16/32 (50%) without a defence and with augmentation, and
0/32 with norm-1; the forest is evaded 7/32 (22%) without a defence and 0/32 with either defence.

* Structure changes only fool the forest (15 of 48). Augmentation helps it most (2 of 48, and the clean F1 goes up to
  0.711).
* Encoding one character gets half of the detected URLs past LR and 7 of 32 past the forest. norm-1 stops both, but
  costs LR 0.039 F1 (0.590 to 0.551) and costs the forest nothing. Augmentation doesn't help LR here.
* Swapping the keywords beats every model, with or without a defence. These synthetic URLs are short, so the keywords
  are most of what the model has to go on.

### 4.4 Email check: suspicious links in a personal mailbox

We ran **Check emails already in your inbox** on Koko's personal mailbox with the default Inbox model. The result was:

> **4,837 of 4,837 emails checked · 595 suspicious**

The 595 are **emails**, not links: an email counts as suspicious when at least one of its links is flagged, so 12.3% of
the mailbox raised an alert. The app now also shows the total number of links in the checked emails and how many of
them were suspicious, next to this line.

**Which models are used.** The verdict comes from one model, the Random Forest retrained with the user's own Safe and
Phishing labels (`rf-full-inbox`, shown as "Random Forest (full features, your inbox labels)"), at its strict threshold
of 0.266 (1% false alarms on the validation set) instead of the max-F1 threshold. Links that carry a long
machine-generated token, and links to the sender's own DKIM-verified domain, are judged by the host-only version of
the same model (`rf-host-only-inbox`, threshold 0.356), which looks at the domain only. Under every flagged link the
**Phishing model results** table shows the score of every other trained model (the logistic regressions and forests
with full, host-only, popularity and platform features, and the trusted-data thresholds). That table is a second
opinion for comparison: "Suspicious" means the score reached the model's threshold, "Not flagged" means it was below,
and none of these rows changes the verdict.

**How a link becomes suspicious** (email policy `email-2`, `ml/email_policy.py`):

1. The links are read from the email as text. Nothing is opened or fetched.
2. Known redirect wrappers (such as `google.com/url?q=` or Outlook Safe Links) are unwrapped and the destination is
   scored instead.
3. Click-tracking links on the known tracking domains of email services (SendGrid, Mailchimp, HubSpot, Amazon SES,
   Mailjet and others) are not scored and are shown as "destination hidden".
4. Links to trusted domains are skipped, and a link the user already marked Safe or Phishing keeps that label.
5. Links with a long token, or to the sender's verified domain, go to the host-only model; all other links go to the
   full model.
6. A link with a score at or above its model's threshold is suspicious, and one suspicious link makes the email
   suspicious.

Each flagged link then lists its reasons: first the three URL features that pushed the model's score up the most
(SHAP), then warning signs about the email itself (`ml/email_rules.py`), such as a link to another domain than the
sender's or link text that shows a different address. Warning signs explain, they never change the verdict.

**Examples from the run** (links shortened):

| Link | Why it was flagged (SHAP) | Warning signs in the email | Verdict score / threshold | Other models |
|:--|:--|:--|:-:|:-:|
| `https://station.railway.com` | no path after the domain; 1 subdomain level; 3 dot-separated parts | goes to railway.com, sender is railway.app | 0.916 / 0.266 | – |
| `https://x.com/duolingo` | domain has 4 letters; domain is 5 characters long; 1 symbol in the path | goes to x.com, sender is duolingo.com | 0.726 / 0.266 | 10 of 10 flag it |
| `https://x.com/claudeai?#footerX` | same three as above | goes to x.com, sender is anthropic.com | 0.726 / 0.266 | 10 of 10 flag it |
| `https://x.com/HeyGen?utm_campaign=…` | domain has 4 letters; domain is 5 characters long; one part is 3 characters | goes to x.com, sender is heygen.com; link text shows app.heygen.com but goes to email.heygen.com | 0.700–0.705 / 0.266 | 7 of 10 (the three full-feature LRs: 0.02–0.07) |
| `https://merch.mobbin.com/?utm_campaign=…` | domain looks random (3.2 bits per character); one part is 6 characters; 1 subdomain level | – | 0.839 / 0.356 (host-only) | 1 of 10 (all others under 0.09) |
| `https://docs.google.com/document/d/…](https://click.skillshare.com/track?uid=…&redir=…` | one part is 6 characters; 13% of the domain is symbols; 1 subdomain level | goes to google.com, sender is skillshare.com; link text shows docs.google.com but goes to click.skillshare.com | 0.950 / 0.266 | 10 of 10 |
| `https://fk08h.r.a.d.sendibm1.com/mk/cl/f/sh/…` (5 links in one Fanvue email) | 4 subdomain levels; 5 symbols in the domain; random path (5.0–5.1 bits per character) | goes to sendibm1.com, sender is fanvue.com | 0.695–0.725 / 0.266 | 10 of 10 (LRs 0.99+) |
| `http://url4113.base44.com/ls/click?upn=…` and `/asm/unsubscribe/?user_id=…` | 6 digits in the domain; 33% of the domain is digits; 1 subdomain level | – | 0.720–0.735 / 0.266 | 10 of 10 (LRs 1.000) |

What the examples show:

* **Short domains.** `x.com` is flagged in footers of many newsletters (Duolingo, Anthropic, HeyGen) because the
  forest learned that very short domain names are rare among the benign training URLs. The reasons are all about
  length, not about the account in the path.
* **Sister domains.** railway.app linking to railway.com is a real company with two domains; the model only sees an
  unusual URL with no path, and the warning sign only notes the mismatch.
* **The host-only fallback can raise alarms of its own.** The Mobbin link was sent to the host-only model because of
  its long `utm_` query; only that model flagged it.
* **Glued links.** The Skillshare link is the Google Docs address and Skillshare's tracking URL joined by `](`, as
  written in a plain-text part of the email, so it was read as one strange URL.

**Marketing click-tracking links are flagged as suspicious.** Newsletters wrap their links in tracking URLs that let
the sender count who opened the email and which user clicked which link. Each such URL carries an encoded user,
campaign and link id (`user_id=…`, `upn=…`, `uid=…&txnid=…&eid=…`, or the long token path on sendibm1.com). Step 3
above skips these only when they are on a known tracking domain. When a provider uses a domain that is not on the
list (sendibm1.com, used by Brevo, formerly Sendinblue) or a branded subdomain of the sender's own domain
(`url4113.base44.com`, SendGrid link branding), the link is scored, and to the model it looks just like phishing:
random tokens, digits in the host and many subdomain levels. In the examples we looked at, these tracking links and
the short `x.com` footer links made up most of the alerts, so the 595 should be read as "emails worth a look", not
as 595 phishing emails. Marking such links **Safe** clears them from the next scan and gives
`python -m ml.email_adapt` labels to retrain the inbox model with, and their domains can be added under **Trusted
domains**.

## 5. Reproducing the Results

The commands install the project, download the data and rebuild the results table in Section 3.5. The app isn't needed
for this, see [Section 7.1](#71-running-the-app) to start it.

### 5.1 Install

You need Python 3.12 or higher. Everything else is in this folder, except the datasets, which a script downloads
(we may not share them). The commands are for Windows PowerShell.

**1. Open a terminal in the unzipped project folder,** the one with this `README.md` in it. In File Explorer, open the
folder, type `powershell` in the address bar and press Enter. Run the commands below one by one.

**2. Install the Python packages.**

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

If PowerShell says that running scripts is disabled, run `Set-ExecutionPolicy -Scope Process Bypass` and activate again.

On Linux or macOS, use `source .venv/bin/activate` instead. The rest is the same.

### 5.2 Download the datasets

Everything goes under `data/`, which is not in the zip. The links are also in [`datalinks.md`](datalinks.md),
with the Kaggle login and API key steps in case you need them. One command creates the folders and downloads the
datasets:

```bash
python -m ml.download_data
```

It asks which datasets you want. Type 1 or 2:

| Choice | Downloads | Use it when | Time and size | Without the question |
|:--|:--|:--|:--|:--|
| **1) Main only** | Kaggle, PhishTank, OpenPhish | you want to reproduce the main results or run the app | about a minute, 45 MB | `--main-only` |
| **2) Everything** | those three plus Phishing.Database, JPCERT/CC, Tranco, Hacker News, PhreshPhish and Wikipedia | you also want to retrain the blend | 10 to 30 minutes, 200 MB | `--all` |

Choice 2 also needs `pip install -r requirements-blend.txt`. To skip the question, add the flag from the last column, for example
`python -m ml.download_data --main-only`.

Type 1 for the results in this report. Files that are already there are kept, so run it again if something fails. To place
the files by hand, see [Section 7.3](#73-dataset-setup-by-hand-and-the-data-folder).

### 5.3 Rebuild the results table

Seed `20261204`. Training takes about 5 minutes per feature set (25 minutes for all five), evaluation about 25 s.
`ml.evaluate` needs all five feature sets trained, not only `full`. On
Windows, run `$env:PYTHONIOENCODING = "utf-8"` first, otherwise `ml.evaluate` crashes while printing the Δ sign.
`make` is not needed, Windows doesn't have it.

```bash
python -m ml.acquire verify
python -m ml.prepare
python -m ml.split
python -m ml.audit
python -m ml.baseline
python -m ml.train --feature-set full host_only no_keywords no_entropy no_structure    # or: make train-all
python -m ml.evaluate          # -> artifacts/results/results_table.md (Sections 3.5 and 3.6)
python -m ml.defenses          # Section 4, about 6 minutes more for this and the next command (or: make lab)
python -m ml.lab summary       # -> artifacts/lab/summary.json
```

If you placed the data files by hand, first record their hashes:

```bash
python -m ml.acquire snapshot kaggle --retrieved-at 2026-12-04T17:18:50Z
python -m ml.acquire snapshot phishtank      # not needed if `python -m ml.acquire fetch phishtank` downloaded it
```

**Split seeds (Section 3.7).** Trains the full-feature models on three more splits, about 10 minutes per seed. Output
in `artifacts/results/repeats.md`:

```bash
python -m ml.repeats --seeds 1 2 3
```

### 5.4 What you should see

The Kaggle file is fixed (sha256 starts with `e40f2383fb35`, `ml.acquire verify` checks it). PhishTank is not: it is a live feed, so a new download has different phishing URLs (today's feed shares about 96% of
its URLs with our 9 Dec file), a different split and different numbers. Section 3 is from our 9 Dec download. We ran the
same commands from a clean copy of the project on three different downloads, full features, max-F1 threshold, test partition:

| PhishTank feed | Phishing URLs kept | RF F1 | LR F1 |
|:--|--:|:-:|:-:|
| 4 Dec 2026 | 41,689 | 0.780 | 0.658 |
| 9 Dec 2026 (Section 3) | 41,616 | 0.670 | 0.590 |
| 19 Dec 2026 | 41,034 | 0.771 | 0.623 |

So with a new download expect a forest F1 between about 0.67 and 0.78 and logistic regression between 0.59 and 0.66,
with the forest ahead, which is the same spread as in Section 3.7. With the same input files the pipeline gives the
same output: we trained the models twice on the 9 Dec data and got files with the same SHA-256, and the pinned versions
are in `requirements.txt` (another CPU or Python version can move the last digits of a score). `artifacts/` has the
results of our run for comparison; its runs from 4 and 5 Dec used a feed we no longer have and can't be rerun.

### 5.5 Metrics beyond accuracy

Only 8.2% of the test URLs are phishing, so always answering "benign" already gives 91.8% accuracy without finding a
single phishing URL. That's why we report precision, recall, F1, FPR, PR-AUC and ROC-AUC (Section 3.5). `ml.evaluate`
also writes the Matthews correlation coefficient (MCC, 0 is guessing and 1 is perfect) and the raw counts to
`artifacts/results/results_table.md`:

| Model | Threshold | Accuracy | F1 | MCC | TP | FP | TN | FN |
|:--|:--|:-:|:-:|:-:|--:|--:|--:|--:|
| Baseline | none | 0.918 | N/A | N/A | 0 | 0 | 51,835 | 4,633 |
| Logistic regression | max F1 | 0.937 | 0.590 | 0.557 | 2,569 | 1,506 | 50,329 | 2,064 |
| Logistic regression | 1% FPR | 0.938 | 0.471 | 0.492 | 1,548 | 394 | 51,441 | 3,085 |
| Random forest | max F1 | 0.952 | 0.670 | 0.651 | 2,739 | 806 | 51,029 | 1,894 |
| Random forest | 1% FPR | 0.941 | 0.467 | 0.509 | 1,470 | 195 | 51,640 | 3,163 |

TP is phishing that gets flagged, FP benign flagged by mistake, TN benign passed and FN phishing missed. Accuracy is
calculated from these counts.

**Confusion matrices of the forest (test partition, 56,468 URLs).** At the max-F1 threshold (0.320) the forest
correctly passes 51,029 benign URLs (98.4%) and flags 806 by mistake (1.6%); of the 4,633 phishing URLs it catches 2,739
(59.1%) and misses 1,894 (40.9%). At the 1% FPR threshold (0.645) it passes 51,640 benign URLs (99.6%) and flags only
195 (0.4%), but catches just 1,470 phishing URLs (31.7%) and misses 3,163 (68.3%).

**Precision-recall curves (test partition).** The forest's curve (AP 0.742) lies above logistic regression's (AP 0.618)
almost everywhere: at the same recall the forest flags fewer benign URLs. Both start near precision 1.0 at very low
recall. The forest stays around 0.8 precision up to about 0.6 recall and then drops sharply after about 0.85 recall,
while logistic regression falls more steadily. The marked operating points are the F1 points (forest recall 0.591 at
precision 0.773, LR 0.554 at 0.630) and the 1% FPR points (forest 0.317 at 0.883, LR 0.334 at 0.797).
The majority-class baseline is a flat line at precision 0.082, the share of phishing in the test set.

## 6. Baseline and Threat Model

### 6.1 Baseline

The baseline always predicts the majority class of the training data, which is benign (`ml/baseline.py`). A model is only
useful if it clearly beats this.

| Model (max F1 threshold) | Accuracy | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC |
|:--|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Baseline (no threshold) | 0.918 | N/A | 0.000 | N/A | 0.00% | 0.082 | 0.500 |
| Logistic regression | 0.937 | 0.630 | 0.554 | 0.590 | 2.91% | 0.618 | 0.906 |
| Random forest | 0.952 | 0.773 | 0.591 | 0.670 | 1.55% | 0.742 | 0.930 |

The baseline has no precision or F1 because it never flags anything. In accuracy the forest is only 3.4 points better,
but the baseline finds 0 of the 4,633 phishing URLs and the forest finds 2,739. `python -m ml.baseline` runs it, and the
results table has it as "Majority (benign)".

### 6.2 Threat model

**Problem.** Decide if a URL is phishing from the text alone, so it can be checked before anyone clicks.

**Threat model.** The attacker runs a phishing campaign and picks the URL: subdomains, path, words, encoding. They can
try variants against the scanner and see the verdict, and they know we only look at the URL. They can't change our
model or training data, so poisoning is out of scope.

A false negative is worse, because someone might type their password into a fake page. False positives still matter:
if we warn all the time people stop reading the warnings. So we report one threshold that maximises F1 and one that caps
false positives at 1%, both picked on validation.

How we tested this attacker is in [Section 4](#4-attack-or-defence).

## 7. Other

### 7.1 Running the app

The app is the main part of the project: you paste a link and it scores it with the trained models. You need Node 20.9 or
higher, and the install and download steps of Sections 5.1 and 5.2. Run everything in the project folder with the venv
active.

**1. Prepare the data and train the models.** Skip this if you already did Section 5.3. The zip has our results but not the trained models,
because the files are too big. This trains the two models the app needs; for all results of the report see
[Section 5.3](#53-rebuild-the-results-table).

```powershell
python -m ml.prepare
python -m ml.split
python -m ml.train
```

**2. Install the web interface.**

```powershell
cd frontend
npm ci
cd ..
```

**3. Start the backend** and leave this window open.

```powershell
uvicorn backend.app.main:app --host 127.0.0.1 --port 18742
```

**4. Start the web interface** in a second PowerShell window, opened in the same project folder.

```powershell
cd frontend
npm install              # only if node_modules is missing
npm run dev
```

**5. Open http://localhost:3000**, type a link in the **Scanner** (for example `https://example.com`) and press
**Analyze**. You get a verdict and the score of every model that is trained. The other models
show "Model file missing" until you train them too, that is normal.

**Without training:** you can start the backend in demo mode with `PHISHGUARD_ENABLE_MOCK=1` (PowerShell:
`$env:PHISHGUARD_ENABLE_MOCK = "1"`). Demo scores are fake and only show the interface.

**Ports:** keep the frontend on port 3000, the backend only allows that address. If port 18742 is taken, use another
`--port` and set `NEXT_PUBLIC_API_BASE` to that address before starting the frontend. Restart the backend after you
train or replace models.

**Inbox.** The Inbox page scans the links in an email: upload an exported `.eml` file, or connect a mailbox (read-only,
over IMAP) and press **Check inbox now** or **Turn on automatic checks** with the backend left running. Under **Review
links** you can mark a link **Safe** or **Phishing** for later scans. For Gmail, turn on 2-Step Verification, create an
[app password](https://support.google.com/accounts/answer/185833) and enter it with your address. For Outlook, register
an app in [Microsoft Entra](https://entra.microsoft.com/) (any directory and personal accounts, a "Mobile and desktop"
redirect URI `http://localhost:3000/inbox`, public client flows on, delegated permission `IMAP.AccessAsUser.All`), set
its client ID as `PHISHGUARD_OUTLOOK_CLIENT_ID` for the backend and press **Sign in with Outlook**. Nothing from the
mailbox leaves your PC.

**Why was it flagged?** Every flagged link lists plain reasons: the three features that pushed the score up the most
(SHAP on the model that scored it, `ml/explain.py`), written as sentences like "The domain name contains 2 hyphens", and
warning signs of the email itself (`ml/email_rules.py`) such as failed SPF/DKIM/DMARC, a link on another domain than the
sender, a lookalike brand, a URL shortener or pressure wording. They explain, they never change the verdict.

**Chrome extension.** `extension/` shows a desktop notification for every new email and a red one that stays when
PhishGuard flags it. It asks the local backend every 30 seconds, so nothing leaves your machine. Turn on automatic
checks, open `chrome://extensions`, switch on **Developer mode**, choose **Load unpacked** and select `extension/`.

**Troubleshooting.** If models don't load, check http://localhost:18742/api/v1/health (is the backend running, did you
open `http://localhost:3000`?) and http://localhost:18742/api/v1/models (why a model is missing). For another web port,
set `PHISHGUARD_FRONTEND_ORIGIN` for the backend. Automatic checks stop when the backend stops.

**Tests and the rest of the project.** `pytest` runs the tests. `fixtures/` has small made-up files (only `.example`
and `.test` hosts) that the tests and the offline lab use. `experiments/external_benchmark/` has the exploratory
scripts behind the blend numbers (they read live feeds, so reruns differ, and none of them is needed for the results
in this report).

### 7.2 Training the blend (optional)

**For better results with more data** you can use the blend model. It combines a Random Forest (150 trees) on 66 URL
features instead of 45 with a logistic regression on character n-grams, and it trains on more data, from the six extra
phishing and legitimate lists. It caught 82.5% of phishing at a 1% false-alarm rate on a separate benchmark of links from
sites it had never seen, measured on our 12 December build (Section 3.8).

**Do you need the blend?** No. `requirements.txt` is enough to reproduce Sections 3.5 to 3.7 and 4.1 to 4.3 and to run the app with the
45-feature models. `requirements-blend.txt` adds only three packages (pyarrow, fsspec, aiohttp), which
`python -m ml.fetch_extra` uses to download PhreshPhish. Install it only if you want to retrain the blend
(about an hour). What changes if you do:

* Nothing in the results of Sections 3.5 to 3.7 and 4.1 to 4.3, which don't use the blend.
* `ml.fetch_extra` also downloads PhreshPhish. Without these packages it skips PhreshPhish, reports those two files as
  `DIFFERENT`, and `make blend` would train a model without its 160,000 PhreshPhish rows, which isn't our blend.
* After `make blend`, the app has one more model, the blend: the Scanner shows its score next to the others and you can pick it. The Scanner verdict and the Inbox
  default stay on the forests (Section 3.4). The blend takes about 29 s to load when the backend starts.

About 30 minutes of downloading and 30 minutes of training.

```powershell
pip install -r requirements-blend.txt
python -m ml.fetch_extra
# the next five commands are what `make blend` runs, for Windows without make
python -m ml.acquire --config configs/experiment-blend.json verify
python -m ml.prepare --config configs/experiment-blend.json
python -m ml.split --config configs/experiment-blend.json
python -m ml.fetch_extra --check
python -m ml.train_blend --config configs/experiment-blend.json --out artifacts/models/blend
```

With our 9 December PhishTank file the test fingerprint it printed was `75b2d6f9a86253d9`; with a newly downloaded file
it will differ. Hacker News and Wikipedia are live, so the threshold can move slightly.

**If the Wikipedia list doesn't download.** Wikipedia sometimes blocks you for asking too often (rate limiting, it
answers "429 Too Many Requests"). When we retrained everything on 21 Dec 2026 on a cloud machine, this happened every
time, so we had no `data/extra/wikipedia_links.txt`. `make blend` still works without it, but then it can't set the
strict threshold from Wikipedia links and uses the max-F1 threshold from validation instead (0.388 instead of 0.666).
That retrain also used a new PhishTank download (40,702 phishing URLs instead of 41,616). What we got on the test set:

| Blend | Precision | Recall | F1 | FPR |
|:--|:-:|:-:|:-:|:-:|
| max F1 threshold, our model (9 Dec data) | 0.900 | 0.802 | 0.848 | 0.79% |
| max F1 threshold, retrain without Wikipedia | 0.875 | 0.780 | 0.825 | 0.95% |
| 1% validation FPR threshold, our model (9 Dec data) | 0.950 | 0.729 | 0.825 | 0.34% |
| 1% validation FPR threshold, retrain without Wikipedia | 0.943 | 0.683 | 0.792 | 0.36% |

We think the differences are small and come mostly from the data, not from a bug. Wikipedia isn't used for training
at all, only for picking the threshold, so the model itself shouldn't really get worse without it, it just ends up on a
looser threshold that flags more links. The PhishTank feed changes every day, so the test set is not the same URLs
anymore and some phishing sites are just easier or harder than others. Hacker News is also live, so the benign extra
links were a bit different too. We're honestly not completely sure how much each of these counts, but together they
seem to explain a drop of about 0.02 F1. If you can, wait a while and run `python -m ml.fetch_extra` again, and then
`make blend`, so the app gets its normal strict threshold back.

### 7.3 Dataset setup by hand and the data folder

The script in Section 5.2 does all of this for you. To do it by hand instead:

1. **Kaggle (required):** sign in to Kaggle, download the dataset, unzip it and put `urldata.csv` in
   `data/raw/kaggle/`.
2. **PhishTank (required):** `python -m ml.acquire fetch phishtank` downloads the current feed into
   `data/raw/phishtank/` and records its hash. PhishTank's terms don't allow us to share a copy, so every download is a
   bit different (see [Section 5.4](#54-what-you-should-see)). To retrain the blend, copy the file to
   `data/raw/phishtank-2026-12-09/` as well. The command also overwrites the files in `artifacts/snapshots/`. If
   you want ours back, copy that folder from the zip again.
3. **OpenPhish (optional):** `python -m ml.acquire fetch openphish` saves it to `data/raw/openphish/feed.txt`.
4. **Extra lists (only to retrain the blend):** `python -m ml.fetch_extra` (about 30 minutes, 130 MB) downloads them
   into `data/extra/` and compares each with the hashes in `configs/extra_data.json`. Hacker News and Wikipedia are live,
   so those two may print `DIFFERENT`; the others must print `same`.

**What `data/` should look like.** After the steps above, the folder should look like this. The paths are the ones in
`configs/experiment.json`, `configs/experiment-blend.json` and `ml/fetch_extra.py`, so the file names must match
exactly. By hand you only place `urldata.csv` and the copy in `phishtank-2026-12-09/`; the commands make the rest,
including each `snapshot.json` (the file's hash, which `ml.acquire verify` checks). For Kaggle that file comes from
`python -m ml.acquire snapshot kaggle`, see Section 5.3.

```
data/
├── raw/
│   ├── kaggle/
│   │   ├── urldata.csv                  step 1, required
│   │   └── snapshot.json                made by `ml.download_data` or `ml.acquire snapshot kaggle`
│   ├── phishtank/
│   │   ├── verified_online.csv          step 2, required
│   │   └── snapshot.json
│   ├── phishtank-2026-12-09/            blend only
│   │   └── verified_online.csv          a copy of the file in phishtank/
│   └── openphish/                       step 3, optional (external check only)
│       ├── feed.txt
│       └── snapshot.json
├── extra/                               step 4, blend only
│   ├── phishing_database.txt
│   ├── tranco.csv
│   ├── hackernews.txt
│   ├── jpcert.txt
│   ├── phreshphish_phish.txt
│   ├── phreshphish_legit.txt
│   └── wikipedia_links.txt              optional, see Section 7.2
│
│   made later by the pipeline, don't create these yourself:
├── processed/                           ml.prepare and ml.split (main results)
├── processed-repeats/                   ml.repeats (split seeds)
├── blend/processed/                     make blend
└── mailbox/                             the app's email check (settings, state, your labels)
```

The trusted-data experiment (`configs/experiment-trusted.json`) also adds `raw/tranco/`, `raw/phiusiil/`,
`raw/commoncrawl/` and `processed-trusted/`, and the scripts in `experiments/` write to `data/scratch/`. Neither is
needed to reproduce the report.

### 7.4 Limitations

* **Dataset bias.** Benign and phishing URLs come from different sources, so the model might partly learn the source
  instead of phishing. Kaggle's benign URLs are short and clean, unlike real email links with long tracking tokens,
  which is why the forest flagged 477 of 500 real emails. Expect our test numbers to be better than real use.
* **The `www.` shortcut.** 99.8% of benign URLs started with `https://www.` against 4.3% of phishing. We strip it, but
  other differences between the sources remain (for example how often a URL has a path or a query string), and there
  may be shortcuts we didn't find.
* **Small test behind the blend numbers.** The 82.5% comes from 2,879 phishing links (mostly JPCERT/CC, so mostly
  Japanese brands) and 5,420 legitimate ones (only Wikipedia citations, not email links). Differences of a point or two
  between models are noise there.
* **Popularity can act as a shortcut.** The blend uses the Tranco rank of the domain as a feature. Popular domains are
  almost all benign, and the benign training and test URLs come from popular sites, so the rank may stand in for the
  data source. We did not test the blend without it, so its F1 of 0.848 may be too high.
* **One split decides a lot.** The main split gives the forest F1 0.670 and the other three give 0.72 to 0.75
  (Section 3.7). We report the main seed because we fixed it before looking at any result, not because it is typical.
* **No time split,** because the Kaggle URLs have no dates. Newer campaigns might score worse.
* **Clean-looking hosts.** Phishing on a normal-looking or hacked site can't be caught from the URL.
* **Synthetic evasion tests.** The lab uses synthetic URLs and an attacker that doesn't adapt.

### 7.5 Conclusion

A Random Forest on 45 URL features gets an F1 of 0.670 on our main split (0.722 ± 0.036 over four splits) without any
leakage, but that didn't carry over to real emails.
More varied data and the n-gram model helped a lot. Keyword swaps are still an open problem.

### 7.6 Use of AI assistants

We used an AI assistant (Claude Code).

### 7.7 Related work

* **Ma et al. (KDD 2009)** were among the first to classify URLs without looking at the page, using words in the URL
  and host information. We use the same idea but only lexical features, since we don't want to do WHOIS or DNS lookups
  for every link.
* **URLNet (Le et al., 2018)** learns the URL straight from its characters and words with a neural network. We didn't
  train a neural network, but our blend has a similar part: a model on character n-grams.
* **Kapoor and Narayanan (2023)** show how leakage makes ML results look better than they are. That's why we split by
  domain and strip `https://www.` before looking at any feature.

### 7.8 References

**Datasets:** Kaggle Malicious And Benign URLs, PhishTank, OpenPhish, Phishing.Database, JPCERT/CC phishing URL list,
PhreshPhish, Hacker News (Algolia API), Wikipedia external links and Tranco, all linked in the table in Section 3.1.

**Tools:** scikit-learn, pandas, NumPy, tldextract, SHAP, FastAPI, Next.js.
