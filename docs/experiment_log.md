# Experiment log

Chronological notes of our protocol choices and runs (question, setup, run ID, outcome, takeaway). Newest at the bottom.

## 2026-12-04 · Locking down protocol rules before touching real data

- **Question:** What settings do we freeze before running anything on the real snapshots?
- **Setup:** `configs/experiment.json` (seed `20261204`).
  - Grouping: registrable domain via the PSL snapshot bundled in `tldextract==5.4.0` (private suffixes disabled); IP literals grouped by canonical IP; suffix-less hosts grouped by last two labels.
  - Split: greedy class-balanced assignment of whole domain groups into 20 buckets, split 14 / 3 / 3 into train / val / test (~70/15/15), plus 3 grouped CV folds inside train.
  - Strict operating point: **1% FPR** on validation (only falls back to 2% if validation has < 1,000 benign URLs). Written into the split manifest before any training.
  - Threshold rule: max validation F1 (ties go to higher recall). CV model selection: mean F1 at 0.5 (ties go to simpler hyperparameters).
  - Missing schemes in raw CSVs: `infer_http` (keep the row, assume `http://`, and flag `scheme_inferred`). We will check the data audit to make sure this doesn't leak class labels.
- **Outcome:** Pipeline sanity-checked on synthetic dev fixtures only; no real measurements yet.

## 2026-12-04 · Kaggle snapshot frozen & prefix shortcut spotted

- **Snapshot:** `urldata.csv`, 450,176 rows (345,738 benign, 104,438 malicious), SHA-256 in `artifacts/snapshots/kaggle.json`. Recorded retrieval time as 17:18 UTC when we added it to the project.
- **Benign rows (pre-prep check):** 0 exact duplicates; 36 rows rejected by parser (unsupported scheme); 111,280 unique hosts across 89,366 registrable-domain groups; 85.0% have a path and 13.3% have a query.
- **Source shortcut found:** 99.99% of benign URLs start with `https://` and 99.8% with `https://www.`, while the Kaggle malicious rows are only 6.2% `https://` and 13.0% `www.`. Looks like `https://www.` was prepended when the benign list was compiled, which would make classifying trivial without learning anything about phishing. We need to handle this before locking features.
- **Next:** Grab the PhishTank snapshot so we can run the full audit, split, and majority baseline.

## 2026-12-04 · Decision: prefix normalization (`prefix-1`)

- **Question:** How should we deal with the Kaggle `https://www.` prefix?
- **Decision (Kaloyan):** Strip scheme and a single leading `www.` across all sources—both for duplicate keys now and inside the feature extractor (`configs/experiment.json` → `normalization`). We will explicitly document this shortcut in the report.

## 2026-12-04 · Data audit, frozen split, and majority baseline

- **Inputs:** Kaggle `urldata.csv` (`e40f2383fb35…`), PhishTank `verified_online.csv` (`caa13a8dd380…`, 42,208 verified URLs submitted 2013-05-28 to 2026-12-04; retrieval time logged at 17:24 UTC).
- **Dataset `ds-b7710492a262`:** Kept 387,262 of 492,384 raw rows: 345,573 benign and 41,689 phishing (10.8%), across 94,411 groups (91 groups contain both classes). Excluded 104,438 Kaggle "malicious" rows by design. Found 586 prefix-normalized duplicate keys (352 differing only by prefix) and quarantined 2 cross-source label conflicts (4 rows). Full breakdown in `artifacts/audit/ds-b7710492a262.md`.
- **Shortcut check:** `www.` host appeared in 99.8% of benign vs 4.3% of phishing—flagged and removed by `prefix-1`. HTTPS was 100% vs 95.8%, also removed. Path presence (85.1% vs 73.6%) and query presence (13.3% vs 18.0%) remain as real differences between the two datasets and will be reported.
- **Split `split-4b075a1d1ab5`:** train 274,316 / val 56,472 / test 56,474 (70.8 / 14.6 / 14.6%), phishing share 11.8% / 8.2% / 8.2%. Zero overlap across canonical URLs, normalized URLs, hosts, and domain groups. Each of the 3 CV folds has ~915 phishing groups. Largest single group is 4.7% of train. Effective FPR target is **1%** (51,834 benign URLs in validation).
- **Baseline `run-20261204T172732Z-baseline-092395`:** Majority class = benign. On test: accuracy 0.918, recall 0, FPR 0, precision/F1/MCC N/A, ROC-AUC 0.5, AP 0.082. Confirms why accuracy alone is useless here.
- **Takeaway:** Phishing URLs are heavily clustered—15,708 hosts across just 5,117 registrable domains, with one group (`g-d4c9d90273`) containing 4,930 phishing rows. Grouping keeps shared hosts from leaking into val/test, though it makes CV fold difficulty uneven.

## 2026-12-04 · Training LR and RF on the frozen split (validation only)

- **Question:** Which hyperparameters win grouped CV for each family, and what validation thresholds do we get?
- **Setup:** Features `fs-1` (45 features, `prefix-1`), `configs/experiment.json` → `models`, seed `20261204`, split `split-4b075a1d1ab5`. No class weighting. Test split untouched.
- **LR:** CV F1 at 0.5 was 0.539 / 0.540 / 0.540 for `C` = 0.1 / 1 / 10 → picked **`C = 1`** (tied with 10, simpler). Clean convergence. Validation at max-F1 threshold (0.341): precision 0.626, recall 0.547, F1 0.584, FPR 2.9%, MCC 0.551, ROC-AUC 0.899, AP 0.645. At the 1% FPR target (threshold 0.664): recall 0.433, FPR 0.99%.
- **RF:** CV F1 was 0.411 / 0.427 / 0.618 / 0.744 for `(10, 5)` / `(10, 1)` / `(None, 5)` / `(None, 1)` → picked **unlimited depth, `min_samples_leaf=1`**. Validation at max-F1 threshold (0.225): precision 0.654, recall 0.759, F1 0.703, FPR 3.6%, MCC 0.676, ROC-AUC 0.931, AP 0.666. At the 1% FPR target (threshold 0.600): recall 0.339, FPR 1.0%.
- **Note:** Fold-to-fold variance is huge (LR fold F1s: 0.61 / 0.21 / 0.81) because whole domain groups stay together and a few massive groups dominate phishing counts.
- **Takeaway (provisional):** RF ranks better overall (ROC-AUC 0.93 vs 0.90) and gets higher F1, though LR actually retains slightly higher recall at the strict 1% FPR cutoff on validation (0.43 vs 0.34). Final numbers wait for the one-shot test evaluation.

## 2026-12-05 · Final evaluation protocol locked before scoring test

- **Feature sets (both LR and RF, same split, seed, grid, and threshold rules):** `full`, `host_only`, `no_keywords`, `no_entropy`, `no_structure` (10 runs total, listed in `configs/experiment.json` → `evaluation.feature_set_runs`).
- **Operating points:** max validation F1 (primary) and 1% validation FPR target—both derived strictly from validation.
- **Error examples:** Deterministic selection using smallest `sha256(record_id + seed)` among eligible test errors so we can't cherry-pick.
- **OpenPhish:** Positive-only recall on the frozen `full` models after filtering out any normalized URL or domain group present anywhere in the main benchmark.

## 2026-12-05 · Frozen test evaluation `run-20261205T001120Z-eval-8d63a6`

Scored all 10 pre-registered configs once. Full tables are in `artifacts/results/results_table.md`.

- **Model comparison (test, max val F1 threshold):** RF hits precision 0.790, recall 0.771, F1 0.780, MCC 0.761, FPR 1.84%, ROC-AUC 0.952, AP 0.809. LR hits 0.744 / 0.590 / 0.658 / 0.636, FPR 1.82%, ROC-AUC 0.907, AP 0.696. Majority baseline sits at recall 0 and AP 0.082. Test FPRs came out lower than validation (1.8% vs 2.9–3.6%).
- **Host-only vs full at 1% val FPR target:** Achieved test FPRs are 0.27% to 0.42% (within 0.5 pp of each other, so alert rates are fairly comparable). Full URL beats host-only for both families: LR recall 0.372 vs 0.257, RF 0.402 vs 0.192. Even with full features, RF misses ~60% of phishing at ~1 false alarm per 240 benign links.
- **Ablations (ΔF1 vs `full`):** Dropping path and query (`host_only`) hurts most (LR −0.239, RF −0.265). Dropping structure hurts RF next (−0.130), then entropy (−0.061). Dropping generic keywords barely affects either model (LR −0.022, RF −0.012), confirming the models aren't just leaning on keyword lists.
- **Error cases (deterministic rule):** Missed phishing `hxxps://www[.]formtools[.]com/f/info-1240` (`phishtank:6761829`; LR 0.008, RF 0.035)—a phishing form on a clean form-builder domain with zero lexical red flags. False positive `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt` (`kaggle:339900`; LR 0.934, RF 0.385)—a long digit-heavy path with a file extension. Totals at F1 threshold: LR misses 1,901 / 4,638 with 944 / 51,836 false alarms; RF misses 1,061 / 4,638 with 952 / 51,836 false alarms.
- **OpenPhish:** Skipped in this run because the build environment couldn't reach OpenPhish directly; will fetch on a local machine.

## 2026-12-05 · OpenPhish external check (positive-only)

- **Snapshot:** `feed.txt` fetched by Kaloyan, 300 URLs, SHA-256 saved in `artifacts/snapshots/openphish.json` (16:05 UTC). Raw feed stays git-ignored and out of the submission zip.
- **Re-run:** Re-ran `make evaluate` with the exact same frozen models and thresholds (run `run-20261205T160639Z-eval-8d63a6`); all benchmark numbers stayed identical.
- **Eligibility:** 2 duplicates, 0 direct URL overlaps, and **269 of 298 shared a domain group with the benchmark** (mostly shared hosting like `*.vercel.app` and `*.pages.dev` because private PSL suffixes are off). That left **29 unseen-domain phishing URLs**.
- **Result (29 eligible):** RF catches 18 at max-F1 threshold and 12 at 1% FPR threshold; LR catches 13 and 11. Too small (`n=29`, positive-only) to draw strong conclusions, just a useful check.
- **Diagnostic on the 269 group-overlapping URLs:** RF catches 236 and LR catches 149 at max-F1 threshold—kept strictly separate since their hosting domains were already in train.

## 2026-12-05 · Robustness lab protocol (`configs/experiment.json` → `lab`)

- **Suites (`make lab-fixtures`, seed `20261205`):** `lexical-structure-v1`, `keyword-dependence-v1`, `parser-normalization-v1` in `fixtures/lab/`. All hosts are `.example`/`.test` with fictional brand token `zentrabank`. Template families are partitioned into `eval` (84 / 84 / 64 originals × 5 variants) and `augment` (used solely to train augmentation defenses) with zero family overlap.
- **Guardrails:** Budget capped at ≤100 originals × 5 variants (checked before scoring) and a 30 s deadline checked every 10 originals; timed-out runs save as incomplete and cannot be compared.
- **Metrics:** Flip rate, score delta stats, simulated ASR (fraction of detected scenario-phishing originals evaded by at least one valid variant), invariance violations on `same_score` variants, false positives on benign controls, and query count.
- **Defenses (LR & RF, full features):** `norm-1` (single-pass decode of unreserved percent-encodings, collapse `//`, strip trailing `/`; same hyperparameters as baseline) and augmentation (adding `augment`-partition samples at 0.5%, 1%, or 2% of training size, picked by validation F1).

## 2026-12-05 · Robustness lab results (`artifacts/lab/summary.json`)

- **Augmentation selection:** Picked 0.5% for LR and 2% for RF (val F1 0.584 and 0.704; all three ratios were within 0.006 of each other).
- **Clean test impact (real data, F1 threshold):** `norm-1` drops clean F1 for both models (LR 0.658 → 0.604, RF 0.780 → 0.762) and recall (LR 0.590 → 0.505, RF 0.771 → 0.719), while bringing FPR down slightly (1.8% → 1.5%). Augmentation barely touches clean F1 (LR 0.656, RF 0.776).
- **Encoding invariance (`parser-normalization-v1`):** Percent-encoding a single unreserved character altered all 64 LR scores and 62/64 RF scores, flipping half of LR's detected positives (16/32 ASR). Case, default port, fragment, and `www`/scheme had zero violations since parsing + `prefix-1` already normalize them. **`norm-1` eliminates all violations (0/320) and drops LR ASR to 0**, whereas augmentation still leaves 64/320 violations on LR and 63/320 on RF.
- **Keyword swap (`keyword-dependence-v1`):** Swapping sign-in keywords for neutral synonyms evades all six models on 100% of detected synthetic phishing URLs (56/56 for baselines). That makes sense given how sparse the synthetic templates are compared to real URLs (where dropping keywords only cost 0.012–0.022 F1). Adding `zentrabank` to benign paths caused 0 FPs on baselines, though augmented LR flagged 8/140.
- **Structure (`lexical-structure-v1`):** Baselines had 0 evasions, while the defended RFs picked up some evasions (8/48 `norm-1`, 5/47 augmentation) and 13/180 control FPs on RF.
- Reminder: these are synthetic offline sensitivity tests, not real-world evasion guarantees.

## 2026-12-09 · Inbox .eml scanning and IMAP mailbox monitor (no new metrics)

- **.eml upload:** Kaloyan wanted email link scanning, so we added offline `.eml` parsing (`ml/email_links.py`, `backend/app/inbox.py`). Links are pulled from HTML `href` attributes and plain-text URLs; anchor text is displayed without following anything, and host mismatches between display text and `href` are flagged. Each link goes through the same parser and frozen models as the Scanner (an email is flagged if any link meets threshold). Sender headers, body text, and attachments are not scored, and uploaded emails are not stored or logged.
- **IMAP mailbox connection:** Added read-only IMAP over TLS (`EXAMINE` and `BODY.PEEK[]`) with a background full-scan job and a monitor that watches newly arriving mail (`backend/app/mailbox.py`). App passwords are stored via `keyring` in the OS credential manager (or kept in memory only if unavailable) and never logged or written to disk; flagged alerts stay in git-ignored `data/mailbox/` and trigger browser notifications when the page is open. OAuth-only IMAP providers (e.g., Outlook.com / Microsoft 365) are not supported.
- **Note:** This reuses the existing frozen models and adds no new benchmark numbers to the report.

## 2026-12-09 · Inbox false alarms and the email link policy `email-1` (post-hoc, after results were frozen)

- **Problem (Koko's mailbox):** almost every legitimate email was flagged. Newsletters wrap links in click-tracking redirects (for example `*.ct.sendgrid.net/ss/c/<long token>`), which look like the long, high-entropy phishing URLs in PhishTank and nothing like the short Kaggle benign URLs. This is a domain shift between the training data and email.
- **Change (inbox only; models, thresholds and reported M3/M4 results unchanged):** `ml/email_policy.py` unwraps known redirect wrappers that carry the destination (Google, Outlook Safe Links, Facebook, LinkedIn, YouTube) and scores the destination; marks click-tracking links of 21 known email-provider domains as "not assessed" (destination hidden); never flags links to user-trusted domains; flags at the 1% validation FPR threshold instead of max F1. The raw result is still computed and shown.
- **Measured (`python -m ml.email_eval`, `artifacts/inbox/email_policy_eval.json`).** Synthetic benign email-link sample (600 links, seeded random tokens; not real email): raw flags LR 557 and RF 542; with `email-1` LR 143 and RF 2 (300 of the 600 are tracking links and are not assessed). On the real test partition, phishing recall falls from 0.590 to 0.368 (LR) and from 0.771 to 0.397 (RF), and benign FPR falls from 1.8% to 0.42%. 31 of 4,638 test phishing URLs are email-provider tracking links (21 Amazon SES, 8 SendGrid, 1 HubSpot, 1 Campaign Monitor), so attackers do use these services; the policy reports them as "not assessed", never as safe.
- **Reading:** the policy trades about half of the URL-level recall for far fewer false alarms, which suits an inbox where almost every link is benign. RF with `email-1` is the Inbox default. The synthetic sample is shaped by us, so its numbers show the mechanism, not real-mailbox performance; the mailbox scan now reports raw and policy counts side by side so the effect can be read on a real inbox.

## 2026-12-09 · Platform features and email policy `email-2` (exploratory, after results were frozen)

- **Why:** misses cluster on shared hosting and builder platforms, and `email-1`'s strict threshold missed about twice as much phishing as the normal one.
- **Features:** new feature set `full_platform` = the original 45 plus 5 describing the registrable label including PSL private suffixes (for `abc123.github.io`, the tenant `abc123`). `full` and all other sets are unchanged, so existing models still load.
- **Policy `email-2`:** normal (max validation F1) threshold instead of the 1% FPR one; `hs-sites.com` and `mailgun.org` are scored again because they can host pages.
- **Measured on a retrained dataset** (same Kaggle file, newer PhishTank snapshot, so not comparable with the frozen tables): Random Forest with `email-2`, test recall 59.1% -> 69.5% and benign FPR 1.55% -> 1.20% going from `full` to `full_platform`; synthetic benign email links flagged 96 -> 111 of 600.
- **Caveats:** the idea came from looking at test-set misses, so the test gain may be optimistic. The synthetic email sample is not real mail. Train with `python -m ml.train --feature-set full_platform`.

## 2026-12-09 · Real-mailbox diagnosis and policy `email-2`

- **Diagnosis** (`python -m ml.inbox_diagnose`, run on Koko's PC, read-only, aggregate only; no email content enters the repo). 500 recent Gmail messages, 9,731 links, 320 bulk mails, 499 with a DKIM signature aligned with the From domain. Under `email-1`, RF still flagged 382 emails (4,793 links) and LR 441 (6,411). 98% (RF) and 96% (LR) of the flagged links carried a long opaque token; flagged links had mean path length 190 to 230 characters against 35 to 48 for unflagged ones, and 64% (RF) / 67% (LR) pointed to the sender's own DKIM-verified domain. The full-URL models treat a long random token as phishing evidence because the benign training URLs are short (training/deployment mismatch).
- **Change (`email-2`):** links with a long opaque token (a path segment of 40 or more, or a query value of 60 or more token characters) and links to the DKIM-verified From domain (topmost Authentication-Results only) are judged by the host-only model of the same family at its 1% validation FPR threshold. Customer.io tracking domains were added to the provider list.
- **Result on the same 500 emails:** flagged emails RF 382 → 59, LR 441 → 134 (raw model without any policy: RF 477, LR 488). Caveat: the rule was designed after looking at this mailbox's aggregate statistics, so this before/after is optimistic; an independent mailbox would be the fair test.
- **Cost on the real test partition (`artifacts/inbox/email_policy_eval.json`):** RF phishing recall 0.771 (raw) → 0.397 (`email-1`) → 0.378 (`email-2`); LR 0.590 → 0.368 → 0.350; benign FPR about 0.4%. Synthetic benign email links flagged: RF 2 / 600, LR 83 / 600.
- **What remains:** the rest are mostly links on Google, X and shopping domains that are not aligned with the sender or contain sign-in words in the host. The trusted-domains list is the user's control for these. Retraining with benign email-link data would address the cause directly, but needs a labelled email-link corpus we do not have and cannot build from a personal mailbox; recorded as future work.

## 2026-12-09 · Merge of the two `email-2` variants

- Two branches changed the email policy in parallel. The merged `email-2` is the one diagnosed on a real mailbox (host-only judging for token and verified-sender links, 1% validation FPR threshold). The normal-threshold variant described above was dropped. Kept from it: `hs-sites.com` and `mailgun.org` are scored, and the `full_platform` feature set.


## 2026-12-09 · Blended model (exploratory, after results were frozen)

- **Why:** on public lists from other sources the feature-only Random Forest missed about half of the phishing.
- **Model:** average of (a) a Random Forest on the lexical features plus Tranco popularity and (b) logistic regression on character 3-5 grams. Extra training data: Hacker News links and Phishing.Database, only on domains absent from validation and test. Train with `python -m ml.fetch_extra` then `python -m ml.train_blend`.
- **Held out, never trained on** (unseen domains; phishing from JPCERT/CC and OpenPhish), share of phishing caught at 1% false alarms: current Random Forest 28.1% (Wikipedia links as legitimate) and 28.6% (Tranco homepages); blend 54.0% and 62.3%. The Wikipedia set is small (1,265 URLs), and the Tranco figure favours any model that uses popularity.
- **Project test split** (rebuilt with a newer PhishTank snapshot, so not the frozen numbers): recall 80.0% at 0.95% false positives, against 59.1% at 1.55% for `rf-full`.
- **Inbox:** through the email rules the blend caught 67.1% of 1,500 test phishing links but flagged 140 of 600 synthetic legitimate email links (`rf-full-platform`: 61.3% and 21). The Inbox default is therefore unchanged.

## 2026-12-09 · Trusted-data experiment, protocol fixed before any result (`configs/experiment-trusted.json`)

- **Question (Koko):** can legitimate-URL datasets teach the models what trusted hosts and real long legitimate URLs look like, and cut false alarms without losing phishing recall?
- **Data added (benign only, label 0):** a Common Crawl URL-index sample (the top 300 domains of a frozen Tranco list (planned 1,000; cut to 300 on 2026-12-09 before any result because the index was overloaded: about 33 domains per 15 minutes), up to 30 seeded-random HTTP 200 HTML URLs each; only the index is read, no page is fetched) and the legitimate rows of PhiUSIIL (UCI id 967, CC BY 4.0; its phishing rows are excluded so phishing stays PhishTank-only). Raw rows stay under `data/` and are never committed.
- **Feature added (`pop-1`):** `host_popularity_log_rank`, log10 of the Tranco rank of the registrable domain (7 when unlisted, top 1M). It is a feature, not an allowlist, because phishing also lives on popular platforms. The table is copied next to each model and checked by SHA-256 at load time.
- **Split:** groups already in the M1 split keep their partition and CV fold; only new groups are dealt into buckets. The M3 test set is therefore a subset of the new test set, and no test group was seen in training by either the baselines or the new models.
- **Models:** LR and RF with the M2 protocol (grouped CV, validation thresholds) on four feature sets: `full` (more data only), `full_pop` (more data and popularity), `full_platform_pop` (with the platform features too) and `host_only_pop` (the email-2 host-only fallback). Ids end in `-trusted`; the M2–M4 models and results are untouched.
- **Comparison (`python -m ml.trusted_eval`, `artifacts/results/trusted_comparison.json`):** test F1, recall and FPR, the M3 test subset, benign flags per source, the 600-link synthetic email sample, and OpenPhish recall after removing URL and group overlap. Then the read-only mailbox diagnosis on Koko's PC.
- **Known risks, stated in advance:** (1) every Common Crawl URL is on a popular domain, so popularity and "Common Crawl style" are confounded with the benign label by construction; (2) PhiUSIIL legitimate URLs are mostly bare home pages, which can reinforce "short URL means benign"; (3) Kaggle benign URLs are older than the Tranco list, so their domains may have lost rank; (4) Common Crawl rarely contains email click-tracking links, so it may not fix the inbox problem by itself.

## 2026-12-09/10 · Trusted-data experiment, results (run on Koko's PC; raw data stays there)

- **Data:** Tranco list `GQ5JK`; Common Crawl `CC-MAIN-2026-47`, top 300 domains, 4,480 URLs sampled (4,449 kept; many top domains are CDN or API hosts with no pages; `doi.org` skipped after index errors); PhiUSIIL 134,850 legitimate rows (133,159 kept). Dataset `ds-33ee42a3bdf7`: 524,866 rows (483,181 benign, 41,685 phishing). Split `split-ab3c6a3fe283` inherits all 94,409 M1 groups; 125,459 new groups dealt; no URL, host or group overlap. Test: 77,061 rows, of which the 56,473 Kaggle + PhishTank rows are exactly the M3 test set.
- **Audit warning (confirms risk 2):** every PhiUSIIL legitimate URL is a bare `https://www.` home page (path 0%, query 0%). The audit flags `www_host` as a source shortcut (benign 99%, phishing 4%).
- **Fair comparison = the M3 test subset** (old and new models scored on the same rows; no test group seen in training):

| model | M3 F1 (max-F1 thr.) | recall | FPR | M3 recall at the 1% val-FPR thr. | FPR |
|---|---|---|---|---|---|
| rf-full (M2 baseline) | 0.780 | 0.771 | 1.84% | 0.402 | 0.42% |
| rf-full-trusted | 0.767 | 0.746 | 1.78% | 0.397 | 0.47% |
| rf-full-pop-trusted | 0.765 | 0.703 | 1.20% | 0.529 | 0.57% |
| rf-full-platform-pop-trusted | **0.798** | 0.708 | **0.60%** | **0.675** | 0.46% |
| lr-full (M2 baseline) | 0.658 | 0.590 | 1.82% | 0.372 | 0.42% |
| lr-full-pop-trusted | 0.559 | 0.424 | 0.82% | 0.345 | 0.40% |

- **Reading:** for RF, popularity plus the platform features (and more benign data) cut false positives on the original test set by two thirds at a small recall cost, and at the strict 1% operating point they raise recall from 40% to 67%. More data alone (`rf-full-trusted`) changes little. LR gets worse on M3. The rf-full-platform baseline was not on the PC, so the platform features' share of the gain is not separated from the trusted data's.
- **Whole new test (looks better than it is):** rf-full F1 0.510 vs rf-full-platform-pop-trusted 0.789, because the baselines flag 24% of the PhiUSIIL home pages (4,745 / 19,988) and the new models learned them (36). That gain is in-distribution and mostly the home-page shortcut; quote the M3 subset instead.
- **Common Crawl test URLs (600, long real URLs on popular sites):** flagged rf-full 129 → rf-full-platform-pop-trusted 60 (max-F1) and 18 → 54 at the strict threshold. **OpenPhish** (29 eligible): 18 → 17.
- **Email:** synthetic benign email links flagged (raw, max-F1) RF 542 → 470 / 600. On Koko's 500 emails (read-only, counts only): flagged emails raw rf-full 477, rf-full-pop-trusted 466, rf-full-platform-pop-trusted 460; with policy `email-2` 59 → 145 and 222 (lr-full-pop-trusted 97). The new models' strict (1% val FPR) thresholds are much lower (RF 0.60 → 0.31), because validation now holds many easy home pages; inbox links sit between the two thresholds. **Decision:** the Inbox keeps `rf-full` with `email-2`; the trusted models are offered in the Scanner only. Common Crawl does not contain email tracking links (risk 4), so the inbox problem needs email-link data, not more web URLs.
- The comparison JSON (`artifacts/results/trusted_comparison.json`), split, audit, snapshot and model manifests were written on Koko's PC under `artifacts/`; they are not reproduced here by hand.

## 2026-12-10 · Inbox model from the user's own labels (`inbox-1`), protocol fixed before any label exists

- **Why:** the trusted web data did not reduce inbox false alarms (previous entry); the models have never seen labelled email links.
- **Feature:** in the Inbox and mailbox results, each link has *Safe* / *Phishing* buttons, and a flagged email has "Mark these links safe". Labels are stored only on the user's machine (`data/mailbox/labels.json`, git-ignored), keyed by the prefix-1 normalized URL. A labelled link takes the user's label at once (policy `labelled`).
- **Model (`ml/email_adapt.py`):** rf-full's training partition and hyperparameters, plus the labelled links with weight `min(200, max(1, 0.05 · n_train / n_labels))` (all labels ≈ 5% of the base weight). Thresholds on the M1 validation partition; the test partition is not used. Outputs `rf-full-inbox` and `rf-host-only-inbox` (the email-2 host-only fallback), git-ignored; manifests hold counts only. At least 20 labels.
- **Evaluation:** (1) held-out check: labels in 5 folds grouped by registrable domain; each fold is scored by a model trained without it and by rf-full, at the strict (1% validation FPR) thresholds the inbox policy uses; reported as safe links flagged and phishing links caught, before → after. (2) The read-only mailbox diagnosis with the same 500 emails, ignoring labels (`inbox_diagnose` passes no labels), before and after. (2) is optimistic because the labelled links come from that mailbox; (1) is the honest estimate for new senders. Almost all labels will be "safe", so phishing recall in email is not measured by (1); the M1 validation metrics in the manifest show whether web-URL detection held up.
- **2026-12-10, labelling on Koko's behalf (`ml/propose_labels.py`, rule `propose-1`, fixed before any proposal was seen):** propose *safe* only for links that rf-full flags (max-F1), whose registrable domain equals the email's DKIM-verified From domain, and which is in the Tranco top 100k; at most 20 per domain; nothing is proposed as phishing. Labels come from the 1,500 emails *before* the newest 500, so the before/after mailbox check on the newest 500 uses no labelled email. Koko reviews the per-domain summary and can exclude domains before the labels are applied. Caveat: the model will partly learn this rule (popular, sender-aligned domains), which is also what makes it a clear case.

## 2026-12-10 · `inbox-1` results on Koko's mailbox (run on Koko's PC, counts only)

- **Labels (`propose-1`, Koko excluded railway.app and base44.com):** 502 safe links from 37 sender domains, taken from the 1,500 emails before the newest 500; 0 phishing labels. Label weight 27.3.
- **Held-out check (5 folds grouped by domain, strict thresholds):** safe links flagged 250 / 502 by rf-full → 56 / 502 by the adapted model trained without that domain. No phishing labels, so email phishing recall is not measured here.
- **Web URLs (M1 validation, no test use):** rf-full-inbox F1 0.704 (rf-full 0.703) at max-F1; recall at the 1% FPR point 0.311 (rf-full 0.339). Detection of phishing URLs is roughly kept, with a small loss at the strict point.
- **Newest 500 emails (no labelled email among them), `email-2` policy:** flagged emails rf-full 59 → rf-full-inbox **14**; flagged links 94 → 14 (raw model without policy: emails 477 → 323, links 7,885 → 3,017). Remaining flags: x.com 13 links, google.com 1.
- **Caveats:** the labels come from the same person's mail and partly encode the rule (sender-aligned, popular domains), so this shows the model adapts to one mailbox, not that it generalises to others; phishing recall inside emails is still only known from the web test set (see `email-2` entry). The Inbox now prefers `rf-full-inbox` when it exists on the machine.

## 2026-12-12 · Blend version 2: random-looking links, brand impersonation, realistic threshold

- **Why:** on links from outside the training lists the blend missed random-string domains and paths (`zqlkf.com/press/qbvmhzeeva`), Japanese brand impersonation in subdomains (`kuronekoyamato.<random>.cn`), and cheap TLDs. Its served threshold (max validation F1, 0.360) flagged **11.1%** of real links cited on Wikipedia, because validation is dominated by easy list domains.
- **Benchmark, fixed before any variant was trained:** phishing = JPCERT/CC July–September 2026, PhishTank entries added after the 9 Dec snapshot, OpenPhish (current feed); legitimate = external links of random Wikipedia articles in en, de, fr, es, pt, ja, nl. Every site in any training list (including older JPCERT months) is excluded; at most 3 URLs per site. Sites are hashed into a **dev** half (used for all choices) and a **final** half (scored once, for the chosen variant and the baseline). 25% of Wikipedia sites are kept apart for setting the threshold. Metric: recall averaged over the three phishing sources, at a threshold that flags 0.5 / 1 / 3% of the legitimate links.
- **Variants (dev half, recall at 1% false positives):** V0 current blend 64.7%; +randomness features 72.0%; +brand features 67.2%; both 73.4%; +JPCERT Jan 2025–Jun 2026 as training phishing 73.6%; **all three (V5) 80.0%**; V5 with gradient boosting 76.3%; V5 stacked with a learned combiner 81.3% (worse at 3%, threshold near 0.94); gradient boosting stacked 78.6%. V5 chosen: within 1.3 points of the best and keeps the plain average.
- **Final half (run once):**

| model | @0.5% FP | @1% FP | @3% FP | JPCERT / OpenPhish / PhishTank @1% | calibrated thr.: FP, recall |
|---|---|---|---|---|---|
| V0 (blend v1) | 55.0% | 63.9% | 73.5% | 42 / 77 / 73% | 0.608: 1.03%, 64.2% |
| **V5 (blend v2)** | **68.4%** | **75.0%** | **83.2%** | 77 / 73 / 75% | 0.651: 1.31%, 78.0% |

- **Implemented:** `ml/url_extras.py` (randomness and brand features, both fitted on training rows only; 136 brands found, none hand-listed), `ml/blend.py` (adds them to the forest; v1 models still load), `ml/train_blend.py` (JPCERT as extra phishing, ≤3 per site; served threshold = flags 1% of Wikipedia external links on sites unused in training, with max-F1 and 1% validation FPR kept as operating points), `ml/fetch_extra.py` (JPCERT 2025 onwards, Wikipedia links).
- **Project test set (end-to-end run of `ml.train_blend`, 409,688 training rows):** recall 82.3% at 0.95% FPR (blend v1: 80.0%), 72.6% at 0.5%, 50.0% at 0.1%. The served Wikipedia threshold (0.667) is far stricter than this test needs (0.10% FPR, recall 49.6%): the Kaggle legitimate URLs are much easier than real cited links. The inbox's strict threshold is now `max(served, 1% validation FPR)`, so it is never looser than the scanner.
- **Caveats:** JPCERT is mostly Japanese brands, so part of the gain is regional; OpenPhish alone is flat (82→83% dev, 77→73% final, ~130 links per half); Wikipedia is the only legitimate source, and it is not email links; the calibrated threshold landed at 1.3% false positives on the final half, so treat "1%" as approximate.

## 2026-12-12 · Course methods, more data, blend version 3

- **Round 2–3 (dev half, on top of V5):** log-odds averaging (+2.4), tenant popularity on shared hosting, and a TLD prior measured against Tranco together reach 84.7% recall at 1% FP (W12; V5 80.0%). Rejected: TLD prior from training data (it flags common country TLDs), Tranco character model, domain/path split, domain-only n-grams, redirect decoding, government/education flag. Paired bootstrap and McNemar: W12 vs V5 +1.1 to +7.1 points, p = 7e-10.
- **Every course method** (aas slides and notebooks, course settings): 22 single models, 6 combining rules on 7 member sets, cascades, 5 threshold rules. None beats W12; full table in README step 7.
- **Data:** PhreshPhish (CC-BY-4.0) +8.2 points; GDELT no gain; December TweetFeed/Phishunt feeds +0.5 and dropped (same weeks as the test feeds).
- **Blend v3 = W12 + PhreshPhish.** Final half, scored once: recall at 1% FP 82.5% (V5 75.0%, V1 63.9%), at 0.5% 77.5%. Project test at the served threshold: precision 0.976, recall 0.676, F1 0.799 (v2: 0.979 / 0.496 / 0.658); at 0.95% FPR recall 79.9% (v2 82.3%).

## 2026-12-13 · Reproducible blend build

- **Pinned inputs:** `ml.fetch_extra` downloads fixed versions (Phishing.Database `bd042bb`, Tranco `GQ5JK`, JPCERT `e19b194`, PhreshPhish revision `eca603e`, Hacker News before 2026-12-10, Wikipedia from seeded page IDs) and checks them against `configs/extra_data.json`. Base dataset: `configs/experiment-blend.json` with the 9 Dec PhishTank snapshot in `data/raw/phishtank-2026-12-09/` (`ds-6ccd706250e1`, `split-b1ad49843d6a`). `make blend-fetch`, `make blend`.
- **Check:** clean rebuild, downloads twice (7/7 files identical), training twice (fingerprints `f9532e555e19a97f` validation, `75b2d6f9a86253d9` test, identical).
- **Pinned v3 on the project test:** PR-AUC 0.938; served threshold 0.666: precision 0.974, recall 0.674, F1 0.797, FPR 0.16%. Max validation F1 threshold: F1 0.848.
- **Not reproducible from links:** the 9 Dec PhishTank file (shared privately, sha256 `a1d17c8152a0…`) and Kaggle (login download).

## 2026-12-19 · Rerun on the data the teacher gets

- **Why:** the main results of 5 Dec used a PhishTank file from 4 Dec that we no longer have, so nobody could rerun them.
- **Setup:** same code, config and seed 20261204, but with the 9 Dec PhishTank file that is in the zip (`ds-6ccd706250e1`,
  `split-b1ad49843d6a`, the same dataset and split as the blend). Run `run-20261219T052813Z-eval-570b27`.
- **Result:** Random Forest F1 0.780 → 0.670, logistic regression 0.658 → 0.590. Training `lr-full` and `rf-full` twice
  gave files with the same SHA-256.
- **Repeats (slide 02_01: report mean ± std over seeds):** `python -m ml.repeats --seeds 1 2 3`. Forest F1 0.743, 0.750,
  0.724 on the three new splits (mean over four splits 0.722 ± 0.036), logistic regression 0.577, 0.536, 0.570 (0.568 ±
  0.023). Domain bootstrap of the main run: forest [0.590, 0.736].
- **Takeaway:** most of the drop from 0.780 to 0.670 is the split, not the data: our main seed is the hardest of the four
  for the forest. The forest beats logistic regression on every split. The keyword ablation (+0.019 for the forest) is
  inside this noise, so we no longer say keywords don't matter. The README now uses the 9 Dec numbers.
