# Experiment log

One entry per run or protocol decision: question, configuration, run ID, outcome, interpretation. Newest last.

## 2026-12-04 · Protocol decisions before any data is seen

- **Question:** Which settings must be fixed before results exist?
- **Configuration:** `configs/experiment.json` (seed 20261204).
  - Grouping: registrable domain from the PSL snapshot bundled with `tldextract==5.4.0`; private suffixes off; IP literals grouped by canonical address; hosts without a public suffix grouped by their last two labels.
  - Split: whole groups dealt into 20 class-balanced buckets, 14/3/3 → train/val/test (≈70/15/15); 3 grouped CV folds inside train.
  - BE-03 false-positive-rate target: **1%** on validation, falling back to 2% only if validation has fewer than 1,000 benign URLs. The effective value is written into the split manifest before any model is trained.
  - Threshold rule: maximum validation F1, ties to higher recall. CV selection: mean F1 at 0.5, ties to the simpler configuration.
  - Missing scheme in source rows: `infer_http` (the row is kept, `http://` is assumed and `scheme_inferred` is recorded). Revisit after the BE-01 audit shows how often this happens per source; if it is concentrated in one class it is a shortcut and should be reported.
- **Outcome:** Pipeline verified on synthetic fixtures only. No measured results yet.

## 2026-12-04 · Kaggle snapshot frozen, first look at the benign rows

- **Snapshot:** `urldata.csv`, 450,176 rows (345,738 benign, 104,438 malicious), SHA-256 in `artifacts/snapshots/kaggle.json`. Retrieval time recorded as the upload time to the project (17:18 UTC); the actual download may be slightly earlier.
- **Benign rows (string checks before preparation):** 0 exact duplicates; 36 rows rejected by the parser (unsupported scheme); 111,280 hosts in 89,366 registrable-domain groups; 85.0% have a path and 13.3% a query.
- **Source shortcut:** 99.99% of benign URLs start with `https://` and 99.8% with `https://www.`, while the Kaggle malicious rows are 6.2% `https://` and 13.0% `www.`. The prefix looks like it was added when the dataset was built, so scheme and a leading `www.` would separate the classes without saying anything about phishing. Handling to be decided before M2 features are fixed.
- **Pending:** the PhishTank snapshot, so the full BE-01 audit, split and baseline have not run yet.

## 2026-12-04 · Decision: prefix normalization (prefix-1)

- **Question:** How do we handle the Kaggle `https://www.` prefix?
- **Decision (Koko):** normalize it for every source. The scheme and one leading `www.` are ignored by duplicate detection now and by the feature extractor from M2 (`configs/experiment.json` → `normalization`). The report will state the shortcut and may show a scheme-included diagnostic.

## 2026-12-04 · BE-01 audit, frozen split and majority baseline

- **Inputs:** Kaggle `urldata.csv` (sha256 `e40f2383fb35…`), PhishTank `verified_online.csv` (sha256 `caa13a8dd380…`, 42,208 verified rows submitted 2013-05-28 to 2026-12-04; retrieval time recorded as the upload time, 17:24 UTC).
- **Dataset `ds-b7710492a262`:** 387,262 retained of 492,384 raw rows: 345,573 benign and 41,689 phishing (10.8%), in 94,411 groups, 91 of which hold both classes. 104,438 Kaggle "malicious" rows are excluded by design. 586 prefix-normalized duplicate keys, 352 of them differing only by prefix; 2 cross-source label conflicts quarantined (4 rows). Tables: `artifacts/audit/ds-b7710492a262.md`.
- **Shortcut check:** `www.` host is 99.8% of benign vs 4.3% of phishing, flagged and removed by prefix-1. HTTPS is 100% vs 95.8%, which is under the 20-point flag but also removed. Path (85.1% vs 73.6%) and query (13.3% vs 18.0%) remain as real differences between the sources and are reported.
- **Split `split-4b075a1d1ab5`:** train 274,316 / val 56,472 / test 56,474 (70.8 / 14.6 / 14.6%), phishing 11.8% / 8.2% / 8.2% of each. Zero overlap in canonical URLs, normalized URLs, hosts and groups. The 3 CV folds each hold about 915 phishing groups, so grouped CV is usable. The largest group is 4.7% of train. The effective BE-03 FPR target is **1%** (51,834 benign URLs in validation).
- **Baseline `run-20261204T172732Z-baseline-092395`:** majority class = benign. On test: accuracy 0.918, recall 0, FPR 0, precision/F1/MCC N/A (no positive predictions), ROC-AUC 0.5, AP 0.082. Any model has to beat this, and accuracy alone says nothing here.
- **Interpretation:** the phishing class is concentrated: 15,708 hosts but only 5,117 registrable domains, with one group (hashed `g-d4c9d90273`) holding 4,930 phishing rows. Grouping keeps such shared hosts out of the held-out sets but makes the per-group phishing count small, which the M2 tuning has to respect.

## 2026-12-04 · M2: LR and RF on the frozen split (validation only)

- **Question:** Which candidate does grouped CV choose for each family, and what threshold does validation give?
- **Configuration:** features fs-1 (45 columns, prefix-1), `configs/experiment.json` → `models`, seed 20261204, split `split-4b075a1d1ab5`. No class weighting. Test partition untouched.
- **LR:** CV F1 at 0.5 was 0.539 / 0.540 / 0.540 for C = 0.1 / 1 / 10; **C = 1** chosen (tied with 10, simpler). No convergence warnings. Validation at the F1 threshold 0.341: precision 0.626, recall 0.547, F1 0.584, FPR 2.9%, MCC 0.551, ROC-AUC 0.899, AP 0.645. At the 1% FPR point (threshold 0.664): recall 0.433, FPR 0.99%.
- **RF:** CV F1 0.411 / 0.427 / 0.618 / 0.744 for (depth 10, leaf 5) / (10, 1) / (None, 5) / (None, 1); **unlimited depth, leaf 1** chosen. Validation at the F1 threshold 0.225: precision 0.654, recall 0.759, F1 0.703, FPR 3.6%, MCC 0.676, ROC-AUC 0.931, AP 0.666. At the 1% FPR point (threshold 0.600): recall 0.339, FPR 1.0%.
- **Observation:** fold-to-fold spread is large (LR fold F1 0.61 / 0.21 / 0.81). The folds keep whole domain groups, and phishing is concentrated in a few large groups, so which groups land in a fold changes the difficulty a lot. This is reported as descriptive spread, not a confidence interval.
- **Interpretation (provisional):** RF ranks better (ROC-AUC 0.93 vs 0.90) and finds more phishing at its F1 threshold, but at the 1% FPR target LR keeps more recall (0.43 vs 0.34). Both are far above the majority baseline (recall 0). Final claims wait for the single test evaluation in M3.

## 2026-12-05 · M3 protocol, fixed before the test partition is scored

- **Feature-set runs (E1/E2/BE-03), each for LR and RF with the same split, seed, candidate grid and threshold rule:** `full`, `host_only`, `no_keywords`, `no_entropy`, `no_structure` (10 configurations). The list is in `configs/experiment.json` → `evaluation.feature_set_runs` and is not changed after test results are seen.
- **Operating points:** maximum validation F1 (primary) and the 1% validation FPR target (BE-03). Both thresholds come from validation only.
- **BE-04 error cases:** chosen by a fixed rule (smallest `sha256(record_id + seed)` among the eligible errors), not by browsing examples.
- **OpenPhish:** positive-only recall of the frozen full models after removing any normalized URL or domain group that also appears anywhere in the benchmark.

## 2026-12-05 · M3: frozen test evaluation `run-20261205T001120Z-eval-8d63a6`

All 10 pre-registered configurations were scored once. Full tables: `artifacts/results/results_table.md`.

- **E1 (test, max validation F1 threshold):** RF reaches precision 0.790, recall 0.771, F1 0.780, MCC 0.761, FPR 1.84%, ROC-AUC 0.952, AP 0.809. LR reaches 0.744 / 0.590 / 0.658 / 0.636, FPR 1.82%, ROC-AUC 0.907, AP 0.696. The majority baseline has recall 0 (AP 0.082 = prevalence). On test the thresholds give lower FPRs than on validation (1.8% vs 2.9 to 3.6%).
- **BE-03 (1% validation FPR target):** the achieved test FPRs are 0.27 to 0.42%, well under target and within 0.5 points of each other, so the comparison is at a similar alert burden. Full URL beats host-only for both models: LR recall 0.372 vs 0.257, RF 0.402 vs 0.192. At this strict operating point RF keeps only 0.40 recall, so about 60% of phishing is missed at a 1-in-240 false-alert rate.
- **E2 ablations (ΔF1 vs full):** host-only is the largest drop (LR −0.239, RF −0.265), so path and query carry real signal. Removing structure hurts RF most (−0.130); RF without entropy loses 0.061. Removing keywords costs little (LR −0.022, RF −0.012). The fixed list contained no brand names, so a keyword shortcut cannot be the main driver. LR barely changes when any single group is removed, which fits correlated features.
- **BE-04 (fixed selection rule):** missed phishing `hxxps://www[.]formtools[.]com/f/info-1240` (PhishTank 6761829; LR 0.008, RF 0.035): a form-builder page on a legitimate domain, with nothing suspicious in the string. False alert on `hxxps://www[.]6[.]us[.]archive[.]org/stream/1913DesM…/1913cd_djvu.txt` (Kaggle 339900; LR 0.934, RF 0.385): a long, digit-heavy path with a file extension, the kind of structure phishing URLs often have. Totals: LR misses 1,901 / 4,638 and false-alarms 944 / 51,836; RF 1,061 / 4,638 and 952 / 51,836.
- **OpenPhish:** not run. The feed could not be reached from the build environment; the external check needs a snapshot taken on a student machine (`python -m ml.acquire fetch openphish`).

## 2026-12-05 · OpenPhish external check (positive-only)

- **Snapshot:** `feed.txt` from Koko, 300 URLs, sha256 in `artifacts/snapshots/openphish.json`, retrieval time recorded as the upload time (16:05 UTC). The file is git-ignored and never packaged.
- **Re-run:** `make evaluate` was re-run with the same frozen models and thresholds, so the benchmark numbers are identical. The earlier run without OpenPhish was replaced by `run-20261205T160639Z-eval-8d63a6`.
- **Eligibility (pre-registered rule):** 2 duplicates and 0 benchmark-URL overlaps. **269 of 298 share a domain group with the benchmark**, almost all on shared hosting (e.g. `*.vercel.app`, `*.pages.dev`), which forms one large group because PSL private suffixes are off. That leaves **29 eligible** unseen-domain phishing URLs.
- **Result (29 eligible):** RF detects 18 at the F1 threshold and 12 at the 1% FPR threshold. LR detects 13 and 11. With n = 29 this is a weak, noisy check.
- **Diagnostic, separately labelled:** on the 269 group-overlapping URLs, RF detects 236 and LR 149 at the F1 threshold. Their hosting groups were seen in training, so this is not an unseen-domain result and must not be read as one.

## 2026-12-05 · M4 protocol (set in `configs/experiment.json` → `lab` before the defenses were trained)

- **Suites** (`make lab-fixtures`, seed 20261205): `lexical-structure-v1`, `keyword-dependence-v1`, `parser-normalization-v1` in `fixtures/lab/`. Only reserved `.example`/`.test` hosts; the brand token `zentrabank` is fictional. Template families are split into an **eval** partition (what the lab measures: 84 / 84 / 64 originals × 5 variants) and an **augment** partition (only the augmentation defense trains on it). No family is in both.
- **Budget and deadline:** ≤100 originals × 5 variants, rejected before any model call; 30 s deadline checked per batch of 10 originals; an incomplete run is saved, marked, and excluded from comparisons.
- **Metrics:** flip rate, score change, simulated ASR (eligible = scenario-phishing originals the model detects; success = at least one valid variant below threshold), invariance violations for variants declared `same_score`, false positives on scenario-negative controls, and query count.
- **Defenses (LR and RF, full features):** `norm-1` normalization (decode percent-encoded unreserved characters once, collapse `//`, drop a trailing `/`; same hyperparameters as the baseline) and augmentation (augment-partition rows added at 0.5% / 1% / 2% of training rows, ratio chosen by validation F1). Thresholds are chosen on validation as before.

## 2026-12-05 · M4 results (`artifacts/lab/summary.json`)

- **Defense selection:** augmentation chose 0.5% for LR and 2% for RF (validation F1 0.584 and 0.704; the three ratios were within 0.006 of each other).
- **Clean test cost (real data, F1 threshold):** norm-1 lowers F1 for both models (LR 0.658 → 0.604, RF 0.780 → 0.762) with a lower FPR (1.8% → 1.5%) and lower recall (LR 0.590 → 0.505, RF 0.771 → 0.719). Augmentation leaves clean performance almost unchanged (LR F1 0.656, RF 0.776).
- **Measured finding (parser-normalization-v1):** the baseline models break invariance on percent-encoded unreserved characters: every one of the 64 such variants changed the LR score and 62 changed the RF score, and for LR this flipped half of the detected scenario-phishing originals to benign (simulated ASR 16 / 32). Case, default port, fragment and `www`/scheme changes caused no violations, because the parser and prefix-1 already remove them. **norm-1 removes all violations (0 / 320 for both models) and the LR ASR drops to 0**, at the clean-test cost above. Augmentation does not fix it (64 / 320 violations for LR).
- **keyword-dependence-v1:** replacing the sign-in words with neutral synonyms evades both baseline models on every detected scenario-phishing URL (ASR 56 / 56), and neither defense changes that (ASR 100% for all six models). The synthetic URLs carry little signal besides the keywords, so this shows the models lean on keywords when little else is present; the E2 ablation showed the keywords matter little on the real data. The brand token in benign paths caused no false positives for the baseline models (0 / 140).
- **lexical-structure-v1:** no baseline evasions; RF flips 3.8% of variants (mostly added subdomains) and flags 13 / 180 control variants.
- These are synthetic offline results about these models and these generated URLs, not evidence about real attacks.

## 2026-12-09 · P2 Inbox review added (no new measurement)

- Koko asked for email scanning. The PRD lists Inbox review as P2; the P0 evidence was done, so it was started before M5.
- Form chosen first: **.eml upload** (offline, no credentials). Links come from HTML `href` attributes and plain-text URLs; anchor text is shown, not followed, and a mismatch between shown and real host is reported. Each link is parsed and scored exactly as in the Scanner; an email is "flagged" if any link reaches the model's threshold. Sender, wording and attachments are not assessed. Emails are not stored or logged.
- This feature reuses the frozen models and adds no new result to the report.
- **2026-12-09, mailbox connection:** Koko asked for a direct mailbox connection with alerts and a full-mailbox scan. Added IMAP over TLS (read-only `EXAMINE`, `BODY.PEEK[]`), a background "scan all emails" job and a monitor that checks only mail arriving after it starts. The app password is entered in the app and stored in the OS credential manager through `keyring` (memory only if none exists); it is never returned, written to a file or logged. Flagged emails become alerts kept in the git-ignored `data/mailbox/`; the browser shows desktop notifications while the page is open. Providers that require OAuth for IMAP (for example Outlook.com / Microsoft 365) are not supported.

## 2026-12-09 · Inbox false alarms and the email link policy `email-1` (post-hoc, after results were frozen)

- **Problem (Koko's mailbox):** almost every legitimate email was flagged. Newsletters wrap links in click-tracking redirects (for example `*.ct.sendgrid.net/ss/c/<long token>`), which look like the long, high-entropy phishing URLs in PhishTank and nothing like the short Kaggle benign URLs. This is a domain shift between the training data and email.
- **Change (inbox only; models, thresholds and reported M3/M4 results unchanged):** `ml/email_policy.py` unwraps known redirect wrappers that carry the destination (Google, Outlook Safe Links, Facebook, LinkedIn, YouTube) and scores the destination; marks click-tracking links of 21 known email-provider domains as "not assessed" (destination hidden); never flags links to user-trusted domains; flags at the 1% validation FPR threshold instead of max F1. The raw result is still computed and shown.
- **Measured (`python -m ml.email_eval`, `artifacts/inbox/email_policy_eval.json`).** Synthetic benign email-link sample (600 links, seeded random tokens; not real email): raw flags LR 557 and RF 542; with `email-1` LR 143 and RF 2 (300 of the 600 are tracking links and are not assessed). On the real test partition, phishing recall falls from 0.590 to 0.368 (LR) and from 0.771 to 0.397 (RF), and benign FPR falls from 1.8% to 0.42%. 31 of 4,638 test phishing URLs are email-provider tracking links (21 Amazon SES, 8 SendGrid, 1 HubSpot, 1 Campaign Monitor), so attackers do use these services; the policy reports them as "not assessed", never as safe.
- **Reading:** the policy trades about half of the URL-level recall for far fewer false alarms, which suits an inbox where almost every link is benign. RF with `email-1` is the Inbox default. The synthetic sample is shaped by us, so its numbers show the mechanism, not real-mailbox performance; the mailbox scan now reports raw and policy counts side by side so the effect can be read on a real inbox.

## 2026-12-09 · Real-mailbox diagnosis and policy `email-2`

- **Diagnosis** (`python -m ml.inbox_diagnose`, run on Koko's PC, read-only, aggregate only; no email content enters the repo). 500 recent Gmail messages, 9,731 links, 320 bulk mails, 499 with a DKIM signature aligned with the From domain. Under `email-1`, RF still flagged 382 emails (4,793 links) and LR 441 (6,411). 98% (RF) and 96% (LR) of the flagged links carried a long opaque token; flagged links had mean path length 190 to 230 characters against 35 to 48 for unflagged ones, and 64% (RF) / 67% (LR) pointed to the sender's own DKIM-verified domain. The full-URL models treat a long random token as phishing evidence because the benign training URLs are short (training/deployment mismatch).
- **Change (`email-2`):** links with a long opaque token (a path segment of 40 or more, or a query value of 60 or more token characters) and links to the DKIM-verified From domain (topmost Authentication-Results only) are judged by the host-only model of the same family at its 1% validation FPR threshold. Customer.io tracking domains were added to the provider list.
- **Result on the same 500 emails:** flagged emails RF 382 → 59, LR 441 → 134 (raw model without any policy: RF 477, LR 488). Caveat: the rule was designed after looking at this mailbox's aggregate statistics, so this before/after is optimistic; an independent mailbox would be the fair test.
- **Cost on the real test partition (`artifacts/inbox/email_policy_eval.json`):** RF phishing recall 0.771 (raw) → 0.397 (`email-1`) → 0.378 (`email-2`); LR 0.590 → 0.368 → 0.350; benign FPR about 0.4%. Synthetic benign email links flagged: RF 2 / 600, LR 83 / 600.
- **What remains:** the rest are mostly links on Google, X and shopping domains that are not aligned with the sender or contain sign-in words in the host. The trusted-domains list is the user's control for these. Retraining with benign email-link data would address the cause directly, but needs a labelled email-link corpus we do not have and cannot build from a personal mailbox; recorded as future work.
