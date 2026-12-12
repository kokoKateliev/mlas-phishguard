# Inbox threshold benchmark

This experiment compares phishing links caught and false alerts per 1,000 benign emails under the current Inbox link policy. It runs offline using saved data and locally installed models.

## Results

The test set contains 4,637 phishing cases and 5,000 benign emails. The separate calibration set contains 4,636 phishing cases and 5,000 benign emails. The two sets share no normalized URLs. The run scored 24 locally available configurations, including two personalized models reported separately. The blended model was unavailable locally.

| Calibration budget per 1,000 benign emails | Model selected on calibration | Phishing caught on test | False alerts on test | False alerts per 1,000 on test |
| ---: | --- | ---: | ---: | ---: |
| 1 | `rf-full-platform-pop-trusted` | 2,076 / 4,637 (44.8%) | 2 / 5,000 | 0.4 |
| 5 | `rf-full-pop-trusted` | 2,092 / 4,637 (45.1%) | 11 / 5,000 | 2.2 |
| 10 | `rf-full-pop-trusted` | 2,099 / 4,637 (45.3%) | 36 / 5,000 | 7.2 |
| 25 | `rf-full-trusted` | 2,415 / 4,637 (52.1%) | 103 / 5,000 | 20.6 |
| 50 | `rf-full-trusted` | 2,677 / 4,637 (57.7%) | 249 / 5,000 | 49.8 |

The **5-per-1,000 calibration budget** is a useful starting point for a mailbox trial. `rf-full-pop-trusted` caught 448 more phishing cases and produced 68 fewer false alerts than the `rf-full` reference at its existing cutoffs (1,644 caught and 79 false alerts). This candidate used full and host-only cutoffs of approximately 0.415 and 0.623. Use the exact thresholds and margin offset in the JSON when reproducing the run.

The **1-per-1,000 candidate** caught nearly as much on the test set, but the result rested on only two false alerts. Its phishing recall also moved from 32.2% on calibration to 44.8% on test. Treat it as a candidate for another evaluation on labeled mail before relying on that alert rate.

At their existing cutoffs, `rf-full-trusted` caught 1,718 cases with 13 false alerts, and `rf-full-inbox` caught 1,622 with 61 false alerts. The JSON contains all operating points, coverage, and subgroup counts, including the 31 test phishing cases whose destinations the policy could not assess.

## Reproduce the run

From the repository root with the prepared base and trusted datasets and trained model artifacts in place:

```powershell
.\.venv\Scripts\python.exe -m ml.inbox_benchmark
```

The command writes the calibration and test case files to `data/inbox-benchmark/`, which is ignored by Git. The case files contain source addresses and should be treated as inert test data. The [aggregate results](threshold_benchmark.json) include the dataset and split hashes, per-model results, and exact threshold offsets.

## What was measured

- The calibration and test partitions each combine 2,000 benign links from the public benchmark and 3,000 synthetic benign emails. The synthetic emails have one, three, or five links, including newsletter, unsubscribe, redirect, and tracking examples. Calibration and test use different random seeds with the same templates.
- Each phishing case contains one verified phishing URL from the frozen PhishTank validation or test partition, with a benign link in half the messages. Public examples for the matching base and trusted models come from the intersection of their assigned partitions. A case only counts as caught if its known phishing link is flagged. An alert triggered by a benign link in a phishing email earns no credit.
- The cases are parsed as email and scored with the Inbox policy, including its host-only fallback. The benchmark uses an empty trusted list and no saved labels. The test messages have no verified sender context. Hidden destinations that the policy cannot assess still count in the denominator.
- Every model is measured at its deployed Inbox thresholds and its manifest max-F1 thresholds, both with the Inbox rules applied. For each false alert budget, the benchmark shifts the full and host thresholds together from their deployed settings, using calibration emails only. Tied scores stay together. The model within each budget is selected by calibration recall, then by fewer calibration false alerts if tied.
- The personalized Inbox models are reported separately in the JSON. Their private additions cannot be audited against this held-out dataset. No mailbox messages, credentials, or personal labels were accessed for the run.

This benchmark uses historical web URLs in constructed emails. It estimates the trade-off on this particular mix. A live mailbox has different link patterns, sender authentication, and a different share of phishing. The tightest budgets can also be sensitive to a handful of benign emails.
