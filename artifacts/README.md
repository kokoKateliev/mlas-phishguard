# artifacts/

Committed outputs from our runs. Nothing in this folder contains raw source URLs.

| Folder | Written by | Contents |
|---|---|---|
| `snapshots/` | `ml.acquire` | Per-source file hash, line count, retrieval time, and terms |
| `datasets/` | `ml.prepare` | Dataset manifest: sources, label map, parse policy, counts, exclusions |
| `audit/` | `ml.prepare`, `ml.audit` | Data audit JSON and Markdown summary tables |
| `splits/` | `ml.split` | Split manifest: partition counts, overlap checks, CV folds, FPR target |
| `models/` | `ml.train`, `ml.defenses` | Model manifests (`model.joblib` files are git-ignored) |
| `runs/` | `ml.baseline`, `ml.evaluate` | `run.json` + per-record predictions (record IDs, labels, scores) |
| `results/` | `ml.evaluate` | Summary Markdown tables (`results_table.md`) |
| `lab/` | `ml.lab` | Synthetic robustness lab runs and `summary.json` |

Raw and prepared datasets live in `data/` (git-ignored). Dev-fixture outputs go to `data/dev/` so they don't mix with real benchmark runs.

**Which files are current?** The runs, lab runs and the dataset `ds-b7710492a262` from 4 and 5 Dec 2026 used the 4 Dec PhishTank file, which we no longer have, so nobody can rerun them. They stay because `docs/experiment_log.md` talks about them. The README results come from the runs of 19 Dec 2026 (dataset `ds-6ccd706250e1`, the 9 Dec PhishTank file that is in the zip). `repeats/` has the extra split seeds (`python -m ml.repeats`).
