# artifacts/

Shareable outputs. Nothing here may contain raw source URLs.

| Folder | Written by | Contents |
|---|---|---|
| `snapshots/` | `ml.acquire` | Per-source file hash, line count, retrieval time and terms |
| `datasets/` | `ml.prepare` | Dataset manifest: sources, label map, parse policy, counts, exclusions |
| `audit/` | `ml.prepare`, `ml.audit` | BE-01 audit JSON and its Markdown tables |
| `splits/` | `ml.split` | Split manifest: partition counts, overlap checks, CV folds, FPR target |
| `runs/` | `ml.baseline` (later `ml.evaluate`) | `run.json` + per-record predictions (record IDs, labels, scores) |

Raw and prepared rows live in `data/` (git-ignored). Outputs from the synthetic fixtures go to `data/dev/` so they can never be mistaken for measured results.
