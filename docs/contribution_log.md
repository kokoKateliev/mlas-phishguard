# Contribution log

| Date | Who | Work | Evidence |
|---|---|---|---|
| 2026-12-04 | Kaloyan, Oliver, Wouter (with Claude Code) | Repo setup, experiment config, synthetic dev fixtures, and initial pipeline/app skeleton | `configs/experiment.json`, `ml/synthetic.py`, `tests/conftest.py` |
| 2026-12-04 | Kaloyan (with Claude Code) | Data acquisition, snapshot hashing, URL parser, `prefix-1` normalization decision, data audit, and domain-grouped split | `ml/acquire.py`, `ml/parse.py`, `ml/prepare.py`, `ml/split.py`, `artifacts/audit/`, `artifacts/splits/` |
| 2026-12-04 | Oliver (with Claude Code) | Majority baseline, shared `fs-1` feature extractor, LR/RF training with grouped CV and validation thresholds | `ml/baseline.py`, `ml/features.py`, `ml/train.py`, `artifacts/models/*/manifest.json` |
| 2026-12-04 | Wouter (with Claude Code) | FastAPI model registry & prediction API, Next.js Scanner UI, and API/feature unit tests | `backend/app/main.py`, `backend/app/models.py`, `frontend/src/components/Scanner.tsx`, `tests/test_api.py` |
| 2026-12-05 | Kaloyan & Oliver (with Claude Code) | Frozen test evaluation, ablation runs, OpenPhish snapshot & external check, and Analytics UI | `ml/evaluate.py`, `artifacts/results/results_table.md`, `frontend/src/components/Analytics.tsx` |
| 2026-12-05 | Oliver & Wouter (with Claude Code) | Offline robustness lab suites, `norm-1` & augmentation defenses, lab API endpoints, and Offline Lab UI | `ml/lab.py`, `ml/lab_fixtures.py`, `ml/defenses.py`, `backend/app/lab.py`, `frontend/src/components/Lab.tsx`, `tests/test_lab.py` |
| 2026-12-05 | Kaloyan, Oliver, Wouter | Report figures, `README.md` report write-up, and cross-checking all committed numbers against artifacts | `ml/figures.py`, `docs/figures/`, `README.md`, `docs/experiment_log.md` |
| 2026-12-09 | Kaloyan & Wouter (with Claude Code) | Email `.eml` link scanning, read-only IMAP mailbox scan & live monitor (`keyring` auth), and Inbox/Mailbox UI & tests | `ml/email_links.py`, `backend/app/inbox.py`, `backend/app/mailbox.py`, `frontend/src/components/Inbox.tsx`, `frontend/src/components/Mailbox.tsx`, `tests/test_inbox.py`, `tests/test_mailbox.py` |
