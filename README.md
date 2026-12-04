# PhishGuard

Lexical phishing URL detection with a domain-grouped evaluation, a local scanner and an offline robustness lab.
Academic project for AAS (University of Aveiro). This README becomes the project report in milestone M5; until
then it documents setup and the commands that exist.

> **Status: M1 done, pending Student A's audit sign-off.** The real snapshots are frozen, the BE-01 audit is in
> `artifacts/audit/`, the grouped split in `artifacts/splits/` and the majority baseline in `artifacts/runs/`.
> The Scanner still talks to a clearly labelled **mock** model until M2.

Authors: Student A (app), Student B (data and ML).

## Layout

```text
frontend/    Next.js + TypeScript + Tailwind (Scanner, Analytics, Offline Lab)
backend/     FastAPI app, routes under /api/v1
ml/          acquire, parse, prepare, split, audit, metrics, baseline
fixtures/    synthetic files (.example / .test only)
configs/     seed, split, parse policy, FPR target
artifacts/   manifests, audits, runs and predictions (never raw URLs)
tests/       parser, preparation, split isolation, metrics, API
docs/        experiment log, contribution log
data/        raw and prepared data (git-ignored)
```

## Setup

Python 3.12+ and Node 20.9+.

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cd frontend && npm ci && cd ..
```

## Data

| Source | Role | How to get it |
|---|---|---|
| [Kaggle: Malicious And Benign URLs](https://www.kaggle.com/datasets/siddharthkumar25/malicious-and-benign-urls) | Benign rows only (its "malicious" class mixes phishing, malware and defacement and is excluded) | Download `urldata.csv` while signed in to Kaggle and put it in `data/raw/kaggle/` |
| [PhishTank verified online feed](https://phishtank.org/developer_info.php) | Verified phishing positives | `python -m ml.acquire fetch phishtank`, or download the feed and save it as `data/raw/phishtank/verified_online.csv` |
| [OpenPhish Community Feed](https://www.openphish.com/phishing_feeds.html) | External positive-only check of frozen models; never used for training | `python -m ml.acquire fetch openphish`. Its [terms](https://www.openphish.com/terms.html) forbid redistribution: never commit or package it |

Raw rows are never committed. Each source file is frozen with its SHA-256, size and retrieval time, and preparation
refuses to run if a file changes afterwards.

## Reproduce M1

```bash
python -m ml.acquire snapshot kaggle --retrieved-at <UTC time you downloaded it>
python -m ml.acquire snapshot phishtank --retrieved-at <UTC time>
python -m ml.prepare     # labels, parsing, duplicates, conflicts -> artifacts/datasets, artifacts/audit
python -m ml.split       # grouped 70/15/15 split, zero-overlap checks -> artifacts/splits
python -m ml.audit       # Markdown audit tables for the dataset card
python -m ml.baseline    # majority-class baseline -> artifacts/runs
```

With `make`: `make snapshot data split audit baseline`. To try everything on the synthetic fixtures
(outputs go to `data/dev/`): `make dev-pipeline`.

### Protocol (fixed before any results)

- **Labels:** Kaggle `benign` → 0; PhishTank `verified=yes` → 1. Everything else is excluded and counted.
- **Parsing:** one shared parser (`ml/parse.py`) for preparation and the API. Rejected rows get a reason code
  (credentials, bad port, unsupported scheme, whitespace, invalid host, too long…). Rows stored without a scheme
  get `http://` with `scheme_inferred` recorded, so the audit can show if that is a source shortcut.
- **Duplicates:** exact and conservative canonical duplicates (lowercase scheme/host, default port and fragment
  removed, path and query untouched), then prefix-normalized duplicates. A normalized URL carrying both labels is quarantined.
- **Prefix normalization (prefix-1):** almost every Kaggle benign URL starts with `https://www.`, so the scheme
  and one leading `www.` are ignored when finding duplicates and, from M2, by the features.
- **Groups:** registrable domain from the PSL snapshot bundled with `tldextract` (no network), private
  suffixes off, IP literals by canonical address.
- **Split:** whole groups dealt into 20 class-balanced buckets, 14/3/3 → train/validation/test, plus 3 grouped CV
  folds inside train. The split fails if any URL, host or group appears in two partitions.
- **Operating point for BE-03:** validation FPR target **1%** (2% only if validation has under 1,000 benign
  URLs), recorded in the split manifest before training.

## Run the app

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000   # make api
cd frontend && npm run dev                                   # make web, then open http://localhost:3000
```

The API never fetches, resolves or logs submitted URLs. Set `PHISHGUARD_UNAVAILABLE_MODELS=mock-rf` to see the
model-unavailable state. After changing `backend/app/schemas.py`, run `make openapi` to regenerate the frontend types.

## Checks

```bash
pytest && ruff check .
cd frontend && npm run lint && npm run typecheck
```
