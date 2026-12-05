# PhishGuard

Lexical phishing URL detection with a domain-grouped evaluation, a local scanner and an offline robustness lab.
Academic project for AAS (University of Aveiro). This README becomes the project report in milestone M5; until
then it documents setup and the commands that exist.

> **Status: M4 (Offline Robustness Lab).** The 10 pre-registered configurations were scored once on the grouped
> test partition (`artifacts/results/results_table.md`, Analytics page), including the OpenPhish external check.
> `make lab` trains the normalization and augmentation defenses and runs three synthetic suites on reserved
> `.example`/`.test` URLs (`artifacts/lab/summary.json`, Offline Lab page). M5 (report and packaging) is next.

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
python -m ml.train       # M2: LR + RF, grouped CV, validation thresholds -> artifacts/models
make train-all           # M3: the same for host-only and the three ablations
python -m ml.evaluate    # M3: score the frozen models once -> artifacts/runs, artifacts/results/results_table.md
```

Trained model files (`artifacts/models/*/model.joblib`, about 40 MB for RF) are not committed; their manifests are,
with the SHA-256 the API checks before loading. `make train` rebuilds them (about 2 minutes on 4 cores).

With `make`: `make snapshot data split audit baseline train`. To try everything on the synthetic fixtures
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

### Features and training (M2)

- **Features (`ml/features.py`, schema fs-1):** 45 values from host, path and query: structure (lengths, labels,
  subdomain depth, path depth, parameter count, IP host, port…), character composition (digits, letters, special
  characters, ratios, uppercase, percent-encoding), Shannon entropy, and counts of generic account/sign-in keywords
  (no brand names). No scheme feature and no leading `www.` (prefix-1). The API and training import the same code.
- **Models:** LR (StandardScaler + L2 logistic regression, C ∈ {0.1, 1, 10}) and RF (200 trees, depth 10 or
  unlimited, min leaf 1 or 5). 3-fold grouped CV on train, selected by mean F1 at 0.5, ties to the simpler model.
  Refit on all of train; the threshold is the maximum validation F1 (ties to higher recall). The 1% validation
  FPR operating point is stored alongside for BE-03.

## Run the app

```bash
uvicorn backend.app.main:app --host 127.0.0.1 --port 8000   # make api
cd frontend && npm run dev                                   # make web, then open http://localhost:3000
```

The API serves every model in `artifacts/models/` whose file matches its manifest hash; others are listed as
unavailable with a reason, and no other model is substituted. It never fetches, resolves or logs submitted URLs.
`make api-mock` serves only the development mock models. `PHISHGUARD_UNAVAILABLE_MODELS=rf-full` simulates an outage. After changing `backend/app/schemas.py`, run `make openapi` to regenerate the frontend types.

## Checks

```bash
pytest && ruff check .
cd frontend && npm run lint && npm run typecheck
```
