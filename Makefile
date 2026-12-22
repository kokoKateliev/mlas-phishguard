# PhishGuard shortcuts (on Windows without make, run the python commands directly)
PY ?= python
CONFIG ?= configs/experiment.json
DEV := configs/dev_fixtures.json

api-mock:         ## start API with mock models only (no trained artifacts needed)
	PHISHGUARD_ENABLE_MOCK=1 $(PY) -m uvicorn backend.app.main:app --host 127.0.0.1 --port 18742

.PHONY: download train-all api-mock setup data snapshot split audit baseline train evaluate lab lab-fixtures defenses trusted-fetch trusted blend-fetch blend api web openapi test lint dev-pipeline fixtures

setup:            ## install Python and Node dependencies
	$(PY) -m pip install -r requirements.txt
	cd frontend && npm ci

download:         ## create data/ and download every dataset (needs requirements-blend.txt; see datalinks.md)
	$(PY) -m ml.download_data

snapshot:         ## freeze downloaded Kaggle and PhishTank files
	$(PY) -m ml.acquire --config $(CONFIG) snapshot kaggle
	$(PY) -m ml.acquire --config $(CONFIG) snapshot phishtank

data:             ## verify snapshots and build the deduplicated dataset
	$(PY) -m ml.acquire --config $(CONFIG) verify
	$(PY) -m ml.prepare --config $(CONFIG)

split:            ## create domain-grouped 70/15/15 split + run overlap checks
	$(PY) -m ml.split --config $(CONFIG)

audit:            ## generate Markdown data audit tables
	$(PY) -m ml.audit --config $(CONFIG)

baseline:         ## run majority-class baseline on validation and test
	$(PY) -m ml.baseline --config $(CONFIG)

train:            ## train LR + RF with grouped CV (restart API afterwards)
	$(PY) -m ml.train --config $(CONFIG)

train-all:        ## train LR and RF across all five feature sets
	for fs in full host_only no_keywords no_entropy no_structure; do $(PY) -m ml.train --config $(CONFIG) --feature-set $$fs || exit 1; done

evaluate:         ## score frozen models once on val + test -> artifacts/runs, artifacts/results
	$(PY) -m ml.evaluate --config $(CONFIG)

lab-fixtures:     ## regenerate synthetic lab suites in fixtures/lab
	$(PY) -m ml.lab_fixtures

defenses:         ## train norm-1 normalization and augmentation defenses
	$(PY) -m ml.defenses --config $(CONFIG)

lab: defenses     ## run defenses and all lab suites -> artifacts/lab/summary.json
	$(PY) -m ml.lab --config $(CONFIG) summary


TRUSTED := configs/experiment-trusted.json

trusted-fetch:     ## download Tranco, PhiUSIIL and the Common Crawl URL sample (internet needed; Common Crawl takes ~30-60 min, resumable)
	$(PY) -m ml.acquire --config $(TRUSTED) fetch tranco
	$(PY) -m ml.acquire --config $(TRUSTED) fetch phiusiil
	$(PY) -m ml.acquire --config $(TRUSTED) fetch commoncrawl

trusted:           ## trusted-data experiment: prepare, inherited split, train lr/rf x (full, full_pop, full_platform_pop, host_only_pop), compare
	$(PY) -m ml.prepare --config $(TRUSTED)
	$(PY) -m ml.split --config $(TRUSTED)
	$(PY) -m ml.train --config $(TRUSTED) --feature-set full full_pop full_platform_pop host_only_pop
	$(PY) -m ml.trusted_eval --config $(TRUSTED)

BLEND := configs/experiment-blend.json

blend-fetch:       ## download the blend's pinned extra lists into data/extra (needs requirements-blend.txt; ~30 min)
	$(PY) -m ml.fetch_extra

blend:             ## blend v3: dataset from the 9 Dec PhishTank snapshot, then train into artifacts/models/blend (~30 min)
	$(PY) -m ml.acquire --config $(BLEND) verify
	$(PY) -m ml.prepare --config $(BLEND)
	$(PY) -m ml.split --config $(BLEND)
	$(PY) -m ml.fetch_extra --check
	$(PY) -m ml.train_blend --config $(BLEND) --out artifacts/models/blend

api:              ## start FastAPI on http://127.0.0.1:18742
	$(PY) -m uvicorn backend.app.main:app --host 127.0.0.1 --port 18742

web:              ## start Next.js frontend on http://localhost:3000
	cd frontend && npm run dev

openapi:          ## regenerate frontend OpenAPI spec and TypeScript types
	$(PY) -m backend.export_openapi
	cd frontend && npm run gen:api

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check .
	cd frontend && npm run lint && npm run typecheck

fixtures:         ## regenerate synthetic dev fixtures
	$(PY) -m ml.synthetic

dev-pipeline:     ## run the full pipeline end-to-end on synthetic dev fixtures
	$(PY) -m ml.acquire --config $(DEV) snapshot kaggle --retrieved-at 2026-12-04T00:00:00Z
	$(PY) -m ml.acquire --config $(DEV) snapshot phishtank --retrieved-at 2026-12-04T00:00:00Z
	$(PY) -m ml.prepare --config $(DEV)
	$(PY) -m ml.split --config $(DEV)
	$(PY) -m ml.audit --config $(DEV)
	$(PY) -m ml.baseline --config $(DEV)
	$(PY) -m ml.train --config $(DEV)
