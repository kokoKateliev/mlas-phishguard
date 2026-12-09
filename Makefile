# PhishGuard commands. On Windows without make, run the commands shown after each target.
PY ?= python
CONFIG ?= configs/experiment.json
DEV := configs/dev_fixtures.json

api-mock:         ## API with the development mock models only (no trained artifacts needed)
	PHISHGUARD_ENABLE_MOCK=1 $(PY) -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

.PHONY: figures train-all api-mock setup data snapshot split audit baseline train evaluate lab lab-fixtures defenses api web openapi test lint dev-pipeline fixtures

setup:            ## install Python and Node dependencies
	$(PY) -m pip install -r requirements.txt
	cd frontend && npm ci

snapshot:         ## freeze the manually downloaded Kaggle and PhishTank files
	$(PY) -m ml.acquire --config $(CONFIG) snapshot kaggle
	$(PY) -m ml.acquire --config $(CONFIG) snapshot phishtank

data:             ## verify snapshots and prepare the labelled, deduplicated dataset
	$(PY) -m ml.acquire --config $(CONFIG) verify
	$(PY) -m ml.prepare --config $(CONFIG)

split:            ## frozen domain-grouped 70/15/15 split + overlap checks
	$(PY) -m ml.split --config $(CONFIG)

audit:            ## render the BE-01 audit tables (Markdown)
	$(PY) -m ml.audit --config $(CONFIG)

baseline:         ## majority-class baseline on validation and test
	$(PY) -m ml.baseline --config $(CONFIG)

train:            ## LR + RF with grouped CV, validation threshold -> artifacts/models (restart the API afterwards)
	$(PY) -m ml.train --config $(CONFIG)

train-all:        ## every pre-registered feature set (full, host-only, ablations) for LR and RF
	for fs in full host_only no_keywords no_entropy no_structure; do $(PY) -m ml.train --config $(CONFIG) --feature-set $$fs || exit 1; done

evaluate:         ## score the frozen models once on validation + test -> artifacts/runs, artifacts/results
	$(PY) -m ml.evaluate --config $(CONFIG)

lab-fixtures:      ## regenerate the synthetic lab suites (fixtures/lab)
	$(PY) -m ml.lab_fixtures

defenses:          ## train the M4 defenses (lr/rf x norm-1 normalization, augmentation)
	$(PY) -m ml.defenses --config $(CONFIG)

lab: defenses      ## M4 lab: defenses, every suite x baseline and defended models, clean test metrics
	$(PY) -m ml.lab --config $(CONFIG) summary

figures:          ## redraw the report figures into docs/figures (needs requirements-figures.txt)
	$(PY) -m ml.figures

api:              ## FastAPI on http://127.0.0.1:8000
	$(PY) -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

web:              ## Next.js on http://localhost:3000
	cd frontend && npm run dev

openapi:          ## regenerate frontend API types from the FastAPI schema
	$(PY) -m backend.export_openapi
	cd frontend && npm run gen:api

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check .
	cd frontend && npm run lint && npm run typecheck

fixtures:         ## regenerate the synthetic development fixtures
	$(PY) -m ml.synthetic

dev-pipeline:     ## run the whole M1 pipeline on the synthetic fixtures (outputs in data/dev/)
	$(PY) -m ml.acquire --config $(DEV) snapshot kaggle --retrieved-at 2026-12-04T00:00:00Z
	$(PY) -m ml.acquire --config $(DEV) snapshot phishtank --retrieved-at 2026-12-04T00:00:00Z
	$(PY) -m ml.prepare --config $(DEV)
	$(PY) -m ml.split --config $(DEV)
	$(PY) -m ml.audit --config $(DEV)
	$(PY) -m ml.baseline --config $(DEV)
	$(PY) -m ml.train --config $(DEV)
