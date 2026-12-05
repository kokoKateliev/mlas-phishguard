"""Read-only access to saved evaluation runs (artifacts/runs/*/run.json).

Run IDs are matched against the directory listing and a strict pattern, so a
request can never name an arbitrary path. Runs that fail validation are
skipped rather than shown with invented values.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path

from pydantic import ValidationError

from backend.app.schemas import Evaluation, EvaluationSummary
from ml.config import REPO_ROOT

log = logging.getLogger("phishguard.evaluations")
RUN_ID = re.compile(r"^run-\d{8}T\d{6}Z-eval-[0-9a-f]{6}$")


def _runs_dir() -> Path:
    return Path(os.environ.get("PHISHGUARD_ARTIFACTS_DIR", REPO_ROOT / "artifacts")) / "runs"


def _load(path: Path) -> Evaluation | None:
    try:
        return Evaluation.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        log.warning("skipping run %s: %s", path.parent.name, type(exc).__name__)
        return None


def list_runs() -> list[EvaluationSummary]:
    root = _runs_dir()
    out = []
    for d in sorted(root.iterdir(), reverse=True) if root.exists() else []:
        if not RUN_ID.match(d.name) or not (d / "run.json").exists():
            continue
        run = _load(d / "run.json")
        if run is not None and run.measured:
            out.append(EvaluationSummary(run_id=run.run_id, created_at_utc=run.created_at_utc, dataset_id=run.dataset_id,
                                         split_id=run.split_id, n_models=len(run.models), measured=run.measured))
    return out


def get_run(run_id: str) -> Evaluation | None:
    if not RUN_ID.match(run_id):
        return None
    known = {r.run_id for r in list_runs()}
    if run_id not in known:
        return None
    return _load(_runs_dir() / run_id / "run.json")
