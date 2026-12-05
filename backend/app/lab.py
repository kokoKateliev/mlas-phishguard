"""Offline Robustness Lab service (M4).

Runs only the allowlisted, versioned synthetic suites in fixtures/lab against
models from the registry. Request text never forms a path: suite IDs are
checked against the configured list, run IDs against a strict pattern and the
directory listing. One run at a time (a second request gets 409). A run that
passes the deadline is stopped, saved as "incomplete" and reported as 504;
a run that fails is saved as "failed". API runs are written to
artifacts/lab/api-runs/ (git-ignored); CLI runs live in artifacts/lab/runs/.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from pathlib import Path

from pydantic import ValidationError

from backend.app import models
from backend.app.errors import APIError
from backend.app.schemas import FieldError, LabRun, LabRunList, LabRunSummary, LabSuite, LabSuiteList, LabSummary
from ml import lab as core
from ml.config import REPO_ROOT, load_config, write_json

log = logging.getLogger("phishguard.lab")
RUN_ID = re.compile(r"^lab-(api-)?\d{8}T\d{6}Z-[0-9a-f]{6}$")
_active = threading.Lock()


def _cfg() -> dict:
    return load_config(None)


def _lab_dir() -> Path:
    return Path(os.environ.get("PHISHGUARD_ARTIFACTS_DIR", REPO_ROOT / "artifacts")) / "lab"


def deadline_seconds(cfg: dict) -> float:
    return float(os.environ.get("PHISHGUARD_LAB_DEADLINE_S", cfg["lab"]["deadline_seconds"]))


def list_suites() -> LabSuiteList:
    cfg = _cfg()
    out = []
    for sid in core.suite_ids(cfg):
        try:
            s = core.load_suite(cfg, sid)
        except (OSError, json.JSONDecodeError, core.LabError):
            continue
        ev = core.eval_fixtures(s)
        out.append(LabSuite(suite_id=sid, version=s["version"], description=s["description"], originals=len(ev),
                            variants=sum(len(f["variants"]) for f in ev),
                            scenario_phishing=sum(f["scenario_label"] for f in ev),
                            controls=sum(1 - f["scenario_label"] for f in ev),
                            max_originals=cfg["lab"]["budget"]["max_originals"],
                            max_variants_per_original=cfg["lab"]["budget"]["max_variants_per_original"],
                            sha256=s["_sha256"]))
    return LabSuiteList(suites=out, banner=core.BANNER, deadline_seconds=deadline_seconds(cfg))


def run(suite_id: str, configuration_ids: list[str]) -> LabRun:
    cfg = _cfg()
    if suite_id not in core.suite_ids(cfg):
        raise APIError(404, "unknown_suite", "Unknown lab suite.",
                       [FieldError(field="suite_id", code="unknown", message="Choose a suite from /api/v1/lab/suites.")])
    if len(set(configuration_ids)) != len(configuration_ids):
        raise APIError(422, "invalid_request", "Each model may be listed once.",
                       [FieldError(field="configuration_ids", code="duplicate", message="Remove the repeated model.")])
    scorers = []
    for cid in configuration_ids:
        m = models.registry.get(cid)
        if m is None:
            raise APIError(404, "unknown_model", "Unknown model configuration.",
                           [FieldError(field="configuration_ids", code="unknown", message="Choose models from /api/v1/models.")])
        if models.unavailable_reason(m) is not None:
            raise APIError(503, "model_unavailable", "A selected model is not available right now.")
        scorers.append(m)
    if not _active.acquire(blocking=False):
        raise APIError(409, "lab_busy", "Another lab run is in progress. Try again when it finishes.")
    try:
        suite = core.load_suite(cfg, suite_id)
        info = {m.configuration_id: {"label": m.label, "version": m.version, "normalization": m.normalization,
                                     "defense": {"kind": m.defense}} for m in scorers}
        run_id = core.new_run_id("api", suite_id, configuration_ids)
        try:
            result = core.run_suite(suite, scorers, budget=cfg["lab"]["budget"], deadline_s=deadline_seconds(cfg),
                                    tolerance=cfg["lab"]["invariance_tolerance"], run_id=run_id, kind="api", model_info=info)
        except core.LabBudgetError as exc:
            raise APIError(422, "budget_exceeded", str(exc)) from None
        except Exception as exc:  # record the failure without inputs, then report it
            log.warning("lab run %s failed: %s", run_id, type(exc).__name__)
            write_json(_lab_dir() / "api-runs" / f"{run_id}.json",
                       {"run_id": run_id, "kind": "api", "status": "failed", "suite_id": suite_id,
                        "configuration_ids": configuration_ids, "error": type(exc).__name__})
            raise APIError(500, "lab_failed", f"The lab run failed and was recorded as {run_id}.") from None
        write_json(_lab_dir() / "api-runs" / f"{run_id}.json", result)
        if result["status"] == "incomplete":
            raise APIError(504, "lab_timeout", f"The run passed the {result['deadline_seconds']:g}s deadline and was stopped. "
                           f"Partial results were saved as {run_id} and are excluded from comparisons.")
        return LabRun.model_validate(result)
    finally:
        _active.release()


def _run_files() -> dict[str, Path]:
    out = {}
    for sub in ("runs", "api-runs"):
        d = _lab_dir() / sub
        for p in d.glob("*.json") if d.exists() else []:
            if RUN_ID.match(p.stem):
                out[p.stem] = p
    return out


def _load(path: Path) -> LabRun | None:
    try:
        return LabRun.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError):
        return None  # failed-run records and invalid files are not shown as results


def list_runs() -> LabRunList:
    runs = []
    for _, p in sorted(_run_files().items(), reverse=True):
        r = _load(p)
        if r is not None:
            runs.append(LabRunSummary(run_id=r.run_id, kind=r.kind, suite_id=r.suite.suite_id, status=r.status,
                                      started_at_utc=r.started_at_utc, configuration_ids=[m.configuration_id for m in r.models]))
    return LabRunList(runs=runs)


def get_run(run_id: str) -> LabRun | None:
    if not RUN_ID.match(run_id):
        return None
    p = _run_files().get(run_id)
    return None if p is None else _load(p)


def get_summary() -> LabSummary | None:
    p = _lab_dir() / "summary.json"
    try:
        return LabSummary.model_validate(json.loads(p.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError):
        return None
