"""PhishGuard API (FastAPI). Run from the repository root:

    uvicorn backend.app.main:app --host 127.0.0.1 --port 8000

Binds to localhost by default and only allows the configured frontend origin.
Submitted URLs are parsed as text: no DNS lookups, no fetching, and they are
never written to logs.
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from backend.app import errors, evaluations, inbox, lab, models
from backend.app.errors import APIError, error_response
from backend.app.schemas import (
    API_VERSION,
    ErrorResponse,
    Evaluation,
    EvaluationList,
    FieldError,
    Health,
    InboxScanRequest,
    InboxScanResponse,
    LabRun,
    LabRunList,
    LabRunRequest,
    LabSuiteList,
    LabSummary,
    ModelList,
    PredictRequest,
    PredictResponse,
)
from ml.features import FEATURE_SCHEMA_VERSION
from ml.parse import REASON_MESSAGES, URLRejected, parse_url

MAX_BODY_BYTES = 16 * 1024
MAX_INBOX_BODY_BYTES = 12 * 1024 * 1024  # up to 20 base64-encoded .eml files
FRONTEND_ORIGIN = os.environ.get("PHISHGUARD_FRONTEND_ORIGIN", "http://localhost:3000")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("phishguard.api")

# Explicit descriptions keep the OpenAPI file identical across Python versions
# (3.12 and 3.13 word the default 422 reason phrase differently).
ERRORS = {
    404: {"model": ErrorResponse, "description": "Unknown model configuration"},
    422: {"model": ErrorResponse, "description": "Invalid URL or request body"},
    503: {"model": ErrorResponse, "description": "Model unavailable"},
}

@asynccontextmanager
async def lifespan(_: FastAPI):
    models.registry.reload()  # load and hash-check trusted artifacts once, before the first request
    yield


app = FastAPI(title="PhishGuard API", version=API_VERSION, lifespan=lifespan,
              description="Lexical phishing URL scanner. URLs are analysed as strings and never visited.")
app.add_middleware(CORSMiddleware, allow_origins=[FRONTEND_ORIGIN], allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type"], expose_headers=["X-Request-ID"])
errors.install(app)


@app.middleware("http")
async def request_context(request: Request, call_next):
    request.state.request_id = uuid.uuid4().hex
    start = time.perf_counter()
    length = request.headers.get("content-length")
    limit = MAX_INBOX_BODY_BYTES if request.url.path == "/api/v1/inbox/scan" else MAX_BODY_BYTES
    if length and length.isdigit() and int(length) > limit:
        response = error_response(request, 413, "payload_too_large", "The request body is too large.")
    else:
        response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.request_id
    # Log the route, status and timing only, never the body or the URL being scanned.
    log.info("request_id=%s method=%s route=%s status=%s ms=%.1f", request.state.request_id, request.method,
             request.scope.get("route").path if request.scope.get("route") else "-",
             response.status_code, 1000 * (time.perf_counter() - start))
    return response


@app.get("/api/v1/health", response_model=Health)
def health() -> Health:
    infos = models.list_models()
    available = [m for m in infos if m.available]
    return Health(status="ok", ready=bool(available), api_version=API_VERSION,
                  models_available=len(available), mock_mode=any(m.mock for m in available))


@app.get("/api/v1/models", response_model=ModelList)
def list_models() -> ModelList:
    return ModelList(models=models.list_models())


@app.post("/api/v1/predict", response_model=PredictResponse, responses=ERRORS)
def predict(body: PredictRequest, request: Request) -> PredictResponse:
    start = time.perf_counter()
    try:
        parsed = parse_url(body.url, missing_scheme="reject")
    except URLRejected as exc:
        raise APIError(422, "invalid_url", "The URL is not valid.",
                       [FieldError(field="url", code=exc.reason, message=REASON_MESSAGES.get(exc.reason, exc.detail))]) from None
    model = models.registry.get(body.configuration_id)
    if model is None:
        raise APIError(404, "unknown_model", "Unknown model configuration.",
                       [FieldError(field="configuration_id", code="unknown", message="Choose a model from /api/v1/models.")])
    if models.unavailable_reason(model) is not None:
        raise APIError(503, "model_unavailable", "This model is not available right now. Choose another model or try later.")
    score, feats = model.score(parsed)
    return PredictResponse(
        request_id=request.state.request_id,
        predicted_class="phishing" if score >= model.threshold else "benign",
        positive_score=round(score, 6),
        threshold=model.threshold,
        configuration_id=model.configuration_id,
        model_version=model.version,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        features=models.display_features(model, feats),
        observations=models.observations(parsed, feats),
        processing_ms=round(1000 * (time.perf_counter() - start), 3),
        mock=model.mock,
        limitation=models.LIMITATION,
    )


@app.get("/api/v1/evaluations", response_model=EvaluationList)
def list_evaluations() -> EvaluationList:
    return EvaluationList(runs=evaluations.list_runs())


@app.get("/api/v1/evaluations/{run_id}", response_model=Evaluation, responses={404: {"model": ErrorResponse, "description": "Unknown run"}})
def get_evaluation(run_id: str) -> Evaluation:
    run = evaluations.get_run(run_id)
    if run is None:
        raise APIError(404, "unknown_run", "No saved evaluation run has that ID.")
    return run


# ---------------------------------------------------------------- lab (M4)

LAB_ERRORS = {
    404: {"model": ErrorResponse, "description": "Unknown suite or model configuration"},
    409: {"model": ErrorResponse, "description": "Another lab run is in progress"},
    422: {"model": ErrorResponse, "description": "Invalid request or budget exceeded"},
    500: {"model": ErrorResponse, "description": "Lab run failed (recorded)"},
    503: {"model": ErrorResponse, "description": "Model unavailable"},
    504: {"model": ErrorResponse, "description": "Lab run passed its deadline (saved as incomplete)"},
}


@app.get("/api/v1/lab/suites", response_model=LabSuiteList)
def lab_suites() -> LabSuiteList:
    return lab.list_suites()


@app.post("/api/v1/lab/runs", response_model=LabRun, responses=LAB_ERRORS)
def lab_run(body: LabRunRequest) -> LabRun:
    return lab.run(body.suite_id, body.configuration_ids)


@app.get("/api/v1/lab/runs", response_model=LabRunList)
def lab_runs() -> LabRunList:
    return lab.list_runs()


@app.get("/api/v1/lab/runs/{run_id}", response_model=LabRun, responses={404: {"model": ErrorResponse, "description": "Unknown run"}})
def lab_get_run(run_id: str) -> LabRun:
    r = lab.get_run(run_id)
    if r is None:
        raise APIError(404, "unknown_run", "No saved lab run has that ID.")
    return r


@app.get("/api/v1/lab/summary", response_model=LabSummary,
         responses={404: {"model": ErrorResponse, "description": "No lab summary yet"}})
def lab_summary() -> LabSummary:
    s = lab.get_summary()
    if s is None:
        raise APIError(404, "no_summary", "No lab summary yet. Run `make lab`.")
    return s


# ------------------------------------------------------------- inbox (email scan)

@app.post("/api/v1/inbox/scan", response_model=InboxScanResponse, responses=ERRORS)
def inbox_scan(body: InboxScanRequest, request: Request) -> InboxScanResponse:
    """Score the links in uploaded .eml files. Emails are read in memory only: never stored, logged or opened."""
    start = time.perf_counter()
    model = models.registry.get(body.configuration_id)
    if model is None:
        raise APIError(404, "unknown_model", "Unknown model configuration.",
                       [FieldError(field="configuration_id", code="unknown", message="Choose a model from /api/v1/models.")])
    if models.unavailable_reason(model) is not None:
        raise APIError(503, "model_unavailable", "This model is not available right now. Choose another model or try later.")
    results = [inbox.scan_email(e, model) for e in body.emails]
    return InboxScanResponse(request_id=request.state.request_id, configuration_id=model.configuration_id,
                             model_version=model.version, threshold=model.threshold, mock=model.mock, emails=results,
                             processing_ms=round(1000 * (time.perf_counter() - start), 3), limitation=inbox.LIMITATION)
