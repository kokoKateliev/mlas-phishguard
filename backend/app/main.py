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

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from backend.app import errors, models
from backend.app.errors import APIError, error_response
from backend.app.schemas import (
    API_VERSION,
    ErrorResponse,
    FieldError,
    Health,
    ModelList,
    PredictRequest,
    PredictResponse,
)
from ml.parse import REASON_MESSAGES, URLRejected, parse_url

MAX_BODY_BYTES = 16 * 1024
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

app = FastAPI(title="PhishGuard API", version=API_VERSION,
              description="Lexical phishing URL scanner. URLs are analysed as strings and never visited.")
app.add_middleware(CORSMiddleware, allow_origins=[FRONTEND_ORIGIN], allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type"], expose_headers=["X-Request-ID"])
errors.install(app)


@app.middleware("http")
async def request_context(request: Request, call_next):
    request.state.request_id = uuid.uuid4().hex
    start = time.perf_counter()
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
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
    available = [m for m in models.list_models() if m.available]
    return Health(status="ok", ready=bool(available), api_version=API_VERSION,
                  models_available=len(available), mock_mode=True)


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
    model, available = models.get_model(body.configuration_id)
    if model is None:
        raise APIError(404, "unknown_model", "Unknown model configuration.",
                       [FieldError(field="configuration_id", code="unknown", message="Choose a model from /api/v1/models.")])
    if not available:
        raise APIError(503, "model_unavailable", "This model is not available right now. Choose another model or try later.")
    score = model.score(parsed)
    return PredictResponse(
        request_id=request.state.request_id,
        predicted_class="phishing" if score >= model.threshold else "benign",
        positive_score=score,
        threshold=model.threshold,
        configuration_id=model.configuration_id,
        model_version="mock",
        feature_schema_version="none",
        features=models.components(parsed),
        observations=models.observations(parsed),
        processing_ms=round(1000 * (time.perf_counter() - start), 3),
        mock=True,
        limitation=models.LIMITATION,
    )
