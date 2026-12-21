"""PhishGuard API (FastAPI). Run from the repository root:

    uvicorn backend.app.main:app --host 127.0.0.1 --port 18742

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

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware

from backend.app import errors, evaluations, inbox, lab, labels, models, outlook
from backend.app.errors import APIError, MailboxError, error_response
from backend.app.mailbox import mailbox
from backend.app.schemas import (
    API_VERSION,
    ErrorResponse,
    Evaluation,
    EvaluationList,
    FieldError,
    Health,
    InboxModelJob,
    InboxScanRequest,
    InboxScanResponse,
    LabRun,
    LabRunList,
    LabRunRequest,
    LabSuiteList,
    LabSummary,
    LinkLabels,
    LinkLabelsUpdate,
    MailboxAlert,
    MailboxAlertList,
    MailboxConfigRequest,
    MailboxConfigured,
    MailboxJob,
    MailboxMonitor,
    MailboxMonitorRequest,
    MailboxRecentList,
    MailboxScanRequest,
    MailboxStatus,
    ModelList,
    OutlookSignIn,
    OutlookSignInComplete,
    OutlookSignInRequest,
    PredictRequest,
    PredictResponse,
    TrustedDomains,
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
    mailbox.stop_monitor()


app = FastAPI(title="PhishGuard API", version=API_VERSION, lifespan=lifespan,
              description="Lexical phishing URL scanner. URLs are analysed as strings and never visited.")
app.add_middleware(CORSMiddleware, allow_origins=[FRONTEND_ORIGIN], allow_methods=["GET", "POST", "PUT", "DELETE"],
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


# Offline Robustness Lab endpoints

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
    trusted = set(inbox.trusted_domains())
    results = [inbox.scan_email(e, model, trusted) for e in body.emails]
    return InboxScanResponse(request_id=request.state.request_id, configuration_id=model.configuration_id,
                             model_version=model.version, threshold=inbox.policy_threshold(model), threshold_raw=model.threshold,
                             policy=inbox.POLICY_VERSION, mock=model.mock, emails=results,
                             processing_ms=round(1000 * (time.perf_counter() - start), 3), limitation=inbox.LIMITATION)


# ------------------------------------------------------------ mailbox (IMAP)

MAILBOX_STATUS = {"not_configured": 409, "password_missing": 409, "scan_running": 409, "login_failed": 422, "alert_not_found": 404,
                  "connect_failed": 422, "folder_not_found": 422, "unknown_model": 404, "model_unavailable": 503}
MAILBOX_ERRORS = {
    404: {"model": ErrorResponse, "description": "Unknown model configuration"},
    409: {"model": ErrorResponse, "description": "No mailbox connected, password missing, or a scan is already running"},
    422: {"model": ErrorResponse, "description": "Invalid request, or the mail server refused the connection"},
    503: {"model": ErrorResponse, "description": "Model unavailable"},
}


def _mailbox_call(fn, *args):
    try:
        return fn(*args)
    except MailboxError as exc:
        raise APIError(MAILBOX_STATUS.get(exc.code, 422), exc.code, exc.message) from None


@app.get("/api/v1/mailbox", response_model=MailboxStatus)
def mailbox_status() -> MailboxStatus:
    return MailboxStatus.model_validate(mailbox.status())


@app.put("/api/v1/mailbox", response_model=MailboxConfigured, responses=MAILBOX_ERRORS)
def mailbox_configure(body: MailboxConfigRequest) -> MailboxConfigured:
    """Test the sign-in, then store the app password in the OS keyring. The password is never returned or logged."""
    r = _mailbox_call(mailbox.configure, body.host, body.port, body.username, body.password, body.folder)
    return MailboxConfigured(**r, status=MailboxStatus.model_validate(mailbox.status()))


@app.delete("/api/v1/mailbox", response_model=MailboxStatus)
def mailbox_forget() -> MailboxStatus:
    mailbox.forget()
    return MailboxStatus.model_validate(mailbox.status())


@app.post("/api/v1/mailbox/outlook/start", response_model=OutlookSignIn, responses=MAILBOX_ERRORS)
def mailbox_outlook_start(body: OutlookSignInRequest) -> OutlookSignIn:
    return OutlookSignIn(**_mailbox_call(outlook.start, body.username, FRONTEND_ORIGIN))


@app.post("/api/v1/mailbox/outlook/complete", response_model=MailboxConfigured, responses=MAILBOX_ERRORS)
def mailbox_outlook_complete(body: OutlookSignInComplete) -> MailboxConfigured:
    result = _mailbox_call(mailbox.configure_outlook, body.state, body.code)
    return MailboxConfigured(**result, status=MailboxStatus.model_validate(mailbox.status()))


@app.post("/api/v1/mailbox/scan", response_model=MailboxJob, responses=MAILBOX_ERRORS)
def mailbox_scan(body: MailboxScanRequest) -> MailboxJob:
    return MailboxJob.model_validate(_mailbox_call(mailbox.start_scan, body.configuration_id, body.limit, body.resume))


@app.post("/api/v1/mailbox/scan/cancel", response_model=MailboxStatus)
def mailbox_scan_cancel() -> MailboxStatus:
    mailbox.cancel_job()
    return MailboxStatus.model_validate(mailbox.status())


@app.post("/api/v1/mailbox/monitor", response_model=MailboxMonitor, responses=MAILBOX_ERRORS)
def mailbox_monitor_start(body: MailboxMonitorRequest) -> MailboxMonitor:
    return MailboxMonitor.model_validate(_mailbox_call(mailbox.start_monitor, body.configuration_id, body.interval_seconds))


@app.delete("/api/v1/mailbox/monitor", response_model=MailboxMonitor)
def mailbox_monitor_stop() -> MailboxMonitor:
    mailbox.stop_monitor()
    return MailboxMonitor.model_validate(mailbox.monitor())


@app.get("/api/v1/mailbox/alerts", response_model=MailboxAlertList)
def mailbox_alerts(after_id: int = Query(default=0, ge=0)) -> MailboxAlertList:
    return MailboxAlertList.model_validate({"alerts": mailbox.alerts(after_id)})


@app.delete("/api/v1/mailbox/alerts", response_model=MailboxAlertList)
def mailbox_alerts_clear() -> MailboxAlertList:
    mailbox.clear_alerts()
    return MailboxAlertList(alerts=[])


@app.get("/api/v1/mailbox/recent", response_model=MailboxRecentList)
def mailbox_recent(after_seq: int = Query(default=0, ge=0)) -> MailboxRecentList:
    """Every email the monitor scored since after_seq, flagged or not (kept in memory, last 100).

    Used by the browser extension to notify about new mail; flagged mail also becomes an alert."""
    return MailboxRecentList.model_validate(mailbox.recent(after_seq))


@app.get("/api/v1/mailbox/alerts/{alert_id}", response_model=MailboxAlert, responses={404: {"model": ErrorResponse}})
def mailbox_alert(alert_id: int) -> MailboxAlert:
    return MailboxAlert.model_validate(_mailbox_call(mailbox.alert, alert_id))


@app.get("/api/v1/inbox/trusted", response_model=TrustedDomains)
def inbox_trusted() -> TrustedDomains:
    """Domains the user trusts: links to them are not flagged. Stored on this machine (data/mailbox, git-ignored)."""
    return TrustedDomains(domains=inbox.trusted_domains())


@app.put("/api/v1/inbox/trusted", response_model=TrustedDomains)
def inbox_trusted_set(body: TrustedDomains) -> TrustedDomains:
    return TrustedDomains(domains=inbox.set_trusted_domains(body.domains))


def _labels_view(changed: int | None = None, rejected: int | None = None) -> LinkLabels:
    from ml.email_adapt import MIN_LABELS

    c = labels.counts()
    return LinkLabels(labels=labels.all_labels(), safe=c["safe"], phishing=c["phishing"], min_for_training=MIN_LABELS,
                      changed=changed, rejected=rejected)


@app.get("/api/v1/inbox/labels", response_model=LinkLabels)
def inbox_labels() -> LinkLabels:
    """Links the user marked safe or phishing. Stored on this machine only (data/mailbox, git-ignored)."""
    return _labels_view()


@app.put("/api/v1/inbox/labels", response_model=LinkLabels)
def inbox_labels_set(body: LinkLabelsUpdate) -> LinkLabels:
    changed, rejected = labels.set_labels([(i.url, i.label) for i in body.items])
    return _labels_view(changed, rejected)


@app.get("/api/v1/inbox/model", response_model=InboxModelJob)
def inbox_model_job() -> InboxModelJob:
    return InboxModelJob(**labels.job())


@app.post("/api/v1/inbox/model", response_model=InboxModelJob, responses=ERRORS)
def inbox_model_train() -> InboxModelJob:
    """Train rf-full-inbox / rf-host-only-inbox on the M1 data plus the user's labels (ml.email_adapt), in the background."""
    try:
        return InboxModelJob(**labels.start_training())
    except ValueError as exc:
        raise APIError(409, "not_enough_labels", str(exc)) from exc
