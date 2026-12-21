"""API request and response models. FastAPI's OpenAPI schema generated from
these is the source of truth for the frontend's TypeScript types."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

API_VERSION = "0.1.0"


class FieldError(BaseModel):
    field: str
    code: str
    message: str


class ErrorResponse(BaseModel):
    code: str
    message: str
    field_errors: list[FieldError] | None = None
    request_id: str


class Health(BaseModel):
    status: Literal["ok"]
    ready: bool
    api_version: str
    models_available: int
    mock_mode: bool = Field(description="True if any available model is a development mock.")


class ModelInfo(BaseModel):
    configuration_id: str
    family: Literal["logistic_regression", "random_forest", "blend"]
    label: str
    version: str
    threshold: float
    feature_schema_version: str
    feature_set: str = "full"
    normalization: str = Field(default="none", description="URL normalization applied before feature extraction.")
    defense: Literal["none", "normalization", "augmentation"] = "none"
    available: bool
    unavailable_reason: str | None = None
    calibrated: bool
    mock: bool


class ModelList(BaseModel):
    models: list[ModelInfo]


class PredictRequest(BaseModel):
    url: str = Field(max_length=8192, description="Full http(s) URL. Treated as inert text; never fetched.")
    configuration_id: str = Field(max_length=128)


class Observation(BaseModel):
    key: str
    text: str


class PredictResponse(BaseModel):
    request_id: str
    predicted_class: Literal["phishing", "benign"]
    positive_score: float = Field(ge=0, le=1, description="Model score for the phishing class (not a calibrated probability).")
    threshold: float
    configuration_id: str
    model_version: str
    feature_schema_version: str
    features: dict[str, float | int | bool | str]
    observations: list[Observation]
    processing_ms: float
    mock: bool = Field(description="True when the result comes from the mock model and is not a measurement.")
    limitation: str


# Evaluation schemas

class Metric(BaseModel):
    value: float | None = Field(description="None when undefined; see reason. Never silently 0.")
    reason: str | None = None


class Confusion(BaseModel):
    tp: int
    fp: int
    tn: int
    fn: int


class Metrics(BaseModel):
    n: int
    confusion: Confusion
    accuracy: Metric
    precision: Metric
    recall: Metric
    f1: Metric
    mcc: Metric
    fpr: Metric
    roc_auc: Metric | None = None
    average_precision: Metric | None = None


class OperatingPoint(BaseModel):
    threshold: float | None
    note: str | None = None
    val: Metrics | None = None
    test: Metrics | None = None


class PRPoint(BaseModel):
    recall: float
    precision: float


class ROCPoint(BaseModel):
    fpr: float
    tpr: float


class Curves(BaseModel):
    pr: list[PRPoint]
    roc: list[ROCPoint]


class CVSummary(BaseModel):
    mean_f1: float
    std_f1: float
    fold_f1: list[float]


class EvaluatedModel(BaseModel):
    configuration_id: str
    family: str
    feature_set: str
    label: str
    version: str
    params: dict[str, float | int | str | None]
    n_features: int
    cv: CVSummary
    operating_points: dict[str, OperatingPoint]
    fpr_target: float
    curves: dict[str, Curves]


class Baseline(BaseModel):
    model: str
    majority_class: int
    training_phishing_rate: float
    metrics: dict[str, Metrics]


class Be03Row(BaseModel):
    configuration_id: str
    family: str | None = None
    feature_set: str | None = None
    threshold: float | None = None
    val_fpr: float | None = None
    test_fpr: float | None = None
    test_recall: float | None = None
    test_precision: float | None = None
    confusion: Confusion | None = None
    note: str | None = None


class Be03(BaseModel):
    fpr_target: float
    rows: list[Be03Row]
    note: str | None = None


class AblationRow(BaseModel):
    configuration_id: str
    family: str
    feature_set: str
    f1: float | None = None
    delta_f1: float | None = None
    recall: float | None = None
    delta_recall: float | None = None
    precision: float | None = None
    delta_precision: float | None = None
    fpr: float | None = None
    delta_fpr: float | None = None
    mcc: float | None = None
    delta_mcc: float | None = None
    roc_auc: float | None = None
    delta_roc_auc: float | None = None
    average_precision: float | None = None
    delta_average_precision: float | None = None


class Comparisons(BaseModel):
    be03_host_vs_full: Be03
    ablation: list[AblationRow]


class CaseModelResult(BaseModel):
    score: float
    threshold: float
    predicted_class: Literal["phishing", "benign"]


class ErrorTotals(BaseModel):
    errors: int
    of: int


class ErrorCase(BaseModel):
    record_id: str | None
    source: str | None = None
    split: str | None = None
    selected_from: str | None = None
    eligible_both: int | None = None
    eligible_either: int | None = None
    redacted_url: str | None = Field(default=None, description="Defanged, non-clickable, query values hidden.")
    models: dict[str, CaseModelResult] | None = None
    totals: dict[str, ErrorTotals]
    note: str | None = None


class OpenPhishDetection(BaseModel):
    threshold: float | None
    detected: int | None


class OpenPhishDiagnostic(BaseModel):
    n: int
    note: str
    models: dict[str, dict[str, OpenPhishDetection]]


class OpenPhishResult(BaseModel):
    status: Literal["measured", "not_run"]
    reason: str | None = None
    positive_only: bool | None = None
    snapshot_sha256: str | None = None
    snapshot_retrieved_at_utc: str | None = None
    lines: int | None = None
    invalid: int | None = None
    duplicates: int | None = None
    removed_url_overlap: int | None = None
    removed_group_overlap: int | None = None
    eligible: int | None = None
    models: dict[str, dict[str, OpenPhishDetection]] | None = None
    group_overlap_diagnostic: OpenPhishDiagnostic | None = None


class SourceInfo(BaseModel):
    name: str
    sha256: str
    retrieved_at_utc: str


class PartitionCounts(BaseModel):
    urls: int
    benign: int
    phishing: int
    unique_hosts: int
    unique_groups: int


class DatasetFacts(BaseModel):
    sources: dict[str, SourceInfo]
    label_map: dict[str, str | dict[str, str]]
    normalization: dict[str, str | bool] | None = None
    counts: dict[str, int]
    exclusions: dict[str, int]
    fingerprint: str
    group_definition: dict[str, str | bool]
    partitions: dict[str, PartitionCounts]


class PositiveClass(BaseModel):
    value: int
    label: str


class EvaluationSummary(BaseModel):
    run_id: str
    created_at_utc: str
    dataset_id: str
    split_id: str
    n_models: int
    measured: bool


class EvaluationList(BaseModel):
    runs: list[EvaluationSummary]


class Evaluation(BaseModel):
    run_id: str
    kind: Literal["evaluation"]
    measured: bool
    created_at_utc: str
    dataset_id: str
    split_id: str
    seed: int
    config_hash: str
    feature_schema_version: str
    protocol: str
    positive_class: PositiveClass
    dataset: DatasetFacts
    operating_points: dict[str, str]
    baseline: Baseline
    models: list[EvaluatedModel]
    comparisons: Comparisons
    error_cases: dict[str, ErrorCase]
    openphish: OpenPhishResult
    predictions_file: str
    predictions_sha256: str


# Offline Robustness Lab schemas

class LabSuite(BaseModel):
    suite_id: str
    version: str
    description: str
    originals: int = Field(description="Originals in the eval partition (what a run measures).")
    variants: int
    scenario_phishing: int
    controls: int
    max_originals: int
    max_variants_per_original: int
    sha256: str
    synthetic: Literal[True] = True


class LabSuiteList(BaseModel):
    suites: list[LabSuite]
    banner: str
    deadline_seconds: float


class LabRunRequest(BaseModel):
    suite_id: str = Field(max_length=64)
    configuration_ids: list[str] = Field(min_length=1, max_length=6)


class LabScoreDelta(BaseModel):
    mean: float
    median: float
    mean_abs: float
    p95_abs: float
    min: float
    max: float


class LabOriginals(BaseModel):
    scenario_phishing: int
    detected: int
    detection_rate: Metric
    controls: int
    control_false_positives: int


class LabASR(BaseModel):
    eligible: int = Field(description="Scenario-phishing originals the model detected.")
    evaded: int = Field(description="Eligible originals with at least one valid variant scored below the threshold.")
    value: Metric


class LabInvariance(BaseModel):
    checked: int
    violations: int
    violation_rate: Metric
    decision_changes: int
    tolerance: float


class LabControls(BaseModel):
    variants: int
    false_positives: int
    fp_rate: Metric


class LabTransform(BaseModel):
    transform: str
    n: int
    flips: int
    flip_rate: Metric
    mean_delta: float
    eligible: int
    evasions: int
    evasion_rate: Metric


class LabExample(BaseModel):
    parent_id: str
    transform: str
    original: str
    variant: str
    original_score: float
    variant_score: float


class LabModelResult(BaseModel):
    configuration_id: str
    label: str
    version: str | None = None
    normalization: str
    defense: dict
    threshold: float
    query_count: int
    originals: LabOriginals
    variants: int
    flips: int
    flip_rate: Metric
    score_delta: LabScoreDelta | None = None
    asr: LabASR
    invariance: LabInvariance | None = None
    controls: LabControls
    per_transform: list[LabTransform]
    evasion_examples: list[LabExample]


class LabSuiteRef(BaseModel):
    suite_id: str
    version: str
    description: str
    sha256: str
    seed: int
    fictional_brand_token: str | None = None


class LabRun(BaseModel):
    run_id: str
    kind: Literal["cli", "api"]
    synthetic: Literal[True]
    banner: str
    suite: LabSuiteRef
    status: Literal["complete", "incomplete", "failed"]
    incomplete_reason: str | None = None
    comparable: bool = Field(description="False for incomplete or failed runs; they are excluded from comparisons.")
    started_at_utc: str
    elapsed_seconds: float
    deadline_seconds: float
    budget: dict[str, int]
    originals_evaluated: int
    variants_valid: int
    variants_invalid: dict[str, int]
    models: list[LabModelResult]


class LabRunSummary(BaseModel):
    run_id: str
    kind: Literal["cli", "api"]
    suite_id: str
    status: Literal["complete", "incomplete", "failed"]
    started_at_utc: str
    configuration_ids: list[str]


class LabRunList(BaseModel):
    runs: list[LabRunSummary]


class LabSummaryModel(BaseModel):
    configuration_id: str
    detection_rate: Metric
    flip_rate: Metric
    asr: LabASR
    invariance: LabInvariance | None = None
    controls: LabControls
    score_delta: LabScoreDelta | None = None
    query_count: int


class LabSummarySuite(BaseModel):
    suite_id: str
    run_id: str
    status: Literal["complete", "incomplete", "failed"]
    comparable: bool
    models: list[LabSummaryModel]


class LabCleanMetrics(BaseModel):
    precision: Metric
    recall: Metric
    f1: Metric
    mcc: Metric
    fpr: Metric
    roc_auc: Metric | None = None
    average_precision: Metric | None = None


class LabCleanTest(BaseModel):
    dataset_id: str
    split_id: str
    partition: Literal["test"]
    rows: int
    operating_point: str
    metrics: dict[str, LabCleanMetrics]


class LabSummaryModelInfo(BaseModel):
    label: str
    version: str | None = None
    normalization: str
    defense: dict
    feature_set: str


class LabSummary(BaseModel):
    generated_at_utc: str
    synthetic: Literal[True]
    banner: str
    configuration_ids: list[str]
    models: dict[str, LabSummaryModelInfo]
    clean_test: LabCleanTest
    suites: list[LabSummarySuite]


# ---------------------------------------------------------------- inbox (email scan)

class InboxEmailIn(BaseModel):
    filename: str = Field(max_length=255)
    content_base64: str = Field(max_length=7_000_000, description="The raw .eml file, base64-encoded. Never stored.")


class InboxScanRequest(BaseModel):
    configuration_id: str = Field(max_length=128)
    emails: list[InboxEmailIn] = Field(min_length=1, max_length=20)


class Reason(BaseModel):
    source: Literal["model", "rule", "label"] = Field(
        description="model: a feature that pushed the link's score up (SHAP); rule: a warning sign that does not change the verdict; "
                    "label: the user's own label.")
    key: str = Field(description="Feature name (model) or rule key (rule).")
    text: str
    weight: float | None = Field(default=None, description="SHAP value towards phishing for model reasons "
                                                           "(probability units for forests, log-odds for logistic regression).")


class InboxLink(BaseModel):
    url: str
    host: str | None = None
    source: Literal["html_href", "text"]
    anchor_text: str | None = None
    anchor_mismatch: bool = Field(description="The visible link text names a different host than the link goes to.")
    status: Literal["scored", "invalid"]
    reason: str | None = Field(default=None, description="Why the link was not scored (parser reason code).")
    policy: Literal["scored", "unwrapped", "tracking", "trusted", "host_only", "labelled", "invalid"] = "scored"
    policy_note: str | None = None
    destination: str | None = Field(default=None, description="Destination of a known redirect wrapper (scored instead).")
    positive_score: float | None = Field(default=None, description="Score of what the email policy assessed.")
    predicted_class: Literal["phishing", "benign"] | None = Field(default=None, description="Email policy result; None when not assessed.")
    raw_score: float | None = Field(default=None, description="Score of the link exactly as written.")
    raw_predicted_class: Literal["phishing", "benign"] | None = Field(default=None, description="Raw result at the max-F1 threshold.")
    reasons: list[Reason] = Field(default_factory=list, description="Why the email policy flagged this link (flagged links only).")


class InboxAttachment(BaseModel):
    filename: str
    content_type: str


class InboxEmailResult(BaseModel):
    filename: str
    status: Literal["ok", "unreadable"]
    subject: str | None = None
    sender: str | None = None
    date: str | None = None
    verdict: Literal["flagged", "not_flagged", "no_links", "unreadable"]
    verdict_raw: Literal["flagged", "not_flagged", "no_links", "unreadable"] = Field(
        description="What every link scored at the max-F1 threshold (no email policy) would say.")
    max_score: float | None = None
    links_total: int
    links_scored: int
    links_flagged: int
    links_flagged_raw: int = 0
    links_not_assessed: int = Field(default=0, description="Tracking links with a hidden destination, and trusted links.")
    links_truncated: bool
    anchor_mismatches: int
    attachments: list[InboxAttachment]
    links: list[InboxLink]
    reasons: list[Reason] = Field(default_factory=list, description=(
        "Plain-language reasons: the highest-scoring flagged link's model reasons, then email-level warning signs. "
        "Warning signs are reported for every email but never change the verdict."))
    explanation_note: str | None = None


class InboxScanResponse(BaseModel):
    request_id: str
    configuration_id: str
    model_version: str
    threshold: float = Field(description="Threshold the email policy uses (the 1% validation FPR operating point).")
    threshold_raw: float = Field(description="The model's max-F1 threshold, used by the Scanner and the raw comparison.")
    policy: str
    mock: bool
    emails: list[InboxEmailResult]
    processing_ms: float
    limitation: str


# ------------------------------------------------------------ mailbox (IMAP)

class MailboxConfigRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255, description="IMAP server, e.g. imap.gmail.com")
    port: int = Field(default=993, ge=1, le=65535, description="IMAP over TLS port")
    username: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=1024, description="App password. Stored in the OS keyring; never returned.")
    folder: str = Field(default="INBOX", max_length=255)


class OutlookSignInRequest(BaseModel):
    username: str = Field(max_length=320, pattern=r"^[^\s\x00-\x1f\x7f@]+@[^\s\x00-\x1f\x7f@]+$")


class OutlookSignIn(BaseModel):
    authorize_url: str
    state: str


class OutlookSignInComplete(BaseModel):
    state: str = Field(min_length=1, max_length=100)
    code: str = Field(min_length=1, max_length=8192)


class MailboxMonitor(BaseModel):
    running: bool
    configuration_id: str | None = None
    model_version: str | None = None
    interval_seconds: int | None = None
    started_at_utc: str | None = None
    last_check_utc: str | None = None
    last_error: str | None = None
    checked: int | None = None


class MailboxLinkDiagnostic(BaseModel):
    configuration_id: str
    label: str
    score: float
    threshold: float
    flagged: bool


class MailboxFlaggedLink(BaseModel):
    url: str
    positive_score: float | None = None
    anchor_text: str | None = None
    anchor_mismatch: bool
    destination: str | None = None
    reasons: list[Reason] = Field(default_factory=list)
    diagnostics: list[MailboxLinkDiagnostic] = Field(default_factory=list)


class MailboxEmail(BaseModel):
    uid: int
    subject: str | None = None
    sender: str | None = None
    date: str | None = None
    verdict: Literal["flagged", "not_flagged", "no_links", "unreadable"]
    verdict_raw: Literal["flagged", "not_flagged", "no_links", "unreadable"] | None = None
    max_score: float | None = None
    links_total: int = 0
    links_scored: int = 0
    links_flagged: int = 0
    links_flagged_raw: int = 0
    links_not_assessed: int = 0
    anchor_mismatches: int = 0
    flagged_links: list[MailboxFlaggedLink] = Field(default_factory=list)
    reasons: list[Reason] = Field(default_factory=list)


class MailboxJob(BaseModel):
    status: Literal["running", "complete", "cancelled", "failed"]
    configuration_id: str
    model_version: str
    started_at_utc: str
    finished_at_utc: str | None = None
    total: int
    done: int
    flagged: int = Field(description="Emails with at least one suspicious link.")
    not_flagged: int
    no_links: int
    unreadable: int
    links_total: int = Field(default=0, description="Links found in the emails checked so far.")
    links_flagged: int = Field(default=0, description="Suspicious links in the emails checked so far.")
    flagged_raw: int = Field(default=0, description="Emails the raw model (every link, max-F1 threshold) would flag.")
    policy: str | None = None
    threshold: float | None = None
    threshold_raw: float | None = None
    reconnects: int = 0
    cancel_requested: bool = Field(default=False, description="Cancel was pressed; the scan stops after the email it is checking.")
    resumed: bool = False
    last_uid: int | None = None
    error: str | None = None
    results: list[MailboxEmail]


class MailboxStatus(BaseModel):
    configured: bool
    host: str | None = None
    port: int | None = None
    username: str | None = None
    folder: str | None = None
    password_stored: bool
    password_storage: Literal["keyring", "memory", "environment"]
    monitor: MailboxMonitor
    job: MailboxJob | None = None
    alerts: int
    auth: Literal["password", "outlook"] | None = None
    outlook_available: bool = False


class MailboxConfigured(BaseModel):
    messages: int = Field(description="Messages in the folder when the sign-in was tested.")
    password_storage: Literal["keyring", "memory"]
    status: MailboxStatus


class MailboxScanRequest(BaseModel):
    configuration_id: str = Field(max_length=128)
    limit: int | None = Field(default=None, ge=1, le=100_000, description="Only the most recent N messages; all when empty.")
    resume: bool = Field(default=False, description="Continue the last failed or cancelled scan after its last message.")


class MailboxMonitorRequest(BaseModel):
    configuration_id: str = Field(max_length=128)
    interval_seconds: int = Field(default=60, ge=30, le=3600)


class MailboxAlert(MailboxEmail):
    id: int
    created_at_utc: str
    source: Literal["monitor", "full_scan"]
    configuration_id: str
    model_version: str
    threshold: float


class MailboxAlertList(BaseModel):
    alerts: list[MailboxAlert]


class MailboxRecentEmail(BaseModel):
    seq: int = Field(description="Increases by one for every email the monitor scores; starts over when the API restarts.")
    received_at_utc: str = Field(description="When the monitor scored the email.")
    uid: int
    subject: str | None = None
    sender: str | None = None
    date: str | None = None
    verdict: Literal["flagged", "not_flagged", "no_links", "unreadable"]
    max_score: float | None = None
    links_flagged: int = 0
    configuration_id: str


class MailboxRecentList(BaseModel):
    instance: str = Field(description="Identifies this run of the API. When it changes, seq numbers started over.")
    latest_seq: int
    emails: list[MailboxRecentEmail]


class TrustedDomains(BaseModel):
    domains: list[str] = Field(default_factory=list, max_length=500)


# ------------------------------------------------------------ the user's link labels (inbox-1)

class LinkLabelItem(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    label: Literal["safe", "phishing", "none"] = Field(description="'none' removes the label.")


class LinkLabelsUpdate(BaseModel):
    items: list[LinkLabelItem] = Field(min_length=1, max_length=500)


class LinkLabels(BaseModel):
    labels: dict[str, Literal["safe", "phishing"]] = Field(description="URL -> label. Stored on this machine only (data/mailbox).")
    safe: int
    phishing: int
    min_for_training: int
    changed: int | None = None
    rejected: int | None = None


class InboxModelJob(BaseModel):
    status: Literal["idle", "running", "complete", "failed"]
    started_at_utc: str | None = None
    finished_at_utc: str | None = None
    labels: int | None = None
    progress: list[str] = Field(default_factory=list)
    error: str | None = None
    report: dict | None = Field(default=None, description="ml.email_adapt report: label counts and the held-out before/after check.")
