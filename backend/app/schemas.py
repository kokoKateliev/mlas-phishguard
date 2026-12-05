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
    family: Literal["logistic_regression", "random_forest"]
    label: str
    version: str
    threshold: float
    feature_schema_version: str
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


# ------------------------------------------------------------- evaluations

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
