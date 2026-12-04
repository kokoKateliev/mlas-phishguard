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
    mock_mode: bool = Field(description="True while only mock models are served (before M2).")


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
