"""Pydantic request/response schemas for NetSentinel API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class HealthResponse(BaseModel):
    status: str
    app_name: str
    environment: str
    database_connected: bool
    model_loaded: bool
    active_model_version: str | None
    is_demo_data: bool
    timestamp: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: "UserOut"


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)


class UserLogin(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime


class PredictSingleRequest(BaseModel):
    features: dict[str, float | int | str | None] = Field(
        ...,
        description="Network traffic feature map keyed by CICIDS2017 feature names.",
    )
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=32)
    include_shap: bool = Field(default=True)

    @field_validator("features")
    @classmethod
    def check_features_non_empty(cls, v: dict[str, Any]) -> dict[str, Any]:
        if not v:
            raise ValueError("features dictionary cannot be empty.")
        return v


class PredictBatchRequest(BaseModel):
    records: list[PredictSingleRequest] = Field(..., min_length=1, max_length=5000)
    source_name: str | None = Field(default="api_batch", max_length=128)
    analysis_type: str = Field(default="batch_api", max_length=32)
    include_shap_for_top_threats: bool = Field(default=True)


class PredictionResultOut(BaseModel):
    prediction_id: int
    traffic_record_id: int
    traffic_classification: str
    attack_category: str
    attack_probability: float
    prediction_confidence: float
    risk_score: float
    risk_level: str
    class_probabilities: dict[str, float]
    timestamp: datetime
    relevant_features: dict[str, float | None]
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: str | None = None
    ground_truth_label: str | None = None
    shap_explanation: dict[str, Any] | None = None


class BatchPredictionResponse(BaseModel):
    analysis_id: int
    source_filename: str | None
    total_records: int
    benign_count: int
    malicious_count: int
    critical_count: int
    avg_attack_probability: float
    model_version: str
    predictions: list[PredictionResultOut]


class DetectionListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    items: list[PredictionResultOut]


class DashboardStatsResponse(BaseModel):
    total_records_analysed: int
    total_detected_threats: int
    benign_traffic_count: int
    malicious_traffic_count: int
    critical_threats_count: int
    threat_detection_rate: float
    active_model_version: str | None
    is_demo_data: bool
    attack_distribution: list[dict[str, Any]]
    severity_distribution: list[dict[str, Any]]
    traffic_timeline: list[dict[str, Any]]
    recent_alerts: list[PredictionResultOut]


class RiskConfigUpdate(BaseModel):
    low_threshold: float = Field(ge=0.01, le=0.95)
    medium_threshold: float = Field(ge=0.02, le=0.96)
    high_threshold: float = Field(ge=0.05, le=0.98)
    critical_threshold: float = Field(ge=0.10, le=0.99)

    @field_validator("critical_threshold")
    @classmethod
    def check_monotonic(cls, v: float, info) -> float:
        data = info.data
        low = data.get("low_threshold", 0.0)
        med = data.get("medium_threshold", 0.0)
        high = data.get("high_threshold", 0.0)
        if not (low < med < high < v):
            raise ValueError("Thresholds must satisfy low < medium < high < critical.")
        return v


class RiskConfigOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    low_threshold: float
    medium_threshold: float
    high_threshold: float
    critical_threshold: float
    note: str = (
        "Risk thresholds map the ANN attack probability (1 - P(BENIGN)) to operational SOC severity tiers. "
        "The derived risk_score (0-100) is an application severity index, distinct from calibrated statistical probability."
    )
