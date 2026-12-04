"""SQLAlchemy ORM models for NetSentinel PostgreSQL persistence."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    analyses: Mapped[list["AnalysisHistory"]] = relationship("AnalysisHistory", back_populates="user")


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    version: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    is_demo_data: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    accuracy: Mapped[float | None] = mapped_column(Float, nullable=True)
    precision_macro: Mapped[float | None] = mapped_column(Float, nullable=True)
    recall_macro: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1_macro: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1_weighted: Mapped[float | None] = mapped_column(Float, nullable=True)
    roc_auc_macro: Mapped[float | None] = mapped_column(Float, nullable=True)
    architecture_summary: Mapped[dict[str, Any] | list[Any] | None] = mapped_column(JSON, nullable=True)
    artifact_path: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    analyses: Mapped[list["AnalysisHistory"]] = relationship("AnalysisHistory", back_populates="model_version")
    detections: Mapped[list["ThreatDetection"]] = relationship("ThreatDetection", back_populates="model_version")


class AnalysisHistory(Base):
    __tablename__ = "analysis_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    analysis_type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    source_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    total_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    benign_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    malicious_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    avg_attack_probability: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    model_version_id: Mapped[int | None] = mapped_column(ForeignKey("model_versions.id"), nullable=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    user: Mapped["User | None"] = relationship("User", back_populates="analyses")
    model_version: Mapped["ModelVersion | None"] = relationship("ModelVersion", back_populates="analyses")
    traffic_records: Mapped[list["TrafficRecord"]] = relationship("TrafficRecord", back_populates="analysis", cascade="all, delete-orphan")
    detections: Mapped[list["ThreatDetection"]] = relationship("ThreatDetection", back_populates="analysis", cascade="all, delete-orphan")


class TrafficRecord(Base):
    __tablename__ = "traffic_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    analysis_id: Mapped[int | None] = mapped_column(ForeignKey("analysis_history.id"), index=True, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    flow_duration: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_fwd_packets: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_bwd_packets: Mapped[float | None] = mapped_column(Float, nullable=True)
    flow_bytes_per_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    flow_packets_per_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    features_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    analysis: Mapped["AnalysisHistory | None"] = relationship("AnalysisHistory", back_populates="traffic_records")
    detection: Mapped["ThreatDetection | None"] = relationship("ThreatDetection", back_populates="traffic_record", uselist=False, cascade="all, delete-orphan")


class ThreatDetection(Base):
    __tablename__ = "threat_detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    traffic_record_id: Mapped[int] = mapped_column(ForeignKey("traffic_records.id"), unique=True, nullable=False)
    analysis_id: Mapped[int | None] = mapped_column(ForeignKey("analysis_history.id"), index=True, nullable=True)
    model_version_id: Mapped[int | None] = mapped_column(ForeignKey("model_versions.id"), nullable=True)

    traffic_classification: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    attack_category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    attack_probability: Mapped[float] = mapped_column(Float, nullable=False)
    prediction_confidence: Mapped[float] = mapped_column(Float, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    class_probabilities: Mapped[dict[str, float]] = mapped_column(JSON, nullable=False)
    shap_explanation: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    ground_truth_label: Mapped[str | None] = mapped_column(String(64), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)

    traffic_record: Mapped["TrafficRecord"] = relationship("TrafficRecord", back_populates="detection")
    analysis: Mapped["AnalysisHistory | None"] = relationship("AnalysisHistory", back_populates="detections")
    model_version: Mapped["ModelVersion | None"] = relationship("ModelVersion", back_populates="detections")


class RiskConfiguration(Base):
    """Persisted configurable risk thresholds distinguishing model probability from risk tier."""

    __tablename__ = "risk_configuration"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    low_threshold: Mapped[float] = mapped_column(Float, default=0.20, nullable=False)
    medium_threshold: Mapped[float] = mapped_column(Float, default=0.45, nullable=False)
    high_threshold: Mapped[float] = mapped_column(Float, default=0.70, nullable=False)
    critical_threshold: Mapped[float] = mapped_column(Float, default=0.88, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
