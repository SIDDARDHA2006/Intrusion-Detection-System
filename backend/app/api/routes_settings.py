"""Health, configuration, and risk threshold management endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import get_optional_or_required_user, require_admin_if_auth_enabled
from app.database.session import check_db_connection, get_db
from app.models.db_models import User
from app.schemas.schemas import HealthResponse, RiskConfigOut, RiskConfigUpdate
from app.services.detection_service import get_risk_thresholds
from app.services.ml_engine import MLEngine

router = APIRouter(prefix="/api", tags=["System & Settings"])
settings = get_settings()


def get_ml_engine(request: Request) -> MLEngine:
    return request.app.state.ml_engine


@router.get("/health", response_model=HealthResponse)
def health_check(
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
) -> HealthResponse:
    db_ok = check_db_connection(db)
    overall = "healthy" if (db_ok and engine.loaded) else "degraded"
    return HealthResponse(
        status=overall,
        app_name=settings.APP_NAME,
        environment=settings.APP_ENV,
        database_connected=db_ok,
        model_loaded=engine.loaded,
        active_model_version=engine.active_version,
        is_demo_data=bool(engine.metadata.get("is_demo_data", False)),
        timestamp=datetime.now(timezone.utc),
    )


@router.get("/settings", response_model=dict[str, Any])
def get_system_settings(
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
    _user: User | None = Depends(get_optional_or_required_user),
) -> dict[str, Any]:
    cfg = get_risk_thresholds(db)
    db_ok = check_db_connection(db)
    return {
        "application": {
            "app_name": settings.APP_NAME,
            "environment": settings.APP_ENV,
            "max_upload_size_mb": settings.MAX_UPLOAD_SIZE_MB,
            "max_batch_records": settings.MAX_BATCH_RECORDS,
            "rate_limit_per_minute": settings.RATE_LIMIT_PER_MINUTE,
        },
        "database": {
            "connected": db_ok,
            "backend": "PostgreSQL" if "postgresql" in settings.DATABASE_URL else "SQLite",
            "host": settings.POSTGRES_HOST,
            "database_name": settings.POSTGRES_DB,
        },
        "model": {
            "loaded": engine.loaded,
            "active_version": engine.active_version,
            "available_versions": engine.list_versions(),
            "is_demo_data": bool(engine.metadata.get("is_demo_data", False)),
        },
        "risk_thresholds": RiskConfigOut.model_validate(cfg).model_dump(),
    }


@router.put("/settings/risk-thresholds", response_model=RiskConfigOut)
def update_risk_thresholds(
    payload: RiskConfigUpdate,
    db: Session = Depends(get_db),
    _admin: User | None = Depends(require_admin_if_auth_enabled),
) -> RiskConfigOut:
    cfg = get_risk_thresholds(db)
    cfg.low_threshold = payload.low_threshold
    cfg.medium_threshold = payload.medium_threshold
    cfg.high_threshold = payload.high_threshold
    cfg.critical_threshold = payload.critical_threshold
    db.commit()
    db.refresh(cfg)
    return RiskConfigOut.model_validate(cfg)
