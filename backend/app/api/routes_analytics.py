"""Dashboard stats, attack analytics, model metrics, EDA, and artifact plot endpoints."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import get_optional_or_required_user
from app.database.session import get_db
from app.models.db_models import ThreatDetection, User
from app.schemas.schemas import DashboardStatsResponse
from app.services.detection_service import build_dashboard_stats
from app.services.ml_engine import MLEngine

router = APIRouter(prefix="/api", tags=["Analytics & Model Intelligence"])
settings = get_settings()


def get_ml_engine(request: Request) -> MLEngine:
    return request.app.state.ml_engine


@router.get("/dashboard/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
    _user: User | None = Depends(get_optional_or_required_user),
) -> DashboardStatsResponse:
    return DashboardStatsResponse(**build_dashboard_stats(db, engine))


@router.get("/analytics/attacks")
def get_attack_analytics(
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
    _user: User | None = Depends(get_optional_or_required_user),
) -> dict[str, Any]:
    total = db.query(func.count(ThreatDetection.id)).scalar() or 0
    benign = (
        db.query(func.count(ThreatDetection.id))
        .filter(ThreatDetection.traffic_classification == "BENIGN")
        .scalar()
        or 0
    )
    malicious = total - benign

    cat_rows = (
        db.query(
            ThreatDetection.attack_category,
            func.count(ThreatDetection.id),
            func.avg(ThreatDetection.attack_probability),
            func.avg(ThreatDetection.risk_score),
        )
        .group_by(ThreatDetection.attack_category)
        .order_by(desc(func.count(ThreatDetection.id)))
        .all()
    )

    sev_rows = (
        db.query(ThreatDetection.risk_level, func.count(ThreatDetection.id))
        .group_by(ThreatDetection.risk_level)
        .all()
    )

    # Trend grouped by hour/minute bucket from recent detections
    recent_rows = (
        db.query(
            ThreatDetection.detected_at,
            ThreatDetection.traffic_classification,
        )
        .order_by(desc(ThreatDetection.detected_at))
        .limit(1000)
        .all()
    )
    buckets: dict[str, dict[str, int]] = {}
    for dt, cls in reversed(recent_rows):
        key = dt.strftime("%Y-%m-%d %H:%M")
        if key not in buckets:
            buckets[key] = {"benign": 0, "malicious": 0}
        if cls == "BENIGN":
            buckets[key]["benign"] += 1
        else:
            buckets[key]["malicious"] += 1

    trends = [{"time": k, **v} for k, v in buckets.items()]

    return {
        "runtime_summary": {
            "total_analysed": int(total),
            "benign_count": int(benign),
            "malicious_count": int(malicious),
            "detection_rate_pct": round((malicious / total) * 100.0, 2) if total else 0.0,
        },
        "category_breakdown": [
            {
                "category": row[0],
                "count": int(row[1]),
                "avg_attack_probability": round(float(row[2] or 0.0), 4),
                "avg_risk_score": round(float(row[3] or 0.0), 2),
            }
            for row in cat_rows
        ],
        "severity_breakdown": [{"level": r[0], "count": int(r[1])} for r in sev_rows],
        "threat_trends": trends,
        "dataset_eda": engine.eda_summary,
        "shap_global": engine.shap_global,
    }


@router.get("/model/metrics")
def get_model_metrics(
    engine: MLEngine = Depends(get_ml_engine),
    _user: User | None = Depends(get_optional_or_required_user),
) -> dict[str, Any]:
    if not engine.loaded:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="No trained model loaded.",
        )
    return {
        "version": engine.active_version,
        "is_demo_data": engine.metadata.get("is_demo_data", False),
        "classes": engine.class_names,
        "ann_metrics": engine.evaluation_results.get("ann_metrics", {}),
        "model_comparison": engine.evaluation_results.get("model_comparison", {}),
        "best_macro_f1_model": engine.evaluation_results.get("best_macro_f1_model"),
        "best_accuracy_model": engine.evaluation_results.get("best_accuracy_model"),
        "selection_rationale": engine.evaluation_results.get("selection_rationale"),
        "curves": engine.evaluation_results.get("curves", {}),
        "training_history": engine.training_history,
        "shap_global": engine.shap_global,
        "generated_plots": engine.evaluation_results.get("generated_plots", []),
    }


@router.get("/model/info")
def get_model_info(
    engine: MLEngine = Depends(get_ml_engine),
    _user: User | None = Depends(get_optional_or_required_user),
) -> dict[str, Any]:
    if not engine.loaded:
        return {
            "loaded": False,
            "active_version": None,
            "available_versions": engine.list_versions(),
        }
    return {
        "loaded": True,
        "active_version": engine.active_version,
        "available_versions": engine.list_versions(),
        "metadata": engine.metadata,
        "selected_features": engine.selected_feature_names,
    }


@router.get("/artifacts/{category}/{filename}")
def get_artifact_image(
    category: str,
    filename: str,
    engine: MLEngine = Depends(get_ml_engine),
) -> FileResponse:
    """Safely serve generated EDA or evaluation PNG plots without path traversal."""
    if category not in ("eda", "plots"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown artifact category.")
    safe_name = Path(filename).name
    if safe_name != filename or not safe_name.endswith(".png"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid artifact filename.")

    if category == "eda":
        target = Path(settings.EDA_DIR) / safe_name
    else:
        base_dir = (engine.version_dir / "plots") if engine.version_dir else (Path(settings.EDA_DIR).parent / "plots")
        target = base_dir / safe_name

    if not target.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact plot not found.")
    return FileResponse(target, media_type="image/png")
