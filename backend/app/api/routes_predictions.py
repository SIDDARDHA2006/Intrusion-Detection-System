"""Intrusion prediction, CSV upload, detections, history, and export endpoints."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import asc, desc, or_
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.rate_limit import limiter
from app.core.security import get_optional_or_required_user, get_optional_user
from app.database.session import get_db
from app.models.db_models import AnalysisHistory, ThreatDetection, TrafficRecord, User
from app.schemas.schemas import (
    BatchPredictionResponse,
    DetectionListResponse,
    PredictBatchRequest,
    PredictSingleRequest,
    PredictionResultOut,
)
from app.services.detection_service import (
    parse_uploaded_csv,
    run_and_persist_batch,
    to_prediction_out,
)
from app.services.ml_engine import MLEngine

router = APIRouter(
    prefix="/api",
    tags=["Intrusion Detection"],
    dependencies=[Depends(get_optional_or_required_user)],
)
settings = get_settings()


def get_ml_engine(request: Request) -> MLEngine:
    return request.app.state.ml_engine


@router.post("/predict", response_model=PredictionResultOut)
@limiter.limit(f"{settings.RATE_LIMIT_PER_MINUTE}/minute")
def predict_single(
    request: Request,
    payload: PredictSingleRequest,
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
    user: User | None = Depends(get_optional_user),
) -> PredictionResultOut:
    shap_set = {0} if payload.include_shap else set()
    _, predictions = run_and_persist_batch(
        db=db,
        engine=engine,
        records=[payload],
        analysis_type="single_flow",
        source_filename="api_single_flow",
        user=user,
        shap_indices=shap_set,
    )
    return predictions[0]


@router.post("/predict/batch", response_model=BatchPredictionResponse)
@limiter.limit(f"{settings.RATE_LIMIT_PER_MINUTE}/minute")
def predict_batch(
    request: Request,
    payload: PredictBatchRequest,
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
    user: User | None = Depends(get_optional_user),
) -> BatchPredictionResponse:
    shap_set = None if payload.include_shap_for_top_threats else set()
    analysis, predictions = run_and_persist_batch(
        db=db,
        engine=engine,
        records=payload.records,
        analysis_type=payload.analysis_type,
        source_filename=payload.source_name,
        user=user,
        shap_indices=shap_set,
    )
    return BatchPredictionResponse(
        analysis_id=analysis.id,
        source_filename=analysis.source_filename,
        total_records=analysis.total_records,
        benign_count=analysis.benign_count,
        malicious_count=analysis.malicious_count,
        critical_count=analysis.critical_count,
        avg_attack_probability=analysis.avg_attack_probability,
        model_version=engine.active_version or "unknown",
        predictions=predictions,
    )


@router.post("/traffic/upload", response_model=BatchPredictionResponse)
@limiter.limit("30/minute")
async def upload_traffic_csv(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
    user: User | None = Depends(get_optional_user),
) -> BatchPredictionResponse:
    content = await file.read()
    filename = Path(file.filename or "uploaded_traffic.csv").name
    records, gt_labels = parse_uploaded_csv(content=content, filename=filename)

    analysis, predictions = run_and_persist_batch(
        db=db,
        engine=engine,
        records=records,
        analysis_type="csv_upload",
        source_filename=filename,
        user=user,
        shap_indices=None,
        ground_truth_labels=gt_labels,
    )
    return BatchPredictionResponse(
        analysis_id=analysis.id,
        source_filename=analysis.source_filename,
        total_records=analysis.total_records,
        benign_count=analysis.benign_count,
        malicious_count=analysis.malicious_count,
        critical_count=analysis.critical_count,
        avg_attack_probability=analysis.avg_attack_probability,
        model_version=engine.active_version or "unknown",
        predictions=predictions,
    )


@router.get("/detections", response_model=DetectionListResponse)
def list_detections(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    classification: str | None = Query(default=None),
    attack_category: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    search: str | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
) -> DetectionListResponse:
    query = db.query(ThreatDetection, TrafficRecord).join(
        TrafficRecord, ThreatDetection.traffic_record_id == TrafficRecord.id
    )

    if classification:
        query = query.filter(ThreatDetection.traffic_classification == classification.upper())
    if attack_category:
        query = query.filter(ThreatDetection.attack_category == attack_category)
    if risk_level:
        query = query.filter(ThreatDetection.risk_level == risk_level.upper())
    if start_date:
        query = query.filter(ThreatDetection.detected_at >= start_date)
    if end_date:
        query = query.filter(ThreatDetection.detected_at <= end_date)
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ThreatDetection.attack_category.ilike(term),
                ThreatDetection.risk_level.ilike(term),
                TrafficRecord.source_ip.ilike(term),
                TrafficRecord.destination_ip.ilike(term),
                TrafficRecord.protocol.ilike(term),
            )
        )

    total = query.count()
    rows = (
        query.order_by(desc(ThreatDetection.detected_at), desc(ThreatDetection.id))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return DetectionListResponse(
        total=total,
        page=page,
        page_size=page_size,
        items=[to_prediction_out(det, rec) for det, rec in rows],
    )


@router.get("/detections/{detection_id}", response_model=PredictionResultOut)
def get_detection_detail(
    detection_id: int,
    explain: bool = Query(default=True, description="Compute SHAP explanation if not cached yet"),
    db: Session = Depends(get_db),
    engine: MLEngine = Depends(get_ml_engine),
) -> PredictionResultOut:
    row = (
        db.query(ThreatDetection, TrafficRecord)
        .join(TrafficRecord, ThreatDetection.traffic_record_id == TrafficRecord.id)
        .filter(ThreatDetection.id == detection_id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection record not found.")

    det, rec = row
    if explain and det.shap_explanation is None and engine.loaded and engine.shap_background is not None:
        try:
            det.shap_explanation = engine.explain_features_dict(rec.features_json, top_k=10)
            db.commit()
            db.refresh(det)
        except Exception:
            pass

    return to_prediction_out(det, rec)


@router.get("/history")
def get_history(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    classification: str | None = Query(default=None),
    attack_category: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    search: str | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    sort_dir: str = Query(default="desc", pattern="^(asc|desc)$"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    det_query = db.query(ThreatDetection, TrafficRecord).join(
        TrafficRecord, ThreatDetection.traffic_record_id == TrafficRecord.id
    )
    if classification:
        det_query = det_query.filter(ThreatDetection.traffic_classification == classification.upper())
    if attack_category:
        det_query = det_query.filter(ThreatDetection.attack_category == attack_category)
    if risk_level:
        det_query = det_query.filter(ThreatDetection.risk_level == risk_level.upper())
    if start_date:
        det_query = det_query.filter(ThreatDetection.detected_at >= start_date)
    if end_date:
        det_query = det_query.filter(ThreatDetection.detected_at <= end_date)
    if search:
        term = f"%{search.strip()}%"
        det_query = det_query.filter(
            or_(
                ThreatDetection.attack_category.ilike(term),
                ThreatDetection.risk_level.ilike(term),
                TrafficRecord.source_ip.ilike(term),
                TrafficRecord.destination_ip.ilike(term),
            )
        )

    order_fn = desc if sort_dir == "desc" else asc
    total = det_query.count()
    rows = (
        det_query.order_by(order_fn(ThreatDetection.detected_at), order_fn(ThreatDetection.id))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    batches = (
        db.query(AnalysisHistory)
        .order_by(desc(AnalysisHistory.created_at))
        .limit(20)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [to_prediction_out(det, rec).model_dump() for det, rec in rows],
        "recent_analyses": [
            {
                "id": b.id,
                "analysis_type": b.analysis_type,
                "source_filename": b.source_filename,
                "total_records": b.total_records,
                "benign_count": b.benign_count,
                "malicious_count": b.malicious_count,
                "critical_count": b.critical_count,
                "avg_attack_probability": b.avg_attack_probability,
                "created_at": b.created_at.isoformat(),
            }
            for b in batches
        ],
    }


@router.get("/export")
def export_detections_csv(
    classification: str | None = Query(default=None),
    attack_category: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    _current_user: User | None = Depends(get_optional_or_required_user),
) -> StreamingResponse:
    query = db.query(ThreatDetection, TrafficRecord).join(
        TrafficRecord, ThreatDetection.traffic_record_id == TrafficRecord.id
    )
    if classification:
        query = query.filter(ThreatDetection.traffic_classification == classification.upper())
    if attack_category:
        query = query.filter(ThreatDetection.attack_category == attack_category)
    if risk_level:
        query = query.filter(ThreatDetection.risk_level == risk_level.upper())
    if start_date:
        query = query.filter(ThreatDetection.detected_at >= start_date)
    if end_date:
        query = query.filter(ThreatDetection.detected_at <= end_date)

    rows = query.order_by(desc(ThreatDetection.detected_at)).limit(10000).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "prediction_id",
            "detected_at",
            "traffic_classification",
            "attack_category",
            "attack_probability",
            "prediction_confidence",
            "risk_score",
            "risk_level",
            "source_ip",
            "destination_ip",
            "destination_port",
            "protocol",
            "flow_duration",
            "flow_bytes_per_sec",
            "ground_truth_label",
        ]
    )
    for det, rec in rows:
        writer.writerow(
            [
                det.id,
                det.detected_at.isoformat(),
                det.traffic_classification,
                det.attack_category,
                det.attack_probability,
                det.prediction_confidence,
                det.risk_score,
                det.risk_level,
                rec.source_ip or "",
                rec.destination_ip or "",
                rec.destination_port if rec.destination_port is not None else "",
                rec.protocol or "",
                rec.flow_duration if rec.flow_duration is not None else "",
                rec.flow_bytes_per_sec if rec.flow_bytes_per_sec is not None else "",
                det.ground_truth_label or "",
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=netsentinel_detections.csv"},
    )


@router.get("/monitoring/sample")
def get_simulated_monitoring_sample(
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """
    Serve held-out test records from `ml/data/samples/` for clearly labeled
    SIMULATED monitoring playback (never fabricates traffic records).
    """
    samples_dir = Path(settings.SAMPLES_DIR)
    sample_file = samples_dir / "cicids2017_test_sample.csv"
    is_demo = False
    if not sample_file.exists():
        sample_file = samples_dir / "demo_sample_traffic.csv"
        is_demo = True

    if not sample_file.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No sample test CSV available. Run ML training pipeline first.",
        )

    df = pd.read_csv(sample_file)
    total_available = len(df)
    if total_available == 0:
        return {"total_available": 0, "is_demo_data": is_demo, "records": []}

    start = offset % total_available
    indices = [(start + i) % total_available for i in range(limit)]
    subset = df.iloc[indices]

    records = []
    for _, row in subset.iterrows():
        row_dict = row.to_dict()
        gt = row_dict.pop("GroundTruth_Label", None)
        clean_feats = {
            k: (None if pd.isna(v) else float(v) if isinstance(v, (int, float)) else v)
            for k, v in row_dict.items()
        }
        records.append({"features": clean_feats, "ground_truth_label": gt})

    return {
        "source_file": sample_file.name,
        "total_available": total_available,
        "is_demo_data": is_demo,
        "simulated_notice": "Simulated replay from held-out CICIDS2017 test split; not live packet capture.",
        "records": records,
    }
