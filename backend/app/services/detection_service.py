"""Detection persistence, CSV ingestion, and analytics aggregation service."""

from __future__ import annotations

import io
import logging
from typing import Any

import numpy as np
import pandas as pd
from fastapi import HTTPException, status
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.db_models import (
    AnalysisHistory,
    ModelVersion,
    RiskConfiguration,
    ThreatDetection,
    TrafficRecord,
    User,
)
from app.schemas.schemas import PredictSingleRequest, PredictionResultOut
from app.services.ml_engine import MLEngine

logger = logging.getLogger("netsentinel.detection_service")
settings = get_settings()


def get_risk_thresholds(db: Session) -> RiskConfiguration:
    cfg = db.query(RiskConfiguration).order_by(RiskConfiguration.id.asc()).first()
    if cfg is None:
        cfg = RiskConfiguration(
            low_threshold=settings.RISK_THRESHOLD_LOW,
            medium_threshold=settings.RISK_THRESHOLD_MEDIUM,
            high_threshold=settings.RISK_THRESHOLD_HIGH,
            critical_threshold=settings.RISK_THRESHOLD_CRITICAL,
        )
        db.add(cfg)
        db.commit()
        db.refresh(cfg)
    return cfg


def get_active_model_row(db: Session, version: str | None) -> ModelVersion | None:
    if not version:
        return None
    return db.query(ModelVersion).filter(ModelVersion.version == version).first()


def _safe_float(val: Any) -> float | None:
    try:
        if val is None or pd.isna(val):
            return None
        f = float(val)
        return f if np.isfinite(f) else None
    except Exception:
        return None


def _safe_int(val: Any) -> int | None:
    try:
        if val is None or pd.isna(val):
            return None
        return int(float(val))
    except Exception:
        return None


def _sanitize_feature_dict(raw_dict: dict[str, Any]) -> dict[str, float | str | None]:
    sanitized: dict[str, float | str | None] = {}
    for k, v in raw_dict.items():
        if v is None:
            sanitized[str(k)] = None
        elif isinstance(v, (int, float, np.number)):
            fv = float(v)
            sanitized[str(k)] = round(fv, 6) if np.isfinite(fv) else None
        else:
            sanitized[str(k)] = str(v)
    return sanitized


def to_prediction_out(det: ThreatDetection, rec: TrafficRecord) -> PredictionResultOut:
    relevant = {
        "Destination Port": float(rec.destination_port) if rec.destination_port is not None else None,
        "Flow Duration": rec.flow_duration,
        "Total Fwd Packets": rec.total_fwd_packets,
        "Total Backward Packets": rec.total_bwd_packets,
        "Flow Bytes/s": rec.flow_bytes_per_sec,
        "Flow Packets/s": rec.flow_packets_per_sec,
    }
    return PredictionResultOut(
        prediction_id=det.id,
        traffic_record_id=rec.id,
        traffic_classification=det.traffic_classification,
        attack_category=det.attack_category,
        attack_probability=det.attack_probability,
        prediction_confidence=det.prediction_confidence,
        risk_score=det.risk_score,
        risk_level=det.risk_level,
        class_probabilities=det.class_probabilities,
        timestamp=det.detected_at,
        relevant_features=relevant,
        source_ip=rec.source_ip,
        destination_ip=rec.destination_ip,
        destination_port=rec.destination_port,
        protocol=rec.protocol,
        ground_truth_label=det.ground_truth_label,
        shap_explanation=det.shap_explanation,
    )


def run_and_persist_batch(
    db: Session,
    engine: MLEngine,
    records: list[PredictSingleRequest],
    analysis_type: str = "single_flow",
    source_filename: str | None = None,
    user: User | None = None,
    shap_indices: set[int] | None = None,
    ground_truth_labels: list[str | None] | None = None,
) -> tuple[AnalysisHistory, list[PredictionResultOut]]:
    """Run ANN inference on a batch of records and persist everything atomically in PostgreSQL."""
    if not engine.loaded:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ANN model is not loaded. Run the training pipeline first.",
        )

    risk_cfg = get_risk_thresholds(db)
    thresholds = (
        risk_cfg.low_threshold,
        risk_cfg.medium_threshold,
        risk_cfg.high_threshold,
        risk_cfg.critical_threshold,
    )

    df = pd.DataFrame([r.features for r in records])
    try:
        preds = engine.predict_dataframe(df=df, thresholds=thresholds, shap_indices=shap_indices)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    # If batch requested SHAP for top threats when shap_indices was None
    if shap_indices is None and len(records) > 1:
        top_threat_idxs = [
            idx
            for idx, _ in sorted(
                enumerate(preds), key=lambda item: item[1]["attack_probability"], reverse=True
            )[:3]
            if preds[idx]["traffic_classification"] == "MALICIOUS"
        ]
        if top_threat_idxs:
            shap_preds = engine.predict_dataframe(
                df=df.iloc[top_threat_idxs],
                thresholds=thresholds,
                shap_indices=set(range(len(top_threat_idxs))),
            )
            for orig_i, sp in zip(top_threat_idxs, shap_preds):
                preds[orig_i]["shap_explanation"] = sp["shap_explanation"]

    model_row = get_active_model_row(db, engine.active_version)
    benign_cnt = sum(1 for p in preds if p["traffic_classification"] == "BENIGN")
    malicious_cnt = len(preds) - benign_cnt
    critical_cnt = sum(1 for p in preds if p["risk_level"] == "CRITICAL")
    avg_prob = round(sum(p["attack_probability"] for p in preds) / max(len(preds), 1), 6)

    analysis = AnalysisHistory(
        analysis_type=analysis_type,
        source_filename=source_filename,
        total_records=len(preds),
        benign_count=benign_cnt,
        malicious_count=malicious_cnt,
        critical_count=critical_cnt,
        avg_attack_probability=avg_prob,
        status="completed",
        model_version_id=model_row.id if model_row else None,
        user_id=user.id if user else None,
    )
    db.add(analysis)
    db.flush()

    created_pairs: list[tuple[ThreatDetection, TrafficRecord]] = []
    for idx, (req_item, pred) in enumerate(zip(records, preds)):
        feats = req_item.features
        dest_port = req_item.destination_port
        if dest_port is None:
            dest_port = _safe_int(feats.get("Destination Port"))

        src_port = req_item.source_port
        if src_port is None:
            src_port = _safe_int(feats.get("Source Port") or feats.get("Src Port"))

        src_ip = req_item.source_ip or (str(feats["Source IP"]) if feats.get("Source IP") else None)
        dst_ip = req_item.destination_ip or (str(feats["Destination IP"]) if feats.get("Destination IP") else None)
        proto = req_item.protocol or (str(feats["Protocol"]) if feats.get("Protocol") else None)

        rec = TrafficRecord(
            analysis_id=analysis.id,
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_port,
            destination_port=dest_port,
            protocol=proto,
            flow_duration=_safe_float(feats.get("Flow Duration")),
            total_fwd_packets=_safe_float(feats.get("Total Fwd Packets")),
            total_bwd_packets=_safe_float(feats.get("Total Backward Packets")),
            flow_bytes_per_sec=_safe_float(feats.get("Flow Bytes/s")),
            flow_packets_per_sec=_safe_float(feats.get("Flow Packets/s")),
            features_json=_sanitize_feature_dict(feats),
        )
        db.add(rec)
        db.flush()

        gt_label = ground_truth_labels[idx] if ground_truth_labels and idx < len(ground_truth_labels) else None
        det = ThreatDetection(
            traffic_record_id=rec.id,
            analysis_id=analysis.id,
            model_version_id=model_row.id if model_row else None,
            traffic_classification=pred["traffic_classification"],
            attack_category=pred["attack_category"],
            attack_probability=pred["attack_probability"],
            prediction_confidence=pred["prediction_confidence"],
            risk_score=pred["risk_score"],
            risk_level=pred["risk_level"],
            class_probabilities=pred["class_probabilities"],
            shap_explanation=pred["shap_explanation"],
            ground_truth_label=gt_label,
        )
        db.add(det)
        created_pairs.append((det, rec))

    db.commit()
    for det, rec in created_pairs:
        db.refresh(det)
        db.refresh(rec)

    return analysis, [to_prediction_out(det, rec) for det, rec in created_pairs]


def parse_uploaded_csv(content: bytes, filename: str) -> tuple[list[PredictSingleRequest], list[str | None]]:
    """Validate and parse uploaded network traffic CSV into PredictSingleRequest items."""
    if not filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv files are accepted for traffic analysis.",
        )

    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(content) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded CSV file is empty.")
    if len(content) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_MB} MB.",
        )

    try:
        df = pd.read_csv(io.BytesIO(content), encoding="latin1", low_memory=False)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed CSV file could not be parsed.",
        ) from exc

    if df.empty or len(df.columns) < 5:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="CSV must contain valid CICIDS2017 network traffic feature columns and at least 1 row.",
        )

    if len(df) > settings.MAX_BATCH_RECORDS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"CSV contains {len(df)} rows; maximum supported per upload is {settings.MAX_BATCH_RECORDS} rows.",
        )

    # Clean whitespace from headers
    df.columns = [" ".join(str(c).strip().split()) for c in df.columns]

    gt_col = None
    for candidate in ("GroundTruth_Label", "Label"):
        if candidate in df.columns:
            gt_col = candidate
            break

    gt_labels: list[str | None] = (
        [str(x).strip() if pd.notna(x) else None for x in df[gt_col]]
        if gt_col
        else [None] * len(df)
    )

    records: list[PredictSingleRequest] = []
    for _, row in df.iterrows():
        row_dict = row.to_dict()
        src_ip = str(row_dict.get("Source IP") or row_dict.get("Src IP") or "").strip() or None
        dst_ip = str(row_dict.get("Destination IP") or row_dict.get("Dst IP") or "").strip() or None
        proto = str(row_dict.get("Protocol") or "").strip() or None
        src_port = _safe_int(row_dict.get("Source Port") or row_dict.get("Src Port"))
        dst_port = _safe_int(row_dict.get("Destination Port"))

        clean_feats = {
            k: (None if pd.isna(v) else v)
            for k, v in row_dict.items()
            if k not in ("GroundTruth_Label", "Label")
        }
        records.append(
            PredictSingleRequest(
                features=clean_feats,
                source_ip=src_ip,
                destination_ip=dst_ip,
                source_port=src_port,
                destination_port=dst_port,
                protocol=proto,
                include_shap=False,
            )
        )

    return records, gt_labels


def build_dashboard_stats(db: Session, engine: MLEngine) -> dict[str, Any]:
    total = db.query(func.count(ThreatDetection.id)).scalar() or 0
    benign = (
        db.query(func.count(ThreatDetection.id))
        .filter(ThreatDetection.traffic_classification == "BENIGN")
        .scalar()
        or 0
    )
    malicious = (
        db.query(func.count(ThreatDetection.id))
        .filter(ThreatDetection.traffic_classification == "MALICIOUS")
        .scalar()
        or 0
    )
    critical = (
        db.query(func.count(ThreatDetection.id))
        .filter(ThreatDetection.risk_level == "CRITICAL")
        .scalar()
        or 0
    )
    detection_rate = round((malicious / total) * 100.0, 2) if total > 0 else 0.0

    attack_rows = (
        db.query(ThreatDetection.attack_category, func.count(ThreatDetection.id))
        .group_by(ThreatDetection.attack_category)
        .order_by(desc(func.count(ThreatDetection.id)))
        .all()
    )
    attack_distribution = [{"category": row[0], "count": int(row[1])} for row in attack_rows]

    severity_rows = (
        db.query(ThreatDetection.risk_level, func.count(ThreatDetection.id))
        .group_by(ThreatDetection.risk_level)
        .all()
    )
    severity_order = ["BENIGN", "LOW RISK", "MEDIUM RISK", "HIGH RISK", "CRITICAL"]
    sev_map = {row[0]: int(row[1]) for row in severity_rows}
    severity_distribution = [{"level": lvl, "count": sev_map.get(lvl, 0)} for lvl in severity_order]

    # Recent batches timeline from AnalysisHistory
    recent_analyses = (
        db.query(AnalysisHistory)
        .order_by(desc(AnalysisHistory.created_at))
        .limit(20)
        .all()
    )
    traffic_timeline = [
        {
            "id": a.id,
            "timestamp": a.created_at.isoformat(),
            "label": a.source_filename or f"Batch #{a.id}",
            "benign": a.benign_count,
            "malicious": a.malicious_count,
            "total": a.total_records,
        }
        for a in reversed(recent_analyses)
    ]

    recent_alert_rows = (
        db.query(ThreatDetection, TrafficRecord)
        .join(TrafficRecord, ThreatDetection.traffic_record_id == TrafficRecord.id)
        .filter(ThreatDetection.traffic_classification == "MALICIOUS")
        .order_by(desc(ThreatDetection.detected_at))
        .limit(10)
        .all()
    )
    recent_alerts = [to_prediction_out(det, rec) for det, rec in recent_alert_rows]

    return {
        "total_records_analysed": int(total),
        "total_detected_threats": int(malicious),
        "benign_traffic_count": int(benign),
        "malicious_traffic_count": int(malicious),
        "critical_threats_count": int(critical),
        "threat_detection_rate": detection_rate,
        "active_model_version": engine.active_version,
        "is_demo_data": bool(engine.metadata.get("is_demo_data", False)),
        "attack_distribution": attack_distribution,
        "severity_distribution": severity_distribution,
        "traffic_timeline": traffic_timeline,
        "recent_alerts": recent_alerts,
    }
