"""Database schema initialization, model registry sync, and default account seeding."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import get_password_hash
from app.database.session import Base, engine
from app.models.db_models import ModelVersion, RiskConfiguration, User

logger = logging.getLogger("netsentinel.init_db")
settings = get_settings()


def init_database(db: Session) -> None:
    """Create tables if absent, seed default SOC users/config, and sync ML model registry."""
    Base.metadata.create_all(bind=engine)

    if settings.APP_ENV.lower() == "production":
        admin = db.query(User).filter(User.username == settings.BOOTSTRAP_ADMIN_USERNAME).first()
        if admin is None:
            admin = User(
                username=settings.BOOTSTRAP_ADMIN_USERNAME,
                email=settings.BOOTSTRAP_ADMIN_EMAIL,
                full_name="NetSentinel Administrator",
                hashed_password="",
                role="admin",
                is_active=True,
            )
            db.add(admin)
        admin.email = settings.BOOTSTRAP_ADMIN_EMAIL
        admin.hashed_password = get_password_hash(settings.BOOTSTRAP_ADMIN_PASSWORD)
        admin.role = "admin"
        admin.is_active = True
        for demo_user in (
            db.query(User)
            .filter(User.username.in_(("soc_admin", "soc_analyst")))
            .all()
        ):
            if demo_user.id != admin.id:
                demo_user.is_active = False
        db.commit()
        logger.info("Initialized SOC user accounts.")
    elif db.query(User).count() == 0:
        admin = User(
            username="soc_admin",
            email="admin@netsentinel.local",
            full_name="NetSentinel SOC Administrator",
            hashed_password=get_password_hash("NetSentinelAdmin!2026"),
            role="admin",
            is_active=True,
        )
        analyst = User(
            username="soc_analyst",
            email="analyst@netsentinel.local",
            full_name="Security Operations Analyst",
            hashed_password=get_password_hash("NetSentinelAnalyst!2026"),
            role="analyst",
            is_active=True,
        )
        db.add_all([admin, analyst])
        db.commit()
        logger.info("Seeded local demo SOC accounts.")

    if db.query(RiskConfiguration).count() == 0:
        db.add(
            RiskConfiguration(
                low_threshold=settings.RISK_THRESHOLD_LOW,
                medium_threshold=settings.RISK_THRESHOLD_MEDIUM,
                high_threshold=settings.RISK_THRESHOLD_HIGH,
                critical_threshold=settings.RISK_THRESHOLD_CRITICAL,
            )
        )
        db.commit()

    sync_model_versions(db)


def sync_model_versions(db: Session) -> None:
    """Synchronize saved model metadata from `ml/saved_models/` into PostgreSQL."""
    model_dir = settings.resolved_model_dir
    registry_path = model_dir / "registry.json"
    if not registry_path.exists():
        return

    registry = json.loads(registry_path.read_text())
    active_ver = registry.get("active_version")

    for entry in registry.get("versions", []):
        ver = entry.get("version")
        if not ver:
            continue
        meta_path = model_dir / ver / "model_metadata.json"
        meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
        eval_sum = meta.get("evaluation_summary", {})
        ds_info = meta.get("dataset", {})

        existing = db.query(ModelVersion).filter(ModelVersion.version == ver).first()
        if existing is None:
            row = ModelVersion(
                version=ver,
                dataset_name=ds_info.get("name", "CICIDS2017"),
                is_demo_data=bool(meta.get("is_demo_data", False)),
                accuracy=eval_sum.get("accuracy"),
                precision_macro=eval_sum.get("precision_macro"),
                recall_macro=eval_sum.get("recall_macro"),
                f1_macro=eval_sum.get("f1_macro"),
                f1_weighted=eval_sum.get("f1_weighted"),
                roc_auc_macro=eval_sum.get("roc_auc_macro"),
                architecture_summary=meta.get("architecture"),
                artifact_path=str((model_dir / ver).resolve()),
                is_active=(ver == active_ver),
            )
            db.add(row)
        else:
            existing.is_active = ver == active_ver
            existing.accuracy = eval_sum.get("accuracy")
            existing.f1_macro = eval_sum.get("f1_macro")
            existing.f1_weighted = eval_sum.get("f1_weighted")
            existing.roc_auc_macro = eval_sum.get("roc_auc_macro")

    db.commit()
