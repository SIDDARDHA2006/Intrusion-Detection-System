"""Automated Backend API, ML Integration & Database Persistence Tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import pytest
from pydantic import ValidationError
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Use isolated test SQLite DB so tests never pollute production/dev PostgreSQL data
TEST_DB_PATH = BACKEND_DIR / "tests" / "test_netsentinel.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"

from app.main import app  # noqa: E402
from app.core.config import Settings, get_settings  # noqa: E402
from app.database.init_db import init_database  # noqa: E402
from app.database.session import SessionLocal  # noqa: E402


@pytest.fixture(scope="module")
def client():
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    with TestClient(app) as test_client:
        yield test_client
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


def _sample_feature_payload() -> dict:
    sample_csv = PROJECT_ROOT / "ml" / "data" / "samples" / "cicids2017_test_sample.csv"
    if not sample_csv.exists():
        sample_csv = PROJECT_ROOT / "ml" / "data" / "samples" / "demo_sample_traffic.csv"
    df = pd.read_csv(sample_csv).head(1).drop(columns=["GroundTruth_Label"], errors="ignore")
    row = df.iloc[0].to_dict()
    return {k: (None if pd.isna(v) else float(v)) for k, v in row.items()}


def _login(client: TestClient, username: str, password: str) -> str:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_health_endpoint(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["database_connected"] is True
    assert data["model_loaded"] is True
    assert data["active_model_version"] is not None


def test_predict_single_and_persistence(client: TestClient) -> None:
    feats = _sample_feature_payload()
    res = client.post(
        "/api/predict",
        json={
            "features": feats,
            "destination_port": int(feats.get("Destination Port", 80)),
            "include_shap": True,
        },
    )
    assert res.status_code == 200
    pred = res.json()
    assert pred["prediction_id"] >= 1
    assert pred["traffic_classification"] in ("BENIGN", "MALICIOUS")
    assert 0.0 <= pred["attack_probability"] <= 1.0
    assert 0.0 <= pred["prediction_confidence"] <= 1.0
    assert pred["risk_level"] in ("BENIGN", "LOW RISK", "MEDIUM RISK", "HIGH RISK", "CRITICAL")
    assert pred["shap_explanation"] is not None
    assert len(pred["shap_explanation"]["top_contributions"]) > 0

    # Verify DB persistence via GET /api/detections/{id}
    det_res = client.get(f"/api/detections/{pred['prediction_id']}")
    assert det_res.status_code == 200
    assert det_res.json()["prediction_id"] == pred["prediction_id"]


def test_predict_invalid_input_rejected(client: TestClient) -> None:
    res = client.post("/api/predict", json={"features": {}})
    assert res.status_code == 422

    res_bad_cols = client.post("/api/predict", json={"features": {"unknown_col": 123.0}})
    assert res_bad_cols.status_code == 422


def test_batch_prediction_and_csv_upload(client: TestClient) -> None:
    sample_csv = PROJECT_ROOT / "ml" / "data" / "samples" / "cicids2017_test_sample.csv"
    df_small = pd.read_csv(sample_csv).head(8)
    csv_bytes = df_small.to_csv(index=False).encode("utf-8")

    res = client.post(
        "/api/traffic/upload",
        files={"file": ("test_flows.csv", csv_bytes, "text/csv")},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["total_records"] == 8
    assert body["benign_count"] + body["malicious_count"] == 8
    assert len(body["predictions"]) == 8


def test_malformed_and_non_csv_upload_rejected(client: TestClient) -> None:
    res_txt = client.post(
        "/api/traffic/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert res_txt.status_code == 400

    res_empty = client.post(
        "/api/traffic/upload",
        files={"file": ("empty.csv", b"", "text/csv")},
    )
    assert res_empty.status_code == 400


def test_dashboard_analytics_model_and_history_endpoints(client: TestClient) -> None:
    stats = client.get("/api/dashboard/stats")
    assert stats.status_code == 200
    assert stats.json()["total_records_analysed"] >= 9

    analytics = client.get("/api/analytics/attacks")
    assert analytics.status_code == 200
    assert "category_breakdown" in analytics.json()

    metrics = client.get("/api/model/metrics")
    assert metrics.status_code == 200
    assert "ann_metrics" in metrics.json()
    assert "model_comparison" in metrics.json()

    info = client.get("/api/model/info")
    assert info.status_code == 200
    assert info.json()["loaded"] is True

    hist = client.get("/api/history?page=1&page_size=10")
    assert hist.status_code == 200
    assert hist.json()["total"] >= 9


def test_auth_rbac_and_export(client: TestClient) -> None:
    analyst_token = _login(client, "soc_analyst", "NetSentinelAnalyst!2026")
    admin_token = _login(client, "soc_admin", "NetSentinelAdmin!2026")

    # /api/auth/me and /api/auth/users enforce JWT & admin RBAC
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 200
    assert client.get("/api/auth/users", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403
    assert client.get("/api/auth/users", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200

    # Export works directly when REQUIRE_AUTH=False (default UI workspace mode)
    exp_res = client.get("/api/export")
    assert exp_res.status_code == 200
    assert "prediction_id,detected_at" in exp_res.text

    # Risk thresholds update works directly in default mode
    ok_res = client.put(
        "/api/settings/risk-thresholds",
        json={"low_threshold": 0.22, "medium_threshold": 0.48, "high_threshold": 0.72, "critical_threshold": 0.90},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["critical_threshold"] == 0.90

    settings = get_settings()
    settings.REQUIRE_AUTH = True
    try:
        assert client.get("/api/dashboard/stats").status_code == 401
        assert (
            client.get(
                "/api/dashboard/stats",
                headers={"Authorization": f"Bearer {analyst_token}"},
            ).status_code
            == 200
        )
        assert client.get("/api/export").status_code == 401
        assert client.get("/api/history").status_code == 401
        assert client.post(
            "/api/predict",
            json={"features": _sample_feature_payload()},
        ).status_code == 401
        register_payload = {
            "username": "registered_analyst",
            "email": "registered@example.com",
            "full_name": "Registered Analyst",
            "password": "registered-password",
        }
        assert client.post("/api/auth/register", json=register_payload).status_code == 401
        assert (
            client.post(
                "/api/auth/register",
                json=register_payload,
                headers={"Authorization": f"Bearer {admin_token}"},
            ).status_code
            == 201
        )
        assert client.get("/api/settings").status_code == 401
        assert (
            client.get(
                "/api/settings",
                headers={"Authorization": f"Bearer {analyst_token}"},
            ).status_code
            == 200
        )
        assert client.put(
            "/api/settings/risk-thresholds",
            json={
                "low_threshold": 0.22,
                "medium_threshold": 0.48,
                "high_threshold": 0.72,
                "critical_threshold": 0.90,
            },
        ).status_code == 401
        assert client.put(
            "/api/settings/risk-thresholds",
            json={
                "low_threshold": 0.22,
                "medium_threshold": 0.48,
                "high_threshold": 0.72,
                "critical_threshold": 0.90,
            },
            headers={"Authorization": f"Bearer {analyst_token}"},
        ).status_code == 403
    finally:
        settings.REQUIRE_AUTH = False

    original_app_env = settings.APP_ENV
    settings.APP_ENV = "production"
    settings.REQUIRE_AUTH = True
    settings.BOOTSTRAP_ADMIN_USERNAME = "prod_bootstrap_admin"
    settings.BOOTSTRAP_ADMIN_EMAIL = "prod-bootstrap@example.invalid"
    settings.BOOTSTRAP_ADMIN_PASSWORD = "bootstrap-password-for-tests"
    db = SessionLocal()
    try:
        init_database(db)
    finally:
        db.close()
        settings.APP_ENV = original_app_env
        settings.REQUIRE_AUTH = False
        settings.BOOTSTRAP_ADMIN_USERNAME = ""
        settings.BOOTSTRAP_ADMIN_EMAIL = ""
        settings.BOOTSTRAP_ADMIN_PASSWORD = ""

    assert client.post(
        "/api/auth/login",
        json={"username": "prod_bootstrap_admin", "password": "bootstrap-password-for-tests"},
    ).status_code == 200
    assert client.post(
        "/api/auth/login",
        json={"username": "soc_admin", "password": "NetSentinelAdmin!2026"},
    ).status_code == 403


def test_production_settings_require_secrets_and_authentication() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, APP_ENV="production")

    settings = Settings(
        _env_file=None,
        APP_ENV="production",
        REQUIRE_AUTH=True,
        JWT_SECRET_KEY="a" * 32,
        BOOTSTRAP_ADMIN_USERNAME="netsentinel-admin",
        BOOTSTRAP_ADMIN_EMAIL="admin@example.com",
        BOOTSTRAP_ADMIN_PASSWORD="a-long-unique-password",
    )
    assert settings.REQUIRE_AUTH is True
