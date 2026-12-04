"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
ENV_FILE = PROJECT_ROOT / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE) if ENV_FILE.exists() else None,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "NetSentinel"
    APP_ENV: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "netsentinel_db"
    POSTGRES_USER: str = "siddardha"
    POSTGRES_PASSWORD: str = ""
    DATABASE_URL: str = "postgresql+psycopg2://siddardha@localhost:5432/netsentinel_db"

    JWT_SECRET_KEY: str = Field(default="dev-only-override-in-env")
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    REQUIRE_AUTH: bool = False
    BOOTSTRAP_ADMIN_USERNAME: str = ""
    BOOTSTRAP_ADMIN_EMAIL: str = ""
    BOOTSTRAP_ADMIN_PASSWORD: str = ""

    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    MODEL_DIR: str = str(PROJECT_ROOT / "ml" / "saved_models")
    EDA_DIR: str = str(PROJECT_ROOT / "ml" / "evaluation" / "eda")
    SAMPLES_DIR: str = str(PROJECT_ROOT / "ml" / "data" / "samples")
    ACTIVE_MODEL_VERSION: str = "latest"

    RISK_THRESHOLD_LOW: float = 0.20
    RISK_THRESHOLD_MEDIUM: float = 0.45
    RISK_THRESHOLD_HIGH: float = 0.70
    RISK_THRESHOLD_CRITICAL: float = 0.88

    MAX_UPLOAD_SIZE_MB: int = 25
    MAX_BATCH_RECORDS: int = 5000
    RATE_LIMIT_PER_MINUTE: int = 120

    @model_validator(mode="after")
    def validate_production_security(self) -> "Settings":
        if self.APP_ENV.lower() == "production":
            if not self.REQUIRE_AUTH:
                raise ValueError("REQUIRE_AUTH must be enabled in production.")
            if self.JWT_SECRET_KEY == "dev-only-override-in-env" or len(self.JWT_SECRET_KEY) < 32:
                raise ValueError("JWT_SECRET_KEY must contain at least 32 characters in production.")
            if not all(
                (
                    self.BOOTSTRAP_ADMIN_USERNAME,
                    self.BOOTSTRAP_ADMIN_EMAIL,
                    self.BOOTSTRAP_ADMIN_PASSWORD,
                )
            ):
                raise ValueError(
                    "Bootstrap admin username, email, and password must be configured in production."
                )
            if len(self.BOOTSTRAP_ADMIN_PASSWORD) < 12:
                raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must contain at least 12 characters.")
        return self

    @property
    def cors_origins_list(self) -> list[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def resolved_model_dir(self) -> Path:
        p = Path(self.MODEL_DIR)
        if not p.is_absolute():
            return (PROJECT_ROOT / "backend" / p).resolve()
        return p


@lru_cache
def get_settings() -> Settings:
    return Settings()
