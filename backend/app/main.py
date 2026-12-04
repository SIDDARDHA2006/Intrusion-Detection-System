"""NetSentinel FastAPI Application Entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.api.routes_analytics import router as analytics_router
from app.api.routes_auth import router as auth_router
from app.api.routes_predictions import router as predictions_router
from app.api.routes_settings import router as settings_router
from app.core.config import get_settings
from app.core.logging_config import setup_logging
from app.core.rate_limit import limiter
from app.database.init_db import init_database
from app.database.session import SessionLocal
from app.services.ml_engine import MLEngine

settings = get_settings()
setup_logging(settings.LOG_LEVEL)
logger = logging.getLogger("netsentinel.app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    engine = MLEngine(
        model_dir=settings.resolved_model_dir,
        eda_dir=Path(settings.EDA_DIR),
    )
    engine.load(settings.ACTIVE_MODEL_VERSION)
    app.state.ml_engine = engine

    db = SessionLocal()
    try:
        init_database(db)
    finally:
        db.close()

    logger.info("NetSentinel API started (model_loaded=%s, version=%s).", engine.loaded, engine.active_version)
    yield
    logger.info("NetSentinel API shutting down.")


app = FastAPI(
    title="NetSentinel – Intelligent Network Intrusion Detection System",
    description=(
        "AI-powered Network Intrusion Detection platform powered by a TensorFlow/Keras "
        "Artificial Neural Network trained on CICIDS2017, with SHAP explainability and PostgreSQL persistence."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    telemetry={"tracing": False, "metrics": False, "logs": False, "operation_spans": False},
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    logger.warning("Validation error on %s: %s", request.url.path, exc.errors())
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": "Input validation failed.", "errors": jsonable_encoder(exc.errors())},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled server error on %s", request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred. Check server logs for details."},
    )


app.include_router(auth_router)
app.include_router(predictions_router)
app.include_router(analytics_router)
app.include_router(settings_router)
