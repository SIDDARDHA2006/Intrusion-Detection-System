"""Automated ML tests verifying preprocessing consistency, model loading, and prediction validity."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from tensorflow import keras

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.pipeline import (
    clean_column_names,
    load_preprocessing_artifacts,
    transform_inference_dataframe,
)

SAVED_MODELS_DIR = PROJECT_ROOT / "ml" / "saved_models"
SAMPLES_DIR = PROJECT_ROOT / "ml" / "data" / "samples"


def _get_active_version_dir() -> Path:
    registry_path = SAVED_MODELS_DIR / "registry.json"
    assert registry_path.exists(), "Model registry.json must exist after training."
    reg = json.loads(registry_path.read_text())
    ver = reg["active_version"]
    return SAVED_MODELS_DIR / ver


def test_clean_column_names_deduplicates_headers() -> None:
    cols = [" Destination Port ", "Fwd Header Length", "Flow Duration", " Fwd Header Length "]
    cleaned = clean_column_names(cols)
    assert cleaned == ["Destination Port", "Fwd Header Length", "Flow Duration", "Fwd Header Length.1"]


def test_model_and_preprocessing_artifacts_load() -> None:
    vdir = _get_active_version_dir()
    artifacts = load_preprocessing_artifacts(vdir)
    model = keras.models.load_model(vdir / "model.keras", compile=False)

    assert len(artifacts["input_feature_names"]) >= 30
    assert len(artifacts["selected_feature_names"]) <= len(artifacts["input_feature_names"])
    assert len(artifacts["label_encoder"].classes_) >= 2
    assert model.input_shape[-1] == len(artifacts["selected_feature_names"])


def test_preprocessing_consistency_and_inf_handling() -> None:
    vdir = _get_active_version_dir()
    artifacts = load_preprocessing_artifacts(vdir)
    sample_csv = SAMPLES_DIR / "cicids2017_test_sample.csv"
    if not sample_csv.exists():
        sample_csv = SAMPLES_DIR / "demo_sample_traffic.csv"
    assert sample_csv.exists(), "Test sample CSV must exist."

    df = pd.read_csv(sample_csv).head(10).drop(columns=["GroundTruth_Label"], errors="ignore")
    # Inject Inf and NaN to verify clean handling at inference time
    df_dirty = df.copy()
    df_dirty.iloc[0, 0] = np.inf
    df_dirty.iloc[1, 1] = -np.inf
    df_dirty.iloc[2, 2] = np.nan

    X1, _ = transform_inference_dataframe(df, artifacts["pipeline"], artifacts["input_feature_names"])
    X2, _ = transform_inference_dataframe(df_dirty, artifacts["pipeline"], artifacts["input_feature_names"])

    assert X1.shape == (10, len(artifacts["selected_feature_names"]))
    assert np.all(np.isfinite(X1))
    assert np.all(np.isfinite(X2))
    # Untouched rows 3..9 must match identically
    np.testing.assert_allclose(X1[3:], X2[3:], rtol=1e-6, atol=1e-6)


def test_invalid_feature_dataframe_rejected() -> None:
    vdir = _get_active_version_dir()
    artifacts = load_preprocessing_artifacts(vdir)
    bad_df = pd.DataFrame({"foo": [1, 2], "bar": [3, 4]})
    with pytest.raises(ValueError, match="recognized CICIDS2017"):
        transform_inference_dataframe(bad_df, artifacts["pipeline"], artifacts["input_feature_names"])


def test_prediction_output_shape_and_probability_validity() -> None:
    vdir = _get_active_version_dir()
    artifacts = load_preprocessing_artifacts(vdir)
    model = keras.models.load_model(vdir / "model.keras", compile=False)

    sample_csv = SAMPLES_DIR / "cicids2017_test_sample.csv"
    if not sample_csv.exists():
        sample_csv = SAMPLES_DIR / "demo_sample_traffic.csv"
    df = pd.read_csv(sample_csv).head(25).drop(columns=["GroundTruth_Label"], errors="ignore")

    X_proc, _ = transform_inference_dataframe(df, artifacts["pipeline"], artifacts["input_feature_names"])
    probs = model.predict(X_proc, verbose=0)

    num_classes = len(artifacts["label_encoder"].classes_)
    assert probs.shape == (25, num_classes)
    assert np.all(np.isfinite(probs))
    assert np.all(probs >= 0.0) and np.all(probs <= 1.0)
    np.testing.assert_allclose(probs.sum(axis=1), np.ones(25), atol=1e-4)
