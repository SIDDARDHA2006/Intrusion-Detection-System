"""
NetSentinel ML Inference & Explainability Engine.

Loads the saved TensorFlow/Keras ANN, fitted Scikit-learn preprocessing pipeline,
LabelEncoder, feature schema, evaluation metrics, and SHAP background dataset.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from tensorflow import keras

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocessing.pipeline import (
    load_preprocessing_artifacts,
    transform_inference_dataframe,
)
from ml.training.explainability import explain_single_instance

logger = logging.getLogger("netsentinel.ml_engine")

RELEVANT_FEATURE_KEYS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Packet Length Mean",
    "SYN Flag Count",
    "ACK Flag Count",
    "Init_Win_bytes_forward",
]


class MLEngine:
    """Thread-safe wrapper around the versioned ANN model and preprocessing pipeline."""

    def __init__(self, model_dir: Path, eda_dir: Path) -> None:
        self.model_dir = model_dir
        self.eda_dir = eda_dir
        self._lock = threading.RLock()

        self.loaded: bool = False
        self.active_version: str | None = None
        self.version_dir: Path | None = None
        self.model: keras.Model | None = None
        self.pipeline = None
        self.label_encoder = None
        self.class_names: list[str] = []
        self.benign_index: int | None = None
        self.input_feature_names: list[str] = []
        self.selected_feature_names: list[str] = []
        self.metadata: dict[str, Any] = {}
        self.evaluation_results: dict[str, Any] = {}
        self.shap_global: dict[str, Any] = {}
        self.shap_background: np.ndarray | None = None
        self.training_history: dict[str, Any] = {}
        self.eda_summary: dict[str, Any] = {}

    def load(self, requested_version: str = "latest") -> bool:
        with self._lock:
            registry_path = self.model_dir / "registry.json"
            if not registry_path.exists():
                logger.warning("Model registry not found at %s. ML engine in unloaded state.", registry_path)
                self.loaded = False
                return False

            registry = json.loads(registry_path.read_text())
            version = (
                registry.get("active_version")
                if requested_version in ("latest", "", None)
                else requested_version
            )
            if not version:
                logger.warning("No active model version defined in registry.")
                self.loaded = False
                return False

            vdir = self.model_dir / version
            model_path = vdir / "model.keras"
            if not model_path.exists():
                logger.warning("Model file missing at %s", model_path)
                self.loaded = False
                return False

            logger.info("Loading NetSentinel ANN version %s from %s...", version, vdir)
            artifacts = load_preprocessing_artifacts(vdir)
            self.model = keras.models.load_model(model_path, compile=False)
            self.pipeline = artifacts["pipeline"]
            self.label_encoder = artifacts["label_encoder"]
            self.class_names = [str(c) for c in self.label_encoder.classes_]
            self.benign_index = self.class_names.index("BENIGN") if "BENIGN" in self.class_names else None
            self.input_feature_names = artifacts["input_feature_names"]
            self.selected_feature_names = artifacts["selected_feature_names"]

            self.metadata = self._read_json(vdir / "model_metadata.json")
            self.evaluation_results = self._read_json(vdir / "evaluation_results.json")
            self.shap_global = self._read_json(vdir / "shap_global.json")
            self.training_history = self._read_json(vdir / "training_history.json")
            self.eda_summary = self._read_json(self.eda_dir / "eda_summary.json")

            bg_path = vdir / "shap_background.npy"
            self.shap_background = np.load(bg_path) if bg_path.exists() else None

            self.active_version = version
            self.version_dir = vdir
            self.loaded = True
            logger.info(
                "Loaded ANN %s (%d classes, %d input features -> %d selected).",
                version,
                len(self.class_names),
                len(self.input_feature_names),
                len(self.selected_feature_names),
            )
            return True

    @staticmethod
    def _read_json(path: Path) -> dict[str, Any]:
        if path.exists():
            return json.loads(path.read_text())
        return {}

    def list_versions(self) -> list[dict[str, Any]]:
        registry_path = self.model_dir / "registry.json"
        if not registry_path.exists():
            return []
        return json.loads(registry_path.read_text()).get("versions", [])

    @staticmethod
    def compute_risk(
        traffic_classification: str,
        attack_probability: float,
        low_thr: float,
        medium_thr: float,
        high_thr: float,
        critical_thr: float,
    ) -> tuple[float, str]:
        """
        Derive operational SOC risk_score (0-100) and risk_level from attack_probability.
        Clearly distinct from calibrated probability: thresholds are analyst-configurable policy tiers.
        """
        risk_score = round(float(np.clip(attack_probability * 100.0, 0.0, 100.0)), 2)
        if traffic_classification == "BENIGN" and attack_probability < low_thr:
            return risk_score, "BENIGN"
        if attack_probability < medium_thr:
            return risk_score, "LOW RISK"
        if attack_probability < high_thr:
            return risk_score, "MEDIUM RISK"
        if attack_probability < critical_thr:
            return risk_score, "HIGH RISK"
        return risk_score, "CRITICAL"

    def predict_dataframe(
        self,
        df: pd.DataFrame,
        thresholds: tuple[float, float, float, float],
        shap_indices: set[int] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Run preprocessing + ANN inference on a DataFrame of network traffic flows.
        Raises RuntimeError if no trained model is loaded.
        """
        with self._lock:
            if not self.loaded or self.model is None or self.pipeline is None:
                raise RuntimeError("No trained ANN model is currently loaded.")

            X_proc, aligned_raw = transform_inference_dataframe(
                df=df,
                pipeline=self.pipeline,
                input_feature_names=self.input_feature_names,
            )
            raw_probs = self.model.predict(X_proc, batch_size=1024, verbose=0)

            num_classes = len(self.class_names)
            if num_classes <= 2 and raw_probs.shape[1] == 1:
                p1 = raw_probs.ravel()
                probs_matrix = np.column_stack([1.0 - p1, p1])
            else:
                probs_matrix = raw_probs

            # Extract selected feature array for SHAP if needed
            selected_indices = [
                self.input_feature_names.index(f)
                for f in self.selected_feature_names
                if f in self.input_feature_names
            ]

            low_thr, med_thr, high_thr, crit_thr = thresholds
            results: list[dict[str, Any]] = []

            for idx in range(len(X_proc)):
                row_probs = probs_matrix[idx]
                pred_idx = int(np.argmax(row_probs))
                pred_label = self.class_names[pred_idx]
                pred_conf = float(row_probs[pred_idx])

                if self.benign_index is not None:
                    attack_prob = float(np.clip(1.0 - row_probs[self.benign_index], 0.0, 1.0))
                else:
                    attack_prob = pred_conf if pred_label != "BENIGN" else float(1.0 - pred_conf)

                traffic_cls = "BENIGN" if pred_label == "BENIGN" else "MALICIOUS"
                risk_score, risk_level = self.compute_risk(
                    traffic_cls, attack_prob, low_thr, med_thr, high_thr, crit_thr
                )

                class_prob_map = {
                    self.class_names[c_i]: round(float(row_probs[c_i]), 6)
                    for c_i in range(num_classes)
                }

                raw_row = aligned_raw.iloc[idx]
                relevant = {}
                for k in RELEVANT_FEATURE_KEYS:
                    if k in aligned_raw.columns:
                        val = raw_row[k]
                        relevant[k] = round(float(val), 4) if pd.notna(val) and np.isfinite(val) else None

                shap_data = None
                if shap_indices and idx in shap_indices and self.shap_background is not None:
                    raw_selected_map = {
                        self.input_feature_names[j]: float(raw_row.iloc[j])
                        for j in selected_indices
                        if pd.notna(raw_row.iloc[j])
                    }
                    shap_data = explain_single_instance(
                        ann_model=self.model,
                        background=self.shap_background,
                        x_instance_proc=X_proc[idx],
                        feature_names=self.selected_feature_names,
                        raw_feature_values=raw_selected_map,
                        benign_index=self.benign_index,
                        num_classes=num_classes,
                        top_k=10,
                    )

                results.append(
                    {
                        "traffic_classification": traffic_cls,
                        "attack_category": pred_label,
                        "attack_probability": round(attack_prob, 6),
                        "prediction_confidence": round(pred_conf, 6),
                        "risk_score": risk_score,
                        "risk_level": risk_level,
                        "class_probabilities": class_prob_map,
                        "relevant_features": relevant,
                        "shap_explanation": shap_data,
                    }
                )

            return results

    def explain_features_dict(self, features: dict[str, Any], top_k: int = 10) -> dict[str, Any]:
        """Compute SHAP explanation on demand for a single stored feature dictionary."""
        with self._lock:
            if not self.loaded or self.model is None or self.pipeline is None:
                raise RuntimeError("No trained ANN model is currently loaded.")
            if self.shap_background is None:
                raise RuntimeError("SHAP background dataset is unavailable for the active model.")

            df = pd.DataFrame([features])
            X_proc, aligned_raw = transform_inference_dataframe(
                df=df,
                pipeline=self.pipeline,
                input_feature_names=self.input_feature_names,
            )
            raw_row = aligned_raw.iloc[0]
            raw_selected_map = {
                f: float(raw_row[f])
                for f in self.selected_feature_names
                if f in aligned_raw.columns and pd.notna(raw_row[f])
            }
            return explain_single_instance(
                ann_model=self.model,
                background=self.shap_background,
                x_instance_proc=X_proc[0],
                feature_names=self.selected_feature_names,
                raw_feature_values=raw_selected_map,
                benign_index=self.benign_index,
                num_classes=len(self.class_names),
                top_k=top_k,
            )
