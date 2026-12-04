"""
NetSentinel Data Preprocessing Pipeline for CICIDS2017.

Implements leak-free preprocessing:
1. Load CICIDS2017 CSV files using Pandas (handles encoding variations).
2. Inspect dataset dimensions and per-file row counts.
3. Clean column names (strip whitespace, resolve duplicate column headers).
4. Identify missing values and infinite values (+inf / -inf).
5. Remove duplicate rows prior to splitting (prevents train/test leakage).
6. Normalize and encode categorical attack labels.
7. Split data into stratified train / validation / test sets before fitting transformers.
8. Fit Scikit-learn Pipeline (SimpleImputer -> VarianceThreshold -> StandardScaler) ONLY on training data.
9. Persist fitted pipeline, LabelEncoder, feature names, and preprocessing report for identical inference transforms.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_selection import VarianceThreshold
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, LabelEncoder, StandardScaler

from .constants import OPTIONAL_METADATA_COLUMNS, RAW_LABEL_NORMALIZATION, WEB_ATTACK_PREFIX

logger = logging.getLogger("netsentinel.preprocessing")


@dataclass
class DatasetSummary:
    """Audit trail of raw and cleaned dataset statistics."""

    source_files: list[str] = field(default_factory=list)
    raw_rows: int = 0
    raw_columns: int = 0
    missing_values_total: int = 0
    infinite_values_total: int = 0
    duplicate_rows_removed: int = 0
    cleaned_rows: int = 0
    feature_count_before_variance_filter: int = 0
    feature_count_after_variance_filter: int = 0
    dropped_constant_features: list[str] = field(default_factory=list)
    raw_label_counts: dict[str, int] = field(default_factory=dict)
    normalized_label_counts: dict[str, int] = field(default_factory=dict)
    missing_by_column: dict[str, int] = field(default_factory=dict)
    infinite_by_column: dict[str, int] = field(default_factory=dict)
    split_counts: dict[str, int] = field(default_factory=dict)
    is_demo_data: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def clean_column_names(columns: pd.Index | list[str]) -> list[str]:
    """Strip whitespace and disambiguate duplicate header names (e.g., Fwd Header Length)."""
    cleaned: list[str] = []
    seen: dict[str, int] = {}
    for col in columns:
        name = " ".join(str(col).strip().split())
        if name in seen:
            seen[name] += 1
            name = f"{name}.{seen[name]}"
        else:
            seen[name] = 0
        cleaned.append(name)
    return cleaned


def normalize_label_value(raw_label: Any) -> str:
    """Map raw CICIDS2017 label string to canonical traffic/attack category."""
    text = str(raw_label).strip()
    if text in RAW_LABEL_NORMALIZATION:
        return RAW_LABEL_NORMALIZATION[text]
    if text.startswith(WEB_ATTACK_PREFIX) or "Web Attack" in text:
        return "Web Attack"
    if text.upper() == "BENIGN":
        return "BENIGN"
    return text


def normalize_labels(series: pd.Series) -> pd.Series:
    """Normalize an entire Pandas label series."""
    return series.map(normalize_label_value)


def load_cicids2017_data(
    raw_dir: Path,
    max_rows_per_file: int | None = None,
) -> tuple[pd.DataFrame, DatasetSummary]:
    """
    Load all CICIDS2017 CSV files from `raw_dir`, inspect dimensions, missing/infinite values,
    and remove duplicate records before splitting.
    """
    csv_files = sorted(raw_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir}")

    summary = DatasetSummary(source_files=[p.name for p in csv_files])
    frames: list[pd.DataFrame] = []

    for csv_path in csv_files:
        logger.info("Loading %s...", csv_path.name)
        df_part = pd.read_csv(
            csv_path,
            encoding="latin1",
            low_memory=False,
            nrows=max_rows_per_file,
        )
        df_part.columns = clean_column_names(df_part.columns)
        frames.append(df_part)

    df = pd.concat(frames, ignore_index=True)
    summary.raw_rows = int(len(df))
    summary.raw_columns = int(df.shape[1])

    if "Label" not in df.columns:
        raise ValueError("Expected 'Label' column not found after cleaning headers.")

    # Drop rows with missing label if any
    df = df.dropna(subset=["Label"]).copy()
    df["Raw_Label"] = df["Label"].astype(str).str.strip()
    summary.raw_label_counts = {
        str(k): int(v) for k, v in df["Raw_Label"].value_counts().to_dict().items()
    }
    df["Label"] = normalize_labels(df["Raw_Label"])

    # Drop optional non-numeric metadata columns from feature matrix if present
    meta_cols_present = [c for c in OPTIONAL_METADATA_COLUMNS if c in df.columns]
    if meta_cols_present:
        df = df.drop(columns=meta_cols_present)

    # Convert all feature columns to numeric, coercing unexpected strings to NaN
    feature_cols = [c for c in df.columns if c not in ("Label", "Raw_Label")]
    for col in feature_cols:
        if not pd.api.types.is_numeric_dtype(df[col]):
            df[col] = pd.to_numeric(df[col], errors="coerce")

    # Audit missing and infinite values BEFORE replacement
    num_df = df[feature_cols]
    missing_counts = num_df.isna().sum()
    inf_mask = np.isinf(num_df.to_numpy(dtype=np.float64, copy=False))
    inf_counts = pd.Series(inf_mask.sum(axis=0), index=feature_cols)

    summary.missing_by_column = {
        str(col): int(cnt) for col, cnt in missing_counts.items() if cnt > 0
    }
    summary.infinite_by_column = {
        str(col): int(cnt) for col, cnt in inf_counts.items() if cnt > 0
    }
    summary.missing_values_total = int(missing_counts.sum())
    summary.infinite_values_total = int(inf_counts.sum())

    # Replace +/-inf with NaN so SimpleImputer (fit ONLY on X_train) handles them without leakage
    df[feature_cols] = num_df.replace([np.inf, -np.inf], np.nan)

    # Drop duplicate feature+label records prior to splitting to avoid train/test leakage
    before_dedup = len(df)
    df = df.drop_duplicates(subset=feature_cols + ["Label"]).reset_index(drop=True)
    summary.duplicate_rows_removed = int(before_dedup - len(df))
    summary.cleaned_rows = int(len(df))
    summary.normalized_label_counts = {
        str(k): int(v) for k, v in df["Label"].value_counts().to_dict().items()
    }
    summary.feature_count_before_variance_filter = len(feature_cols)

    logger.info(
        "Loaded %d raw rows -> %d cleaned unique rows (%d duplicates removed, %d NaN, %d Inf).",
        summary.raw_rows,
        summary.cleaned_rows,
        summary.duplicate_rows_removed,
        summary.missing_values_total,
        summary.infinite_values_total,
    )
    return df, summary


def prepare_features_and_labels(
    df: pd.DataFrame,
    min_class_count: int = 10,
) -> tuple[pd.DataFrame, pd.Series, LabelEncoder, list[str]]:
    """Separate feature matrix X and encoded target y, filtering ultra-rare classes below min_class_count if needed."""
    counts = df["Label"].value_counts()
    valid_classes = counts[counts >= min_class_count].index.tolist()
    if len(valid_classes) < len(counts):
        dropped = sorted(set(counts.index) - set(valid_classes))
        logger.warning("Dropping classes with fewer than %d samples for stratified split: %s", min_class_count, dropped)
        df = df[df["Label"].isin(valid_classes)].reset_index(drop=True)

    feature_cols = [c for c in df.columns if c not in ("Label", "Raw_Label")]
    X = df[feature_cols].astype(np.float32)
    le = LabelEncoder()
    y = pd.Series(le.fit_transform(df["Label"]), index=df.index, name="target")
    return X, y, le, feature_cols


def _clip_scaled_outliers(X: np.ndarray) -> np.ndarray:
    """Clip extreme z-scores to [-15, 15] to prevent heavy-tail numerical overflow."""
    return np.clip(X, -15.0, 15.0)


def build_preprocessing_pipeline() -> Pipeline:
    """
    Create the Scikit-learn preprocessing Pipeline:
    1. Median imputation for missing / formerly infinite values.
    2. Zero-variance feature removal.
    3. StandardScaler normalization.
    4. Outlier z-score clipping for numerical stability in linear/neural models.
    """
    return Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("variance", VarianceThreshold(threshold=0.0)),
            ("scaler", StandardScaler()),
            ("clipper", FunctionTransformer(_clip_scaled_outliers, validate=False)),
        ]
    )


def split_dataset(
    X: pd.DataFrame,
    y: pd.Series,
    test_size: float = 0.15,
    val_size: float = 0.15,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, np.ndarray, np.ndarray, np.ndarray]:
    """
    Stratified train / validation / test split.
    Validation fraction is computed relative to total dataset size.
    """
    X_temp, X_test, y_temp, y_test = train_test_split(
        X,
        y.to_numpy(),
        test_size=test_size,
        stratify=y.to_numpy(),
        random_state=random_state,
    )
    val_relative = val_size / (1.0 - test_size)
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp,
        y_temp,
        test_size=val_relative,
        stratify=y_temp,
        random_state=random_state,
    )
    return X_train, X_val, X_test, y_train, y_val, y_test


def get_selected_feature_names(pipeline: Pipeline, input_features: list[str]) -> list[str]:
    """Return surviving feature names after VarianceThreshold step."""
    variance_step: VarianceThreshold = pipeline.named_steps["variance"]
    mask = variance_step.get_support()
    return [feat for feat, keep in zip(input_features, mask) if keep]


def save_preprocessing_artifacts(
    output_dir: Path,
    pipeline: Pipeline,
    label_encoder: LabelEncoder,
    input_feature_names: list[str],
    selected_feature_names: list[str],
    summary: DatasetSummary,
) -> None:
    """Persist fitted preprocessing artifacts independently of the Keras model."""
    output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, output_dir / "preprocessing_pipeline.joblib")
    joblib.dump(label_encoder, output_dir / "label_encoder.joblib")
    (output_dir / "input_feature_names.json").write_text(json.dumps(input_feature_names, indent=2))
    (output_dir / "feature_names.json").write_text(json.dumps(selected_feature_names, indent=2))
    (output_dir / "preprocessing_summary.json").write_text(json.dumps(summary.to_dict(), indent=2))


def load_preprocessing_artifacts(artifact_dir: Path) -> dict[str, Any]:
    """Load saved preprocessing pipeline, label encoder, and feature metadata."""
    pipeline = joblib.load(artifact_dir / "preprocessing_pipeline.joblib")
    label_encoder = joblib.load(artifact_dir / "label_encoder.joblib")
    input_features = json.loads((artifact_dir / "input_feature_names.json").read_text())
    selected_features = json.loads((artifact_dir / "feature_names.json").read_text())
    summary_path = artifact_dir / "preprocessing_summary.json"
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else {}
    return {
        "pipeline": pipeline,
        "label_encoder": label_encoder,
        "input_feature_names": input_features,
        "selected_feature_names": selected_features,
        "summary": summary,
    }


def transform_inference_dataframe(
    df: pd.DataFrame,
    pipeline: Pipeline,
    input_feature_names: list[str],
) -> tuple[np.ndarray, pd.DataFrame]:
    """
    Apply identical cleaning and fitted preprocessing transformations to incoming inference records.
    Returns (transformed_numpy_array, aligned_raw_feature_dataframe).
    """
    working = df.copy()
    working.columns = clean_column_names(working.columns)

    # Align columns strictly to expected input_feature_names
    aligned = pd.DataFrame(index=working.index)
    missing_cols: list[str] = []
    for col in input_feature_names:
        if col in working.columns:
            aligned[col] = pd.to_numeric(working[col], errors="coerce")
        else:
            missing_cols.append(col)
            aligned[col] = np.nan

    if len(missing_cols) == len(input_feature_names):
        raise ValueError(
            "Uploaded data does not contain any recognized CICIDS2017 network traffic feature columns."
        )

    aligned = aligned.replace([np.inf, -np.inf], np.nan).astype(np.float32)
    X_transformed = pipeline.transform(aligned).astype(np.float32)
    return X_transformed, aligned
