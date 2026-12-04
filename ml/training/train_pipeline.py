"""
NetSentinel End-to-End ML Training, Evaluation & Versioning Pipeline.

Usage:
    python -m ml.training.train_pipeline --version v1.0.0
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.utils.class_weight import compute_class_weight

# Ensure project root is importable when invoked as a script or module
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.evaluation.eda import generate_eda_artifacts
from ml.preprocessing.pipeline import (
    DatasetSummary,
    build_preprocessing_pipeline,
    get_selected_feature_names,
    load_cicids2017_data,
    prepare_features_and_labels,
    save_preprocessing_artifacts,
    split_dataset,
)
from ml.training.ann_model import (
    build_ann_model,
    describe_ann_architecture,
    get_training_callbacks,
)
from ml.training.evaluate import evaluate_and_compare_models
from ml.training.explainability import compute_global_shap

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("netsentinel.train_pipeline")

DEFAULT_RAW_DIR = PROJECT_ROOT / "ml" / "data" / "raw"
DEFAULT_SAVED_MODELS_DIR = PROJECT_ROOT / "ml" / "saved_models"
DEFAULT_EDA_DIR = PROJECT_ROOT / "ml" / "evaluation" / "eda"
DEFAULT_PLOTS_DIR = PROJECT_ROOT / "ml" / "evaluation" / "plots"
DEFAULT_SAMPLES_DIR = PROJECT_ROOT / "ml" / "data" / "samples"


def _stratified_train_cap(
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    benign_idx: int | None,
    max_per_class: int | None,
    random_state: int = 42,
) -> tuple[pd.DataFrame, np.ndarray]:
    """
    Optionally cap extreme majority classes (e.g., BENIGN) in the TRAINING split ONLY
    to address severe class imbalance while leaving validation & test untouched.
    """
    if max_per_class is None or max_per_class <= 0:
        return X_train, y_train

    rng = np.random.default_rng(random_state)
    keep_indices: list[np.ndarray] = []
    for cls_id in np.unique(y_train):
        cls_pos = np.where(y_train == cls_id)[0]
        cap = max_per_class if (benign_idx is None or int(cls_id) == benign_idx or len(cls_pos) > max_per_class) else len(cls_pos)
        if len(cls_pos) > cap:
            chosen = rng.choice(cls_pos, size=cap, replace=False)
            keep_indices.append(chosen)
        else:
            keep_indices.append(cls_pos)
    merged = np.concatenate(keep_indices)
    rng.shuffle(merged)
    return X_train.iloc[merged].reset_index(drop=True), y_train[merged]


def _generate_demo_dataset(n_rows: int = 12_000, seed: int = 42) -> tuple[pd.DataFrame, DatasetSummary]:
    """
    Fallback synthetic demonstration dataset ONLY when CICIDS2017 CSVs are absent and
    --allow-demo-fallback is explicitly passed. Clearly tagged is_demo_data=True.
    """
    logger.warning("Generating clearly labeled SYNTHETIC DEMONSTRATION data (not CICIDS2017).")
    rng = np.random.default_rng(seed)
    classes = ["BENIGN", "DoS", "DDoS", "PortScan", "Brute Force", "Bot"]
    weights = [0.60, 0.16, 0.10, 0.07, 0.04, 0.03]
    labels = rng.choice(classes, size=n_rows, p=weights)

    # Subset of canonical CICIDS2017 feature names
    cols = [
        "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Fwd Packet Length Max",
        "Fwd Packet Length Mean", "Bwd Packet Length Max", "Bwd Packet Length Mean",
        "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std",
        "Fwd IAT Total", "Fwd IAT Mean", "Bwd IAT Total", "Bwd IAT Mean",
        "Fwd PSH Flags", "Fwd Header Length", "Bwd Header Length",
        "Fwd Packets/s", "Bwd Packets/s", "Min Packet Length", "Max Packet Length",
        "Packet Length Mean", "Packet Length Std", "Packet Length Variance",
        "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
        "ACK Flag Count", "Average Packet Size", "Init_Win_bytes_forward",
        "Init_Win_bytes_backward", "Active Mean", "Idle Mean",
    ]
    data: dict[str, Any] = {}
    class_shift = {c: i * 1.4 for i, c in enumerate(classes)}
    for j, col in enumerate(cols):
        base = rng.normal(loc=10.0 + j * 0.3, scale=2.5, size=n_rows)
        shifts = np.array([class_shift[lbl] * (1.0 + (j % 5) * 0.35) for lbl in labels])
        data[col] = np.abs(base + shifts)
    data["Label"] = labels
    df = pd.DataFrame(data)
    df["Raw_Label"] = df["Label"]
    summary = DatasetSummary(
        source_files=["SYNTHETIC_DEMO_ONLY"],
        raw_rows=n_rows,
        raw_columns=len(cols) + 1,
        cleaned_rows=n_rows,
        feature_count_before_variance_filter=len(cols),
        raw_label_counts={k: int(v) for k, v in df["Label"].value_counts().to_dict().items()},
        normalized_label_counts={k: int(v) for k, v in df["Label"].value_counts().to_dict().items()},
        is_demo_data=True,
    )
    return df, summary


def _export_test_sample_csv(
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    class_names: list[str],
    samples_dir: Path,
    sample_size: int = 1200,
    is_demo: bool = False,
) -> Path:
    """Export a stratified sample of held-out test flows for UI upload & simulated monitoring."""
    samples_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(42)
    chosen: list[int] = []
    uniq = np.unique(y_test)
    per_cls = max(5, sample_size // max(len(uniq), 1))
    for u in uniq:
        idx = np.where(y_test == u)[0]
        take = min(per_cls, len(idx))
        chosen.extend(rng.choice(idx, size=take, replace=False).tolist())
    rng.shuffle(chosen)
    df_sample = X_test.iloc[chosen].copy()
    df_sample["GroundTruth_Label"] = [class_names[int(y_test[i])] for i in chosen]
    fname = "demo_sample_traffic.csv" if is_demo else "cicids2017_test_sample.csv"
    out_path = samples_dir / fname
    df_sample.to_csv(out_path, index=False)
    logger.info("Exported %d held-out test flows to %s", len(df_sample), out_path)
    return out_path


def update_model_registry(saved_models_dir: Path, metadata: dict[str, Any]) -> None:
    registry_path = saved_models_dir / "registry.json"
    if registry_path.exists():
        registry = json.loads(registry_path.read_text())
    else:
        registry = {"active_version": metadata["version"], "versions": []}

    registry["active_version"] = metadata["version"]
    existing_versions = [v for v in registry.get("versions", []) if v.get("version") != metadata["version"]]
    existing_versions.append(
        {
            "version": metadata["version"],
            "created_at": metadata["created_at"],
            "accuracy": metadata["evaluation_summary"]["accuracy"],
            "f1_macro": metadata["evaluation_summary"]["f1_macro"],
            "f1_weighted": metadata["evaluation_summary"]["f1_weighted"],
            "is_demo_data": metadata["is_demo_data"],
        }
    )
    registry["versions"] = existing_versions
    registry_path.write_text(json.dumps(registry, indent=2))


def run_training_pipeline(
    raw_dir: Path = DEFAULT_RAW_DIR,
    saved_models_dir: Path = DEFAULT_SAVED_MODELS_DIR,
    eda_dir: Path = DEFAULT_EDA_DIR,
    plots_dir: Path = DEFAULT_PLOTS_DIR,
    samples_dir: Path = DEFAULT_SAMPLES_DIR,
    version: str = "v1.0.0",
    epochs: int = 30,
    batch_size: int = 512,
    learning_rate: float = 1e-3,
    max_per_class_train: int | None = 200_000,
    max_rows_per_file: int | None = None,
    allow_demo_fallback: bool = False,
) -> dict[str, Any]:
    """Execute full ML pipeline: load -> clean -> split -> EDA -> fit pipeline -> train ANN -> evaluate -> SHAP -> save."""
    t_start = time.perf_counter()
    np.random.seed(42)

    csv_files = list(raw_dir.glob("*.csv")) if raw_dir.exists() else []
    if csv_files:
        df_clean, summary = load_cicids2017_data(raw_dir=raw_dir, max_rows_per_file=max_rows_per_file)
    elif allow_demo_fallback:
        df_clean, summary = _generate_demo_dataset()
    else:
        raise FileNotFoundError(
            f"No CICIDS2017 CSV files found in {raw_dir}. "
            "Run `python -m ml.data.download_dataset` first."
        )

    X, y, label_encoder, input_feature_names = prepare_features_and_labels(df_clean, min_class_count=10)
    class_names = [str(c) for c in label_encoder.classes_]
    num_classes = len(class_names)
    logger.info("Prepared %d classes: %s", num_classes, class_names)

    # Stratified split BEFORE fitting any preprocessing object (zero data leakage)
    X_train, X_val, X_test, y_train, y_val, y_test = split_dataset(
        X, y, test_size=0.15, val_size=0.15, random_state=42
    )
    summary.split_counts = {
        "train_full": int(len(X_train)),
        "validation": int(len(X_val)),
        "test": int(len(X_test)),
    }

    # Export held-out test sample CSV for frontend upload / simulated streaming
    sample_csv_path = _export_test_sample_csv(
        X_test, y_test, class_names, samples_dir, is_demo=summary.is_demo_data
    )

    # Generate Exploratory Data Analysis artifacts
    eda_summary = generate_eda_artifacts(
        df_clean=df_clean,
        summary=summary,
        X_train=X_train,
        y_train=y_train,
        y_val=y_val,
        y_test=y_test,
        class_names=class_names,
        output_dir=eda_dir,
    )

    # Optional majority-class cap on training set only to counter extreme BENIGN dominance
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else None
    X_train_bal, y_train_bal = _stratified_train_cap(
        X_train, y_train, benign_idx=benign_idx, max_per_class=max_per_class_train
    )
    summary.split_counts["train_used_after_majority_cap"] = int(len(X_train_bal))

    # Fit Scikit-learn preprocessing pipeline ONLY on training data
    pipeline = build_preprocessing_pipeline()
    X_train_proc = pipeline.fit_transform(X_train_bal).astype(np.float32)
    X_val_proc = pipeline.transform(X_val).astype(np.float32)
    X_test_proc = pipeline.transform(X_test).astype(np.float32)

    selected_feature_names = get_selected_feature_names(pipeline, input_feature_names)
    dropped_const = sorted(set(input_feature_names) - set(selected_feature_names))
    summary.feature_count_after_variance_filter = len(selected_feature_names)
    summary.dropped_constant_features = dropped_const

    # Compute smoothed balanced class weights (dampened power 0.4) to boost rare-attack recall
    # without causing extreme false-positive inflation against BENIGN.
    classes_arr = np.arange(num_classes)
    raw_weights = compute_class_weight(class_weight="balanced", classes=classes_arr, y=y_train_bal)
    class_weight_dict = {
        int(c): float(np.clip(np.power(w, 0.40), 0.75, 6.0))
        for c, w in zip(classes_arr, raw_weights)
    }
    logger.info("Class weights: %s", {class_names[k]: round(v, 3) for k, v in class_weight_dict.items()})

    # Build and train ANN
    ann_model = build_ann_model(
        input_dim=X_train_proc.shape[1],
        num_classes=num_classes,
        learning_rate=learning_rate,
    )
    callbacks = get_training_callbacks()
    logger.info(
        "Training ANN (%d input features, %d classes) on %d train / %d val samples...",
        X_train_proc.shape[1],
        num_classes,
        len(X_train_proc),
        len(X_val_proc),
    )
    history = ann_model.fit(
        X_train_proc,
        y_train_bal,
        validation_data=(X_val_proc, y_val),
        epochs=epochs,
        batch_size=batch_size,
        class_weight=class_weight_dict,
        callbacks=callbacks,
        verbose=1,
    )
    history_dict = {k: [float(x) for x in v] for k, v in history.history.items()}

    # Versioned artifact directory
    version_dir = saved_models_dir / version
    version_plots_dir = version_dir / "plots"
    version_dir.mkdir(parents=True, exist_ok=True)
    plots_dir.mkdir(parents=True, exist_ok=True)

    # Save Keras model & preprocessing artifacts
    ann_model.save(version_dir / "model.keras")
    save_preprocessing_artifacts(
        output_dir=version_dir,
        pipeline=pipeline,
        label_encoder=label_encoder,
        input_feature_names=input_feature_names,
        selected_feature_names=selected_feature_names,
        summary=summary,
    )
    (version_dir / "training_history.json").write_text(json.dumps(history_dict, indent=2))

    # Evaluate ANN + compare with Logistic Regression, Decision Tree, Random Forest
    eval_results = evaluate_and_compare_models(
        ann_model=ann_model,
        history_dict=history_dict,
        X_train_proc=X_train_proc,
        y_train=y_train_bal,
        X_test_proc=X_test_proc,
        y_test=y_test,
        class_names=class_names,
        plots_dir=version_plots_dir,
    )

    # Compute SHAP global importance & save background for real-time individual explanations
    shap_global = compute_global_shap(
        ann_model=ann_model,
        X_train_proc=X_train_proc,
        X_test_proc=X_test_proc,
        y_test=y_test,
        feature_names=selected_feature_names,
        class_names=class_names,
        output_dir=version_dir,
        plots_dir=version_plots_dir,
    )

    # Copy plots to ml/evaluation/plots as well for easy documentation/serving
    for plot_file in version_plots_dir.glob("*.png"):
        (plots_dir / plot_file.name).write_bytes(plot_file.read_bytes())

    total_seconds = round(time.perf_counter() - t_start, 2)
    dataset_manifest_path = raw_dir / "dataset_manifest.json"
    dataset_manifest = json.loads(dataset_manifest_path.read_text()) if dataset_manifest_path.exists() else {}

    metadata = {
        "version": version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "total_pipeline_seconds": total_seconds,
        "is_demo_data": summary.is_demo_data,
        "dataset": {
            "name": "Synthetic Demonstration Data" if summary.is_demo_data else "CICIDS2017 (UNB MachineLearningCSV)",
            "official_reference": "https://www.unb.ca/cic/datasets/ids-2017.html",
            "download_source": dataset_manifest.get("download_source", "Local CSVs"),
            "raw_rows": summary.raw_rows,
            "cleaned_rows": summary.cleaned_rows,
            "duplicate_rows_removed": summary.duplicate_rows_removed,
            "split_counts": summary.split_counts,
            "sample_csv_path": str(sample_csv_path.relative_to(PROJECT_ROOT)),
        },
        "classes": class_names,
        "classification_mode": "binary" if num_classes <= 2 else "multiclass",
        "input_feature_count": len(input_feature_names),
        "selected_feature_count": len(selected_feature_names),
        "dropped_constant_features": dropped_const,
        "architecture": describe_ann_architecture(ann_model),
        "training_config": {
            "optimizer": "Adam",
            "initial_learning_rate": learning_rate,
            "loss": "binary_crossentropy" if num_classes <= 2 else "sparse_categorical_crossentropy",
            "batch_size": batch_size,
            "max_epochs": epochs,
            "epochs_run": len(history_dict.get("loss", [])),
            "early_stopping_patience": 6,
            "lr_reduction_patience": 3,
            "class_weighting": "balanced_power_0.40_clipped_[0.75,6.0]",
        },
        "evaluation_summary": {
            "accuracy": eval_results["ann_metrics"]["accuracy"],
            "precision_macro": eval_results["ann_metrics"]["precision_macro"],
            "recall_macro": eval_results["ann_metrics"]["recall_macro"],
            "f1_macro": eval_results["ann_metrics"]["f1_macro"],
            "precision_weighted": eval_results["ann_metrics"]["precision_weighted"],
            "recall_weighted": eval_results["ann_metrics"]["recall_weighted"],
            "f1_weighted": eval_results["ann_metrics"]["f1_weighted"],
            "roc_auc_macro": eval_results["ann_metrics"]["roc_auc_macro"],
            "roc_auc_weighted": eval_results["ann_metrics"]["roc_auc_weighted"],
        },
        "selection_rationale": eval_results["selection_rationale"],
        "eda_summary_path": str((eda_dir / "eda_summary.json").relative_to(PROJECT_ROOT)),
    }

    (version_dir / "evaluation_results.json").write_text(json.dumps(eval_results, indent=2))
    (version_dir / "model_metadata.json").write_text(json.dumps(metadata, indent=2))
    update_model_registry(saved_models_dir, metadata)

    logger.info(
        "Training pipeline %s completed in %.1fs. ANN Test Accuracy=%.4f, Macro F1=%.4f, Weighted F1=%.4f",
        version,
        total_seconds,
        metadata["evaluation_summary"]["accuracy"],
        metadata["evaluation_summary"]["f1_macro"],
        metadata["evaluation_summary"]["f1_weighted"],
    )
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser(description="Train and evaluate NetSentinel ANN.")
    parser.add_argument("--version", default="v1.0.0", help="Semantic model version tag")
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=512)
    parser.add_argument("--lr", type=float, default=1e-3)
    parser.add_argument("--max-per-class-train", type=int, default=200_000)
    parser.add_argument("--max-rows-per-file", type=int, default=None)
    parser.add_argument("--allow-demo-fallback", action="store_true")
    args = parser.parse_args()

    run_training_pipeline(
        raw_dir=args.raw_dir,
        version=args.version,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.lr,
        max_per_class_train=args.max_per_class_train,
        max_rows_per_file=args.max_rows_per_file,
        allow_demo_fallback=args.allow_demo_fallback,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
