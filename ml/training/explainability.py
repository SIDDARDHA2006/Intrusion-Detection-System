"""
NetSentinel SHAP Explainability Module.

Computes:
1. Global feature importance across a representative stratified test subset.
2. Individual prediction SHAP feature attributions explaining which features
   pushed a flow prediction toward a malicious category or away from BENIGN.

Note: SHAP attributions quantify statistical feature contributions to model output
and do not represent causal network proof.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import shap

logger = logging.getLogger("netsentinel.explainability")

plt.rcParams.update(
    {
        "figure.facecolor": "#ffffff",
        "axes.facecolor": "#ffffff",
        "axes.edgecolor": "#cbd5e1",
        "axes.labelcolor": "#334155",
        "text.color": "#0f172a",
        "xtick.color": "#475569",
        "ytick.color": "#475569",
        "grid.color": "#e2e8f0",
        "savefig.facecolor": "#ffffff",
        "savefig.edgecolor": "#ffffff",
    }
)


def _attack_score_fn(ann_model: Any, benign_index: int | None, num_classes: int):
    """Return a callable mapping preprocessed X -> scalar maliciousness probability P(Attack)."""

    def predict_attack_prob(X: np.ndarray) -> np.ndarray:
        probs = ann_model.predict(X, batch_size=512, verbose=0)
        if num_classes <= 2 and probs.shape[1] == 1:
            return probs.ravel()
        if benign_index is not None:
            return 1.0 - probs[:, benign_index]
        return np.max(probs, axis=1)

    return predict_attack_prob


def compute_global_shap(
    ann_model: Any,
    X_train_proc: np.ndarray,
    X_test_proc: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    class_names: list[str],
    output_dir: Path,
    plots_dir: Path,
    background_size: int = 40,
    eval_samples: int = 120,
) -> dict[str, Any]:
    """
    Compute global SHAP attributions on a stratified test sample using KernelExplainer
    with k-means/stratified background summary, and save background data for online explanations.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    plots_dir.mkdir(parents=True, exist_ok=True)

    rng = np.random.default_rng(42)
    benign_index = class_names.index("BENIGN") if "BENIGN" in class_names else None
    num_classes = len(class_names)

    # Compact background sample from training set
    bg_count = min(background_size, len(X_train_proc))
    bg_idx = rng.choice(len(X_train_proc), size=bg_count, replace=False)
    background = X_train_proc[bg_idx].astype(np.float32)
    np.save(output_dir / "shap_background.npy", background)

    # Stratified sample from test set covering both benign and attack classes
    chosen_indices: list[int] = []
    unique_classes = np.unique(y_test)
    per_class = max(5, eval_samples // max(len(unique_classes), 1))
    for cls in unique_classes:
        cls_idx = np.where(y_test == cls)[0]
        take = min(per_class, len(cls_idx))
        chosen_indices.extend(rng.choice(cls_idx, size=take, replace=False).tolist())
    chosen_indices = chosen_indices[:eval_samples]
    X_sample = X_test_proc[chosen_indices].astype(np.float32)

    score_fn = _attack_score_fn(ann_model, benign_index, num_classes)
    explainer = shap.KernelExplainer(score_fn, background)
    shap_vals = explainer.shap_values(X_sample, nsamples=100, silent=True)
    shap_arr = np.asarray(shap_vals, dtype=np.float64)
    if shap_arr.ndim == 3:
        shap_arr = shap_arr[:, :, 0]

    mean_abs = np.mean(np.abs(shap_arr), axis=0)
    mean_signed = np.mean(shap_arr, axis=0)
    order = np.argsort(mean_abs)[::-1]

    global_importance = [
        {
            "feature": feature_names[i],
            "mean_abs_shap": round(float(mean_abs[i]), 6),
            "mean_signed_shap": round(float(mean_signed[i]), 6),
        }
        for i in order[:25]
    ]

    # Plot top 15 global SHAP features
    top15 = global_importance[:15][::-1]
    fig, ax = plt.subplots(figsize=(9.5, 5.5))
    ax.barh(
        [item["feature"] for item in top15],
        [item["mean_abs_shap"] for item in top15],
        color="#8b5cf6",
    )
    ax.set_title("Global SHAP Feature Importance (Impact on Malicious Traffic Score)", fontsize=12, fontweight="bold")
    ax.set_xlabel("Mean |SHAP Value|")
    ax.grid(axis="x", alpha=0.35)
    fig.tight_layout()
    fig.savefig(plots_dir / "shap_global_importance.png", dpi=150)
    plt.close(fig)

    payload = {
        "explainer_type": "KernelExplainer (Attack Probability Target)",
        "background_samples": int(len(background)),
        "evaluated_test_samples": int(len(X_sample)),
        "caveat": "SHAP values measure statistical feature contributions to the ANN prediction and do not prove causal origin.",
        "global_importance": global_importance,
    }
    (output_dir / "shap_global.json").write_text(json.dumps(payload, indent=2))
    logger.info("Computed global SHAP importance across %d test samples.", len(X_sample))
    return payload


def explain_single_instance(
    ann_model: Any,
    background: np.ndarray,
    x_instance_proc: np.ndarray,
    feature_names: list[str],
    raw_feature_values: dict[str, float] | None,
    benign_index: int | None,
    num_classes: int,
    top_k: int = 10,
) -> dict[str, Any]:
    """Compute per-feature SHAP contributions for a single preprocessed network flow."""
    score_fn = _attack_score_fn(ann_model, benign_index, num_classes)
    explainer = shap.KernelExplainer(score_fn, background)
    x_2d = np.asarray(x_instance_proc, dtype=np.float32).reshape(1, -1)
    sv = explainer.shap_values(x_2d, nsamples=80, silent=True)
    sv_arr = np.asarray(sv, dtype=np.float64).ravel()

    base_val = explainer.expected_value
    if isinstance(base_val, (list, np.ndarray)):
        base_val = float(np.asarray(base_val).ravel()[0])
    else:
        base_val = float(base_val)

    order = np.argsort(np.abs(sv_arr))[::-1][:top_k]
    contributions = []
    for idx in order:
        fname = feature_names[int(idx)]
        val = float(sv_arr[int(idx)])
        contributions.append(
            {
                "feature": fname,
                "shap_value": round(val, 6),
                "direction": "increases_threat" if val >= 0 else "supports_benign",
                "feature_value": (
                    round(float(raw_feature_values[fname]), 4)
                    if raw_feature_values and fname in raw_feature_values and np.isfinite(raw_feature_values[fname])
                    else None
                ),
            }
        )

    return {
        "base_value": round(base_val, 6),
        "predicted_attack_score": round(float(score_fn(x_2d)[0]), 6),
        "caveat": "Feature attributions indicate statistical model influence, not causal proof.",
        "top_contributions": contributions,
    }
