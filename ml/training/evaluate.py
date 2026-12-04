"""
NetSentinel Model Evaluation & Baseline Comparison Module.

Evaluates the trained ANN on the held-out test split and compares it against
Logistic Regression, Decision Tree, and Random Forest trained on identical
preprocessed training data. Generates real matplotlib plots and JSON metrics.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.preprocessing import label_binarize
from sklearn.tree import DecisionTreeClassifier

logger = logging.getLogger("netsentinel.evaluate")

plt.rcParams.update(
    {
        "figure.facecolor": "#0b1120",
        "axes.facecolor": "#111827",
        "axes.edgecolor": "#1e293b",
        "axes.labelcolor": "#cbd5e1",
        "text.color": "#e2e8f0",
        "xtick.color": "#94a3b8",
        "ytick.color": "#94a3b8",
        "grid.color": "#1e293b",
        "savefig.facecolor": "#0b1120",
        "savefig.edgecolor": "#0b1120",
    }
)


def _compute_metrics_dict(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
    class_names: list[str],
    inference_ms_per_1k: float,
) -> dict[str, Any]:
    num_classes = len(class_names)
    acc = float(accuracy_score(y_true, y_pred))
    prec_macro = float(precision_score(y_true, y_pred, average="macro", zero_division=0))
    rec_macro = float(recall_score(y_true, y_pred, average="macro", zero_division=0))
    f1_macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))

    prec_weighted = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec_weighted = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))

    roc_auc_macro: float | None = None
    roc_auc_weighted: float | None = None
    try:
        if num_classes == 2:
            pos_prob = y_prob[:, 1] if y_prob.ndim == 2 and y_prob.shape[1] == 2 else y_prob.ravel()
            roc_auc_macro = float(roc_auc_score(y_true, pos_prob))
            roc_auc_weighted = roc_auc_macro
        else:
            roc_auc_macro = float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="macro"))
            roc_auc_weighted = float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="weighted"))
    except ValueError as exc:
        logger.warning("ROC-AUC calculation skipped for edge class distribution: %s", exc)

    report = classification_report(
        y_true,
        y_pred,
        labels=list(range(num_classes)),
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(y_true, y_pred, labels=list(range(num_classes)))

    return {
        "accuracy": round(acc, 6),
        "precision_macro": round(prec_macro, 6),
        "recall_macro": round(rec_macro, 6),
        "f1_macro": round(f1_macro, 6),
        "precision_weighted": round(prec_weighted, 6),
        "recall_weighted": round(rec_weighted, 6),
        "f1_weighted": round(f1_weighted, 6),
        "roc_auc_macro": round(roc_auc_macro, 6) if roc_auc_macro is not None else None,
        "roc_auc_weighted": round(roc_auc_weighted, 6) if roc_auc_weighted is not None else None,
        "inference_ms_per_1k": round(inference_ms_per_1k, 3),
        "confusion_matrix": cm.tolist(),
        "classification_report": report,
    }


def _plot_training_history(history_dict: dict[str, list[float]], plots_dir: Path) -> None:
    epochs = list(range(1, len(history_dict.get("loss", [])) + 1))
    if not epochs:
        return

    # Training & Validation Accuracy
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.plot(epochs, history_dict.get("accuracy", []), label="Training Accuracy", color="#38bdf8", linewidth=2)
    if "val_accuracy" in history_dict:
        ax.plot(epochs, history_dict["val_accuracy"], label="Validation Accuracy", color="#10b981", linewidth=2)
    ax.set_title("ANN Training vs Validation Accuracy", fontsize=12, fontweight="bold")
    ax.set_xlabel("Epoch")
    ax.set_ylabel("Accuracy")
    ax.legend()
    ax.grid(alpha=0.35)
    fig.tight_layout()
    fig.savefig(plots_dir / "training_accuracy.png", dpi=150)
    plt.close(fig)

    # Training & Validation Loss
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.plot(epochs, history_dict.get("loss", []), label="Training Loss", color="#f43f5e", linewidth=2)
    if "val_loss" in history_dict:
        ax.plot(epochs, history_dict["val_loss"], label="Validation Loss", color="#f59e0b", linewidth=2)
    ax.set_title("ANN Training vs Validation Loss", fontsize=12, fontweight="bold")
    ax.set_xlabel("Epoch")
    ax.set_ylabel("Loss")
    ax.legend()
    ax.grid(alpha=0.35)
    fig.tight_layout()
    fig.savefig(plots_dir / "training_loss.png", dpi=150)
    plt.close(fig)


def _plot_confusion_matrix(cm: np.ndarray, class_names: list[str], plots_dir: Path) -> None:
    row_sums = cm.sum(axis=1, keepdims=True)
    cm_norm = np.divide(cm, np.where(row_sums == 0, 1, row_sums))

    fig, ax = plt.subplots(figsize=(max(8, len(class_names) * 1.1), max(6.5, len(class_names) * 0.85)))
    annot = np.empty_like(cm, dtype=object)
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            annot[i, j] = f"{cm[i, j]:,}\n({cm_norm[i, j] * 100:.1f}%)"

    sns.heatmap(
        cm_norm,
        annot=annot,
        fmt="",
        cmap="Blues",
        xticklabels=class_names,
        yticklabels=class_names,
        linewidths=0.4,
        linecolor="#0b1120",
        annot_kws={"size": 7.5},
        ax=ax,
    )
    ax.set_title("ANN Confusion Matrix (Test Split — Counts & Row Recall %)", fontsize=12, fontweight="bold")
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("True Label")
    ax.tick_params(axis="x", rotation=25)
    fig.tight_layout()
    fig.savefig(plots_dir / "confusion_matrix.png", dpi=150)
    plt.close(fig)


def _plot_roc_and_pr_curves(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    class_names: list[str],
    plots_dir: Path,
) -> dict[str, Any]:
    num_classes = len(class_names)
    roc_data: list[dict[str, Any]] = []
    pr_data: list[dict[str, Any]] = []

    if num_classes == 2:
        pos_prob = y_prob[:, 1] if y_prob.ndim == 2 and y_prob.shape[1] == 2 else y_prob.ravel()
        fpr, tpr, _ = roc_curve(y_true, pos_prob)
        auc_val = float(roc_auc_score(y_true, pos_prob))
        prec, rec, _ = precision_recall_curve(y_true, pos_prob)
        ap_val = float(average_precision_score(y_true, pos_prob))
        roc_data.append({"class": class_names[1], "auc": round(auc_val, 5), "fpr": fpr[::max(1, len(fpr)//60)].tolist(), "tpr": tpr[::max(1, len(tpr)//60)].tolist()})
        pr_data.append({"class": class_names[1], "ap": round(ap_val, 5)})

        fig, ax = plt.subplots(figsize=(7.5, 5.5))
        ax.plot(fpr, tpr, color="#38bdf8", linewidth=2, label=f"{class_names[1]} (AUC = {auc_val:.4f})")
        ax.plot([0, 1], [0, 1], linestyle="--", color="#475569")
        ax.set_title("ANN ROC Curve (Test Split)", fontsize=12, fontweight="bold")
        ax.set_xlabel("False Positive Rate")
        ax.set_ylabel("True Positive Rate")
        ax.legend(loc="lower right")
        ax.grid(alpha=0.35)
        fig.tight_layout()
        fig.savefig(plots_dir / "roc_curve.png", dpi=150)
        plt.close(fig)

        fig, ax = plt.subplots(figsize=(7.5, 5.5))
        ax.plot(rec, prec, color="#10b981", linewidth=2, label=f"{class_names[1]} (AP = {ap_val:.4f})")
        ax.set_title("ANN Precision-Recall Curve (Test Split)", fontsize=12, fontweight="bold")
        ax.set_xlabel("Recall")
        ax.set_ylabel("Precision")
        ax.legend(loc="lower left")
        ax.grid(alpha=0.35)
        fig.tight_layout()
        fig.savefig(plots_dir / "precision_recall_curve.png", dpi=150)
        plt.close(fig)
        return {"roc_curves": roc_data, "pr_curves": pr_data}

    y_bin = label_binarize(y_true, classes=list(range(num_classes)))
    palette = sns.color_palette("husl", num_classes)

    fig_roc, ax_roc = plt.subplots(figsize=(8.5, 6))
    fig_pr, ax_pr = plt.subplots(figsize=(8.5, 6))

    for i, cname in enumerate(class_names):
        if y_bin[:, i].sum() == 0:
            continue
        fpr, tpr, _ = roc_curve(y_bin[:, i], y_prob[:, i])
        auc_val = float(roc_auc_score(y_bin[:, i], y_prob[:, i]))
        step = max(1, len(fpr) // 50)
        roc_data.append(
            {
                "class": cname,
                "auc": round(auc_val, 5),
                "fpr": [round(float(x), 4) for x in fpr[::step]],
                "tpr": [round(float(x), 4) for x in tpr[::step]],
            }
        )
        ax_roc.plot(fpr, tpr, color=palette[i], linewidth=1.7, label=f"{cname} (AUC={auc_val:.4f})")

        prec, rec, _ = precision_recall_curve(y_bin[:, i], y_prob[:, i])
        ap_val = float(average_precision_score(y_bin[:, i], y_prob[:, i]))
        pr_step = max(1, len(rec) // 50)
        pr_data.append(
            {
                "class": cname,
                "ap": round(ap_val, 5),
                "recall": [round(float(x), 4) for x in rec[::pr_step]],
                "precision": [round(float(x), 4) for x in prec[::pr_step]],
            }
        )
        ax_pr.plot(rec, prec, color=palette[i], linewidth=1.7, label=f"{cname} (AP={ap_val:.4f})")

    ax_roc.plot([0, 1], [0, 1], linestyle="--", color="#475569", label="Random Chance")
    ax_roc.set_title("ANN Multiclass One-vs-Rest ROC Curves (Test Split)", fontsize=12, fontweight="bold")
    ax_roc.set_xlabel("False Positive Rate")
    ax_roc.set_ylabel("True Positive Rate")
    ax_roc.legend(loc="lower right", fontsize=8)
    ax_roc.grid(alpha=0.35)
    fig_roc.tight_layout()
    fig_roc.savefig(plots_dir / "roc_curve.png", dpi=150)
    plt.close(fig_roc)

    ax_pr.set_title("ANN Multiclass Precision-Recall Curves (Test Split)", fontsize=12, fontweight="bold")
    ax_pr.set_xlabel("Recall")
    ax_pr.set_ylabel("Precision")
    ax_pr.legend(loc="lower left", fontsize=8)
    ax_pr.grid(alpha=0.35)
    fig_pr.tight_layout()
    fig_pr.savefig(plots_dir / "precision_recall_curve.png", dpi=150)
    plt.close(fig_pr)

    return {"roc_curves": roc_data, "pr_curves": pr_data}


def _plot_model_comparison(comparison: dict[str, dict[str, Any]], plots_dir: Path) -> None:
    model_names = list(comparison.keys())
    metrics_to_plot = [
        ("accuracy", "Accuracy", "#38bdf8"),
        ("f1_macro", "Macro F1", "#8b5cf6"),
        ("f1_weighted", "Weighted F1", "#10b981"),
        ("roc_auc_macro", "Macro ROC-AUC", "#f59e0b"),
    ]
    x = np.arange(len(model_names))
    width = 0.19

    fig, ax = plt.subplots(figsize=(10.5, 5.5))
    for idx, (m_key, m_label, color) in enumerate(metrics_to_plot):
        vals = [float(comparison[m].get(m_key) or 0.0) for m in model_names]
        offset = (idx - 1.5) * width
        bars = ax.bar(x + offset, vals, width, label=m_label, color=color)
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 0.006, f"{h:.3f}", ha="center", va="bottom", fontsize=7.5)

    ax.set_ylim(0, 1.09)
    ax.set_xticks(x)
    ax.set_xticklabels(model_names)
    ax.set_ylabel("Score")
    ax.set_title("Model Comparison on Held-Out Test Split", fontsize=12, fontweight="bold")
    ax.legend(loc="lower right", ncol=2)
    ax.grid(axis="y", alpha=0.35)
    fig.tight_layout()
    fig.savefig(plots_dir / "model_comparison.png", dpi=150)
    plt.close(fig)


def evaluate_and_compare_models(
    ann_model: Any,
    history_dict: dict[str, list[float]],
    X_train_proc: np.ndarray,
    y_train: np.ndarray,
    X_test_proc: np.ndarray,
    y_test: np.ndarray,
    class_names: list[str],
    plots_dir: Path,
) -> dict[str, Any]:
    """
    Evaluate ANN and train/evaluate Logistic Regression, Decision Tree, and Random Forest
    on identical preprocessed train and test splits.
    """
    plots_dir.mkdir(parents=True, exist_ok=True)
    num_classes = len(class_names)

    # Evaluate ANN
    t0 = time.perf_counter()
    raw_ann_prob = ann_model.predict(X_test_proc, batch_size=2048, verbose=0)
    ann_ms = (time.perf_counter() - t0) * 1000.0 / max(len(X_test_proc) / 1000.0, 1e-6)

    if num_classes == 2 and raw_ann_prob.shape[1] == 1:
        p1 = raw_ann_prob.ravel()
        ann_prob = np.column_stack([1.0 - p1, p1])
        ann_pred = (p1 >= 0.5).astype(int)
    else:
        ann_prob = raw_ann_prob
        ann_pred = np.argmax(ann_prob, axis=1)

    ann_metrics = _compute_metrics_dict(y_test, ann_pred, ann_prob, class_names, ann_ms)

    # Generate ANN diagnostic plots
    _plot_training_history(history_dict, plots_dir)
    _plot_confusion_matrix(np.array(ann_metrics["confusion_matrix"]), class_names, plots_dir)
    curves_data = _plot_roc_and_pr_curves(y_test, ann_prob, class_names, plots_dir)

    # Train and evaluate baseline models on identical preprocessed data
    baselines = {
        "Logistic Regression": LogisticRegression(
            max_iter=400,
            class_weight="balanced",
            random_state=42,
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=20,
            min_samples_leaf=4,
            class_weight="balanced",
            random_state=42,
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=100,
            max_depth=24,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=42,
        ),
    }

    comparison: dict[str, dict[str, Any]] = {
        "ANN (TensorFlow/Keras)": {
            k: ann_metrics[k]
            for k in (
                "accuracy",
                "precision_macro",
                "recall_macro",
                "f1_macro",
                "precision_weighted",
                "recall_weighted",
                "f1_weighted",
                "roc_auc_macro",
                "roc_auc_weighted",
                "inference_ms_per_1k",
            )
        }
    }

    for name, clf in baselines.items():
        logger.info("Training baseline model: %s on %d samples...", name, len(X_train_proc))
        t_fit = time.perf_counter()
        clf.fit(X_train_proc, y_train)
        fit_secs = time.perf_counter() - t_fit

        t_inf = time.perf_counter()
        y_pred_b = clf.predict(X_test_proc)
        y_prob_b = clf.predict_proba(X_test_proc)
        inf_ms = (time.perf_counter() - t_inf) * 1000.0 / max(len(X_test_proc) / 1000.0, 1e-6)

        m_dict = _compute_metrics_dict(y_test, y_pred_b, y_prob_b, class_names, inf_ms)
        comparison[name] = {
            k: m_dict[k]
            for k in (
                "accuracy",
                "precision_macro",
                "recall_macro",
                "f1_macro",
                "precision_weighted",
                "recall_weighted",
                "f1_weighted",
                "roc_auc_macro",
                "roc_auc_weighted",
                "inference_ms_per_1k",
            )
        }
        comparison[name]["train_seconds"] = round(fit_secs, 2)
        logger.info(
            "%s -> Accuracy=%.4f, Macro F1=%.4f, Weighted F1=%.4f, Macro ROC-AUC=%s",
            name,
            m_dict["accuracy"],
            m_dict["f1_macro"],
            m_dict["f1_weighted"],
            m_dict["roc_auc_macro"],
        )

    _plot_model_comparison(comparison, plots_dir)

    # Objective, data-driven model comparison summary (no fabricated superiority claims)
    best_f1_model = max(comparison.items(), key=lambda kv: kv[1]["f1_macro"])[0]
    best_acc_model = max(comparison.items(), key=lambda kv: kv[1]["accuracy"])[0]
    ann_f1 = comparison["ANN (TensorFlow/Keras)"]["f1_macro"]
    rf_f1 = comparison["Random Forest"]["f1_macro"]

    if best_f1_model == "ANN (TensorFlow/Keras)":
        rationale = (
            f"On the held-out test set, the ANN achieved the highest Macro F1-score ({ann_f1:.4f}) "
            f"alongside strong Accuracy ({ann_metrics['accuracy']:.4f}) and calibrated softmax probabilities, "
            f"supporting multi-layer non-linear boundary learning across imbalanced CICIDS2017 traffic classes."
        )
    else:
        rationale = (
            f"On the held-out test set, {best_f1_model} achieved the highest Macro F1-score "
            f"({comparison[best_f1_model]['f1_macro']:.4f}) and {best_acc_model} led in Accuracy "
            f"({comparison[best_acc_model]['accuracy']:.4f}), while the ANN achieved Macro F1={ann_f1:.4f} "
            f"and Accuracy={ann_metrics['accuracy']:.4f} (vs Random Forest Macro F1={rf_f1:.4f}). "
            f"The ANN remains well-suited for NetSentinel because it outputs smooth continuous class probabilities "
            f"for risk tiering, supports GPU/vectorized mini-batch inference ({ann_metrics['inference_ms_per_1k']:.2f} ms / 1k flows), "
            f"and integrates with gradient/perturbation SHAP explainability; future versions can ensemble or fine-tune with tree baselines."
        )

    return {
        "ann_metrics": ann_metrics,
        "model_comparison": comparison,
        "best_macro_f1_model": best_f1_model,
        "best_accuracy_model": best_acc_model,
        "selection_rationale": rationale,
        "curves": curves_data,
        "generated_plots": [
            "training_accuracy.png",
            "training_loss.png",
            "confusion_matrix.png",
            "roc_curve.png",
            "precision_recall_curve.png",
            "model_comparison.png",
        ],
    }
