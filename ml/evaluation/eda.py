"""
NetSentinel Exploratory Data Analysis (EDA) Module.

Generates authentic statistical summaries and matplotlib/seaborn visualizations
directly from the preprocessed CICIDS2017 dataset splits:
1. Distribution of benign vs malicious traffic.
2. Attack category distribution (granular + normalized).
3. Correlation heatmap of top-variance numerical features.
4. Feature distributions across traffic classes.
5. Missing & infinite value analysis (from raw ingestion audit).
6. Class imbalance ratio analysis.
7. Important network traffic features (ANOVA F-score / Mutual Information ranking on train set).
8. Training, validation, and testing split distribution verification.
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
import pandas as pd
import seaborn as sns
from sklearn.feature_selection import f_classif

from ml.preprocessing.pipeline import DatasetSummary

logger = logging.getLogger("netsentinel.eda")

# Bright enterprise editorial palette consistent with NetSentinel Light UI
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


def generate_eda_artifacts(
    df_clean: pd.DataFrame,
    summary: DatasetSummary,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    y_val: np.ndarray,
    y_test: np.ndarray,
    class_names: list[str],
    output_dir: Path,
    sample_cap: int = 120_000,
) -> dict[str, Any]:
    """Generate all 8 required EDA visualizations and structured JSON metrics."""
    output_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(42)

    # Stratified/random sample cap for fast plotting of heavy distributions without altering exact counts
    if len(df_clean) > sample_cap:
        sample_idx = rng.choice(len(df_clean), size=sample_cap, replace=False)
        df_plot = df_clean.iloc[sample_idx].copy()
    else:
        df_plot = df_clean.copy()

    label_counts = df_clean["Label"].value_counts()
    benign_count = int(label_counts.get("BENIGN", 0))
    malicious_count = int(len(df_clean) - benign_count)

    # 1. Benign vs Malicious distribution
    fig, ax = plt.subplots(figsize=(7, 4.5))
    bars = ax.bar(
        ["BENIGN", "MALICIOUS"],
        [benign_count, malicious_count],
        color=["#06b6d4", "#f43f5e"],
        width=0.52,
    )
    ax.set_title("Benign vs Malicious Network Flows (Cleaned CICIDS2017)", fontsize=12, fontweight="bold")
    ax.set_ylabel("Flow Record Count")
    ax.grid(axis="y", alpha=0.4)
    for bar in bars:
        val = int(bar.get_height())
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            val,
            f"{val:,}\n({val / max(len(df_clean), 1) * 100:.1f}%)",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    fig.tight_layout()
    fig.savefig(output_dir / "benign_vs_malicious.png", dpi=150)
    plt.close(fig)

    # 2. Attack category distribution (excluding BENIGN for attack breakdown)
    attack_counts = label_counts.drop(labels=["BENIGN"], errors="ignore").sort_values(ascending=True)
    fig, ax = plt.subplots(figsize=(9, 5))
    palette = sns.color_palette("mako", n_colors=max(len(attack_counts), 1))
    bars = ax.barh(attack_counts.index.tolist(), attack_counts.values, color=palette)
    ax.set_title("Malicious Attack Category Distribution", fontsize=12, fontweight="bold")
    ax.set_xlabel("Flow Record Count")
    ax.grid(axis="x", alpha=0.4)
    for bar in bars:
        w = int(bar.get_width())
        ax.text(w, bar.get_y() + bar.get_height() / 2, f" {w:,}", va="center", fontsize=8.5)
    fig.tight_layout()
    fig.savefig(output_dir / "attack_category_distribution.png", dpi=150)
    plt.close(fig)

    # 3. Class imbalance (log scale across all classes including BENIGN)
    all_sorted = label_counts.sort_values(ascending=False)
    fig, ax = plt.subplots(figsize=(10, 5))
    colors = ["#06b6d4" if idx == "BENIGN" else "#8b5cf6" for idx in all_sorted.index]
    ax.bar(all_sorted.index.tolist(), all_sorted.values, color=colors)
    ax.set_yscale("log")
    ax.set_title("Class Imbalance Across All Traffic Categories (Log Scale)", fontsize=12, fontweight="bold")
    ax.set_ylabel("Record Count (Log10)")
    ax.tick_params(axis="x", rotation=25)
    ax.grid(axis="y", alpha=0.4)
    fig.tight_layout()
    fig.savefig(output_dir / "class_imbalance.png", dpi=150)
    plt.close(fig)

    # 4. Missing and infinite value audit chart
    missing_inf_items: list[tuple[str, int, str]] = []
    for col, cnt in summary.missing_by_column.items():
        missing_inf_items.append((f"{col} (NaN)", cnt, "#f59e0b"))
    for col, cnt in summary.infinite_by_column.items():
        missing_inf_items.append((f"{col} (Inf)", cnt, "#ef4444"))

    fig, ax = plt.subplots(figsize=(8.5, 4.2))
    if missing_inf_items:
        missing_inf_items.sort(key=lambda x: x[1])
        labels_mi = [x[0] for x in missing_inf_items[-12:]]
        vals_mi = [x[1] for x in missing_inf_items[-12:]]
        cols_mi = [x[2] for x in missing_inf_items[-12:]]
        ax.barh(labels_mi, vals_mi, color=cols_mi)
        ax.set_title("Raw Dataset Missing (NaN) & Infinite Value Audit", fontsize=12, fontweight="bold")
        ax.set_xlabel("Affected Record Count")
        ax.grid(axis="x", alpha=0.4)
    else:
        ax.text(0.5, 0.5, "Zero Missing or Infinite Values Detected in Raw Data", ha="center", va="center")
        ax.set_title("Missing & Infinite Value Audit", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(output_dir / "missing_infinite_analysis.png", dpi=150)
    plt.close(fig)

    # 5. Feature importance via ANOVA F-statistic on X_train (imputed temporarily for F-test)
    feature_cols = list(X_train.columns)
    X_train_num = X_train.copy()
    if len(X_train_num) > sample_cap:
        idx = rng.choice(len(X_train_num), size=sample_cap, replace=False)
        X_f = X_train_num.iloc[idx].fillna(X_train_num.median(numeric_only=True)).to_numpy(dtype=np.float64)
        y_f = y_train[idx]
    else:
        X_f = X_train_num.fillna(X_train_num.median(numeric_only=True)).to_numpy(dtype=np.float64)
        y_f = y_train

    variances = np.var(X_f, axis=0)
    non_const_mask = variances > 1e-12
    active_cols = [c for c, m in zip(feature_cols, non_const_mask) if m]
    f_scores, _ = f_classif(X_f[:, non_const_mask], y_f)
    f_scores = np.nan_to_num(f_scores, nan=0.0, posinf=0.0, neginf=0.0)
    top_order = np.argsort(f_scores)[::-1][:15]
    top_features = [(active_cols[i], float(f_scores[i])) for i in top_order]

    fig, ax = plt.subplots(figsize=(9.5, 5.5))
    tf_names = [x[0] for x in reversed(top_features)]
    tf_vals = [x[1] for x in reversed(top_features)]
    ax.barh(tf_names, tf_vals, color="#38bdf8")
    ax.set_title("Top 15 Discriminative Network Traffic Features (ANOVA F-Score)", fontsize=12, fontweight="bold")
    ax.set_xlabel("ANOVA F-Statistic (Training Split)")
    ax.grid(axis="x", alpha=0.4)
    fig.tight_layout()
    fig.savefig(output_dir / "important_features.png", dpi=150)
    plt.close(fig)

    # 6. Correlation heatmap of top 12 ANOVA features
    top12_names = [x[0] for x in top_features[:12]]
    corr_df = df_plot[top12_names].corr()
    fig, ax = plt.subplots(figsize=(10, 8))
    sns.heatmap(
        corr_df,
        annot=True,
        fmt=".2f",
        cmap="coolwarm",
        center=0,
        linewidths=0.4,
        linecolor="#ffffff",
        annot_kws={"size": 7.5},
        ax=ax,
    )
    ax.set_title("Feature Correlation Matrix (Top 12 Traffic Features)", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(output_dir / "correlation_heatmap.png", dpi=150)
    plt.close(fig)

    # 7. Feature distributions (Top 4 discriminative features, Benign vs Malicious log1p)
    top4_names = [x[0] for x in top_features[:4]]
    df_plot["TrafficType"] = np.where(df_plot["Label"] == "BENIGN", "BENIGN", "MALICIOUS")
    fig, axes = plt.subplots(2, 2, figsize=(11, 7.5))
    for ax, feat in zip(axes.ravel(), top4_names):
        for ttype, color in [("BENIGN", "#06b6d4"), ("MALICIOUS", "#f43f5e")]:
            vals = df_plot.loc[df_plot["TrafficType"] == ttype, feat].dropna().to_numpy()
            vals = np.clip(vals, a_min=0, a_max=None)
            ax.hist(np.log1p(vals), bins=40, alpha=0.55, density=True, label=ttype, color=color)
        ax.set_title(f"{feat} (log1p)", fontsize=10, fontweight="bold")
        ax.legend(fontsize=8)
        ax.grid(alpha=0.3)
    fig.suptitle("Key Network Traffic Feature Distributions: Benign vs Malicious", fontsize=12.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(output_dir / "feature_distributions.png", dpi=150)
    plt.close(fig)

    # 8. Training / Validation / Testing stratified split distribution
    split_records = []
    for split_name, y_arr in [("Train (70%)", y_train), ("Validation (15%)", y_val), ("Test (15%)", y_test)]:
        uniq, cnts = np.unique(y_arr, return_counts=True)
        total = max(len(y_arr), 1)
        for u, c in zip(uniq, cnts):
            split_records.append(
                {
                    "Split": split_name,
                    "Class": class_names[int(u)],
                    "Proportion": float(c / total * 100.0),
                    "Count": int(c),
                }
            )
    split_df = pd.DataFrame(split_records)
    fig, ax = plt.subplots(figsize=(10.5, 5))
    sns.barplot(data=split_df, x="Class", y="Proportion", hue="Split", palette=["#38bdf8", "#8b5cf6", "#10b981"], ax=ax)
    ax.set_title("Stratified Train / Validation / Test Class Proportion Verification (%)", fontsize=12, fontweight="bold")
    ax.set_ylabel("Class Share (%)")
    ax.tick_params(axis="x", rotation=25)
    ax.grid(axis="y", alpha=0.4)
    fig.tight_layout()
    fig.savefig(output_dir / "train_val_test_distribution.png", dpi=150)
    plt.close(fig)

    imbalance_ratio = float(all_sorted.iloc[0] / max(all_sorted.iloc[-1], 1))
    eda_payload = {
        "raw_rows": summary.raw_rows,
        "cleaned_rows": summary.cleaned_rows,
        "duplicate_rows_removed": summary.duplicate_rows_removed,
        "missing_values_total": summary.missing_values_total,
        "infinite_values_total": summary.infinite_values_total,
        "benign_count": benign_count,
        "malicious_count": malicious_count,
        "imbalance_ratio_max_to_min": round(imbalance_ratio, 2),
        "raw_label_counts": summary.raw_label_counts,
        "normalized_label_counts": summary.normalized_label_counts,
        "missing_by_column": summary.missing_by_column,
        "infinite_by_column": summary.infinite_by_column,
        "top_features_f_score": [
            {"feature": name, "f_score": round(score, 2)} for name, score in top_features
        ],
        "split_counts": {
            "train": int(len(y_train)),
            "validation": int(len(y_val)),
            "test": int(len(y_test)),
        },
        "generated_plots": [
            "benign_vs_malicious.png",
            "attack_category_distribution.png",
            "class_imbalance.png",
            "missing_infinite_analysis.png",
            "important_features.png",
            "correlation_heatmap.png",
            "feature_distributions.png",
            "train_val_test_distribution.png",
        ],
        "is_demo_data": summary.is_demo_data,
    }
    (output_dir / "eda_summary.json").write_text(json.dumps(eda_payload, indent=2))
    logger.info("Saved 8 EDA visualizations and eda_summary.json to %s", output_dir)
    return eda_payload
