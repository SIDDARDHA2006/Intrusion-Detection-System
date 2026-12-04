# NetSentinel – Intelligent Network Intrusion Detection System

**NetSentinel** is an end-to-end, AI-powered Network Intrusion Detection System (NIDS) that analyzes network flow records using a trained **TensorFlow/Keras Artificial Neural Network (ANN)**, provides **SHAP explainability**, persists traffic records and threat alerts in **PostgreSQL**, and delivers a bright enterprise-style Security Operations Center (**SOC**) web dashboard built with **React, Vite, Tailwind CSS, and Recharts**.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Problem Statement](#2-problem-statement)
3. [Project Objectives](#3-project-objectives)
4. [System Architecture](#4-system-architecture)
5. [Technology Stack](#5-technology-stack)
6. [Dataset Source](#6-dataset-source)
7. [Dataset Description](#7-dataset-description)
8. [Data Preprocessing](#8-data-preprocessing)
9. [Exploratory Data Analysis](#9-exploratory-data-analysis)
10. [ANN Architecture](#10-ann-architecture)
11. [Model Training](#11-model-training)
12. [Model Evaluation & Baseline Comparison](#12-model-evaluation--baseline-comparison)
13. [API Documentation](#13-api-documentation)
14. [Database Schema](#14-database-schema)
15. [Frontend Features](#15-frontend-features)
16. [Installation Instructions](#16-installation-instructions)
17. [Execution Instructions](#17-execution-instructions)
18. [Visualizations & Diagnostic Plots](#18-visualizations--diagnostic-plots)
19. [Limitations](#19-limitations)
20. [Future Enhancements](#20-future-enhancements)

---

## 1. Project Overview

NetSentinel distinguishes benign network traffic from malicious attack families across 9 traffic categories (`BENIGN`, `DoS`, `DDoS`, `PortScan`, `Brute Force`, `Web Attack`, `Bot`, `Infiltration`, `Heartbleed`), computes calibrated attack probabilities (`1 - P(BENIGN)`), maps them to configurable SOC risk tiers (`BENIGN`, `LOW RISK`, `MEDIUM RISK`, `HIGH RISK`, `CRITICAL`), explains individual and global predictions with **SHAP**, and archives every inspected flow in PostgreSQL.

## 2. Problem Statement

Modern enterprise networks generate high-volume, imbalanced flow telemetry where signature-based intrusion detection systems struggle against polymorphic traffic and volumetric or stealthy multi-stage probes. Security analysts need automated ML scoring paired with transparent feature attributions, strict input validation, auditable persistence, and honest separation between model probabilities and operational risk policies.

## 3. Project Objectives

- Build a **leak-free Scikit-learn preprocessing pipeline** (`SimpleImputer` → `VarianceThreshold` → `StandardScaler` → outlier z-score clipping) applied identically during training and online inference.
- Train and version a **TensorFlow/Keras feedforward Artificial Neural Network** on the full **CICIDS2017** dataset.
- Benchmark the ANN objectively against **Logistic Regression**, **Decision Tree**, and **Random Forest** on identical held-out test splits.
- Expose a **FastAPI** inference and analytics backend with **PostgreSQL** persistence, Alembic migrations, JWT RBAC authentication, and rate limiting.
- Provide **SHAP explainability** (global feature importance and per-detection explanations).
- Deliver a responsive **React + Tailwind + Recharts SOC dashboard** for CSV inspection, simulated test-flow monitoring, threat triage, model diagnostics, and history export.

## 4. System Architecture

```
┌───────────────────────────┐      HTTP / JSON / CSV      ┌────────────────────────────────────┐
│  React + Vite SOC UI      │ ◄─────────────────────────► │  FastAPI Backend (app/main.py)     │
│  Tailwind CSS + Recharts  │                             │  Pydantic Validation + SlowAPI     │
└───────────────────────────┘                             │  JWT Auth (RBAC: admin / analyst)  │
                                                          └──────────┬──────────────┬──────────┘
                                                                     │              │
                                                      SQLAlchemy ORM │              │ MLEngine
                                                                     ▼              ▼
                                                          ┌──────────────┐  ┌──────────────────┐
                                                          │ PostgreSQL   │  │ TensorFlow/Keras │
                                                          │ 6 Core Tables│  │ ANN + Sklearn    │
                                                          │ + Alembic    │  │ Pipeline + SHAP  │
                                                          └──────────────┘  └──────────────────┘
```

### Repository Layout

```
netsentinel/
├── frontend/                  # React + Vite + Tailwind + Recharts SOC Dashboard
├── backend/
│   ├── app/
│   │   ├── api/               # Auth, Predictions, Analytics, Settings routers
│   │   ├── core/              # Settings, Security/JWT, Logging, Rate limiting
│   │   ├── database/          # SQLAlchemy session & DB initialization/seeding
│   │   ├── models/            # PostgreSQL ORM models
│   │   ├── schemas/           # Pydantic validation schemas
│   │   └── services/          # MLEngine & Detection persistence service
│   ├── alembic/               # PostgreSQL schema migrations
│   ├── tests/                 # Pytest API & DB persistence tests
│   ├── Dockerfile
│   └── requirements.txt
├── ml/
│   ├── data/                  # CICIDS2017 downloader, raw/ & samples/
│   ├── notebooks/             # Exploratory Jupyter notebook
│   ├── preprocessing/         # Leak-free sklearn Pipeline & label normalization
│   ├── training/              # ANN architecture, training loop, baselines, SHAP
│   ├── evaluation/            # EDA & Evaluation plots + JSON summaries
│   ├── saved_models/          # Versioned .keras models, pipelines & registry.json
│   └── tests/                 # Pytest ML preprocessing & inference validity tests
├── docs/
├── docker-compose.yml
├── .env.example
└── requirements.txt
```

## 5. Technology Stack

- **Frontend:** React 18, Vite 6, Tailwind CSS 3, React Router 6, Axios, Recharts, Lucide React, Vitest + Testing Library
- **Backend:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL 17, SlowAPI, python-jose (JWT), bcrypt
- **Machine Learning:** TensorFlow 2.22 / Keras 3, Scikit-learn, Pandas, NumPy, Matplotlib, Seaborn, SHAP

## 6. Dataset Source

- **Primary Dataset:** **CICIDS2017** (`MachineLearningCSV`, 8 daily flow-feature CSVs)
- **Official UNB Reference:** [https://www.unb.ca/cic/datasets/ids-2017.html](https://www.unb.ca/cic/datasets/ids-2017.html)
- **Citation:** Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP.
- **Automated Download Script:** [`ml/data/download_dataset.py`](ml/data/download_dataset.py) checks UNB mirrors first and automatically falls back to the verified HuggingFace mirror (`c01dsnap/CIC-IDS2017`) of the exact 8 UNB `MachineLearningCSV` files, recording SHA-256 provenance in `ml/data/raw/dataset_manifest.json`.

## 7. Dataset Description

Across the 8 daily CICIDS2017 CSV files:
- **Raw Records:** `2,830,743` flow records across `79` raw columns (`78` numeric features + `Label`).
- **Missing & Infinite Values Audited:** `1,358` `NaN` values (`Flow Bytes/s`) and `4,376` `±Inf` values (`1,509` in `Flow Bytes/s`, `2,867` in `Flow Packets/s`).
- **Duplicate Rows Removed (pre-split):** `308,381` exact feature+label duplicates removed to prevent train/test leakage.
- **Cleaned Unique Records:** `2,522,362` flows (`2,096,484` `BENIGN` and `425,878` malicious across 8 attack families).

| Normalized Category | Cleaned Unique Flows | Raw CICIDS2017 Labels Mapped |
|---|---:|---|
| `BENIGN` | 2,096,484 | BENIGN |
| `DoS` | 193,748 | DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest |
| `DDoS` | 128,016 | DDoS |
| `PortScan` | 90,819 | PortScan |
| `Brute Force` | 9,152 | FTP-Patator, SSH-Patator |
| `Web Attack` | 2,143 | Web Attack – Brute Force, XSS, Sql Injection |
| `Bot` | 1,953 | Bot |
| `Infiltration` | 36 | Infiltration |
| `Heartbleed` | 11 | Heartbleed |

## 8. Data Preprocessing

Implemented in [`ml/preprocessing/pipeline.py`](ml/preprocessing/pipeline.py):
1. Load all 8 CSVs with `latin1` encoding handling and column header whitespace normalization + duplicate header disambiguation (`Fwd Header Length` vs `Fwd Header Length.1`).
2. Audit `NaN` and `±Inf` counts and replace `±Inf` with `NaN`.
3. Deduplicate identical feature+label rows **before** splitting to eliminate train/validation/test leakage.
4. Stratified 70% / 15% / 15% split (`1,765,652` train / `378,355` validation / `378,355` test).
5. Majority-class capping on **training split only** (`BENIGN` capped to `250,000` -> `548,114` training samples), leaving validation and test splits 100% untouched.
6. Fit Scikit-learn `Pipeline` **strictly on training data**:
   - `SimpleImputer(strategy="median")`
   - `VarianceThreshold(threshold=0.0)` (removes 8 zero-variance CICIDS2017 bulk/flag columns, retaining `70` features)
   - `StandardScaler()`
   - `FunctionTransformer(clip[-15, 15])` (numerical stability against extreme heavy-tail packet rate spikes)
7. Persist `preprocessing_pipeline.joblib`, `label_encoder.joblib`, and feature JSON schemas alongside each model version.

## 9. Exploratory Data Analysis

Implemented in [`ml/evaluation/eda.py`](ml/evaluation/eda.py), generating 8 charts in `ml/evaluation/eda/`:
- `benign_vs_malicious.png`
- `attack_category_distribution.png`
- `class_imbalance.png` (max-to-min ratio `190,589 : 1`)
- `missing_infinite_analysis.png`
- `important_features.png` (Top 15 ANOVA F-score features on training split: `Bwd Packet Length Std`, `Bwd Packet Length Mean`, `Avg Bwd Segment Size`, `Bwd Packet Length Max`, `Fwd IAT Std`, etc.)
- `correlation_heatmap.png`
- `feature_distributions.png` (`log1p` distributions comparing Benign vs Malicious)
- `train_val_test_distribution.png` (stratified class share verification)

## 10. ANN Architecture

Implemented in [`ml/training/ann_model.py`](ml/training/ann_model.py) (`v1.1.0`, `20,233` total parameters):

| Layer | Type | Units / Rate | Activation | Output Shape | Parameters |
|---|---|---:|---|---|---:|
| `traffic_features` | InputLayer | - | - | `(None, 70)` | 0 |
| `dense_128` | Dense | 128 | ReLU | `(None, 128)` | 9,088 |
| `batch_norm_1` | BatchNormalization | - | - | `(None, 128)` | 512 |
| `dropout_1` | Dropout | 0.30 | - | `(None, 128)` | 0 |
| `dense_64` | Dense | 64 | ReLU | `(None, 64)` | 8,256 |
| `dropout_2` | Dropout | 0.20 | - | `(None, 64)` | 0 |
| `dense_32` | Dense | 32 | ReLU | `(None, 32)` | 2,080 |
| `output_softmax` | Dense | 9 | Softmax | `(None, 9)` | 297 |

## 11. Model Training

- **Optimizer:** Adam (`initial_learning_rate=0.001`)
- **Loss:** `sparse_categorical_crossentropy`
- **Batch Size:** `512` | **Epochs:** `25`
- **Callbacks:** `EarlyStopping(monitor="val_loss", patience=6, restore_best_weights=True)` and `ReduceLROnPlateau(monitor="val_loss", factor=0.5, patience=3, min_lr=1e-6)`
- **Class Imbalance Handling:** Dampened balanced class weights (`power=0.40`, clipped to `[0.75, 6.0]`) + majority capping in training set only.
- **Model Versioning:** Saved in `ml/saved_models/v1.1.0/model.keras` with `registry.json` tracking (`v1.0.0` preserved as baseline history).

## 12. Model Evaluation & Baseline Comparison

Evaluated on **378,355 untouched held-out test flows**:

| Model | Accuracy | Macro Precision | Macro Recall | Macro F1 | Weighted F1 | Macro ROC-AUC | Inference (ms / 1k flows) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **ANN (TensorFlow/Keras, v1.1.0)** | **99.01%** | 71.63% | 94.57% | 75.85% | **99.20%** | **0.9959** (Weighted: **0.9999**) | **0.486 ms** |
| **Logistic Regression** | 85.61% | 50.07% | 94.94% | 55.77% | 90.03% | 0.9949 | 0.098 ms |
| **Decision Tree** | **99.73%** | 80.65% | **99.75%** | **86.96%** | **99.77%** | 0.9988 | 0.072 ms |
| **Random Forest** | 99.48% | **86.29%** | 95.27% | 86.43% | 99.64% | **0.99996** | 1.525 ms |

**Objective Model Assessment:** On tabular CICIDS2017 flow statistics, tree ensembles (`Decision Tree` at 86.96% Macro F1 and `Random Forest` at 86.43% Macro F1) outperform the ANN on rare-class Macro F1 (`Heartbleed` has only 2 test samples and `Infiltration` has 5 test samples). The ANN provides strong overall accuracy (99.01%), weighted F1 (99.20%), macro ROC-AUC (0.9959), low vectorized mini-batch latency (0.486 ms / 1k flows), and continuous softmax probabilities for configurable SOC risk tiering (`BENIGN`, `LOW RISK`, `MEDIUM RISK`, `HIGH RISK`, `CRITICAL`).

## 13. API Documentation

Interactive Swagger documentation is available at `/docs` and ReDoc at `/redoc`:

- `GET /api/health` — System, PostgreSQL, and ANN model status
- `POST /api/auth/login`, `POST /api/auth/register`, `GET /api/auth/me` — JWT authentication & RBAC
- `POST /api/predict` — Single network flow prediction + optional SHAP + PostgreSQL persistence
- `POST /api/predict/batch` — Batch prediction (up to 5,000 records)
- `POST /api/traffic/upload` — CSV upload validation, prediction, and persistence
- `GET /api/detections`, `GET /api/detections/{id}` — Paginated detections & on-demand SHAP explanation
- `GET /api/dashboard/stats` — Live overview KPIs & charts from PostgreSQL
- `GET /api/analytics/attacks` — Attack distributions, trends, EDA summary, global SHAP
- `GET /api/model/metrics`, `GET /api/model/info` — ANN metrics, baseline comparison, architecture
- `GET /api/history` — Searchable/filterable detection history & batch runs
- `GET /api/export` — Authenticated CSV export of detection history
- `GET /api/settings`, `PUT /api/settings/risk-thresholds` — System status & admin-protected risk policy

## 14. Database Schema

PostgreSQL tables managed via SQLAlchemy ORM and Alembic (`backend/alembic/versions/`):
1. `users` — SOC analysts/admins (`role`: `admin` / `analyst`, bcrypt password hashes)
2. `model_versions` — Versioned ANN metadata and evaluation summary
3. `analysis_history` — Batch/upload/stream analysis sessions
4. `traffic_records` — Persisted network flow features & optional IP/port/protocol metadata
5. `threat_detections` — Classifications, attack category, probabilities, risk score/level, cached SHAP JSON
6. `risk_configuration` — Configurable operational risk thresholds

## 15. Frontend Features

- **Overview Dashboard (`/`)** — Persisted KPIs, traffic timeline, attack pie chart, severity bar chart, recent alerts
- **Live Monitoring (`/monitoring`)** — Clearly labeled simulated streaming from held-out CICIDS2017 test records
- **Traffic Analysis (`/analysis`)** — CSV upload with strict validation, filtering, downloadable report, SHAP inspection
- **Threat Detection (`/threats`)** — Searchable malicious alert console with risk filtering and SHAP drawer
- **Attack Analytics (`/analytics`)** — Runtime analytics + global SHAP + all 8 CICIDS2017 EDA charts
- **Model Performance (`/model`)** — Architecture table, training history, confusion matrix, ROC/PR curves, baseline comparison
- **Detection History (`/history`)** — Full PostgreSQL archive with date/risk/text filters, pagination, authenticated CSV export
- **Settings (`/settings`)** — Admin-protected risk threshold tuning, DB status, model version info

## 16. Installation Instructions

### Prerequisites (macOS / Linux)
- Python **3.12** (recommended for TensorFlow 2.22 compatibility)
- Node.js **20+** & npm
- PostgreSQL **15+** (or Docker Desktop)

### Local Setup
```bash
cd netsentinel
cp .env.example .env
# Set a unique JWT_SECRET_KEY and PostgreSQL credentials in .env

# 1. Create Python 3.12 virtualenv and install dependencies
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Create PostgreSQL database and apply migrations
createdb netsentinel_db
cd backend && alembic upgrade head && cd ..

# 3. Install frontend dependencies
cd frontend && npm install && cd ..
```

## 17. Execution Instructions

### Option A: Local Development (Separate Backend & Frontend)
```bash
# Step 1: Download CICIDS2017 dataset (skip if already downloaded)
.venv/bin/python -m ml.data.download_dataset

# Step 2: Train ANN, generate EDA & evaluation artifacts (skip if ml/saved_models/v1.1.0 exists)
.venv/bin/python -m ml.training.train_pipeline --version v1.1.0 --epochs 25

# Step 3: Start FastAPI backend (port 8000)
cd backend
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000

# Step 4: Start React frontend (port 5173, in a second terminal)
cd frontend
npm run dev
```
Open `http://127.0.0.1:5173` (UI) and `http://127.0.0.1:8000/docs` (Swagger API).

Local development seeds demo accounts automatically when the database is empty. These credentials are for local demo use only and must never be used in a deployed environment:
- **Admin:** `soc_admin` / `NetSentinelAdmin!2026`
- **Analyst:** `soc_analyst` / `NetSentinelAnalyst!2026`

### Option B: Docker Compose
```bash
cp .env.example .env
# Set unique POSTGRES_PASSWORD, JWT_SECRET_KEY, and bootstrap admin values in .env.
# Generate random values with: openssl rand -hex 32
docker compose up --build
```
Compose enables required authentication, rejects weak/missing production secrets, and creates the initial administrator from `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_EMAIL`, and `BOOTSTRAP_ADMIN_PASSWORD`. Use a unique bootstrap password of at least 12 characters. In production, new account registration requires an authenticated administrator. The frontend prompts for credentials at `http://localhost:3000`; the bootstrap password is not stored in the repository. The public health endpoint remains available for container checks.

Frontend: `http://localhost:3000` | Backend API: `http://localhost:8000/docs`

### Running Automated Tests
```bash
# ML + Backend Pytest Suite
.venv/bin/pytest ml/tests backend/tests -v

# Frontend Vitest Suite & Production Build
cd frontend && npm test && npm run build
```

## 18. Visualizations & Diagnostic Plots

Generated artifacts are saved directly in the repository:
- EDA plots: `ml/evaluation/eda/*.png`
- Model evaluation & SHAP plots: `ml/evaluation/plots/*.png` and `ml/saved_models/v1.1.0/plots/*.png`

## 19. Limitations

- **No live NIC packet capture:** Without a host packet-sniffer daemon (`libpcap`/`CICFlowMeter`), "Live Monitoring" operates via clearly labeled simulated playback of held-out CICIDS2017 test flows or CSV uploads.
- **Extreme minority classes in CICIDS2017:** `Heartbleed` (11 total flows) and `Infiltration` (36 total flows) have very small test support, limiting statistical certainty for those two classes.
- **Tabular feature domain shift:** Models trained on CICIDS2017 (2017 UNB lab testbed) require retraining/fine-tuning before deployment on modern production enterprise flows.
- **IP/Protocol availability:** The standard UNB `MachineLearningCSV` release omits `Source IP` and `Destination IP`; NetSentinel displays `Not in CSV` unless user-uploaded CSVs include those columns.

## 20. Future Enhancements

- Live eBPF / Scapy / CICFlowMeter packet-to-flow ingestion worker feeding `/api/predict/batch`.
- Hybrid ANN + Gradient-Boosted/Random Forest ensemble scoring for rare tabular classes.
- Automated drift detection (KS-test / PSI) on incoming feature distributions.
- Multi-tenant alert webhooks (Slack, PagerDuty, SIEM syslog export).
