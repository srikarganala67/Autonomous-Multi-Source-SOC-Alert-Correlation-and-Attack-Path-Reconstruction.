# AEGIS — Stage 0 Project Audit

> **Historical baseline notice:** This document describes the pre-correlation Stage 0 baseline
> and is not an inventory of the current repository. The SOC correlation engine, React dashboard,
> dataset evaluator, and related tests were added afterward. Use `REQUIREMENTS_MAPPING.md` for
> the current capability status and remaining limitations.

> **Audit Date:** 2026-12-24  
> **Repository:** `Autonomous-AI-Guardian-main`  
> **Baseline Git Checkpoint:** `5bb47b1` (`chore: baseline snapshot of Autonomous-AI-Guardian-main before transformation`)  
> **Audit Policy:** Fact-based assessment derived strictly from inspecting repository source code, configs, schemas, model metrics, and runtime environment.

---

## 1. Repository Overview

`Autonomous-AI-Guardian-main` is a substantial, modular Python cybersecurity and fraud-defense platform with:
- **FastAPI REST API** (`aegis/api/main.py`) with 8 route modules
- **Streamlit SOC Dashboard** (`dashboard/app.py`, 1,837 lines) with 6 tabs, PyVis graph visualization, and a 10-step demo orchestrator
- **Dual-Path ML/DL Detection Engine** (`aegis/detection/`) with pre-trained weights for both synthetic and real CIC-IDS2017 datasets
- **Threat Intelligence & MITRE ATT&CK Enrichment** (`aegis/intelligence/`) with SQLite IOC cache and optional AlienVault OTX client
- **Sandboxed SOAR Playbook Engine** (`aegis/soar/`) with human-in-the-loop approval workflows backed by SQLite
- **GraphSAGE / NetworkX Fraud-Ring Intelligence** (`aegis/fraud/`) operating on financial transaction entities
- **Evidence-Bounded AI Analyst Copilot** (`aegis/copilot/`) with anti-hallucination guardrails and SQLite report caching
- **Dual-Mode Streaming Layer** (`aegis/streaming/`) supporting Apache Kafka (KRaft) or an in-memory local broker fallback
- **22 Pytest Test Modules** (`tests/`)

---

## 2. Actual Module-by-Module Inventory

### 2.1 FastAPI Application (`aegis/api/`)
- Entry point: `aegis/api/main.py` (`create_app()`, `app`)
- CORS enabled (`allow_origins=settings.CORS_ORIGINS`, default `["*"]`).
- Registered routers:
  | Router File | Prefix | Actual Endpoints | Persistence |
  |---|---|---|---|
  | `health.py` | `/` & `/api/v1` | `GET /health`, `GET /status`, `GET /api/v1/health`, `GET /api/v1/status` | Stateless |
  | `alerts.py` | `/api/v1/alerts` | `GET ""`, `POST ""`, `GET /{alert_id}`, `POST /reset` | **In-memory** (`_ALERTS_DB`) |
  | `detection.py` | `/api/v1/detection` | `POST /predict`, `POST /predict-alert`, `POST /batch`, `GET /events`, `POST /events`, `POST /reset`, `GET /status` | **In-memory** (`_REPLAYED_EVENTS_DB`) |
  | `streaming.py` | `/api/v1/streaming` | `GET /status`, `POST /publish-event` | In-memory broker / Kafka |
  | `intelligence.py` | `/api/v1/intelligence` | `GET /status`, `POST /enrich` | SQLite (`data/ioc_cache.db`) |
  | `soar.py` | `/api/v1/soar` | `GET /status`, `POST /evaluate`, `GET /actions`, `POST /actions/{id}/approve`, `POST /actions/{id}/reject`, `GET /blocklist`, `GET /isolated-hosts`, `GET /mfa-accounts`, `GET /frozen-accounts`, `POST /reset` | SQLite (`data/soar_sandbox.db`) |
  | `fraud.py` | `/api/v1/fraud` | `GET /status`, `POST /analyze`, `GET /rings`, `GET /graph`, `GET /accounts/{account_id}`, `POST /reset` | In-memory `EntityGraph` |
  | `copilot.py` | `/api/v1/copilot` | `GET /status`, `POST /report`, `POST /report/{alert_id}`, `POST /reset` | SQLite (`data/copilot_reports.db`) |

### 2.2 Detection Engine (`aegis/detection/`)
- `supervised.py`: Supports `random_forest`, `hist_gradient_boosting`, and `lightgbm` (with fallback to `HistGradientBoostingClassifier`). Includes SHAP explainability hooks.
- `anomaly.py`: `StandardScaler` + `IsolationForest` + `PyTorchAutoencoderNet` (2-layer encoder/decoder with BatchNorm + LeakyReLU), fused linearly (`0.50` AE / `0.50` IF by default).
- `inference.py`: `AegisDetectionEngine` unifying both paths and returning `DetectionResult` / `Alert`.
- `preprocessing.py`: CIC-IDS2017 CSV normalization, column deduplication, and stratified bounded sampling.

**Saved Model Artifacts & Honest Metrics Check:**
1. **`models/` (synthetic simulation, `is_synthetic: true`, 4,800 samples, 7 classes):**
   - Supervised Random Forest: weighted F1 = `0.9269`, macro F1 = `0.8457`, benign FPR = `0.5%`.
2. **`models/real_cicids2017/` (real CIC-IDS2017 CSVs, `is_synthetic: false`, 192,547 samples, 23 flow features, 9 classes):**
   - Supervised Random Forest:
     - Weighted Precision: `0.9877` | Weighted Recall: `0.9779` | Weighted F1: `0.9811`
     - Macro Precision: `0.8978` | Macro Recall: `0.9709` | Macro F1: `0.9169`
     - Benign FPR: `3.38%`
     - Notable weakness: `Botnet` precision is `0.4134` (413 benign flows misclassified as Botnet); `WebAttack` precision is `0.6928`. Rare classes `Heartbleed` (2 test samples) and `Infiltration` (5 test samples) have very low statistical support (explicitly disclosed in JSON metadata).
   - Anomaly Ensemble (IF + Autoencoder, threshold `0.5907`):
     - Baseline test (all attacks vs benign): Precision `0.9008`, Recall `0.2904`, F1 `0.4392`, ROC-AUC `0.6253`, FPR `1.96%`.
     - Holdout unseen attack test: Precision `0.0250`, Recall `0.0308`, F1 `0.0276`, ROC-AUC `0.3736`, FPR `1.96%`.
   - **Takeaway:** The supervised classifier is strong on known flow classes, while the unsupervised anomaly ensemble has low recall on CIC-IDS2017 and must be presented honestly without inflating zero-day claims.

### 2.3 Threat Intelligence & MITRE ATT&CK (`aegis/intelligence/`)
- `attack_mapping.py`: Rule-based mapper against a **10-technique** curated subset of MITRE ATT&CK v14.1 Enterprise (`T1046`, `T1098`, `T1110`, `T1110.001`, `T1498`, `T1498.001`, `T1190`, `T1071`, `T1071.001`, `T1572`).
- `ioc.py`, `cache.py`, `otx.py`: IOC extraction, SQLite caching with 24h TTL and synthetic demo seed, optional AlienVault OTX lookup (private RFC 1918 IPs excluded by default).
- `severity.py`: Deterministic transparent 0–100 composite score (`base + confidence + anomaly + threat_intel + mitre`), clamped `[0, 100]`, mapping to `LOW` (`<25`), `MEDIUM` (`25–49.9`), `HIGH` (`50–74.9`), `CRITICAL` (`>=75`).

### 2.4 SOAR Playbook Engine (`aegis/soar/`)
- `playbooks.py`: 7 built-in playbooks (`pb-001-portscan` through `pb-007-notify-only`).
- Action types: `BLOCK_IP`, `NOTIFY`, `MFA_REQUIRED` (AUTO), `ISOLATE_HOST`, `FREEZE_ACCOUNT` (ANALYST approval gate).
- `state.py`: Thread-safe SQLite WAL sandbox (`data/soar_sandbox.db`) — never alters host firewall or OS settings.

### 2.5 Fraud Intelligence (`aegis/fraud/`) — **Critical Distinction**
- `graph.py`: `EntityGraph` is an **undirected** NetworkX `nx.Graph` modeling **financial entities**: `ACCOUNT`, `DEVICE`, `IP`, `CARD`, `MERCHANT`.
- `rings.py`: Bipartite account projection and connected-component ring discovery over shared devices/IPs/cards and P2P transfers.
- `model.py` / `detector.py`: 2-layer PyTorch Geometric GraphSAGE (`models/fraud_graphsage.pt`) with deterministic NetworkX baseline fallback.
- **Architectural distinction:** This is **NOT** a directed, causal, temporal SOC attack-path reconstruction engine. It does not model hosts, processes, users, domains, DNS queries, authentication events, attack stages, or chronological causality. It should be **preserved** as a fraud module and **complemented** (not renamed/disguised) by a dedicated SOC correlation & temporal attack-graph module.

### 2.6 AI Analyst Copilot (`aegis/copilot/`)
- `context.py`: Extracts sanitized, SHA-256-hashed `IncidentContext` from an `Alert`.
- `guardrails.py`: Regex-based prompt-injection sanitization and anti-hallucination verification checking that IPs, accounts, devices, merchants, rings, and MITRE IDs appearing in generated reports actually exist in `IncidentContext`.
- `providers.py`: `OfflineTemplateProvider` (zero external key), `MockLLMProvider`, and `HttpLLMProvider` (OpenAI-compatible endpoint).
- `service.py`: SQLite report cache (`data/copilot_reports.db`).

### 2.7 Existing Streamlit Dashboard (`dashboard/`)
- `app.py` (1,837 lines): 6 tabs (`Overview`, `Network Defense`, `Fraud Intelligence`, `SOAR Response`, `AI Copilot`, `System Status`).
- `api_client.py` (551 lines): `httpx` wrapper targeting `AEGIS_API_URL` (`http://localhost:8000`) with silent in-process fallback to local singletons.
- `graph_viz.py` (217 lines): PyVis HTML renderer for the **fraud** `EntityGraph`.
- `demo_runner.py` (747 lines): 10-step end-to-end demo orchestrator using real CIC-IDS2017 flows and synthetic fraud transactions.

### 2.8 Datasets & Assets (`data/`, `round2_assets/`)
- `data/processed/`: 8 CIC-IDS2017 Parquet splits (`X_train`, `X_train_benign`, `X_val`, `X_val_benign`, `X_test`, `y_train`, `y_val`, `y_test`).
- `data/real_demo_flows.json`: Curated real CIC-IDS2017 flows (17 KB).
- `data/synthetic_fraud_transactions.json`: Synthetic financial transactions (49 KB).
- `data/raw/`: Not present (excluded in `.gitignore` due to size).
- UNSW-NB15 / Mordor datasets: **Not present** in repository.
- `round2_assets/screenshots/`: 6 existing Streamlit screenshots.

---

## 3. Codebase Discrepancies & Issues Identified

1. **README vs. API mismatch (Copilot):** `README.md` lists `POST /api/v1/copilot/investigate`, but `aegis/api/routes/copilot.py` actually defines `POST /api/v1/copilot/report` and `POST /api/v1/copilot/report/{alert_id}`.
2. **Version string mismatch:** `aegis/config/settings.py` defines `APP_VERSION = "0.3.0"`, while `dashboard/app.py` displays `AEGIS v0.1.0`.
3. **Volatile alert/event stores:** `_ALERTS_DB` and `_REPLAYED_EVENTS_DB` are in-memory Python lists; state resets on FastAPI restart.
4. **No correlation/attack-path backend:** Zero code exists for multi-source log normalization (firewall/auth/DNS/endpoint), alert deduplication/clustering, causal temporal attack-path reconstruction, root-cause timeline summarization, or correlation validation metrics.
5. **Local Python environment status:**
   - **Installed:** Python `3.10.11`, `fastapi`, `uvicorn`, `pydantic`, `joblib`, `numpy`, `pandas`, `sklearn`, Node `v24.13.0`, npm `11.6.2`, Git `2.53.0`.
   - **Missing in system Python:** `pydantic_settings`, `httpx`, `streamlit`, `pyvis`, `pyarrow`, `lightgbm`, `torch`, `shap`, `networkx`, `torch_geometric`, `pytest`, `playwright`.
   - Because of missing Python packages, `pytest` and full FastAPI ML execution cannot run until packages are installed into a virtual environment (or run selectively with installed deps).
