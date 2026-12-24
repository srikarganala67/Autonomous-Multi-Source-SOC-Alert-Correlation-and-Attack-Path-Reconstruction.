# AEGIS — Development Log

## 2026-12-24 — Stage 0: Complete Repository Audit & Architecture Planning

### Actions Performed
1. Extracted `Autonomous-AI-Guardian-main.zip` to `C:\Users\Sesha Srikar Sai\.gemini\antigravity\scratch\Autonomous-AI-Guardian-main`.
2. Initialized a local Git repository and recorded baseline snapshot commit `5bb47b1` (`chore: baseline snapshot of Autonomous-AI-Guardian-main before transformation`).
3. Audited repository structure (173 archive entries), FastAPI application (`aegis/api/main.py` and all 8 routers), detection engine & saved metrics (`models/real_cicids2017/evaluation_metrics.json`, `models/evaluation_metrics.json`), intelligence & MITRE catalog, SOAR playbooks & SQLite sandbox, fraud graph (`aegis/fraud/`), AI Copilot (`aegis/copilot/`), and Streamlit dashboard (`dashboard/`).
4. Checked runtime environment:
   - Python `3.10.11` (`fastapi`, `uvicorn`, `pydantic`, `joblib`, `numpy`, `pandas`, `sklearn` present; `pydantic_settings`, `httpx`, `streamlit`, `pyvis`, `pyarrow`, `lightgbm`, `torch`, `shap`, `networkx`, `torch_geometric`, `pytest`, `playwright` missing in system Python).
   - Node `v24.13.0`, npm `11.6.2`, Git `2.53.0.windows.3` available.
5. Confirmed architectural distinction: `aegis/fraud/graph.py` is an undirected financial fraud graph (`ACCOUNT`/`DEVICE`/`IP`/`CARD`/`MERCHANT`), not a temporal causal SOC attack-path engine.
6. Documented real discrepancies:
   - README Copilot route (`/api/v1/copilot/investigate`) vs actual route (`/api/v1/copilot/report` and `/api/v1/copilot/report/{alert_id}`).
   - App version mismatch (`0.3.0` in `settings.py` vs `v0.1.0` in `dashboard/app.py`).
   - Honest model metrics in `models/real_cicids2017/evaluation_metrics.json` (weighted F1 `0.9811`, Botnet precision `0.4134`, anomaly holdout unseen recall `0.0308`).
   - Missing `UNSW-NB15` and `Mordor` datasets.
7. Created Stage 0 documentation:
   - `PROJECT_AUDIT.md`
   - `REQUIREMENTS_MAPPING.md`
   - `ARCHITECTURE.md`
   - `FRONTEND_DESIGN.md`
   - `DEVELOPMENT_LOG.md`

### Decisions
- Preserve all existing Python modules, FastAPI routes, ML models, datasets, and Streamlit dashboard intact.
- Add a clean, dependency-light `aegis/correlation/` package and `/api/v1/correlation/*` router to fulfill Problem Statement ID 8 honestly without modifying or disguising the fraud graph.
- Build the new React + TypeScript + Vite + Three.js (R3F) + GSAP + Framer Motion + Tailwind frontend inside `frontend/`.
- Stop at Stage 0 Checkpoint before making code changes to present findings and confirm scope/execution.

### Pending Verification
- Python backend unit tests for `aegis/correlation/` (run after Stage 1–2 implementation).
- `npm run build` and browser QA across viewports `1920x1080`, `1440x900`, `768px`, and `390px` (after Stage 4–9 implementation).


## 2026-12-24 — Stages 1–11: Full Implementation, Verification & Visual QA

### Implemented Backend (`aegis/correlation/` & `/api/v1/correlation/*`)
- Added `aegis/correlation/` (`schemas.py`, `normalizer.py`, `dedup.py`, `mitre_tagger.py`, `temporal_graph.py`, `timeline.py`, `engine.py`, `evaluator.py`, `scenarios.py`) using Python stdlib + Pydantic v2.
- Added `aegis/api/routes/correlation.py` and registered `correlation_router` in `aegis/api/main.py` and `aegis/api/routes/__init__.py`.
- Added `scripts/evaluate_correlation.py` (writes `models/correlation_evaluation.json`) and `tests/test_correlation.py` (4 deterministic tests).
- Preserved all existing routes, ML models, SQLite sandboxes, datasets, and `dashboard/app.py` (Streamlit).

### Implemented Frontend (`frontend/`)
- Built React 18 + TypeScript + Vite + Tailwind CSS + Three.js (`@react-three/fiber`, `@react-three/drei`) + GSAP ScrollTrigger + Recharts + Lucide application.
- Implemented procedural offline holographic Earth (`earthTextures.ts`, `HolographicEarth.tsx`, `EarthCanvas.tsx`) with Fresnel rim shader, orbital arcs, travelling packets, interactive telemetry nodes, `prefers-reduced-motion`, GPU disposal, and SVG WebGL fallback.
- Implemented 5-beat scroll storytelling (`keyframes.ts`, `LandingPage.tsx`) + 10-view enterprise SOC Dashboard (`SocDashboard.tsx`, `OverviewView.tsx`, `AttackGraphView.tsx`, `TimelineView.tsx`, `ValidationView.tsx`, `ResponsePlaybooksView.tsx`, `CopilotView.tsx`).
- Added explicit `LIVE API` vs `DEMO SNAPSHOT` switcher; never silently substitutes demo data when FastAPI is offline.

### Visual QA & Polish Fixes Applied
- Browser QA verified across `1920x1080`, `1440x900`, `768x1024`, and `390x844` with 0 console errors and 0 horizontal body overflow.
- Fixed Cluster Evidence signature wrapping (`break-all` + `min-w-0`), added explicit Severity Breakdown legend, darkened Recharts BarChart hover cursor, tightened tablet navbar breakpoint (`lg:flex`), pinned desktop sidebar (`sticky top-0 h-screen`), added stroke halo to Attack Graph edge labels, fixed singular `"1 duplicate suppressed"` grammar in `timeline.py`, and tightened GSAP ScrollTrigger scrub (`0.25`).


## 2026-12-24 — Final Engineering Hardening & Regression Verification
- Added `normalisation_warnings`, `suppression_reason`, `mapping_status` (`observed`/`inferred`/`possible`), edge `relationship_kind` (`observed`/`inferred`), `rule_id`, `rationale`, timeline `missing_evidence_and_uncertainty`, and SOAR `expected_impact` + `operational_risk`.
- Enforced strict anti-false-correlation rule in `aegis/correlation/engine.py` so a shared IP alone never merges unrelated incidents.
- Added reusable `load_unsw_nb15_records` and `load_mordor_records` adapters in `normalizer.py`.
- Added paginated `GET /api/v1/correlation/events`, `GET /api/v1/correlation/clusters`, and `GET /api/v1/correlation/stats` routes.
- Fixed `Dockerfile.api`, `Dockerfile.dashboard`, `docker-compose.yml`, and added `Dockerfile.frontend` + `frontend/nginx.conf` (Docker daemon was not running locally, so `docker compose build` could not execute in this environment).
- Verified `pytest` across 10 core backend test modules: `108 passed, 1 skipped` in `35.72s`, plus `8 passed` in `tests/test_correlation.py` (`0.38s`).
- Verified `npm run typecheck && npm run build` cleanly (`22.41s`).
