# AEGIS — Technical Architecture Specification

## 1. High-Level System Architecture

AEGIS preserves the entire existing Python backend, ML models, SQLite sandboxes, and Streamlit dashboard, while adding two strictly additive layers:
1. **`aegis/correlation/` + `/api/v1/correlation/*`** — A defensive multi-source SOC alert correlation, deduplication, MITRE tagging, causal temporal attack-path graph, timeline summarizer, and evaluation metrics engine.
2. **`frontend/`** — A React + TypeScript + Vite + Three.js + GSAP + Framer Motion application delivering both the cinematic 3D landing experience and the enterprise SOC Operations Console.

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                           CLIENT / PRESENTATION                            │
│                                                                            │
│   ┌──────────────────────────────────┐   ┌─────────────────────────────┐   │
│   │  NEW: React + TS + Vite Frontend │   │ EXISTING: Streamlit Console │   │
│   │  • 3D Holographic Earth (R3F)    │   │ dashboard/app.py (:8501)    │   │
│   │  • 5-Beat GSAP Scroll Story      │   │ Preserved untouched         │   │
│   │  • Enterprise SOC Dashboard      │   └──────────────┬──────────────┘   │
│   │  • Interactive Attack-Path Graph │                  │                  │
│   │  • Validation & Playbook Console │                  │                  │
│   └────────────────┬─────────────────┘                  │                  │
└────────────────────┼────────────────────────────────────┼──────────────────┘
                     │ REST / JSON (VITE_API_BASE_URL)    │
                     ▼                                    ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                      EXISTING: FastAPI Backend (:8000)                     │
│                            aegis/api/main.py                               │
│                                                                            │
│  Existing Routes (Preserved):          NEW Additive Router:                │
│  • /health, /status                    • /api/v1/correlation/*             │
│  • /api/v1/alerts                        - GET  /status                    │
│  • /api/v1/detection                     - POST /normalize                 │
│  • /api/v1/streaming                     - POST /correlate                 │
│  • /api/v1/intelligence                  - GET  /incidents                 │
│  • /api/v1/soar                          - GET  /incidents/{id}            │
│  • /api/v1/fraud                         - GET  /incidents/{id}/graph      │
│  • /api/v1/copilot                       - GET  /incidents/{id}/timeline   │
│                                          - GET  /graph (combined SOC)      │
│                                          - GET  /metrics (measured eval)   │
│                                          - POST /demo/load-scenario        │
│                                          - POST /reset                     │
└──────┬───────────────────┬───────────────────────┬──────────────────┬──────┘
       │                   │                       │                  │
       ▼                   ▼                       ▼                  ▼
┌─────────────┐  ┌──────────────────┐  ┌────────────────────┐  ┌─────────────┐
│  Detection  │  │ NEW: Correlation │  │ Threat Intel, SOAR │  │ Fraud Graph │
│  ML + DL    │  │ Engine           │  │ & AI Copilot       │  │ (Preserved) │
│  CIC-IDS17  │  │ • Normalizer     │  │ • MITRE v14.1      │  │ • GraphSAGE │
│  RF/IF/AE   │  │ • Deduplicator   │  │ • SQLite IOC Cache │  │ • NetworkX  │
│  + SHAP     │  │ • MITRE Tagger   │  │ • Sandbox Actions  │  │ • Separate  │
└─────────────┘  │ • Temporal DAG   │  │ • Guardrailed LLM  │  │   domain    │
                 │ • Timeline Synth │  └────────────────────┘  └─────────────┘
                 │ • Evaluator      │
                 └──────────────────┘
```

---

## 2. New Backend Module Design (`aegis/correlation/`)

To ensure zero breakage and clean compatibility with minimal dependencies (works even if optional ML libs like `torch` or `networkx` are absent):

| File | Responsibility |
|---|---|
| `schemas.py` | Pydantic models: `LogSourceType`, `NormalizedEvent`, `AlertCluster`, `AttackGraphNode`, `AttackGraphEdge`, `AttackGraphPayload`, `TimelineEntry`, `CorrelatedIncident`, `CorrelationMetrics`, `ScenarioBenchmarkResult`. |
| `normalizer.py` | Maps heterogeneous raw logs (`firewall`, `authentication`, `dns`, `endpoint`, `network_flow` / CIC-IDS2017, plus `unsw_nb15` and `mordor` field adapters) into canonical `NormalizedEvent` records with UTC timestamps, normalized entities, and provenance tags. |
| `dedup.py` | Time-windowed signature deduplication (`bucket_seconds`, `source`, `src_ip`, `dst_ip`, `event_type`, `target`) plus burst compression preserving raw alert IDs and repeat counts. |
| `mitre_tagger.py` | Multi-source MITRE ATT&CK Enterprise tagger that delegates known network attack patterns to existing `aegis/intelligence/attack_mapping.py` and extends verified mappings for DNS, authentication, endpoint, lateral movement, privilege escalation, and exfiltration events (`T1078`, `T1110`, `T1046`, `T1059`, `T1059.001`, `T1021`, `T1071`, `T1071.004`, `T1048`, `T1548`, `T1190`, `T1498`, `T1572`). |
| `temporal_graph.py` | Constructs a **directed, causally ordered temporal attack graph** over `SOURCE_IP`, `DEST_IP`, `HOST`, `USER`, `PROCESS`, `DOMAIN`, `ALERT`, and `INCIDENT` nodes, ordering edges chronologically by kill-chain stage (`t_src <= t_dst`) and computing root-cause anchor nodes and reconstructed attack paths. Uses pure-Python adjacency structures (no hard failure if `networkx` is missing). |
| `timeline.py` | Generates chronological root-cause timelines with entry point detection, tactic progression, correlated entity lists, confidence, and evidence-bounded narrative summaries. |
| `engine.py` | Orchestrates the full pipeline (`raw logs -> normalize -> dedup -> cluster -> MITRE tag -> temporal DAG -> root-cause timeline -> SOAR recommendation hints`), tracks runtime in ms, and maintains clean correlation state. |
| `evaluator.py` | Computes **actually measured** hackathon metrics: Alert Compression Ratio, Attack-Stage Recall, MITRE Mapping Accuracy, and Correlation Runtime (ms), with transparent provenance disclosures. |
| `scenarios.py` | Loads real CIC-IDS2017 flows from `data/real_demo_flows.json` and provides a clearly labeled synthetic multi-source enterprise intrusion dataset (firewall + auth + DNS + endpoint bursts + benign noise) for reproducible correlation testing and demo mode. |

---

## 3. API Integration Strategy

- **Base URL Configuration:** `frontend/` reads `import.meta.env.VITE_API_BASE_URL` (defaulting to `/api` via Vite dev proxy or `http://localhost:8000` when configured). No hardcoded `localhost` scattered across UI components.
- **Explicit Live vs. Demo Mode Indicator:**
  - **Live API Mode:** Fetches directly from FastAPI (`/api/v1/*`). Shows real loading, empty, and error states with retry buttons—never silently substitutes fake data if a live API call fails.
  - **Interactive Demo Mode:** Clearly badged `DEMO MODE (CLIENT-SIDE / SANDBOX)` — triggered when clicking **EXPLORE LIVE DEMO** (or explicitly switching in the header) so reviewers can explore the full cinematic and dashboard experience even without running backend services, using a transparent bundled snapshot derived from the real CIC-IDS2017 evaluation metrics and correlation scenario output.
- **Preservation Guarantee:** Zero breaking changes to any existing FastAPI route, Pydantic schema, model weight, or Streamlit component.

---

## 4. Compatibility & Dependency Risks

1. **System Python environment lacks optional packages** (`pydantic_settings`, `torch`, `torch_geometric`, `shap`, `networkx`, `streamlit`, `pyvis`, `pytest`, `httpx`).
   - *Mitigation:* `aegis/correlation/` uses only Python stdlib + `pydantic` (already installed), so it runs and is testable immediately. Existing ML/SOAR/Copilot imports remain completely untouched.
2. **Existing `aegis/api/main.py` router import:**
   - *Mitigation:* Register `correlation_router` cleanly inside `aegis/api/main.py` without removing or modifying any existing router registration.
3. **Bundle size & 3D performance:**
   - *Mitigation:* Build the holographic Earth procedurally with optimized shaders/canvas textures + instanced node/particle buffers, lazy-load the dashboard routes, respect `prefers-reduced-motion`, and include a clean WebGL error-boundary fallback.
4. **Windows Startup:**
   - *Mitigation:* Provide `scripts/run_dev.ps1` alongside the existing bash `scripts/run_dev.sh` so Windows PowerShell users can start the API and React frontend cleanly.
