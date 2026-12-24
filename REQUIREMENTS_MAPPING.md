# AEGIS — Problem Statement 8 Requirements Status

**Title:** Autonomous Multi-Source SOC Alert Correlation and Attack-Path Reconstruction
**Assessment basis:** Current source tree, tests, and bundled benchmark data.

| Requirement | Current implementation | Status and remaining limitation |
|---|---|---|
| Heterogeneous log normalization | `aegis/correlation/normalizer.py` normalizes firewall, authentication, DNS, endpoint, CIC-IDS flow, UNSW-NB15, and Mordor-style records into `NormalizedEvent`. The evaluator accepts JSON, JSONL, and CSV input files. | Implemented as parsing/adapters, not vendor-specific production connectors. |
| Deduplication and noise suppression | `aegis/correlation/dedup.py` groups repeated signatures and preserves event IDs/counts. The correlation engine uses time-windowed entity keys to find candidate links. | Implemented; false-positive performance still needs measurement against labeled real multi-source incidents. |
| MITRE ATT&CK tagging | `aegis/correlation/mitre_tagger.py` applies deterministic rules and returns technique, tactic, rationale, and confidence. | Implemented as a curated rule set, not a live or exhaustive ATT&CK catalog. |
| Temporal attack graph | `aegis/correlation/temporal_graph.py` builds a NetworkX `MultiDiGraph` with directed, timestamped SOC entity/alert/incident nodes and observed or inferred edges. | Serialized incident graphs are returned in memory; no Neo4j or durable graph persistence. Inferred temporal links are heuristic, not proof of causation. |
| Root-cause timeline | `aegis/correlation/timeline.py` orders evidence, marks an observed entry point, and summarizes the incident. | Implemented; “root cause” means earliest observed event, not confirmed attribution. |
| Interactive visualization | React dashboard has an SVG attack graph with pan/zoom, source/severity filters, selection, neighborhood highlighting, and node/edge inspection. | Implemented; no dedicated time-window filter or automated browser-interaction suite is currently included. |
| Human-approvable response | Incident recommendations have approve/reject endpoints and are simulated in a sandbox. The React console displays proposed, simulated, and rejected states. | Implemented for sandbox simulation only; it does not contain real infrastructure. |
| Validation metrics | Evaluator reports compression, event-level labeled-stage recall, distinct-stage coverage, labeled-event MITRE accuracy, and wall-clock runtime. | Implemented; metrics are only meaningful where independent ground-truth labels exist. |
| Public dataset evaluation | CIC-IDS2017 processed artifacts and curated flows are bundled. `scripts/evaluate_correlation.py --input ...` accepts externally supplied CSV, JSON, or JSONL and reports dataset provenance. | CIC-IDS coverage is limited for correlation because curated flows lack identity/endpoint context. UNSW-NB15 and Mordor files are not bundled; external file labels are caller-supplied and not independently authenticated. |
| React dashboard and API | FastAPI correlation endpoints and a React/TypeScript dashboard are present alongside the retained Streamlit UI. | Implemented as a demo/prototype, not a hardened production SOC deployment. |

## Reproducible external evaluation

Dataset files are not downloaded or redistributed by this repository. Supply a legally obtained dataset file:

```bash
python scripts/evaluate_correlation.py \
  --input /path/to/UNSW-NB15.csv \
  --dataset unsw_nb15 \
  --input-format csv \
  --output /path/to/unsw-evaluation.json
```

For Mordor JSONL, use `--dataset mordor --input-format jsonl`; for CIC-IDS2017 use `--dataset cicids2017`. The JSON report records loaded row counts and provenance. A record is not silently treated as a successful dataset evaluation when the file is missing, empty, malformed, or in an unsupported format.

The bundled synthetic benchmark is useful for deterministic regression tests, but its labels and attack patterns are authored with the rule set. Its scores must not be presented as independent validation or as a substitute for labeled external data.

## Operational limitations

- The correlation engine and current incident state are in memory; restart loses the correlation session.
- Ingestion is API/file-driven and the existing streaming subsystem is not a production integration for vendor SIEM/EDR/DNS/firewall feeds.
- Containment actions are intentionally sandbox-only; no external blocking or isolation action is executed.
- Runtime values from the bundled small benchmark are not throughput or scale guarantees.
