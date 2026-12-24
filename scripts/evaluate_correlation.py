"""Run reproducible evaluation of the AEGIS SOC correlation engine.

Evaluates:
  1. Synthetic multi-source enterprise intrusion benchmark (firewall, auth, DNS, endpoint)
  2. Real CIC-IDS2017 curated flows (data/real_demo_flows.json)
Saves real measured metrics to models/correlation_evaluation.json and prints a summary.
"""

import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aegis.correlation.engine import CorrelationEngine


def main() -> None:
    engine = CorrelationEngine()
    result = engine.load_default_scenario(include_real_cicids=True)
    m = result.metrics

    out_path = PROJECT_ROOT / "models" / "correlation_evaluation.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "metrics": m.model_dump(mode="json"),
        "incidents_summary": [
            {
                "incident_id": inc.incident_id,
                "title": inc.title,
                "severity": inc.severity,
                "provenance": inc.provenance,
                "raw_event_count": inc.raw_event_count,
                "cluster_count": inc.cluster_count,
                "suppressed_count": inc.suppressed_count,
                "compression_ratio": inc.compression_ratio,
                "sources": inc.sources,
                "stages": inc.stages,
                "mitre_techniques": [t.technique_id for t in inc.mitre_tags],
                "dwell_time_seconds": inc.dwell_time_seconds,
                "graph_nodes": len(inc.attack_graph.nodes),
                "graph_edges": len(inc.attack_graph.edges),
                "recommended_actions": len(inc.recommended_actions),
            }
            for inc in result.incidents
        ],
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print("=== AEGIS Correlation Evaluation ===")
    print(f"Raw events processed   : {m.raw_events_processed}")
    print(f"Benign filtered        : {m.benign_filtered}")
    print(f"Deduplicated clusters  : {m.deduplicated_clusters}")
    print(f"Suppressed duplicates  : {m.suppressed_duplicates}")
    print(f"Incidents created      : {m.incidents_created}")
    print(f"Compression ratio      : {m.alert_compression_ratio}x")
    print(f"Noise suppression      : {m.noise_suppression_pct}%")
    print(f"Attack-stage recall    : {m.attack_stage_recall} ({m.attack_stages_detected}/{m.attack_stages_expected})")
    print(f"MITRE mapping accuracy : {m.mitre_mapping_accuracy} ({m.mitre_correct_count}/{m.mitre_labeled_total})")
    print(f"Correlation runtime    : {m.correlation_runtime_ms} ms")
    print(f"Saved report           : {out_path}")


if __name__ == "__main__":
    main()
