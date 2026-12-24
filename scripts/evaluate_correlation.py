"""Evaluate the AEGIS SOC correlation engine on bundled or external datasets.

By default evaluates:
  1. Synthetic multi-source enterprise intrusion benchmark (firewall, auth, DNS, endpoint)
  2. Real CIC-IDS2017 curated flows (data/real_demo_flows.json)

Use --input to evaluate a supplied JSON, JSONL, or CSV dataset without overwriting
the checked-in benchmark report. Dataset files are not downloaded by this script.
"""

import argparse
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aegis.correlation.dataset_io import load_dataset_records
from aegis.correlation.engine import CorrelationEngine
from aegis.correlation.normalizer import detect_log_source


DATASET_DEFAULTS = {
    "cicids2017": ("network_flow", "external_cicids2017_file"),
    "unsw_nb15": ("unsw_nb15", "unsw_nb15_external"),
    "mordor": ("mordor", "mordor_external"),
    "custom": (None, "external_file"),
}


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="External CSV, JSON array/object, or JSONL file.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "csv", "json", "jsonl"),
        default="auto",
        help="Input format (default: infer from file extension).",
    )
    parser.add_argument(
        "--dataset",
        choices=("auto", "cicids2017", "unsw_nb15", "mordor", "custom"),
        default="auto",
        help="Dataset identity used for normalization defaults and provenance.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the JSON report here. External evaluations print JSON to stdout if omitted.",
    )
    parser.add_argument("--dedup-window-seconds", type=int, default=300)
    parser.add_argument("--correlation-window-seconds", type=int, default=3600)
    return parser.parse_args()


def _external_dataset(path: Path, records: list[dict], dataset: str) -> str:
    if dataset != "auto":
        return dataset
    sources = {detect_log_source(record).value for record in records}
    if sources == {"unsw_nb15"}:
        return "unsw_nb15"
    if sources == {"mordor"}:
        return "mordor"
    if "cicids" in path.name.lower() or any(
        "cicids" in str(
            record.get("source_file")
            or record.get("provenance")
            or record.get("data_provenance")
            or ""
        ).lower()
        for record in records
    ):
        return "cicids2017"
    return "custom"


def _report_payload(result) -> dict:
    metrics = result.metrics
    return {
        "metrics": metrics.model_dump(mode="json"),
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


def main() -> None:
    args = _arguments()
    engine = CorrelationEngine()
    if args.input:
        records = load_dataset_records(args.input, args.input_format)
        dataset = _external_dataset(args.input, records, args.dataset)
        default_source, provenance = DATASET_DEFAULTS[dataset]
        for record in records:
            record.setdefault("provenance", provenance)
            record.setdefault("data_provenance", provenance)
        result = engine.correlate(
            raw_events=records,
            dedup_window_seconds=args.dedup_window_seconds,
            correlation_window_seconds=args.correlation_window_seconds,
            default_source=default_source,
            default_provenance=provenance,
            persist_state=False,
        )
        payload = _report_payload(result)
        output_path = args.output
    else:
        result = engine.load_default_scenario(include_real_cicids=True)
        payload = _report_payload(result)
        output_path = args.output or PROJECT_ROOT / "models" / "correlation_evaluation.json"

    if output_path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    m = result.metrics
    print("=== AEGIS Correlation Evaluation ===")
    print(f"Dataset                : {m.provenance}")
    print(f"Raw events processed   : {m.raw_events_processed}")
    print(f"Benign filtered        : {m.benign_filtered}")
    print(f"Deduplicated clusters  : {m.deduplicated_clusters}")
    print(f"Suppressed duplicates  : {m.suppressed_duplicates}")
    print(f"Incidents created      : {m.incidents_created}")
    print(f"Compression ratio      : {m.alert_compression_ratio}x")
    print(f"Noise suppression      : {m.noise_suppression_pct}%")
    print(
        f"Attack-stage recall    : {m.attack_stage_recall} "
        f"({m.attack_stage_events_detected}/{m.attack_stage_labeled_events} labeled events)"
    )
    print(
        f"Stage category coverage: {m.attack_stage_category_recall} "
        f"({m.attack_stages_detected}/{m.attack_stages_expected} distinct stages)"
    )
    print(f"MITRE mapping accuracy : {m.mitre_mapping_accuracy} ({m.mitre_correct_count}/{m.mitre_labeled_total})")
    print(f"Correlation runtime    : {m.correlation_runtime_ms} ms")
    if output_path:
        print(f"Saved report           : {output_path}")
    else:
        print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
