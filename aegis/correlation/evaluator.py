"""Correlation validation evaluator computing real measured hackathon metrics."""

from typing import List

from aegis.correlation.schemas import (
    CorrelatedIncident,
    CorrelationMetrics,
    DatasetCoverageItem,
    NormalizedEvent,
)
from aegis.correlation.scenarios import get_dataset_coverage_report


def _stage_key(value: str) -> str:
    return value.strip().upper().replace("-", "_").replace(" ", "_")


def compute_correlation_metrics(
    raw_count: int,
    normalized_events: List[NormalizedEvent],
    deduplicated_cluster_count: int,
    suppressed_duplicates: int,
    incidents: List[CorrelatedIncident],
    runtime_ms: float,
    provenance: str = "mixed",
) -> CorrelationMetrics:
    """Compute real, reproducible correlation validation metrics."""
    benign_filtered = sum(1 for e in normalized_events if e.is_benign)
    suspicious_events = len(normalized_events) - benign_filtered
    incidents_count = len(incidents)

    # Alert Compression Ratio: raw events consolidated per incident (or per cluster if 0 incidents)
    if incidents_count > 0:
        compression_ratio = round(raw_count / incidents_count, 2)
    elif deduplicated_cluster_count > 0:
        compression_ratio = round(raw_count / deduplicated_cluster_count, 2)
    else:
        compression_ratio = 0.0

    # Noise Suppression %: fraction of raw alerts eliminated through benign filtering + dedup
    suppressed_total = benign_filtered + suppressed_duplicates
    noise_suppression_pct = (
        round(min(100.0, (suppressed_total / raw_count) * 100.0), 1)
        if raw_count > 0
        else 0.0
    )

    # Event-level stage recall; every ground-truth-labeled event contributes once.
    expected_stages = {
        _stage_key(e.ground_truth_stage)
        for e in normalized_events
        if e.ground_truth_stage and not e.is_benign
    }
    detected_stages = {
        _stage_key(stage)
        for inc in incidents
        for stage in inc.stages
        if stage not in {"BENIGN", "UNCLASSIFIED"}
    }
    if expected_stages:
        matched_stages = expected_stages & detected_stages
        stages_det = len(matched_stages)
        stages_exp = len(expected_stages)
        stage_category_recall = round(len(matched_stages) / len(expected_stages), 4)
    else:
        stages_det = 0
        stages_exp = 0
        stage_category_recall = None

    incident_stages_by_event: dict[str, set[str]] = {}
    for incident in incidents:
        for cluster in incident.clusters:
            for event_id in cluster.raw_event_ids:
                incident_stages_by_event.setdefault(event_id, set()).update(incident.stages)
    labeled_stage_events = [
        event
        for event in normalized_events
        if event.ground_truth_stage and not event.is_benign
    ]
    detected_stage_events = sum(
        1
        for event in labeled_stage_events
        if _stage_key(event.ground_truth_stage)
        in {
            _stage_key(stage)
            for stage in incident_stages_by_event.get(event.event_id, set())
        }
    )
    stage_recall = (
        round(detected_stage_events / len(labeled_stage_events), 4)
        if labeled_stage_events
        else None
    )

    # MITRE Mapping Accuracy against ground_truth_mitre labels (only computed when labeled data exists)
    labeled_mitre_events = [
        e for e in normalized_events if e.ground_truth_mitre and not e.is_benign
    ]
    if labeled_mitre_events:
        correct_mitre = sum(
            1
            for e in labeled_mitre_events
            if any(
                t.technique_id == e.ground_truth_mitre
                or t.technique_id.startswith(e.ground_truth_mitre + ".")
                or e.ground_truth_mitre.startswith(t.technique_id + ".")
                for t in e.mitre_tags
            )
        )
        mitre_acc = round(correct_mitre / len(labeled_mitre_events), 4)
    else:
        correct_mitre = 0
        mitre_acc = None

    real_cicids_count = sum(
        1
        for e in normalized_events
        if "real_cicids2017" in e.provenance.lower()
        and "external_cicids2017" not in e.provenance.lower()
    )
    external_cicids_count = sum(
        1 for e in normalized_events if "external_cicids2017" in e.provenance.lower()
    )
    synthetic_count = sum(1 for e in normalized_events if "synthetic" in e.provenance.lower())
    unsw_nb15_count = sum(1 for e in normalized_events if e.source.value == "unsw_nb15")
    mordor_count = sum(1 for e in normalized_events if e.source.value == "mordor")
    coverage = [
        DatasetCoverageItem(**item)
        for item in get_dataset_coverage_report(
            real_cicids_count=real_cicids_count,
            external_cicids_count=external_cicids_count,
            synthetic_count=synthetic_count,
            unsw_nb15_count=unsw_nb15_count,
            mordor_count=mordor_count,
        )
    ]

    limitations: List[str] = []
    if synthetic_count > 0:
        limitations.append(
            "Cross-source firewall/auth/DNS/endpoint correlation metrics include synthetic benchmark events "
            "because multi-source raw logs (UNSW-NB15, Mordor) are not bundled in the repository."
        )
    if real_cicids_count > 0:
        limitations.append(
            "Curated real CIC-IDS2017 flows (data/real_demo_flows.json) do not contain src/dst IPs or OS logs; "
            "they are correlated strictly by source/type/time without inventing fake IP addresses."
        )
    limitations.append(
        "UNSW-NB15 and Mordor datasets are not loaded locally; adapters are ready for future ingestion."
    )

    return CorrelationMetrics(
        raw_events_processed=raw_count,
        benign_filtered=benign_filtered,
        suspicious_events=suspicious_events,
        deduplicated_clusters=deduplicated_cluster_count,
        incidents_created=incidents_count,
        suppressed_duplicates=suppressed_duplicates,
        alert_compression_ratio=compression_ratio,
        noise_suppression_pct=noise_suppression_pct,
        attack_stage_recall=stage_recall,
        attack_stages_detected=stages_det,
        attack_stages_expected=stages_exp,
        attack_stage_events_detected=detected_stage_events,
        attack_stage_labeled_events=len(labeled_stage_events),
        attack_stage_category_recall=stage_category_recall,
        mitre_mapping_accuracy=mitre_acc,
        mitre_correct_count=correct_mitre,
        mitre_labeled_total=len(labeled_mitre_events),
        correlation_runtime_ms=round(max(0.01, runtime_ms), 2),
        provenance=provenance,
        dataset_coverage=coverage,
        limitations=limitations,
    )
