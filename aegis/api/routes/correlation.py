"""FastAPI routes for Multi-Source SOC Alert Correlation & Attack-Path Reconstruction."""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, status

from aegis.correlation.engine import CorrelationEngine
from aegis.correlation.mitre_tagger import get_mitre_catalog_summary, tag_event_with_mitre
from aegis.correlation.normalizer import normalize_events
from aegis.correlation.schemas import (
    ActionDecisionRequest,
    AlertCluster,
    AttackGraphPayload,
    CorrelatedIncident,
    CorrelateRequest,
    CorrelationMetrics,
    CorrelationRunResponse,
    NormalizeRequest,
    NormalizedEvent,
    RecommendedAction,
    TimelineEntry,
)

router = APIRouter(prefix="/correlation", tags=["SOC Alert Correlation & Attack Path"])

_CORRELATION_ENGINE = CorrelationEngine.get_instance()


@router.get("/status", summary="Correlation Engine Status")
async def get_correlation_status() -> Dict[str, Any]:
    """Return operational status of the SOC correlation & attack-path engine."""
    return {
        "status": "operational",
        "engine": "aegis_temporal_correlator",
        "incidents_count": len(_CORRELATION_ENGINE.incidents),
        "normalized_events_last_run": _CORRELATION_ENGINE.last_normalized_count,
        "initialized_with_demo": _CORRELATION_ENGINE.initialized_with_demo,
        "mitre_catalog": {
            "version": get_mitre_catalog_summary()["catalog_version"],
            "techniques": get_mitre_catalog_summary()["technique_count"],
        },
        "graph_separation_note": (
            "SOC temporal attack-path graph is strictly separate from the undirected "
            "financial fraud graph served under /api/v1/fraud."
        ),
    }


@router.post("/normalize", response_model=List[NormalizedEvent], summary="Normalize Multi-Source Logs")
async def normalize_telemetry(request: NormalizeRequest) -> List[NormalizedEvent]:
    """Normalize heterogeneous firewall, auth, DNS, endpoint, CIC-IDS2017, UNSW-NB15, or Mordor logs."""
    normalized = normalize_events(
        request.events,
        default_source=request.default_source,
        default_provenance=request.default_provenance,
    )
    for ev in normalized:
        tag_event_with_mitre(ev)
    return normalized


@router.post("/correlate", response_model=CorrelationRunResponse, summary="Run Correlation Pipeline")
async def run_correlation(request: CorrelateRequest) -> CorrelationRunResponse:
    """Normalize, tag, deduplicate, cluster, and reconstruct directed attack paths from raw telemetry."""
    return _CORRELATION_ENGINE.correlate(
        raw_events=request.events,
        dedup_window_seconds=request.dedup_window_seconds,
        correlation_window_seconds=request.correlation_window_seconds,
        default_source=request.default_source,
        default_provenance=request.default_provenance,
        include_benign_in_incidents=request.include_benign_in_incidents,
    )


@router.get("/events", response_model=List[NormalizedEvent], summary="List Normalized Events")
async def list_normalized_events(
    source: Optional[str] = Query(None, description="Filter by source type"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> List[NormalizedEvent]:
    """Retrieve paginated normalized telemetry events from the last correlation run."""
    items = list(_CORRELATION_ENGINE.last_normalized_events)
    if source and source.lower() != "all":
        items = [e for e in items if e.source.value.lower() == source.lower()]
    return items[offset : offset + limit]


@router.get("/clusters", response_model=List[AlertCluster], summary="List Deduplicated Alert Clusters")
async def list_alert_clusters(
    source: Optional[str] = Query(None, description="Filter by source type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> List[AlertCluster]:
    """Retrieve paginated deduplicated alert clusters with suppression reasons."""
    items = list(_CORRELATION_ENGINE.last_clusters)
    if source and source.lower() != "all":
        items = [c for c in items if c.source.lower() == source.lower()]
    if severity and severity.upper() != "ALL":
        items = [c for c in items if c.severity.upper() == severity.upper()]
    return items[offset : offset + limit]


@router.get("/stats", summary="Get Correlation & Compression Statistics")
async def get_correlation_stats() -> Dict[str, Any]:
    """Return compact compression and noise-suppression summary statistics."""
    m = _CORRELATION_ENGINE.last_metrics
    return {
        "raw_events_processed": m.raw_events_processed,
        "benign_filtered": m.benign_filtered,
        "suspicious_events": m.suspicious_events,
        "deduplicated_clusters": m.deduplicated_clusters,
        "suppressed_duplicates": m.suppressed_duplicates,
        "incidents_created": m.incidents_created,
        "alert_compression_ratio": m.alert_compression_ratio,
        "noise_suppression_pct": m.noise_suppression_pct,
        "correlation_runtime_ms": m.correlation_runtime_ms,
        "provenance": m.provenance,
    }


@router.get("/incidents", response_model=List[CorrelatedIncident], summary="List Correlated Incidents")
async def list_incidents(
    severity: Optional[str] = Query(None, description="Filter by severity: LOW, MEDIUM, HIGH, CRITICAL"),
    source: Optional[str] = Query(None, description="Filter by telemetry source"),
) -> List[CorrelatedIncident]:
    """List reconstructed SOC incidents with optional severity and source filters."""
    items = list(_CORRELATION_ENGINE.incidents)
    if severity and severity.upper() != "ALL":
        items = [i for i in items if i.severity.upper() == severity.upper()]
    if source and source.lower() != "all":
        items = [i for i in items if source.lower() in [s.lower() for s in i.sources]]
    return items


@router.get("/incidents/{incident_id}", response_model=CorrelatedIncident, summary="Get Correlated Incident")
async def get_incident(incident_id: str) -> CorrelatedIncident:
    """Retrieve full incident detail including clusters, timeline, attack graph, and playbook actions."""
    inc = _CORRELATION_ENGINE.get_incident(incident_id)
    if not inc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return inc


@router.get(
    "/incidents/{incident_id}/graph",
    response_model=AttackGraphPayload,
    summary="Get Incident Directed Attack Graph",
)
async def get_incident_graph(incident_id: str) -> AttackGraphPayload:
    """Retrieve the directed temporal attack-path graph for one incident."""
    inc = _CORRELATION_ENGINE.get_incident(incident_id)
    if not inc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return inc.attack_graph


@router.get(
    "/incidents/{incident_id}/timeline",
    response_model=List[TimelineEntry],
    summary="Get Incident Root-Cause Timeline",
)
async def get_incident_timeline(incident_id: str) -> List[TimelineEntry]:
    """Retrieve chronologically ordered root-cause timeline entries for one incident."""
    inc = _CORRELATION_ENGINE.get_incident(incident_id)
    if not inc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return inc.timeline


@router.post(
    "/incidents/{incident_id}/actions/{recommendation_id}/approve",
    response_model=RecommendedAction,
    summary="Approve Containment Recommendation (Sandbox)",
)
async def approve_recommended_action(
    incident_id: str,
    recommendation_id: str,
    payload: Optional[ActionDecisionRequest] = None,
) -> RecommendedAction:
    """Approve a proposed containment action strictly in AEGIS sandbox simulation mode."""
    analyst = payload.analyst if payload else "soc_analyst"
    note = payload.note if payload else None
    action = _CORRELATION_ENGINE.decide_action(
        incident_id=incident_id,
        recommendation_id=recommendation_id,
        decision="APPROVED",
        analyst=analyst,
        note=note,
    )
    if not action:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Recommendation '{recommendation_id}' on incident '{incident_id}' not found.",
        )
    return action


@router.post(
    "/incidents/{incident_id}/actions/{recommendation_id}/reject",
    response_model=RecommendedAction,
    summary="Reject Containment Recommendation",
)
async def reject_recommended_action(
    incident_id: str,
    recommendation_id: str,
    payload: Optional[ActionDecisionRequest] = None,
) -> RecommendedAction:
    """Reject a proposed containment action."""
    analyst = payload.analyst if payload else "soc_analyst"
    note = payload.note if payload else None
    action = _CORRELATION_ENGINE.decide_action(
        incident_id=incident_id,
        recommendation_id=recommendation_id,
        decision="REJECTED",
        analyst=analyst,
        note=note,
    )
    if not action:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Recommendation '{recommendation_id}' on incident '{incident_id}' not found.",
        )
    return action


@router.get("/graph", response_model=AttackGraphPayload, summary="Get Combined SOC Attack Graph")
async def get_combined_graph() -> AttackGraphPayload:
    """Retrieve the merged directed temporal attack graph across all correlated incidents."""
    return _CORRELATION_ENGINE.combined_graph


@router.get("/metrics", response_model=CorrelationMetrics, summary="Get Correlation Evaluation Metrics")
async def get_correlation_metrics() -> CorrelationMetrics:
    """Return measured alert compression, stage recall, MITRE accuracy, and runtime metrics."""
    return _CORRELATION_ENGINE.last_metrics


@router.get("/mitre-catalog", summary="Get Verified MITRE ATT&CK Correlation Catalog")
async def get_mitre_catalog() -> Dict[str, Any]:
    """Return the verified MITRE ATT&CK v14.1 Enterprise technique catalog used by the correlator."""
    return get_mitre_catalog_summary()


@router.post(
    "/demo/load-scenario",
    response_model=CorrelationRunResponse,
    summary="Load Multi-Source Evaluation Scenario",
)
async def load_demo_scenario(
    include_real_cicids: bool = Query(True, description="Include real CIC-IDS2017 curated demo flows"),
) -> CorrelationRunResponse:
    """Load real CIC-IDS2017 flows plus clearly labeled synthetic multi-source intrusion scenario."""
    return _CORRELATION_ENGINE.load_default_scenario(include_real_cicids=include_real_cicids)


@router.post("/reset", summary="Reset Correlation Engine State")
async def reset_correlation_state() -> Dict[str, Any]:
    """Clear all correlated incidents, graphs, and metrics from memory."""
    _CORRELATION_ENGINE.reset()
    return {"status": "reset", "message": "Correlation engine state cleared."}
