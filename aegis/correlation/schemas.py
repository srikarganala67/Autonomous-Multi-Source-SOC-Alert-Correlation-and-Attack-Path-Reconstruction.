"""Pydantic schemas for AEGIS Multi-Source SOC Alert Correlation & Attack-Path Reconstruction."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, Field


class LogSourceType(str, Enum):
    """Supported heterogeneous telemetry sources."""
    FIREWALL = "firewall"
    AUTHENTICATION = "authentication"
    DNS = "dns"
    ENDPOINT = "endpoint"
    NETWORK_FLOW = "network_flow"
    UNSW_NB15 = "unsw_nb15"
    MORDOR = "mordor"
    UNKNOWN = "unknown"


class KillChainStage(str, Enum):
    """Normalized defensive kill-chain stages ordered chronologically."""
    RECONNAISSANCE = "RECONNAISSANCE"
    INITIAL_ACCESS = "INITIAL_ACCESS"
    EXECUTION = "EXECUTION"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    PERSISTENCE = "PERSISTENCE"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    DISCOVERY = "DISCOVERY"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    COMMAND_AND_CONTROL = "COMMAND_AND_CONTROL"
    EXFILTRATION = "EXFILTRATION"
    IMPACT = "IMPACT"
    BENIGN = "BENIGN"
    UNCLASSIFIED = "UNCLASSIFIED"


STAGE_ORDER: Dict[str, int] = {
    KillChainStage.BENIGN.value: 0,
    KillChainStage.UNCLASSIFIED.value: 1,
    KillChainStage.RECONNAISSANCE.value: 2,
    KillChainStage.INITIAL_ACCESS.value: 3,
    KillChainStage.EXECUTION.value: 4,
    KillChainStage.CREDENTIAL_ACCESS.value: 5,
    KillChainStage.PERSISTENCE.value: 6,
    KillChainStage.PRIVILEGE_ESCALATION.value: 7,
    KillChainStage.DISCOVERY.value: 8,
    KillChainStage.LATERAL_MOVEMENT.value: 9,
    KillChainStage.COMMAND_AND_CONTROL.value: 10,
    KillChainStage.EXFILTRATION.value: 11,
    KillChainStage.IMPACT.value: 12,
}


class AttackNodeType(str, Enum):
    """Node types in the directed causal SOC attack graph."""
    SOURCE_IP = "SOURCE_IP"
    DEST_IP = "DEST_IP"
    HOST = "HOST"
    USER = "USER"
    PROCESS = "PROCESS"
    DOMAIN = "DOMAIN"
    ALERT = "ALERT"
    INCIDENT = "INCIDENT"


class AttackEdgeType(str, Enum):
    """Directed causal relationship types in the temporal SOC attack graph."""
    PROBED = "PROBED"
    CONNECTED_TO = "CONNECTED_TO"
    AUTHENTICATED_TO = "AUTHENTICATED_TO"
    QUERIED_DOMAIN = "QUERIED_DOMAIN"
    SPAWNED_PROCESS = "SPAWNED_PROCESS"
    EXECUTED_ON = "EXECUTED_ON"
    MOVED_LATERALLY = "MOVED_LATERALLY"
    EXFILTRATED_TO = "EXFILTRATED_TO"
    PRECEDED_BY_CAUSALITY = "FOLLOWED_BY"
    TRIGGERED_ALERT = "TRIGGERED_ALERT"
    CORRELATED_INTO = "CORRELATED_INTO"


class MitreTag(BaseModel):
    """Verified MITRE ATT&CK Enterprise tag with rationale and confidence."""
    technique_id: str
    technique_name: str
    tactic_id: str
    tactic_name: str
    kill_chain_stage: str
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    mapping_status: str = Field(
        default="observed",
        description="Whether mapping is 'observed', 'inferred', or 'possible'",
    )
    event_id: Optional[str] = None
    rationale: str = ""
    evidence: List[str] = Field(default_factory=list)
    source: str = "MITRE ATT&CK v14.1 Enterprise"


class NormalizedEvent(BaseModel):
    """Canonical multi-source SOC telemetry record."""
    event_id: str = Field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:10]}")
    timestamp: datetime
    source: LogSourceType = LogSourceType.UNKNOWN
    event_type: str = "generic_event"
    action: str = "observed"
    severity: str = "LOW"  # LOW, MEDIUM, HIGH, CRITICAL
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    host: Optional[str] = None
    target_host: Optional[str] = None
    user: Optional[str] = None
    process_name: Optional[str] = None
    parent_process: Optional[str] = None
    command_line: Optional[str] = None
    domain: Optional[str] = None
    bytes_out: Optional[float] = None
    bytes_in: Optional[float] = None
    message: str = ""
    provenance: str = "unknown"  # e.g. real_cicids2017_csv, synthetic_multisource_benchmark, api_ingest
    normalisation_warnings: List[str] = Field(default_factory=list)
    is_benign: bool = False
    ground_truth_stage: Optional[str] = None
    ground_truth_mitre: Optional[str] = None
    mitre_tags: List[MitreTag] = Field(default_factory=list)
    kill_chain_stage: str = KillChainStage.UNCLASSIFIED.value
    signature: str = ""
    raw: Dict[str, Any] = Field(default_factory=dict)


class AlertCluster(BaseModel):
    """Deduplicated cluster collapsing repeated bursts of identical alert signatures."""
    cluster_id: str = Field(default_factory=lambda: f"cls-{uuid.uuid4().hex[:8]}")
    signature: str
    source: str
    event_type: str
    severity: str
    first_seen: datetime
    last_seen: datetime
    event_count: int = 1
    raw_event_ids: List[str] = Field(default_factory=list)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    process_name: Optional[str] = None
    domain: Optional[str] = None
    kill_chain_stage: str = KillChainStage.UNCLASSIFIED.value
    mitre_tags: List[MitreTag] = Field(default_factory=list)
    representative_event: NormalizedEvent
    confidence: float = 0.75
    suppressed_duplicates: int = 0
    suppression_reason: str = "unique_event"


class AttackGraphNode(BaseModel):
    """Typed entity or alert node in the directed temporal attack graph."""
    id: str
    label: str
    type: AttackNodeType
    severity: str = "LOW"
    risk_score: float = Field(default=0.2, ge=0.0, le=1.0)
    stage: Optional[str] = None
    timestamp: Optional[str] = None
    source: Optional[str] = None
    incident_id: Optional[str] = None
    is_root_cause: bool = False
    properties: Dict[str, Any] = Field(default_factory=dict)


class AttackGraphEdge(BaseModel):
    """Directed timestamped edge representing an observed or inferred relationship."""
    id: str
    source: str
    target: str
    type: AttackEdgeType
    label: str
    relationship_kind: str = "observed"  # "observed" or "inferred"
    rule_id: str = "edge_rule_default"
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    rationale: str = ""
    timestamp: Optional[str] = None
    stage: Optional[str] = None
    severity: str = "LOW"
    event_count: int = 1
    log_source: Optional[str] = None
    causal_order: int = 0
    evidence: List[str] = Field(default_factory=list)
    incident_id: Optional[str] = None


class AttackGraphPayload(BaseModel):
    """Complete directed temporal attack graph for interactive visualization."""
    incident_id: Optional[str] = None
    root_cause_node_id: Optional[str] = None
    attack_path: List[str] = Field(default_factory=list)
    nodes: List[AttackGraphNode] = Field(default_factory=list)
    edges: List[AttackGraphEdge] = Field(default_factory=list)
    time_range: Dict[str, Optional[str]] = Field(default_factory=dict)


class TimelineEntry(BaseModel):
    """Single chronological event inside a reconstructed incident timeline."""
    step: int
    timestamp: str
    source: str
    event_type: str
    stage: str
    severity: str
    summary: str
    cluster_id: str
    event_count: int = 1
    is_inferred: bool = False
    entities: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    confidence: float = 0.75
    is_entry_point: bool = False
    evidence: List[str] = Field(default_factory=list)


class RecommendedAction(BaseModel):
    """Human-approvable incident containment action proposed from a correlated incident."""
    recommendation_id: str = Field(default_factory=lambda: f"rec-{uuid.uuid4().hex[:8]}")
    incident_id: str
    action_type: str  # BLOCK_IP, ISOLATE_HOST, MFA_REQUIRED, FREEZE_ACCOUNT, BLOCK_DOMAIN, NOTIFY
    target: str
    reason: str
    expected_impact: str = "Contains threat activity on target entity within sandbox simulation."
    operational_risk: str = "LOW"  # LOW, MEDIUM, HIGH
    severity: str
    approval_required: bool = True
    status: str = "PROPOSED"  # PROPOSED, APPROVED, REJECTED, SIMULATED
    approved_by: Optional[str] = None
    decided_at: Optional[str] = None
    decision_note: Optional[str] = None
    sandbox_only: bool = True
    linked_mitre: List[str] = Field(default_factory=list)


class CorrelatedIncident(BaseModel):
    """Consolidated multi-source security incident reconstructed from alert clusters."""
    incident_id: str
    title: str
    severity: str
    confidence: float = Field(ge=0.0, le=1.0)
    status: str = "OPEN"  # OPEN, INVESTIGATING, CONTAINED_SIMULATED, CLOSED
    provenance: str = "mixed"
    first_seen: str
    last_seen: str
    dwell_time_seconds: float = 0.0
    raw_event_count: int = 0
    cluster_count: int = 0
    suppressed_count: int = 0
    compression_ratio: float = 1.0
    sources: List[str] = Field(default_factory=list)
    stages: List[str] = Field(default_factory=list)
    mitre_tags: List[MitreTag] = Field(default_factory=list)
    involved_ips: List[str] = Field(default_factory=list)
    involved_hosts: List[str] = Field(default_factory=list)
    involved_users: List[str] = Field(default_factory=list)
    involved_domains: List[str] = Field(default_factory=list)
    involved_processes: List[str] = Field(default_factory=list)
    root_cause_summary: str = ""
    correlation_reasons: List[str] = Field(default_factory=list)
    missing_evidence_and_uncertainty: List[str] = Field(default_factory=list)
    clusters: List[AlertCluster] = Field(default_factory=list)
    timeline: List[TimelineEntry] = Field(default_factory=list)
    attack_graph: AttackGraphPayload = Field(default_factory=AttackGraphPayload)
    recommended_actions: List[RecommendedAction] = Field(default_factory=list)


class DatasetCoverageItem(BaseModel):
    """Transparent status of each benchmark dataset required by Problem Statement ID 8."""
    dataset: str
    status: str  # LOADED_REAL, LOADED_SYNTHETIC, NOT_LOADED
    provenance: str
    record_count: int = 0
    notes: str = ""


class CorrelationMetrics(BaseModel):
    """Measured hackathon validation metrics for correlation pipeline."""
    raw_events_processed: int = 0
    benign_filtered: int = 0
    suspicious_events: int = 0
    deduplicated_clusters: int = 0
    incidents_created: int = 0
    suppressed_duplicates: int = 0
    alert_compression_ratio: float = 0.0
    noise_suppression_pct: float = 0.0
    attack_stage_recall: Optional[float] = None
    attack_stages_detected: int = 0
    attack_stages_expected: int = 0
    attack_stage_events_detected: int = 0
    attack_stage_labeled_events: int = 0
    attack_stage_category_recall: Optional[float] = None
    mitre_mapping_accuracy: Optional[float] = None
    mitre_correct_count: int = 0
    mitre_labeled_total: int = 0
    correlation_runtime_ms: float = 0.0
    evaluated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    provenance: str = "no_data"
    dataset_coverage: List[DatasetCoverageItem] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class CorrelateRequest(BaseModel):
    """Request payload for multi-source log normalization and correlation."""
    events: List[Dict[str, Any]] = Field(default_factory=list)
    dedup_window_seconds: int = Field(default=300, ge=10, le=3600)
    correlation_window_seconds: int = Field(default=3600, ge=60, le=86400)
    default_source: Optional[str] = None
    default_provenance: str = "api_ingest"
    include_benign_in_incidents: bool = False


class NormalizeRequest(BaseModel):
    """Request payload for normalizing heterogeneous logs without correlating."""
    events: List[Dict[str, Any]] = Field(default_factory=list)
    default_source: Optional[str] = None
    default_provenance: str = "api_ingest"


class ActionDecisionRequest(BaseModel):
    """Human analyst decision on a correlated incident containment recommendation."""
    analyst: str = "soc_analyst"
    note: Optional[str] = None


class CorrelationRunResponse(BaseModel):
    """Summary returned after a correlation run."""
    status: str = "completed"
    metrics: CorrelationMetrics
    incidents: List[CorrelatedIncident]
    normalized_sample_count: int = 0
