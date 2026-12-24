export type DataMode = 'live' | 'demo';

export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface MitreTag {
  technique_id: string;
  technique_name: string;
  tactic_id: string;
  tactic_name: string;
  kill_chain_stage: string;
  confidence: number;
  rationale: string;
  evidence: string[];
  source: string;
}

export interface NormalizedEvent {
  event_id: string;
  timestamp: string;
  source: string;
  event_type: string;
  action: string;
  severity: Severity;
  confidence: number;
  src_ip?: string | null;
  dst_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  protocol?: string | null;
  host?: string | null;
  target_host?: string | null;
  user?: string | null;
  process_name?: string | null;
  parent_process?: string | null;
  command_line?: string | null;
  domain?: string | null;
  bytes_out?: number | null;
  bytes_in?: number | null;
  message: string;
  provenance: string;
  is_benign: boolean;
  kill_chain_stage: string;
  mitre_tags: MitreTag[];
}

export interface AlertCluster {
  cluster_id: string;
  signature: string;
  source: string;
  event_type: string;
  severity: Severity;
  first_seen: string;
  last_seen: string;
  event_count: number;
  raw_event_ids: string[];
  src_ip?: string | null;
  dst_ip?: string | null;
  host?: string | null;
  user?: string | null;
  process_name?: string | null;
  domain?: string | null;
  kill_chain_stage: string;
  mitre_tags: MitreTag[];
  representative_event: NormalizedEvent;
  confidence: number;
  suppressed_duplicates: number;
}

export type AttackNodeType =
  | 'SOURCE_IP'
  | 'DEST_IP'
  | 'HOST'
  | 'USER'
  | 'PROCESS'
  | 'DOMAIN'
  | 'ALERT'
  | 'INCIDENT';

export interface AttackGraphNode {
  id: string;
  label: string;
  type: AttackNodeType;
  severity: Severity;
  risk_score: number;
  stage?: string | null;
  timestamp?: string | null;
  source?: string | null;
  incident_id?: string | null;
  is_root_cause: boolean;
  properties: Record<string, unknown>;
}

export interface AttackGraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  label: string;
  relationship_kind?: 'observed' | 'inferred' | string;
  rule_id?: string;
  confidence?: number;
  rationale?: string;
  timestamp?: string | null;
  stage?: string | null;
  severity: Severity;
  event_count: number;
  log_source?: string | null;
  causal_order: number;
  evidence: string[];
  incident_id?: string | null;
}

export interface AttackGraphPayload {
  incident_id?: string | null;
  root_cause_node_id?: string | null;
  attack_path: string[];
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  time_range: {
    start?: string | null;
    end?: string | null;
  };
}

export interface TimelineEntry {
  step: number;
  timestamp: string;
  source: string;
  event_type: string;
  stage: string;
  severity: Severity;
  summary: string;
  cluster_id: string;
  event_count: number;
  entities: string[];
  mitre_techniques: string[];
  mitre_tactics: string[];
  confidence: number;
  is_entry_point: boolean;
  evidence: string[];
}

export interface RecommendedAction {
  recommendation_id: string;
  incident_id: string;
  action_type: string;
  target: string;
  reason: string;
  expected_impact?: string;
  operational_risk?: string;
  severity: Severity;
  approval_required: boolean;
  status: 'PROPOSED' | 'APPROVED' | 'REJECTED' | 'SIMULATED';
  approved_by?: string | null;
  decided_at?: string | null;
  decision_note?: string | null;
  sandbox_only: boolean;
  linked_mitre: string[];
}

export interface CorrelatedIncident {
  incident_id: string;
  title: string;
  severity: Severity;
  confidence: number;
  status: string;
  provenance: string;
  first_seen: string;
  last_seen: string;
  dwell_time_seconds: number;
  raw_event_count: number;
  cluster_count: number;
  suppressed_count: number;
  compression_ratio: number;
  sources: string[];
  stages: string[];
  mitre_tags: MitreTag[];
  involved_ips: string[];
  involved_hosts: string[];
  involved_users: string[];
  involved_domains: string[];
  involved_processes: string[];
  root_cause_summary: string;
  correlation_reasons: string[];
  clusters: AlertCluster[];
  timeline: TimelineEntry[];
  attack_graph: AttackGraphPayload;
  recommended_actions: RecommendedAction[];
}

export interface DatasetCoverageItem {
  dataset: string;
  status: 'LOADED_REAL' | 'LOADED_EXTERNAL' | 'LOADED_SYNTHETIC' | 'PARTIAL_LOCAL' | 'NOT_LOADED';
  provenance: string;
  record_count: number;
  notes: string;
}

export interface CorrelationMetrics {
  raw_events_processed: number;
  benign_filtered: number;
  suspicious_events: number;
  deduplicated_clusters: number;
  incidents_created: number;
  suppressed_duplicates: number;
  alert_compression_ratio: number;
  noise_suppression_pct: number;
  attack_stage_recall: number | null;
  attack_stages_detected: number;
  attack_stages_expected: number;
  attack_stage_events_detected: number;
  attack_stage_labeled_events: number;
  attack_stage_category_recall: number | null;
  mitre_mapping_accuracy: number | null;
  mitre_correct_count: number;
  mitre_labeled_total: number;
  correlation_runtime_ms: number;
  evaluated_at: string;
  provenance: string;
  dataset_coverage: DatasetCoverageItem[];
  limitations: string[];
}

export interface MitreCatalogEntry {
  technique_id: string;
  technique_name: string;
  tactic_id: string;
  tactic_name: string;
  stage: string;
}

export interface MitreCatalogSummary {
  catalog_version: string;
  technique_count: number;
  techniques: MitreCatalogEntry[];
}

export interface RealCicidsMlMetrics {
  metadata: {
    data_source: string;
    total_samples: number;
    feature_count: number;
    train_samples: number;
    val_samples: number;
    test_samples: number;
    supervised_backend: string;
    rare_class_disclosure: string;
  };
  supervised: {
    precision_macro: number;
    recall_macro: number;
    f1_macro: number;
    precision_weighted: number;
    recall_weighted: number;
    f1_weighted: number;
    benign_false_positive_rate: number;
    labels: string[];
    class_metrics: Record<
      string,
      { precision: number; recall: number; f1_score: number; support: number }
    >;
  };
  anomaly_baseline: {
    precision: number;
    recall: number;
    f1_score: number;
    roc_auc: number;
    false_positive_rate: number;
    threshold: number;
  };
  anomaly_holdout_unseen_attack: {
    precision: number;
    recall: number;
    f1_score: number;
    roc_auc: number;
    false_positive_rate: number;
    threshold: number;
  };
}

export interface SystemHealthState {
  apiReachable: boolean;
  apiVersion?: string;
  components: Array<{
    name: string;
    endpoint: string;
    status: 'healthy' | 'offline' | 'unavailable' | 'demo';
    detail: string;
  }>;
}

export interface CopilotReportPayload {
  report_id?: string;
  alert_id: string;
  provider: string;
  is_valid: boolean;
  validation_notes: string[];
  executive_summary: string;
  detection_summary: string;
  observed_evidence: string[];
  analyst_interpretation: string;
  threat_intelligence: string;
  mitre_context: string;
  impact_and_risk: string;
  current_response: string;
  recommended_analyst_next_steps: string[];
  limitations_and_missing_info: string[];
}

export type DashboardSection =
  | 'overview'
  | 'alerts'
  | 'incidents'
  | 'graph'
  | 'timeline'
  | 'intelligence'
  | 'validation'
  | 'playbooks'
  | 'copilot'
  | 'health';
