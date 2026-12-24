"""Orchestrator for AEGIS Multi-Source SOC Alert Correlation & Attack-Path Reconstruction."""

from collections import defaultdict
from datetime import datetime, timezone
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from aegis.correlation.dedup import SEVERITY_RANK, deduplicate_and_cluster
from aegis.correlation.evaluator import compute_correlation_metrics
from aegis.correlation.mitre_tagger import tag_event_with_mitre
from aegis.correlation.normalizer import normalize_events
from aegis.correlation.scenarios import (
    build_synthetic_multisource_scenario,
    load_real_cicids_demo_flows,
)
from aegis.correlation.schemas import (
    AlertCluster,
    AttackGraphPayload,
    CorrelatedIncident,
    CorrelationMetrics,
    CorrelationRunResponse,
    KillChainStage,
    MitreTag,
    RecommendedAction,
    STAGE_ORDER,
)
from aegis.correlation.temporal_graph import build_incident_attack_graph, merge_attack_graphs
from aegis.correlation.timeline import build_incident_timeline


def _can_correlate_clusters(
    c1: AlertCluster,
    c2: AlertCluster,
    window_seconds: int,
) -> Tuple[bool, List[str]]:
    """Strict anti-false-correlation rule.

    Critical rule: A shared IP address alone (without corroborating host/user/domain
    or paired src+dst endpoint context) MUST NOT merge two unrelated events.
    """
    if abs((c1.first_seen - c2.first_seen).total_seconds()) > window_seconds:
        return False, []

    r1, r2 = c1.representative_event, c2.representative_event
    # Real CIC-IDS2017 flows without IP/host metadata group only by provenance + event_type
    has_entities_1 = any([c1.src_ip, c1.dst_ip, r1.host, r1.target_host, c1.user, c1.domain])
    has_entities_2 = any([c2.src_ip, c2.dst_ip, r2.host, r2.target_host, c2.user, c2.domain])
    if not has_entities_1 and not has_entities_2:
        if r1.provenance == r2.provenance and c1.event_type == c2.event_type:
            return True, [f"same_flow_type:{c1.event_type}"]
        return False, []

    reasons: List[str] = []
    if c1.user and c2.user and c1.user.lower() == c2.user.lower():
        reasons.append(f"shared_user:{c1.user}")

    hosts1 = {h.lower() for h in (r1.host, r1.target_host) if h}
    hosts2 = {h.lower() for h in (r2.host, r2.target_host) if h}
    shared_hosts = sorted(hosts1 & hosts2)
    if shared_hosts:
        reasons.append(f"shared_host:{shared_hosts[0]}")

    if c1.domain and c2.domain and c1.domain.lower() == c2.domain.lower():
        reasons.append(f"shared_domain:{c1.domain}")

    # Strong non-IP identity/asset link is sufficient
    if reasons:
        return True, reasons

    # IP-based correlation requires corroboration: both src_ip & dst_ip match,
    # OR internal lateral bridge (c1.dst_ip == c2.src_ip) with a host/stage link.
    same_src = bool(c1.src_ip and c2.src_ip and c1.src_ip == c2.src_ip)
    same_dst = bool(c1.dst_ip and c2.dst_ip and c1.dst_ip == c2.dst_ip)
    if same_src and same_dst:
        return True, [f"shared_src_and_dst_ip:{c1.src_ip}->{c1.dst_ip}"]

    # Reject single-IP-only coincidences!
    return False, []


def _correlation_keys(cluster: AlertCluster) -> Set[Tuple[str, ...]]:
    """Return entity keys that are sufficient to consider two clusters related."""
    event = cluster.representative_event
    keys: Set[Tuple[str, ...]] = set()
    if cluster.user:
        keys.add(("user", cluster.user.casefold()))
    for host in (event.host, event.target_host):
        if host:
            keys.add(("host", host.casefold()))
    if cluster.domain:
        keys.add(("domain", cluster.domain.casefold()))
    if cluster.src_ip and cluster.dst_ip:
        keys.add(("ip_pair", cluster.src_ip, cluster.dst_ip))

    has_entities = any(
        (cluster.src_ip, cluster.dst_ip, event.host, event.target_host, cluster.user, cluster.domain)
    )
    if not has_entities:
        keys.add(("flow", event.provenance, cluster.event_type))
    return keys


def _candidate_cluster_pairs(
    clusters: List[AlertCluster],
    window_seconds: int,
) -> Set[Tuple[int, int]]:
    """Generate a sparse spanning set of time-valid pairs for each shared entity key.

    Correlation only needs connected components, not every possible edge in a dense
    entity bucket. Linking consecutive observations within the time window preserves
    those components while avoiding a quadratic all-cluster scan.
    """
    buckets: Dict[Tuple[str, ...], List[int]] = defaultdict(list)
    for index, cluster in enumerate(clusters):
        for key in _correlation_keys(cluster):
            buckets[key].append(index)

    pairs: Set[Tuple[int, int]] = set()
    for indices in buckets.values():
        ordered = sorted(indices, key=lambda i: (clusters[i].first_seen, i))
        for left, right in zip(ordered, ordered[1:]):
            if (clusters[right].first_seen - clusters[left].first_seen).total_seconds() <= window_seconds:
                pairs.add((min(left, right), max(left, right)))
    return pairs


class _UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _propose_containment_actions(
    incident_id: str,
    clusters: List[AlertCluster],
    severity: str,
    mitre_tags: List[MitreTag],
) -> List[RecommendedAction]:
    """Generate human-approvable, sandbox-only containment playbook actions."""
    actions: List[RecommendedAction] = []
    seen: Set[Tuple[str, str]] = set()
    mitre_ids = [t.technique_id for t in mitre_tags]

    def add_action(
        action_type: str,
        target: str,
        reason: str,
        approval_required: bool,
        linked: List[str],
    ) -> None:
        key = (action_type, target)
        if key in seen or not target:
            return
        seen.add(key)
        impact_map = {
            "BLOCK_IP": ("Blocks inbound/outbound traffic from external IP in sandbox perimeter.", "LOW"),
            "BLOCK_DOMAIN": ("Sinkholes suspicious C2 domain in sandbox DNS resolver.", "LOW"),
            "ISOLATE_HOST": ("Quarantines endpoint from lateral east-west network traffic.", "HIGH"),
            "MFA_REQUIRED": ("Forces step-up authentication challenge on compromised identity.", "MEDIUM"),
            "NOTIFY": ("Escalates incident summary to Tier-2 SOC queue.", "LOW"),
        }
        impact_desc, op_risk = impact_map.get(
            action_type,
            ("Contains threat activity on target entity within sandbox simulation.", "MEDIUM"),
        )
        actions.append(
            RecommendedAction(
                incident_id=incident_id,
                action_type=action_type,
                target=target,
                reason=reason,
                expected_impact=impact_desc,
                operational_risk=op_risk,
                severity=severity,
                approval_required=approval_required,
                status="PROPOSED",
                sandbox_only=True,
                linked_mitre=linked,
            )
        )

    # Identify external source IPs (non-10.x / non-192.168.x heuristic for triage proposal)
    for cls in clusters:
        if cls.src_ip and not cls.src_ip.startswith(("10.", "192.168.")):
            add_action(
                "BLOCK_IP",
                cls.src_ip,
                f"Proposed perimeter block for external source {cls.src_ip} observed in {cls.event_type} ({cls.event_count} events).",
                approval_required=True,
                linked=[t.technique_id for t in cls.mitre_tags],
            )
        if cls.domain:
            add_action(
                "BLOCK_DOMAIN",
                cls.domain,
                f"Proposed DNS sinkhole rule for suspicious domain {cls.domain}.",
                approval_required=True,
                linked=[t.technique_id for t in cls.mitre_tags],
            )
        if cls.kill_chain_stage in {
            KillChainStage.EXECUTION.value,
            KillChainStage.LATERAL_MOVEMENT.value,
            KillChainStage.EXFILTRATION.value,
        }:
            target_host = cls.representative_event.target_host or cls.representative_event.host
            if target_host:
                add_action(
                    "ISOLATE_HOST",
                    target_host,
                    f"High-impact containment: isolate endpoint {target_host} after {cls.kill_chain_stage.replace('_', ' ').lower()} activity.",
                    approval_required=True,
                    linked=[t.technique_id for t in cls.mitre_tags],
                )
        if cls.user and cls.kill_chain_stage in {
            KillChainStage.CREDENTIAL_ACCESS.value,
            KillChainStage.INITIAL_ACCESS.value,
            KillChainStage.LATERAL_MOVEMENT.value,
        }:
            add_action(
                "MFA_REQUIRED",
                cls.user,
                f"Enforce step-up MFA and rotate credentials for account {cls.user}.",
                approval_required=True,
                linked=[t.technique_id for t in cls.mitre_tags],
            )

    if not actions and severity in {"HIGH", "CRITICAL"}:
        add_action(
            "NOTIFY",
            incident_id,
            f"Escalate {severity} correlated incident to Tier-2 SOC analyst queue.",
            approval_required=False,
            linked=mitre_ids[:3],
        )

    return actions


def _build_incident_title(clusters: List[AlertCluster]) -> str:
    sources = sorted({c.source for c in clusters})
    stages = []
    for c in sorted(clusters, key=lambda x: x.first_seen):
        if c.kill_chain_stage not in stages and c.kill_chain_stage not in {"BENIGN", "UNCLASSIFIED"}:
            stages.append(c.kill_chain_stage)

    if len(stages) >= 3:
        first_s = stages[0].replace("_", " ").title()
        last_s = stages[-1].replace("_", " ").title()
        return f"Multi-Stage Intrusion: {first_s} → {last_s}"
    if clusters:
        lead = clusters[0]
        if lead.event_type == "dos_flood":
            return f"Network DoS Flood on {lead.host or lead.dst_ip or 'edge'}"
        return f"{lead.event_type.replace('_', ' ').title()} ({', '.join(sources)})"
    return "Correlated Security Incident"


class CorrelationEngine:
    """Thread-safe in-memory SOC correlation engine preserving existing subsystems."""

    _instance: Optional["CorrelationEngine"] = None
    _lock = threading.Lock()

    def __init__(self):
        self._state_lock = threading.Lock()
        self.incidents: List[CorrelatedIncident] = []
        self.last_normalized_events: List[Any] = []
        self.last_clusters: List[AlertCluster] = []
        self.last_metrics: CorrelationMetrics = CorrelationMetrics()
        self.combined_graph: AttackGraphPayload = AttackGraphPayload()
        self.last_normalized_count: int = 0
        self.initialized_with_demo: bool = False

    @classmethod
    def get_instance(cls) -> "CorrelationEngine":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def correlate(
        self,
        raw_events: List[Dict[str, Any]],
        dedup_window_seconds: int = 300,
        correlation_window_seconds: int = 3600,
        default_source: Optional[str] = None,
        default_provenance: str = "api_ingest",
        include_benign_in_incidents: bool = False,
        persist_state: bool = True,
    ) -> CorrelationRunResponse:
        """Run full multi-source normalization -> MITRE tagging -> dedup -> correlation -> DAG -> timeline."""
        t0 = time.perf_counter()

        # 1. Normalize heterogeneous logs
        normalized = normalize_events(
            raw_events,
            default_source=default_source,
            default_provenance=default_provenance,
        )

        # 2. MITRE ATT&CK evidence-based tagging
        for ev in normalized:
            tag_event_with_mitre(ev)

        # 3. Filter benign events from alert clustering
        suspicious = normalized if include_benign_in_incidents else [e for e in normalized if not e.is_benign]

        # 4. Deduplicate & suppress noise bursts
        clusters, suppressed_dups = deduplicate_and_cluster(
            suspicious,
            window_seconds=dedup_window_seconds,
        )

        # 5. Correlate clusters into incidents using strict multi-entity rules (no single-IP-only merging)
        uf = _UnionFind(len(clusters))
        edge_reasons: Dict[Tuple[int, int], Set[str]] = defaultdict(set)

        for i, j in sorted(_candidate_cluster_pairs(clusters, correlation_window_seconds)):
            ok, why = _can_correlate_clusters(clusters[i], clusters[j], correlation_window_seconds)
            if ok:
                uf.union(i, j)
                edge_reasons[(i, j)].update(why)

        groups: Dict[int, List[int]] = defaultdict(list)
        for idx in range(len(clusters)):
            groups[uf.find(idx)].append(idx)

        incidents: List[CorrelatedIncident] = []
        graphs: List[AttackGraphPayload] = []

        # Order incident groups by severity descending, then earliest seen
        sorted_groups = sorted(
            groups.values(),
            key=lambda idxs: (
                -max(SEVERITY_RANK.get(clusters[i].severity, 1) for i in idxs),
                -sum(clusters[i].event_count for i in idxs),
                clusters[idxs[0]].first_seen,
            ),
        )

        for inc_num, idxs in enumerate(sorted_groups, start=1):
            inc_id = f"INC-{inc_num:04d}"
            grp_clusters = sorted(
                [clusters[i] for i in idxs],
                key=lambda c: (c.first_seen, STAGE_ORDER.get(c.kill_chain_stage, 1)),
            )

            max_sev = grp_clusters[0].severity
            avg_conf = sum(c.confidence for c in grp_clusters) / len(grp_clusters)
            for c in grp_clusters:
                if SEVERITY_RANK.get(c.severity, 1) > SEVERITY_RANK.get(max_sev, 1):
                    max_sev = c.severity

            raw_inc_count = sum(c.event_count for c in grp_clusters)
            sup_inc_count = sum(c.suppressed_duplicates for c in grp_clusters)
            unique_mitre: Dict[str, MitreTag] = {}
            ips: Set[str] = set()
            hosts: Set[str] = set()
            users: Set[str] = set()
            domains: Set[str] = set()
            procs: Set[str] = set()
            provs: Set[str] = set()
            stages: List[str] = []

            for c in grp_clusters:
                provs.add(c.representative_event.provenance)
                if c.kill_chain_stage not in stages:
                    stages.append(c.kill_chain_stage)
                for tag in c.mitre_tags:
                    unique_mitre[tag.technique_id] = tag
                if c.src_ip:
                    ips.add(c.src_ip)
                if c.dst_ip:
                    ips.add(c.dst_ip)
                if c.representative_event.host:
                    hosts.add(c.representative_event.host)
                if c.representative_event.target_host:
                    hosts.add(c.representative_event.target_host)
                if c.user:
                    users.add(c.user)
                if c.domain:
                    domains.add(c.domain)
                if c.process_name:
                    procs.add(c.process_name.split("\\")[-1].split("/")[-1])

            reasons: Set[str] = set()
            idx_set = set(idxs)
            for (a, b), rset in edge_reasons.items():
                if a in idx_set and b in idx_set:
                    reasons.update(rset)
            if not reasons:
                reasons.add("single_stage_cluster")

            title = _build_incident_title(grp_clusters)
            timeline, root_summary, dwell, uncertainty = build_incident_timeline(grp_clusters)
            attack_graph = build_incident_attack_graph(
                incident_id=inc_id,
                clusters=grp_clusters,
                incident_title=title,
                incident_severity=max_sev,
            )
            graphs.append(attack_graph)
            rec_actions = _propose_containment_actions(
                incident_id=inc_id,
                clusters=grp_clusters,
                severity=max_sev,
                mitre_tags=list(unique_mitre.values()),
            )

            prov_label = list(provs)[0] if len(provs) == 1 else "mixed"

            incidents.append(
                CorrelatedIncident(
                    incident_id=inc_id,
                    title=title,
                    severity=max_sev,
                    confidence=round(avg_conf, 3),
                    status="OPEN",
                    provenance=prov_label,
                    first_seen=grp_clusters[0].first_seen.isoformat(),
                    last_seen=grp_clusters[-1].last_seen.isoformat(),
                    dwell_time_seconds=round(dwell, 1),
                    raw_event_count=raw_inc_count,
                    cluster_count=len(grp_clusters),
                    suppressed_count=sup_inc_count,
                    compression_ratio=round(raw_inc_count / max(1, len(grp_clusters)), 2),
                    sources=sorted({c.source for c in grp_clusters}),
                    stages=stages,
                    mitre_tags=list(unique_mitre.values()),
                    involved_ips=sorted(ips),
                    involved_hosts=sorted(hosts),
                    involved_users=sorted(users),
                    involved_domains=sorted(domains),
                    involved_processes=sorted(procs),
                    root_cause_summary=root_summary,
                    correlation_reasons=sorted(reasons)[:12],
                    missing_evidence_and_uncertainty=uncertainty,
                    clusters=grp_clusters,
                    timeline=timeline,
                    attack_graph=attack_graph,
                    recommended_actions=rec_actions,
                )
            )

        runtime_ms = (time.perf_counter() - t0) * 1000.0
        provs_all = {e.provenance for e in normalized}
        overall_prov = list(provs_all)[0] if len(provs_all) == 1 else ("mixed" if provs_all else "no_data")

        metrics = compute_correlation_metrics(
            raw_count=len(raw_events),
            normalized_events=normalized,
            deduplicated_cluster_count=len(clusters),
            suppressed_duplicates=suppressed_dups,
            incidents=incidents,
            runtime_ms=runtime_ms,
            provenance=overall_prov,
        )

        merged_graph = merge_attack_graphs(graphs)

        if persist_state:
            with self._state_lock:
                self.incidents = incidents
                self.last_normalized_events = normalized
                self.last_clusters = clusters
                self.last_metrics = metrics
                self.combined_graph = merged_graph
                self.last_normalized_count = len(normalized)

        return CorrelationRunResponse(
            status="completed",
            metrics=metrics,
            incidents=incidents,
            normalized_sample_count=len(normalized),
        )

    def load_default_scenario(self, include_real_cicids: bool = True) -> CorrelationRunResponse:
        """Load the multi-source synthetic benchmark + optional real CIC-IDS2017 demo flows."""
        events = build_synthetic_multisource_scenario()
        if include_real_cicids:
            events.extend(load_real_cicids_demo_flows())
        result = self.correlate(events, dedup_window_seconds=300, correlation_window_seconds=3600)
        with self._state_lock:
            self.initialized_with_demo = True
        return result

    def decide_action(
        self,
        incident_id: str,
        recommendation_id: str,
        decision: str,  # APPROVED or REJECTED
        analyst: str = "soc_analyst",
        note: Optional[str] = None,
    ) -> Optional[RecommendedAction]:
        """Record human analyst approval/rejection for a sandboxed containment action."""
        with self._state_lock:
            for inc in self.incidents:
                if inc.incident_id != incident_id:
                    continue
                for act in inc.recommended_actions:
                    if act.recommendation_id == recommendation_id:
                        act.status = "SIMULATED" if decision == "APPROVED" else "REJECTED"
                        act.approved_by = analyst
                        act.decided_at = datetime.now(timezone.utc).isoformat()
                        act.decision_note = note or (
                            "Approved and simulated in AEGIS sandbox (no external system modified)."
                            if decision == "APPROVED"
                            else "Rejected by SOC analyst."
                        )
                        if all(a.status in {"SIMULATED", "REJECTED"} for a in inc.recommended_actions):
                            if any(a.status == "SIMULATED" for a in inc.recommended_actions):
                                inc.status = "CONTAINED_SIMULATED"
                        return act
        return None

    def get_incident(self, incident_id: str) -> Optional[CorrelatedIncident]:
        with self._state_lock:
            for inc in self.incidents:
                if inc.incident_id == incident_id:
                    return inc
        return None

    def reset(self) -> None:
        with self._state_lock:
            self.incidents = []
            self.last_normalized_events = []
            self.last_clusters = []
            self.last_metrics = CorrelationMetrics()
            self.combined_graph = AttackGraphPayload()
            self.last_normalized_count = 0
            self.initialized_with_demo = False
