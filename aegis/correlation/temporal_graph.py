"""Directed causal temporal SOC attack-path graph construction.

IMPORTANT ARCHITECTURAL NOTE:
This module builds a *directed, timestamped SOC attack-path graph*
(SOURCE_IP, DEST_IP, HOST, USER, PROCESS, DOMAIN, ALERT, INCIDENT).
It is completely distinct from aegis/fraud/graph.py, which is an undirected
financial fraud graph (ACCOUNT, DEVICE, IP, CARD, MERCHANT).
"""

from typing import Dict, List, Optional, Set

import networkx as nx

from aegis.correlation.schemas import (
    AlertCluster,
    AttackEdgeType,
    AttackGraphEdge,
    AttackGraphNode,
    AttackGraphPayload,
    AttackNodeType,
    KillChainStage,
    STAGE_ORDER,
)

RISK_BY_SEVERITY = {"LOW": 0.25, "MEDIUM": 0.52, "HIGH": 0.78, "CRITICAL": 0.96}


def _select_edge_type(cluster: AlertCluster) -> AttackEdgeType:
    et = (cluster.event_type or "").lower()
    stage = cluster.kill_chain_stage
    if stage == KillChainStage.RECONNAISSANCE.value or "scan" in et or "probe" in et:
        return AttackEdgeType.PROBED
    if stage == KillChainStage.CREDENTIAL_ACCESS.value or "auth" in et or "login" in et or "brute" in et:
        return AttackEdgeType.AUTHENTICATED_TO
    if cluster.source == "dns" or "dns" in et or cluster.domain:
        return AttackEdgeType.QUERIED_DOMAIN
    if stage == KillChainStage.EXECUTION.value or cluster.process_name:
        return AttackEdgeType.SPAWNED_PROCESS
    if stage == KillChainStage.LATERAL_MOVEMENT.value or "lateral" in et or "pivot" in et:
        return AttackEdgeType.MOVED_LATERALLY
    if stage == KillChainStage.EXFILTRATION.value or "exfil" in et:
        return AttackEdgeType.EXFILTRATED_TO
    return AttackEdgeType.CONNECTED_TO


def _cluster_entities(cluster: AlertCluster) -> Set[str]:
    entities: Set[str] = set()
    rep = cluster.representative_event
    if cluster.src_ip:
        entities.add(f"ip:{cluster.src_ip}")
    if cluster.dst_ip:
        entities.add(f"ip:{cluster.dst_ip}")
    if rep.host:
        entities.add(f"host:{rep.host}")
    if rep.target_host:
        entities.add(f"host:{rep.target_host}")
    if cluster.user:
        entities.add(f"user:{cluster.user}")
    if cluster.domain:
        entities.add(f"domain:{cluster.domain}")
    return entities


def build_incident_attack_graph(
    incident_id: str,
    clusters: List[AlertCluster],
    incident_title: str = "Correlated Incident",
    incident_severity: str = "HIGH",
) -> AttackGraphPayload:
    """Build a directed temporal attack graph for one correlated incident."""
    if not clusters:
        return AttackGraphPayload(incident_id=incident_id)

    ordered = sorted(
        clusters,
        key=lambda c: (c.first_seen, STAGE_ORDER.get(c.kill_chain_stage, 1)),
    )

    graph = nx.MultiDiGraph(incident_id=incident_id)
    causal_idx = 0

    def ensure_node(
        node_id: str,
        label: str,
        ntype: AttackNodeType,
        severity: str = "LOW",
        stage: Optional[str] = None,
        timestamp: Optional[str] = None,
        source: Optional[str] = None,
        is_root: bool = False,
        props: Optional[Dict] = None,
    ) -> None:
        risk = RISK_BY_SEVERITY.get(severity, 0.3)
        if node_id in graph:
            existing: AttackGraphNode = graph.nodes[node_id]["model"]
            if risk > existing.risk_score:
                existing.risk_score = risk
                existing.severity = severity
            if is_root:
                existing.is_root_cause = True
            return
        graph.add_node(
            node_id,
            model=AttackGraphNode(
                id=node_id,
                label=label,
                type=ntype,
                severity=severity,
                risk_score=risk,
                stage=stage,
                timestamp=timestamp,
                source=source,
                incident_id=incident_id,
                is_root_cause=is_root,
                properties=props or {},
            ),
        )

    def add_edge(
        src: str,
        dst: str,
        etype: AttackEdgeType,
        label: str,
        timestamp: Optional[str],
        stage: Optional[str],
        severity: str,
        event_count: int = 1,
        log_source: Optional[str] = None,
        evidence: Optional[List[str]] = None,
        relationship_kind: str = "observed",
        rule_id: str = "telemetry_observation",
        confidence: float = 0.9,
        rationale: str = "",
    ) -> None:
        nonlocal causal_idx
        if src == dst or graph.has_edge(src, dst, key=etype.value):
            return
        causal_idx += 1
        graph.add_edge(
            src,
            dst,
            key=etype.value,
            model=AttackGraphEdge(
                id=f"e-{incident_id}-{causal_idx:03d}",
                source=src,
                target=dst,
                type=etype,
                label=label,
                relationship_kind=relationship_kind,
                rule_id=rule_id,
                confidence=round(confidence, 2),
                rationale=rationale or f"Observed {etype.value.lower()} relationship in {log_source or 'telemetry'}.",
                timestamp=timestamp,
                stage=stage,
                severity=severity,
                event_count=event_count,
                log_source=log_source,
                causal_order=causal_idx,
                evidence=evidence or [],
                incident_id=incident_id,
            )
        )

    attack_path: List[str] = []
    root_cause_node_id: Optional[str] = None

    for idx, cls in enumerate(ordered):
        rep = cls.representative_event
        ts_iso = cls.first_seen.isoformat()
        stage = cls.kill_chain_stage
        mitre_ids = [t.technique_id for t in cls.mitre_tags]
        alert_id = f"alert:{cls.cluster_id}"
        is_first = idx == 0

        ensure_node(
            alert_id,
            f"{cls.event_type.replace('_', ' ').title()} ({cls.event_count}x)",
            AttackNodeType.ALERT,
            severity=cls.severity,
            stage=stage,
            timestamp=ts_iso,
            source=cls.source,
            is_root=is_first,
            props={
                "cluster_id": cls.cluster_id,
                "event_count": cls.event_count,
                "suppressed_duplicates": cls.suppressed_duplicates,
                "mitre_techniques": mitre_ids,
                "confidence": cls.confidence,
                "provenance": rep.provenance,
            },
        )
        attack_path.append(alert_id)

        primary_actor_id: Optional[str] = None
        if cls.src_ip:
            nid = f"srcip:{cls.src_ip}"
            ensure_node(
                nid,
                cls.src_ip,
                AttackNodeType.SOURCE_IP,
                severity=cls.severity,
                stage=stage,
                timestamp=ts_iso,
                source=cls.source,
                is_root=is_first,
                props={"ip": cls.src_ip, "role": "source"},
            )
            primary_actor_id = nid
            if root_cause_node_id is None:
                root_cause_node_id = nid

        if cls.user:
            uid = f"user:{cls.user}"
            ensure_node(
                uid,
                cls.user,
                AttackNodeType.USER,
                severity=cls.severity,
                stage=stage,
                timestamp=ts_iso,
                source=cls.source,
                props={"username": cls.user},
            )
            if primary_actor_id is None:
                primary_actor_id = uid
            else:
                add_edge(
                    primary_actor_id,
                    uid,
                    AttackEdgeType.AUTHENTICATED_TO,
                    f"auth:{cls.user}",
                    ts_iso,
                    stage,
                    cls.severity,
                    event_count=cls.event_count,
                    log_source=cls.source,
                    evidence=[f"source={cls.source}", f"user={cls.user}"],
                )

        target_entity_id: Optional[str] = None
        if rep.host:
            hid = f"host:{rep.host}"
            ensure_node(
                hid,
                rep.host,
                AttackNodeType.HOST,
                severity=cls.severity,
                stage=stage,
                timestamp=ts_iso,
                source=cls.source,
                props={"hostname": rep.host},
            )
            target_entity_id = hid

        if rep.target_host:
            thid = f"host:{rep.target_host}"
            ensure_node(
                thid,
                rep.target_host,
                AttackNodeType.HOST,
                severity=cls.severity,
                stage=stage,
                timestamp=ts_iso,
                source=cls.source,
                props={"hostname": rep.target_host, "role": "target"},
            )
            if target_entity_id and target_entity_id != thid:
                add_edge(
                    target_entity_id,
                    thid,
                    AttackEdgeType.MOVED_LATERALLY,
                    "lateral_pivot",
                    ts_iso,
                    stage,
                    cls.severity,
                    event_count=cls.event_count,
                    log_source=cls.source,
                    evidence=[f"from={rep.host}", f"to={rep.target_host}"],
                )
            target_entity_id = thid

        if cls.dst_ip:
            did = f"dstip:{cls.dst_ip}"
            ensure_node(
                did,
                cls.dst_ip,
                AttackNodeType.DEST_IP,
                severity=cls.severity,
                stage=stage,
                timestamp=ts_iso,
                source=cls.source,
                props={"ip": cls.dst_ip, "port": rep.dst_port},
            )
            if target_entity_id is None:
                target_entity_id = did

        if cls.process_name:
            short_proc = cls.process_name.split("\\")[-1].split("/")[-1]
            pid = f"proc:{rep.host or 'host'}:{short_proc.lower()}"
            ensure_node(
                pid,
                short_proc,
                AttackNodeType.PROCESS,
                severity=cls.severity,
                stage=stage,
                timestamp=ts_iso,
                source=cls.source,
                props={
                    "process_name": cls.process_name,
                    "parent_process": rep.parent_process,
                    "command_line": rep.command_line,
                },
            )
            if target_entity_id and target_entity_id.startswith("host:"):
                add_edge(
                    target_entity_id,
                    pid,
                    AttackEdgeType.SPAWNED_PROCESS,
                    "spawned",
                    ts_iso,
                    stage,
                    cls.severity,
                    event_count=cls.event_count,
                    log_source=cls.source,
                    evidence=[f"proc={short_proc}", f"host={rep.host}"],
                )
            target_entity_id = pid

        if cls.domain:
            dom_id = f"domain:{cls.domain}"
            ensure_node(
                dom_id,
                cls.domain,
                AttackNodeType.DOMAIN,
                severity=cls.severity,
                stage=stage,
                timestamp=ts_iso,
                source=cls.source,
                props={"domain": cls.domain},
            )
            edge_src = primary_actor_id or target_entity_id
            if edge_src:
                add_edge(
                    edge_src,
                    dom_id,
                    AttackEdgeType.QUERIED_DOMAIN,
                    "dns_query",
                    ts_iso,
                    stage,
                    cls.severity,
                    event_count=cls.event_count,
                    log_source=cls.source,
                    evidence=[f"domain={cls.domain}"],
                )
            target_entity_id = dom_id

        # Link actor -> target with observed relationship
        if primary_actor_id and target_entity_id:
            rel = _select_edge_type(cls)
            add_edge(
                primary_actor_id,
                target_entity_id,
                rel,
                mitre_ids[0] if mitre_ids else rel.value.lower(),
                ts_iso,
                stage,
                cls.severity,
                event_count=cls.event_count,
                log_source=cls.source,
                evidence=[f"event_type={cls.event_type}", f"count={cls.event_count}"],
            )

        # Link entity -> alert cluster
        anchor = target_entity_id or primary_actor_id
        if anchor:
            add_edge(
                anchor,
                alert_id,
                AttackEdgeType.TRIGGERED_ALERT,
                f"{cls.source}:{cls.event_count}x",
                ts_iso,
                stage,
                cls.severity,
                event_count=cls.event_count,
                log_source=cls.source,
                evidence=[f"cluster={cls.cluster_id}", f"suppressed={cls.suppressed_duplicates}"],
            )

        # Causal temporal edge between consecutive clusters sharing context
        if idx > 0:
            prev = ordered[idx - 1]
            prev_alert_id = f"alert:{prev.cluster_id}"
            shared = sorted(_cluster_entities(prev) & _cluster_entities(cls))
            if prev.first_seen <= cls.first_seen:
                label = f"next ({shared[0]})" if shared else "temporal_seq"
                ev = [f"shared={', '.join(shared[:3])}"] if shared else ["same_incident_window"]
                add_edge(
                    prev_alert_id,
                    alert_id,
                    AttackEdgeType.PRECEDED_BY_CAUSALITY,
                    label,
                    ts_iso,
                    stage,
                    cls.severity,
                    event_count=1,
                    log_source=f"{prev.source}->{cls.source}",
                    evidence=ev,
                    relationship_kind="inferred",
                    rule_id="temporal_entity_causality",
                    confidence=0.88 if shared else 0.60,
                    rationale=(
                        f"Inferred causal progression: '{prev.event_type}' preceded '{cls.event_type}' with shared context ({', '.join(shared[:2])})."
                        if shared
                        else "Inferred temporal sequence within incident window."
                    ),
                )

    # Final incident summary node
    inc_node_id = f"incident:{incident_id}"
    ensure_node(
        inc_node_id,
        incident_id,
        AttackNodeType.INCIDENT,
        severity=incident_severity,
        stage=ordered[-1].kill_chain_stage,
        timestamp=ordered[-1].last_seen.isoformat(),
        source="correlation_engine",
        props={"title": incident_title, "cluster_count": len(ordered)},
    )
    add_edge(
        f"alert:{ordered[-1].cluster_id}",
        inc_node_id,
        AttackEdgeType.CORRELATED_INTO,
        "consolidated",
        ordered[-1].last_seen.isoformat(),
        ordered[-1].kill_chain_stage,
        incident_severity,
        event_count=sum(c.event_count for c in ordered),
        log_source="aegis_correlator",
        evidence=[f"clusters={len(ordered)}"],
        relationship_kind="inferred",
        rule_id="incident_consolidation",
        confidence=0.92,
        rationale="Consolidated correlated alert clusters into a single incident triage record.",
    )

    if root_cause_node_id is None and attack_path:
        root_cause_node_id = attack_path[0]

    return AttackGraphPayload(
        incident_id=incident_id,
        root_cause_node_id=root_cause_node_id,
        attack_path=attack_path + [inc_node_id],
        nodes=[attributes["model"] for _, attributes in graph.nodes(data=True)],
        edges=[attributes["model"] for _, _, _, attributes in graph.edges(keys=True, data=True)],
        time_range={
            "start": ordered[0].first_seen.isoformat(),
            "end": ordered[-1].last_seen.isoformat(),
        },
    )


def merge_attack_graphs(graphs: List[AttackGraphPayload]) -> AttackGraphPayload:
    """Merge multiple incident attack graphs into a unified enterprise SOC view."""
    node_map: Dict[str, AttackGraphNode] = {}
    edge_map: Dict[str, AttackGraphEdge] = {}
    starts: List[str] = []
    ends: List[str] = []
    root_node: Optional[str] = None
    primary_path: List[str] = []

    for g in graphs:
        if g.time_range.get("start"):
            starts.append(g.time_range["start"])
        if g.time_range.get("end"):
            ends.append(g.time_range["end"])
        if root_node is None and g.root_cause_node_id:
            root_node = g.root_cause_node_id
        if len(g.attack_path) > len(primary_path):
            primary_path = list(g.attack_path)
        for n in g.nodes:
            if n.id not in node_map or n.risk_score > node_map[n.id].risk_score:
                node_map[n.id] = n
        for e in g.edges:
            if e.id not in edge_map:
                edge_map[e.id] = e

    return AttackGraphPayload(
        incident_id=None,
        root_cause_node_id=root_node,
        attack_path=primary_path,
        nodes=list(node_map.values()),
        edges=list(edge_map.values()),
        time_range={
            "start": min(starts) if starts else None,
            "end": max(ends) if ends else None,
        },
    )
