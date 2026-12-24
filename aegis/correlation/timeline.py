"""Chronological root-cause timeline reconstruction and evidence-bounded narratives."""

from typing import List, Tuple

from aegis.correlation.schemas import AlertCluster, STAGE_ORDER, TimelineEntry


def build_incident_timeline(
    clusters: List[AlertCluster],
) -> Tuple[List[TimelineEntry], str, float, List[str]]:
    """Generate ordered timeline entries, root-cause summary, dwell time, and uncertainty notes."""
    if not clusters:
        return [], "No correlated events observed.", 0.0, ["No telemetry events available."]

    ordered = sorted(
        clusters,
        key=lambda c: (c.first_seen, STAGE_ORDER.get(c.kill_chain_stage, 1)),
    )

    entries: List[TimelineEntry] = []
    for idx, cls in enumerate(ordered, start=1):
        rep = cls.representative_event
        entities: List[str] = []
        if cls.src_ip:
            entities.append(f"src:{cls.src_ip}")
        if cls.dst_ip:
            entities.append(f"dst:{cls.dst_ip}")
        if rep.host:
            entities.append(f"host:{rep.host}")
        if rep.target_host:
            entities.append(f"target:{rep.target_host}")
        if cls.user:
            entities.append(f"user:{cls.user}")
        if cls.process_name:
            entities.append(f"proc:{cls.process_name.split(chr(92))[-1]}")
        if cls.domain:
            entities.append(f"domain:{cls.domain}")

        mitre_ids = [t.technique_id for t in cls.mitre_tags]
        mitre_tactics = sorted({t.tactic_name for t in cls.mitre_tags})

        dup_word = "duplicate" if cls.suppressed_duplicates == 1 else "duplicates"
        repeat_note = (
            f" (consolidated {cls.event_count} events; {cls.suppressed_duplicates} {dup_word} suppressed)"
            if cls.event_count > 1
            else ""
        )
        summary = f"{rep.message}{repeat_note}"

        evidence = [
            f"source={cls.source}",
            f"event_type={cls.event_type}",
            f"raw_count={cls.event_count}",
            f"provenance={rep.provenance}",
        ]
        if mitre_ids:
            evidence.append(f"mitre={', '.join(mitre_ids)}")

        entries.append(
            TimelineEntry(
                step=idx,
                timestamp=cls.first_seen.isoformat(),
                source=cls.source,
                event_type=cls.event_type,
                stage=cls.kill_chain_stage,
                severity=cls.severity,
                summary=summary,
                cluster_id=cls.cluster_id,
                event_count=cls.event_count,
                is_inferred=any(t.mapping_status == "inferred" for t in cls.mitre_tags),
                entities=entities,
                mitre_techniques=mitre_ids,
                mitre_tactics=mitre_tactics,
                confidence=cls.confidence,
                is_entry_point=(idx == 1),
                evidence=evidence,
            )
        )

    first = ordered[0]
    last = ordered[-1]
    dwell_seconds = max(0.0, (last.last_seen - first.first_seen).total_seconds())
    total_raw = sum(c.event_count for c in ordered)
    unique_sources = sorted({c.source for c in ordered})
    unique_stages = []
    for c in ordered:
        if c.kill_chain_stage not in unique_stages:
            unique_stages.append(c.kill_chain_stage)

    entry_actor = first.src_ip or first.user or first.host or "unattributed source"
    final_stage = last.kill_chain_stage.replace("_", " ").lower()
    stage_chain = " -> ".join(s.replace("_", " ").title() for s in unique_stages)

    summary_text = (
        f"Correlated {total_raw} telemetry events across {len(unique_sources)} source(s) "
        f"({', '.join(unique_sources)}) into {len(ordered)} deduplicated stage cluster(s). "
        f"Earliest observed entry activity originated from {entry_actor} "
        f"({first.event_type} via {first.source} at {first.first_seen.strftime('%H:%M:%S UTC')}), "
        f"progressing through [{stage_chain}] toward {final_stage} over {int(dwell_seconds)}s. "
        f"All linkages are derived strictly from observed timestamps, shared entities, and rule-based MITRE ATT&CK evidence."
    )

    uncertainty: List[str] = []
    if all(c.source == "network_flow" for c in ordered):
        uncertainty.append(
            "Only network flow telemetry is available; host, process, and identity logs are missing."
        )
    if len(ordered) > 1:
        uncertainty.append(
            "Causal ordering between distinct telemetry stages is inferred from timestamps and shared entities."
        )
    if any(c.representative_event.normalisation_warnings for c in ordered):
        uncertainty.append("One or more source records triggered normalisation warnings.")

    return entries, summary_text, dwell_seconds, uncertainty
