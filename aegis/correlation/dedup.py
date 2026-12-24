"""Alert deduplication and noise-suppression clustering engine."""

from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Tuple

from aegis.correlation.schemas import AlertCluster, NormalizedEvent

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def build_event_signature(event: NormalizedEvent, window_seconds: int = 300) -> str:
    """Compute a deterministic time-bucketed deduplication signature."""
    bucket = int(event.timestamp.timestamp()) // max(10, window_seconds)
    target = event.target_host or event.dst_ip or event.domain or event.host or "any"
    actor = event.src_ip or event.user or "any"
    proc = (event.process_name or "").lower().split("\\")[-1].split("/")[-1]
    return f"{event.source.value}|{event.event_type}|{actor}|{target}|{proc}|b{bucket}"


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 1) >= SEVERITY_RANK.get(b, 1) else b


def deduplicate_and_cluster(
    events: List[NormalizedEvent],
    window_seconds: int = 300,
) -> Tuple[List[AlertCluster], int]:
    """Collapse repeated burst events sharing a signature within window_seconds.

    Returns:
        (clusters, suppressed_duplicate_count)
    """
    if not events:
        return [], 0

    buckets: Dict[str, List[NormalizedEvent]] = defaultdict(list)
    for ev in events:
        sig = build_event_signature(ev, window_seconds=window_seconds)
        ev.signature = sig
        buckets[sig].append(ev)

    clusters: List[AlertCluster] = []
    suppressed_total = 0

    for idx, (sig, group) in enumerate(sorted(buckets.items(), key=lambda kv: kv[1][0].timestamp), start=1):
        group.sort(key=lambda e: e.timestamp)
        rep = group[0]
        sev = rep.severity
        max_conf = rep.confidence
        for item in group[1:]:
            sev = _max_severity(sev, item.severity)
            max_conf = max(max_conf, item.confidence)

        suppressed = max(0, len(group) - 1)
        suppressed_total += suppressed
        reason = (
            f"Collapsed {len(group)} repeated '{rep.event_type}' events sharing fingerprint within {window_seconds}s bucket."
            if suppressed > 0
            else "Unique event signature within deduplication window."
        )

        clusters.append(
            AlertCluster(
                cluster_id=f"cls-{idx:04d}",
                signature=sig,
                source=rep.source.value,
                event_type=rep.event_type,
                severity=sev,
                first_seen=group[0].timestamp,
                last_seen=group[-1].timestamp,
                event_count=len(group),
                raw_event_ids=[e.event_id for e in group],
                src_ip=rep.src_ip,
                dst_ip=rep.dst_ip,
                host=rep.host or rep.target_host,
                user=rep.user,
                process_name=rep.process_name,
                domain=rep.domain,
                kill_chain_stage=rep.kill_chain_stage,
                mitre_tags=list(rep.mitre_tags),
                representative_event=rep,
                confidence=round(max_conf, 4),
                suppressed_duplicates=suppressed,
                suppression_reason=reason,
            )
        )

    clusters.sort(key=lambda c: c.first_seen)
    return clusters, suppressed_total
