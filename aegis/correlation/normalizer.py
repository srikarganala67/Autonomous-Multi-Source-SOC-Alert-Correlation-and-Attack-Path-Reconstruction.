"""Heterogeneous multi-source log normalizer for AEGIS.

Supports:
  - Firewall logs (src/dst IP, ports, action, bytes, rule)
  - Authentication logs (user, logon/auth result, src_ip, host)
  - DNS logs (query/domain, qtype, rcode, client IP)
  - Endpoint / Sysmon-style logs (host, user, process, parent_process, command_line)
  - Network Flow records (CIC-IDS2017 real_demo_flows.json format)
  - Adapter stubs for UNSW-NB15 and Mordor (Sysmon/Windows Security JSON) records
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import uuid

from aegis.correlation.schemas import LogSourceType, NormalizedEvent


def _normalized_key(key: str) -> str:
    return "_".join(key.strip().lower().replace("-", " ").split())


def _parse_timestamp(value: Any, warnings: Optional[List[str]] = None) -> datetime:
    """Parse ISO-8601, epoch seconds/ms, or fallback to current UTC timestamp with warning."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = value / 1000.0 if value > 1e12 else float(value)
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            if warnings is not None:
                warnings.append(f"Invalid numeric timestamp '{value}'; defaulted to current UTC.")
            return datetime.now(timezone.utc)
    if isinstance(value, str) and value.strip():
        raw = value.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
                try:
                    return datetime.strptime(raw[:19], fmt).replace(tzinfo=timezone.utc)
                except ValueError:
                    continue
            if warnings is not None:
                warnings.append(f"Unparseable timestamp '{value}'; defaulted to current UTC.")
            return datetime.now(timezone.utc)
    if warnings is not None:
        warnings.append("Missing timestamp; defaulted to current UTC.")
    return datetime.now(timezone.utc)


def _pick(raw: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    """Pick the first non-empty key despite case, whitespace, or hyphen variations."""
    for key in keys:
        if key in raw and raw[key] not in (None, ""):
            return raw[key]

    normalized_map = {_normalized_key(k): v for k, v in raw.items()}
    for key in keys:
        normalized = _normalized_key(key)
        if normalized in normalized_map and normalized_map[normalized] not in (None, ""):
            return normalized_map[normalized]
    return default


def _to_int(val: Any) -> Optional[int]:
    try:
        return int(float(val)) if val is not None else None
    except (ValueError, TypeError):
        return None


def _to_float(val: Any) -> Optional[float]:
    try:
        return float(val) if val is not None else None
    except (ValueError, TypeError):
        return None


def detect_log_source(raw: Dict[str, Any], default_source: Optional[str] = None) -> LogSourceType:
    """Infer heterogeneous telemetry source from record fields."""
    explicit = _pick(raw, "source", "log_source", "source_type")
    if explicit:
        norm = str(explicit).strip().lower()
        for src in LogSourceType:
            if src.value == norm:
                return src
        if "fw" in norm or "palo" in norm or "forti" in norm or "netfilter" in norm:
            return LogSourceType.FIREWALL
        if "auth" in norm or "kerberos" in norm or "ldap" in norm or "sso" in norm or "vpn" in norm:
            return LogSourceType.AUTHENTICATION
        if "dns" in norm or "bind" in norm or "zeek_dns" in norm:
            return LogSourceType.DNS
        if "sysmon" in norm or "edr" in norm or "win" in norm or "endpoint" in norm or "osquery" in norm:
            return LogSourceType.ENDPOINT
        if "cicids" in norm or "flow" in norm or "netflow" in norm:
            return LogSourceType.NETWORK_FLOW
        if "unsw" in norm:
            return LogSourceType.UNSW_NB15
        if "mordor" in norm:
            return LogSourceType.MORDOR

    # Mordor / Windows Security & Sysmon JSON indicator
    if _pick(raw, "EventID", "event_id_win") is not None and _pick(raw, "Channel", "Hostname", "Computer"):
        return LogSourceType.MORDOR
    # UNSW-NB15 indicator
    if _pick(raw, "srcip", "sport", "dsport", "attack_cat") is not None:
        return LogSourceType.UNSW_NB15
    # CIC-IDS2017 network flow indicator
    if "features" in raw and isinstance(raw.get("features"), dict):
        return LogSourceType.NETWORK_FLOW
    if _pick(raw, "flow_duration", "flow_bytes_per_s", "destination_port") is not None:
        return LogSourceType.NETWORK_FLOW
    # DNS indicator
    if _pick(raw, "query", "domain", "qname", "dns_query", "rrname") is not None:
        return LogSourceType.DNS
    # Endpoint indicator
    if _pick(raw, "process_name", "process", "Image", "CommandLine", "command_line", "ParentImage") is not None:
        return LogSourceType.ENDPOINT
    # Authentication indicator
    if _pick(raw, "user", "username", "AccountName", "TargetUserName", "auth_result", "logon_type") is not None:
        return LogSourceType.AUTHENTICATION
    # Firewall indicator
    if _pick(raw, "src_ip", "srcip", "client_ip") is not None and _pick(raw, "dst_ip", "dstip", "dest_ip") is not None:
        return LogSourceType.FIREWALL

    if default_source:
        try:
            return LogSourceType(default_source.lower())
        except ValueError:
            pass
    return LogSourceType.UNKNOWN


def _normalize_severity(raw_sev: Any, is_benign: bool = False) -> str:
    if is_benign:
        return "LOW"
    if not raw_sev:
        return "MEDIUM"
    s = str(raw_sev).strip().upper()
    if s in {"CRITICAL", "CRIT", "4", "SEVERE"}:
        return "CRITICAL"
    if s in {"HIGH", "ALERT", "3", "ERROR"}:
        return "HIGH"
    if s in {"MEDIUM", "MED", "WARN", "WARNING", "2"}:
        return "MEDIUM"
    return "LOW"


def _infer_mordor_event_type(event_id: Optional[int], raw: Dict[str, Any]) -> Tuple[str, str, bool]:
    """Map common Windows Security / Sysmon Event IDs (Mordor dataset format)."""
    if event_id == 4625:
        return "auth_failed", "HIGH", False
    if event_id == 4624:
        logon_type = str(_pick(raw, "LogonType", default=""))
        if logon_type in {"3", "10"}:
            return "remote_logon", "MEDIUM", False
        return "auth_success", "LOW", True
    if event_id == 4672:
        return "privilege_assigned", "HIGH", False
    if event_id in (1, 4688):
        cmd = str(_pick(raw, "CommandLine", "command_line", default="")).lower()
        if any(tok in cmd for tok in ("powershell", "-enc", "mimikatz", "whoami", "net user", "vssadmin", "rundll32")):
            return "suspicious_process_exec", "HIGH", False
        return "process_create", "LOW", False
    if event_id == 3:
        return "network_connect", "MEDIUM", False
    if event_id == 22:
        return "dns_query", "MEDIUM", False
    return f"windows_event_{event_id or 'unknown'}", "MEDIUM", False


def _normalize_cicids_flow(raw: Dict[str, Any], default_provenance: str) -> NormalizedEvent:
    feats = raw.get("features") if isinstance(raw.get("features"), dict) else raw
    gt = str(_pick(raw, "ground_truth_label", "raw_dataset_label", "label", default="UNKNOWN")).strip()
    is_benign = gt.upper() == "BENIGN"
    gt_lower = gt.lower()

    if is_benign:
        event_type, sev = "benign_flow", "LOW"
    elif "portscan" in gt_lower:
        event_type, sev = "port_scan", "MEDIUM"
    elif "ddos" in gt_lower or "dos" in gt_lower:
        event_type, sev = "dos_flood", "HIGH"
    elif "brute" in gt_lower or "patator" in gt_lower:
        event_type, sev = "brute_force", "HIGH"
    elif "web" in gt_lower or "sql" in gt_lower or "xss" in gt_lower:
        event_type, sev = "web_attack", "HIGH"
    elif "bot" in gt_lower:
        event_type, sev = "botnet_c2", "CRITICAL"
    elif "infiltration" in gt_lower:
        event_type, sev = "infiltration", "CRITICAL"
    elif "heartbleed" in gt_lower:
        event_type, sev = "exploit_heartbleed", "CRITICAL"
    else:
        event_type, sev = "anomalous_flow", "MEDIUM"

    src_port = _to_int(_pick(feats, "source_port", "src_port"))
    dst_port = _to_int(_pick(feats, "destination_port", "dst_port"))
    bytes_fwd = _to_float(_pick(feats, "total_length_of_fwd_packets", default=0.0)) or 0.0
    bytes_bwd = _to_float(_pick(feats, "total_length_of_bwd_packets", default=0.0)) or 0.0
    src_file = _pick(raw, "source_file", default="CIC-IDS2017")
    eid = str(_pick(raw, "event_id", default=f"flow-{uuid.uuid4().hex[:8]}"))

    # Note: CIC-IDS2017 demo JSON contains flow statistics without src/dst IP fields.
    # We deliberately do NOT invent fake IP addresses for real CIC-IDS2017 records.
    return NormalizedEvent(
        event_id=eid,
        timestamp=_parse_timestamp(_pick(raw, "timestamp")),
        source=LogSourceType.NETWORK_FLOW,
        event_type=event_type,
        action="classified" if not is_benign else "allow",
        severity=sev,
        confidence=0.92 if not is_benign else 0.96,
        src_ip=_pick(feats, "src_ip", "source_ip"),
        dst_ip=_pick(feats, "dst_ip", "destination_ip"),
        src_port=src_port,
        dst_port=dst_port,
        protocol=str(_pick(feats, "protocol", default="TCP")),
        host=_pick(raw, "host", default=None),
        bytes_out=bytes_fwd,
        bytes_in=bytes_bwd,
        message=f"CIC-IDS2017 flow ({src_file}) labeled '{gt}' on port {dst_port or 'N/A'}",
        provenance=str(_pick(raw, "data_provenance", default=default_provenance or "real_cicids2017_csv")),
        is_benign=is_benign,
        raw=raw,
    )


def normalize_event(
    raw: Dict[str, Any],
    default_source: Optional[str] = None,
    default_provenance: str = "api_ingest",
) -> NormalizedEvent:
    """Normalize a single heterogeneous raw telemetry dictionary into NormalizedEvent."""
    source = detect_log_source(raw, default_source=default_source)

    warnings: List[str] = []
    if source == LogSourceType.NETWORK_FLOW:
        return _normalize_cicids_flow(raw, default_provenance)

    ts = _parse_timestamp(
        _pick(raw, "timestamp", "ts", "time", "Stime", "start_time", "UtcTime", "EventTime", "@timestamp"),
        warnings=warnings,
    )
    if source == LogSourceType.UNKNOWN:
        warnings.append("Could not infer telemetry source from fields; marked as unknown.")
    eid = str(_pick(raw, "event_id", "id", "EventRecordID", default=f"{source.value}-{uuid.uuid4().hex[:8]}"))
    src_ip = _pick(raw, "src_ip", "srcip", "source_ip", "client_ip", "SourceIp", "IpAddress")
    dst_ip = _pick(raw, "dst_ip", "dstip", "dest_ip", "destination_ip", "DestinationIp")
    src_port = _to_int(_pick(raw, "src_port", "sport", "SourcePort"))
    dst_port = _to_int(_pick(raw, "dst_port", "dsport", "dport", "dest_port", "DestinationPort"))
    protocol = _pick(raw, "protocol", "proto", "Protocol")
    host = _pick(raw, "host", "hostname", "Computer", "Hostname", "device_name", "asset")
    target_host = _pick(raw, "target_host", "dst_host", "dest_host", "WorkstationName")
    user = _pick(raw, "user", "username", "AccountName", "TargetUserName", "User", "actor")
    process_name = _pick(raw, "process_name", "process", "Image", "NewProcessName")
    parent_process = _pick(raw, "parent_process", "ParentImage", "ParentProcessName")
    command_line = _pick(raw, "command_line", "CommandLine", "cmdline")
    domain = _pick(raw, "domain", "query", "qname", "dns_query", "rrname", "QueryName")
    bytes_out = _to_float(_pick(raw, "bytes_out", "sbytes", "bytes_sent", "tx_bytes"))
    bytes_in = _to_float(_pick(raw, "bytes_in", "dbytes", "bytes_received", "rx_bytes"))
    action = str(_pick(raw, "action", "result", "auth_result", "verdict", default="observed")).lower()
    provenance = str(_pick(raw, "provenance", "data_provenance", default=default_provenance))
    gt_stage = _pick(raw, "ground_truth_stage")
    gt_mitre = _pick(raw, "ground_truth_mitre")

    event_type = str(_pick(raw, "event_type", "type", "attack_cat", "category", "alert_type", default="generic_event")).lower()
    is_benign = bool(_pick(raw, "is_benign", default=False))
    severity_raw = _pick(raw, "severity", "level", "priority")

    if source == LogSourceType.MORDOR:
        win_eid = _to_int(_pick(raw, "EventID", "event_id_win"))
        inferred_type, inferred_sev, inferred_benign = _infer_mordor_event_type(win_eid, raw)
        if event_type == "generic_event":
            event_type = inferred_type
        if not severity_raw:
            severity_raw = inferred_sev
        if "is_benign" not in raw:
            is_benign = inferred_benign
    elif source == LogSourceType.UNSW_NB15:
        attack_cat = str(_pick(raw, "attack_cat", default="Normal")).strip()
        is_benign = attack_cat.lower() in {"normal", "benign", ""}
        if event_type == "generic_event":
            event_type = "benign_flow" if is_benign else attack_cat.lower().replace(" ", "_")
        if not severity_raw:
            severity_raw = "LOW" if is_benign else "HIGH"

    # Normalize common aliases for benign traffic
    if event_type in {"benign", "normal", "routine_dns", "routine_traffic", "benign_flow"}:
        is_benign = True

    severity = _normalize_severity(severity_raw, is_benign=is_benign)
    confidence = _to_float(_pick(raw, "confidence", "confidence_score", default=0.80))
    confidence = max(0.0, min(1.0, confidence if confidence is not None else 0.80))

    message = str(_pick(raw, "message", "description", "summary", default=""))
    if not message:
        parts = [f"{source.value.upper()} {event_type}"]
        if src_ip and dst_ip:
            parts.append(f"{src_ip} -> {dst_ip}")
        elif host:
            parts.append(f"on {host}")
        if domain:
            parts.append(f"query={domain}")
        if user:
            parts.append(f"user={user}")
        if process_name:
            parts.append(f"proc={process_name}")
        message = " | ".join(parts)

    return NormalizedEvent(
        event_id=eid,
        timestamp=ts,
        source=source,
        event_type=event_type,
        action=action,
        severity=severity,
        confidence=confidence,
        src_ip=str(src_ip).strip() if src_ip else None,
        dst_ip=str(dst_ip).strip() if dst_ip else None,
        src_port=src_port,
        dst_port=dst_port,
        protocol=str(protocol).upper() if protocol else None,
        host=str(host).strip() if host else None,
        target_host=str(target_host).strip() if target_host else None,
        user=str(user).strip() if user else None,
        process_name=str(process_name).strip() if process_name else None,
        parent_process=str(parent_process).strip() if parent_process else None,
        command_line=str(command_line).strip() if command_line else None,
        domain=str(domain).strip().lower() if domain else None,
        bytes_out=bytes_out,
        bytes_in=bytes_in,
        message=message,
        provenance=provenance,
        normalisation_warnings=warnings,
        is_benign=is_benign,
        ground_truth_stage=str(gt_stage) if gt_stage else None,
        ground_truth_mitre=str(gt_mitre) if gt_mitre else None,
        raw=raw,
    )


def load_unsw_nb15_records(records: List[Dict[str, Any]]) -> List[NormalizedEvent]:
    """Reusable adapter normalizing UNSW-NB15 CSV/JSON records without fabricating missing fields."""
    return normalize_events(records, default_source="unsw_nb15", default_provenance="unsw_nb15_dataset")


def load_mordor_records(records: List[Dict[str, Any]]) -> List[NormalizedEvent]:
    """Reusable adapter normalizing Mordor Windows Security/Sysmon JSON records."""
    return normalize_events(records, default_source="mordor", default_provenance="mordor_dataset")


def normalize_events(
    raw_events: List[Dict[str, Any]],
    default_source: Optional[str] = None,
    default_provenance: str = "api_ingest",
) -> List[NormalizedEvent]:
    """Batch normalize heterogeneous telemetry events ordered chronologically."""
    normalized = [
        normalize_event(ev, default_source=default_source, default_provenance=default_provenance)
        for ev in raw_events
        if isinstance(ev, dict)
    ]
    normalized.sort(key=lambda e: e.timestamp)
    return normalized
