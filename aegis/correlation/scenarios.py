"""Reproducible correlation benchmark scenarios & real CIC-IDS2017 flow loader.

PROVENANCE DISCLOSURE:
  1. load_real_cicids_demo_flows() reads REAL CIC-IDS2017 records from data/real_demo_flows.json.
  2. build_synthetic_multisource_scenario() generates a clearly labeled SYNTHETIC multi-source
     enterprise SOC intrusion dataset (firewall + authentication + DNS + endpoint + benign noise)
     because raw UNSW-NB15 and Mordor datasets are not bundled in the repository.
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def load_real_cicids_demo_flows() -> List[Dict[str, Any]]:
    """Load real CIC-IDS2017 curated demo flows from data/real_demo_flows.json if present."""
    flows_path = PROJECT_ROOT / "data" / "real_demo_flows.json"
    if not flows_path.exists():
        return []
    try:
        with open(flows_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            return []
        base_ts = datetime(2026, 12, 24, 6, 0, 0, tzinfo=timezone.utc)
        enriched = []
        for idx, item in enumerate(data):
            rec = dict(item)
            rec.setdefault("timestamp", (base_ts + timedelta(seconds=idx * 25)).isoformat())
            rec["data_provenance"] = "real_cicids2017_csv"
            enriched.append(rec)
        return enriched
    except Exception:
        return []


def build_synthetic_multisource_scenario() -> List[Dict[str, Any]]:
    """Build a deterministic synthetic multi-source enterprise intrusion benchmark.

    Includes:
      - Chain A: Multi-stage APT-style intrusion (Firewall PortScan -> Auth BruteForce ->
        Valid Account Login -> Endpoint PowerShell -> Credential Dump -> Lateral SMB Pivot ->
        DNS C2 Beaconing -> External Exfiltration) with realistic alert bursts.
      - Chain B: Separate external DoS flood burst against web edge (Firewall + Network Flow).
      - Benign background noise (routine DNS lookups, normal logins, allow firewall events).
    """
    t0 = datetime(2026, 12, 24, 5, 10, 0, tzinfo=timezone.utc)
    events: List[Dict[str, Any]] = []
    prov = "synthetic_multisource_benchmark"

    def ts(offset_sec: int) -> str:
        return (t0 + timedelta(seconds=offset_sec)).isoformat()

    # --- Chain A: Multi-stage intrusion (attacker 198.51.100.44 -> edge-fw-01 -> ws-finance-04 -> dc-core-01) ---
    # Stage 1: Firewall PortScan burst (24 repeated alerts -> compresses to 1 cluster)
    for i in range(24):
        events.append({
            "event_id": f"fw-scan-{i+1:03d}",
            "timestamp": ts(i * 4),
            "source": "firewall",
            "event_type": "port_scan",
            "action": "blocked",
            "severity": "MEDIUM",
            "confidence": 0.91,
            "src_ip": "198.51.100.44",
            "dst_ip": "10.20.4.15",
            "dst_port": [22, 80, 443, 445, 3389, 8080][i % 6],
            "protocol": "TCP",
            "host": "edge-gw-01",
            "message": "External TCP SYN sweep detected targeting DMZ subnet 10.20.4.15",
            "provenance": prov,
            "ground_truth_stage": "RECONNAISSANCE",
            "ground_truth_mitre": "T1046",
        })

    # Stage 2: Authentication brute-force burst against svc_backup (18 failures -> 1 cluster)
    for i in range(18):
        events.append({
            "event_id": f"auth-bf-{i+1:03d}",
            "timestamp": ts(120 + i * 5),
            "source": "authentication",
            "event_type": "auth_failed",
            "action": "failure",
            "severity": "HIGH",
            "confidence": 0.93,
            "src_ip": "198.51.100.44",
            "dst_ip": "10.20.4.15",
            "host": "vpn-gw-01",
            "user": "svc_backup",
            "message": "Repeated failed SSH/VPN authentication for account svc_backup",
            "provenance": prov,
            "ground_truth_stage": "CREDENTIAL_ACCESS",
            "ground_truth_mitre": "T1110",
        })

    # Stage 3: Anomalous valid account login after brute-force
    events.append({
        "event_id": "auth-login-001",
        "timestamp": ts(230),
        "source": "authentication",
        "event_type": "suspicious_login",
        "action": "success",
        "severity": "HIGH",
        "confidence": 0.89,
        "src_ip": "198.51.100.44",
        "dst_ip": "10.20.4.15",
        "host": "ws-finance-04",
        "user": "svc_backup",
        "message": "Successful anomalous login for svc_backup immediately following brute-force burst",
        "provenance": prov,
        "ground_truth_stage": "INITIAL_ACCESS",
        "ground_truth_mitre": "T1078",
    })

    # Stage 4: Endpoint suspicious PowerShell execution (3 repeated child invocations)
    for i in range(3):
        events.append({
            "event_id": f"edr-ps-{i+1:03d}",
            "timestamp": ts(290 + i * 10),
            "source": "endpoint",
            "event_type": "powershell_encoded_command",
            "action": "alert",
            "severity": "HIGH",
            "confidence": 0.94,
            "host": "ws-finance-04",
            "user": "svc_backup",
            "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "parent_process": "cmd.exe",
            "command_line": "powershell.exe -nop -w hidden -enc JABjAGwAaQBlAG4AdAA=",
            "message": "Obfuscated PowerShell execution spawned by svc_backup on ws-finance-04",
            "provenance": prov,
            "ground_truth_stage": "EXECUTION",
            "ground_truth_mitre": "T1059.001",
        })

    # Stage 5: OS Credential Dumping attempt
    events.append({
        "event_id": "edr-cred-001",
        "timestamp": ts(360),
        "source": "endpoint",
        "event_type": "lsass_credential_dump",
        "action": "detected",
        "severity": "CRITICAL",
        "confidence": 0.96,
        "host": "ws-finance-04",
        "user": "svc_backup",
        "process_name": "rundll32.exe",
        "parent_process": "powershell.exe",
        "command_line": "rundll32.exe comsvcs.dll, MiniDump lsass.exe full",
        "message": "Memory access targeting lsass.exe credential store on ws-finance-04",
        "provenance": prov,
        "ground_truth_stage": "CREDENTIAL_ACCESS",
        "ground_truth_mitre": "T1003",
    })

    # Stage 6: Lateral movement over SMB to dc-core-01 (4 repeated events)
    for i in range(4):
        events.append({
            "event_id": f"edr-lat-{i+1:03d}",
            "timestamp": ts(440 + i * 12),
            "source": "endpoint",
            "event_type": "lateral_smb_pivot",
            "action": "alert",
            "severity": "CRITICAL",
            "confidence": 0.91,
            "src_ip": "10.20.4.15",
            "dst_ip": "10.20.1.10",
            "dst_port": 445,
            "host": "ws-finance-04",
            "target_host": "dc-core-01",
            "user": "svc_backup",
            "message": "East-west SMB admin share pivot from ws-finance-04 to dc-core-01",
            "provenance": prov,
            "ground_truth_stage": "LATERAL_MOVEMENT",
            "ground_truth_mitre": "T1021.002",
        })

    # Stage 7: Periodic DNS C2 beaconing (16 beacons -> 1 cluster)
    for i in range(16):
        events.append({
            "event_id": f"dns-c2-{i+1:03d}",
            "timestamp": ts(520 + i * 8),
            "source": "dns",
            "event_type": "dns_c2_beacon",
            "action": "observed",
            "severity": "HIGH",
            "confidence": 0.90,
            "src_ip": "10.20.1.10",
            "host": "dc-core-01",
            "domain": "sync-a9f3.beacon-telemetry.invalid",
            "protocol": "UDP",
            "dst_port": 53,
            "message": "Periodic high-entropy DNS TXT beacon to sync-a9f3.beacon-telemetry.invalid",
            "provenance": prov,
            "ground_truth_stage": "COMMAND_AND_CONTROL",
            "ground_truth_mitre": "T1071.004",
        })

    # Stage 8: Outbound Exfiltration burst over alternative port (6 transfers -> 1 cluster)
    for i in range(6):
        events.append({
            "event_id": f"fw-exfil-{i+1:03d}",
            "timestamp": ts(700 + i * 10),
            "source": "firewall",
            "event_type": "data_exfiltration",
            "action": "allowed",
            "severity": "CRITICAL",
            "confidence": 0.92,
            "src_ip": "10.20.1.10",
            "dst_ip": "203.0.113.88",
            "dst_port": 8443,
            "protocol": "TCP",
            "host": "dc-core-01",
            "bytes_out": 48_500_000,
            "message": "Anomalous outbound archive transfer (~48.5 MB) to external endpoint 203.0.113.88",
            "provenance": prov,
            "ground_truth_stage": "EXFILTRATION",
            "ground_truth_mitre": "T1048",
        })

    # --- Chain B: Separate edge DoS flood (attacker 192.0.2.77 -> web-edge-02) ---
    for i in range(30):
        events.append({
            "event_id": f"fw-dos-{i+1:03d}",
            "timestamp": ts(900 + i * 2),
            "source": "firewall",
            "event_type": "dos_flood",
            "action": "rate_limited",
            "severity": "HIGH",
            "confidence": 0.95,
            "src_ip": "192.0.2.77",
            "dst_ip": "10.30.0.22",
            "dst_port": 443,
            "protocol": "TCP",
            "host": "web-edge-02",
            "message": "Volumetric HTTP/SYN flood targeting public ingress web-edge-02",
            "provenance": prov,
            "ground_truth_stage": "IMPACT",
            "ground_truth_mitre": "T1498",
        })

    # --- Benign background noise (routine operations suppressed from incident chains) ---
    for i in range(18):
        events.append({
            "event_id": f"benign-dns-{i+1:03d}",
            "timestamp": ts(i * 35),
            "source": "dns",
            "event_type": "routine_dns",
            "action": "allow",
            "severity": "LOW",
            "confidence": 0.98,
            "src_ip": f"10.20.5.{10 + (i % 6)}",
            "host": f"ws-eng-0{1 + (i % 4)}",
            "domain": ["updates.microsoft.com", "github.com", "pypi.org"][i % 3],
            "is_benign": True,
            "message": "Routine DNS lookup",
            "provenance": prov,
        })
    for i in range(12):
        events.append({
            "event_id": f"benign-auth-{i+1:03d}",
            "timestamp": ts(50 + i * 45),
            "source": "authentication",
            "event_type": "benign",
            "action": "success",
            "severity": "LOW",
            "confidence": 0.97,
            "src_ip": f"10.20.5.{20 + (i % 4)}",
            "host": f"ws-hr-0{1 + (i % 3)}",
            "user": f"analyst_{1 + (i % 3)}",
            "is_benign": True,
            "message": "Routine employee SSO logon",
            "provenance": prov,
        })

    return events


def get_dataset_coverage_report(
    real_cicids_count: int = 0,
    external_cicids_count: int = 0,
    synthetic_count: int = 0,
    unsw_nb15_count: int = 0,
    mordor_count: int = 0,
) -> List[Dict[str, Any]]:
    """Return honest, transparent coverage status for required datasets."""
    cicids_count = real_cicids_count + external_cicids_count
    if external_cicids_count > 0:
        cicids_status = "LOADED_EXTERNAL"
        cicids_provenance = (
            "mixed_real_and_external_cicids2017"
            if real_cicids_count > 0
            else "external_cicids2017_file"
        )
        cicids_notes = (
            f"{real_cicids_count} bundled CIC-IDS2017 records and {external_cicids_count} caller-supplied "
            "records labeled CIC-IDS2017 were loaded. External dataset authenticity is not independently verified."
        )
    elif real_cicids_count > 0:
        cicids_status = "LOADED_REAL"
        cicids_provenance = "real_cicids2017_csv"
        cicids_notes = (
            "Real processed Parquet splits & trained RandomForest/IF/Autoencoder models exist in "
            "data/processed/ and models/real_cicids2017/. Raw >100MB CSVs excluded from Git. "
            "Real curated flows from data/real_demo_flows.json are normalized without fabricating IPs."
        )
    else:
        cicids_status = "PARTIAL_LOCAL"
        cicids_provenance = "real_cicids2017_csv"
        cicids_notes = (
            "Processed CIC-IDS2017 Parquet splits and trained models are present locally, but no "
            "CIC-IDS2017 telemetry records were included in this correlation run."
        )
    return [
        {
            "dataset": "CIC-IDS2017",
            "status": cicids_status,
            "provenance": cicids_provenance,
            "record_count": cicids_count,
            "notes": cicids_notes,
        },
        {
            "dataset": "Multi-Source Enterprise Intrusion Benchmark",
            "status": "LOADED_SYNTHETIC" if synthetic_count > 0 else "NOT_LOADED",
            "provenance": "synthetic_multisource_benchmark",
            "record_count": synthetic_count,
            "notes": (
                "Clearly labeled synthetic benchmark spanning firewall, authentication, DNS, and endpoint "
                "logs with ground-truth MITRE/stage labels and duplicate bursts for reproducible correlation evaluation."
            ),
        },
        {
            "dataset": "UNSW-NB15",
            "status": "LOADED_EXTERNAL" if unsw_nb15_count > 0 else "NOT_LOADED",
            "provenance": "unsw_nb15_external" if unsw_nb15_count > 0 else "external_dataset_required",
            "record_count": unsw_nb15_count,
            "notes": (
                "Records were loaded from a caller-supplied file labeled UNSW-NB15; dataset authenticity "
                "is not independently verified."
                if unsw_nb15_count > 0
                else "UNSW-NB15 dataset files are NOT bundled in this repository. Normalization adapter is "
                "implemented in aegis/correlation/normalizer.py (fields: srcip, sport, dsport, attack_cat)."
            ),
        },
        {
            "dataset": "Mordor (Security Datasets)",
            "status": "LOADED_EXTERNAL" if mordor_count > 0 else "NOT_LOADED",
            "provenance": "mordor_external" if mordor_count > 0 else "external_dataset_required",
            "record_count": mordor_count,
            "notes": (
                "Records were loaded from a caller-supplied file labeled Mordor; dataset authenticity "
                "is not independently verified."
                if mordor_count > 0
                else "Mordor Windows Security/Sysmon JSON datasets are NOT bundled in this repository. "
                "Normalization adapter is implemented for EventID 4624/4625/4672/4688/1/3/22."
            ),
        },
    ]
