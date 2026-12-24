"""Evidence-based multi-source MITRE ATT&CK Enterprise tagging engine.

Reuses verified techniques from aegis/intelligence/attack_mapping.py when available
and extends coverage strictly with official MITRE ATT&CK v14.1 Enterprise IDs for
multi-source SOC events (firewall, authentication, DNS, endpoint, lateral movement,
and exfiltration).
"""

from typing import Any, Dict, List, Tuple

from aegis.correlation.schemas import KillChainStage, MitreTag, NormalizedEvent

# Verified MITRE ATT&CK Enterprise v14.1 Catalog subset
VERIFIED_MITRE_CATALOG: Dict[str, Dict[str, str]] = {
    "T1046": {
        "technique_name": "Network Service Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "stage": KillChainStage.RECONNAISSANCE.value,
    },
    "T1190": {
        "technique_name": "Exploit Public-Facing Application",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "stage": KillChainStage.INITIAL_ACCESS.value,
    },
    "T1078": {
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "stage": KillChainStage.INITIAL_ACCESS.value,
    },
    "T1110": {
        "technique_name": "Brute Force",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "stage": KillChainStage.CREDENTIAL_ACCESS.value,
    },
    "T1110.001": {
        "technique_name": "Brute Force: Password Guessing",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "stage": KillChainStage.CREDENTIAL_ACCESS.value,
    },
    "T1003": {
        "technique_name": "OS Credential Dumping",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "stage": KillChainStage.CREDENTIAL_ACCESS.value,
    },
    "T1059": {
        "technique_name": "Command and Scripting Interpreter",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "stage": KillChainStage.EXECUTION.value,
    },
    "T1059.001": {
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "stage": KillChainStage.EXECUTION.value,
    },
    "T1548": {
        "technique_name": "Abuse Elevation Control Mechanism",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
        "stage": KillChainStage.PRIVILEGE_ESCALATION.value,
    },
    "T1087": {
        "technique_name": "Account Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "stage": KillChainStage.DISCOVERY.value,
    },
    "T1021": {
        "technique_name": "Remote Services",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "stage": KillChainStage.LATERAL_MOVEMENT.value,
    },
    "T1021.002": {
        "technique_name": "Remote Services: SMB/Windows Admin Shares",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "stage": KillChainStage.LATERAL_MOVEMENT.value,
    },
    "T1071": {
        "technique_name": "Application Layer Protocol",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "stage": KillChainStage.COMMAND_AND_CONTROL.value,
    },
    "T1071.001": {
        "technique_name": "Application Layer Protocol: Web Protocols",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "stage": KillChainStage.COMMAND_AND_CONTROL.value,
    },
    "T1071.004": {
        "technique_name": "Application Layer Protocol: DNS",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "stage": KillChainStage.COMMAND_AND_CONTROL.value,
    },
    "T1572": {
        "technique_name": "Protocol Tunneling",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "stage": KillChainStage.COMMAND_AND_CONTROL.value,
    },
    "T1048": {
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
        "stage": KillChainStage.EXFILTRATION.value,
    },
    "T1041": {
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
        "stage": KillChainStage.EXFILTRATION.value,
    },
    "T1498": {
        "technique_name": "Network Denial of Service",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "stage": KillChainStage.IMPACT.value,
    },
    "T1498.001": {
        "technique_name": "Network Denial of Service: Direct Network Flood",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "stage": KillChainStage.IMPACT.value,
    },
}

# Attempt to merge any existing catalog entries from aegis.intelligence.attack_mapping
try:
    from aegis.intelligence.attack_mapping import MITRE_ATTACK_CATALOG as _EXISTING_CATALOG

    for _tid, _meta in _EXISTING_CATALOG.items():
        if _tid not in VERIFIED_MITRE_CATALOG:
            VERIFIED_MITRE_CATALOG[_tid] = {
                "technique_name": _meta["technique_name"],
                "tactic_id": _meta["tactic_id"],
                "tactic_name": _meta["tactic_name"],
                "stage": KillChainStage.UNCLASSIFIED.value,
            }
except Exception:
    pass


def _make_tag(
    tid: str,
    confidence: float,
    rationale: str,
    evidence: List[str],
    mapping_status: str = "observed",
    event_id: str = "",
) -> MitreTag:
    meta = VERIFIED_MITRE_CATALOG[tid]
    return MitreTag(
        technique_id=tid,
        technique_name=meta["technique_name"],
        tactic_id=meta["tactic_id"],
        tactic_name=meta["tactic_name"],
        kill_chain_stage=meta["stage"],
        confidence=round(confidence, 2),
        mapping_status=mapping_status,
        event_id=event_id or None,
        rationale=rationale,
        evidence=evidence,
    )


def tag_event_with_mitre(event: NormalizedEvent) -> Tuple[List[MitreTag], str]:
    """Tag a NormalizedEvent using deterministic evidence-based rules.

    Returns:
        (mitre_tags, primary_kill_chain_stage)
    """
    if event.is_benign:
        return [], KillChainStage.BENIGN.value

    et = (event.event_type or "").lower()
    cmd = (event.command_line or "").lower()
    proc = (event.process_name or "").lower()
    domain = (event.domain or "").lower()
    msg = (event.message or "").lower()

    tags: List[MitreTag] = []

    def add(tid: str, conf: float, rationale: str, ev: List[str], status: str = "observed") -> None:
        if all(t.technique_id != tid for t in tags):
            tags.append(_make_tag(tid, conf, rationale, ev, mapping_status=status, event_id=event.event_id))

    # 1. Reconnaissance / Port Scan
    if any(k in et for k in ("port_scan", "portscan", "recon", "probe", "scan")):
        add(
            "T1046",
            0.94,
            "Repeated connection probes across ports indicate Network Service Discovery.",
            [f"event_type={event.event_type}", f"dst_port={event.dst_port or 'multi'}"],
        )
    # 2. Credential Access / Brute Force
    elif any(k in et for k in ("brute", "auth_failed", "password_spray", "ssh_brute", "credential_stuff")):
        add(
            "T1110",
            0.93,
            "Repeated failed authentication events indicate Brute Force credential access.",
            [f"event_type={event.event_type}", f"user={event.user or 'unknown'}"],
        )
    # 3. Initial Access / Valid Account Login
    elif any(k in et for k in ("suspicious_login", "valid_account", "anomalous_logon", "vpn_login_anomaly")):
        add(
            "T1078",
            0.86,
            "Suspicious or anomalous authenticated session indicates Valid Accounts usage.",
            [f"user={event.user or 'unknown'}", f"src_ip={event.src_ip or 'unknown'}"],
        )
    # 4. Web Exploitation / Initial Access
    elif any(k in et for k in ("web_attack", "sqli", "xss", "exploit", "initial_access", "rce")):
        add(
            "T1190",
            0.90,
            "Malicious payload targeting public-facing service indicates Exploit Public-Facing Application.",
            [f"event_type={event.event_type}", f"dst_port={event.dst_port or 'web'}"],
        )
    # 5. Credential Dumping
    elif any(k in et for k in ("cred_dump", "lsass", "mimikatz", "credential_dump")) or "mimikatz" in cmd or "lsass" in cmd:
        add(
            "T1003",
            0.95,
            "Process activity accessing credential material matches OS Credential Dumping.",
            [f"process={event.process_name or 'unknown'}", f"cmd={event.command_line or 'redacted'}"],
        )
    # 6. Execution (PowerShell / Scripting)
    elif any(k in et for k in ("powershell", "encoded_command")) or ("powershell" in proc and any(f in cmd for f in ("-enc", "downloadstring", "iex", "bypass"))):
        add(
            "T1059.001",
            0.92,
            "Obfuscated or scripted PowerShell invocation matches T1059.001.",
            [f"process={event.process_name or 'powershell'}", f"host={event.host or 'unknown'}"],
        )
    elif any(k in et for k in ("process_exec", "suspicious_process", "script_exec", "execution")):
        add(
            "T1059",
            0.84,
            "Suspicious command/script interpreter execution observed on endpoint.",
            [f"process={event.process_name or 'unknown'}", f"host={event.host or 'unknown'}"],
        )
    # 7. Privilege Escalation
    elif any(k in et for k in ("priv_esc", "privilege", "uac_bypass", "elevation", "sudo_abuse")):
        add(
            "T1548",
            0.85,
            "Privilege elevation event matches Abuse Elevation Control Mechanism.",
            [f"user={event.user or 'unknown'}", f"host={event.host or 'unknown'}"],
        )
    # 8. Internal Discovery
    elif any(k in et for k in ("account_discovery", "ad_enum", "whoami", "net_discovery")) or "net group" in cmd or "whoami" in cmd:
        add(
            "T1087",
            0.82,
            "Account or directory enumeration command matches Account Discovery.",
            [f"host={event.host or 'unknown'}", f"event_type={event.event_type}"],
        )
    # 9. Lateral Movement (RDP/SMB/WinRM)
    elif any(k in et for k in ("lateral", "smb_pivot", "psexec", "wmi_exec", "remote_logon", "rdp_pivot")):
        tid = "T1021.002" if ("smb" in et or "psexec" in et or event.dst_port == 445) else "T1021"
        add(
            tid,
            0.90,
            "East-west remote service logon or admin share pivot matches Remote Services.",
            [f"src={event.src_ip or event.host or 'unknown'}", f"dst={event.target_host or event.dst_ip or 'unknown'}"],
        )
    # 10. DNS C2 / Tunneling
    elif any(k in et for k in ("dns_tunnel", "tunnel", "dns_exfil_tunnel")):
        add(
            "T1572",
            0.88,
            "Anomalous DNS entropy or payload volume indicates Protocol Tunneling.",
            [f"domain={event.domain or 'unknown'}", f"source={event.source.value}"],
        )
    elif any(k in et for k in ("dns_c2", "dga", "c2_dns", "suspicious_dns")) or (event.source.value == "dns" and any(k in domain for k in ("c2", "beacon", "evil", "dga", "exfil"))):
        add(
            "T1071.004",
            0.91,
            "Periodic or suspicious DNS query pattern matches Application Layer Protocol: DNS.",
            [f"domain={event.domain or 'unknown'}", f"src_ip={event.src_ip or 'unknown'}"],
        )
    # 11. Exfiltration
    elif any(k in et for k in ("exfil", "data_theft", "large_upload", "archive_upload")):
        tid = "T1041" if "c2" in et else "T1048"
        add(
            tid,
            0.89,
            "High-volume outbound data transfer to external destination indicates Exfiltration.",
            [f"bytes_out={event.bytes_out or 0}", f"dst_ip={event.dst_ip or event.domain or 'external'}"],
        )
    # 12. Botnet / Web C2
    elif any(k in et for k in ("botnet", "beacon", "c2", "command_and_control")):
        add(
            "T1071.001" if event.dst_port in (80, 443, 8080) else "T1071",
            0.89,
            "Structured outbound beaconing pattern matches Application Layer Protocol C2.",
            [f"event_type={event.event_type}", f"dst={event.dst_ip or event.domain or 'unknown'}"],
        )
    # 13. DoS / DDoS Impact
    elif any(k in et for k in ("dos", "ddos", "flood", "hulk", "slowloris")):
        add(
            "T1498",
            0.93,
            "Volumetric traffic spike matches Network Denial of Service.",
            [f"event_type={event.event_type}", f"dst_port={event.dst_port or 'any'}"],
        )
    # 14. Infiltration fallback (inferred/possible when explicit flow label lacks command detail)
    elif "infiltration" in et or "infiltration" in msg:
        add(
            "T1071",
            0.74,
            "Multi-stage internal/external anomalous activity associated with intrusion channel.",
            [f"event_type={event.event_type}"],
            status="inferred",
        )

    primary_stage = tags[0].kill_chain_stage if tags else KillChainStage.UNCLASSIFIED.value
    event.mitre_tags = tags
    event.kill_chain_stage = primary_stage
    return tags, primary_stage


def get_mitre_catalog_summary() -> Dict[str, Any]:
    """Return metadata for the verified correlation MITRE ATT&CK catalog."""
    return {
        "catalog_version": "v14.1 Enterprise",
        "technique_count": len(VERIFIED_MITRE_CATALOG),
        "techniques": [
            {"technique_id": tid, **meta}
            for tid, meta in sorted(VERIFIED_MITRE_CATALOG.items())
        ],
    }
