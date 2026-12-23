"""MITRE ATT&CK technique mapping for SentinelDLP cyber threats, deception, and data leakage signals."""

from __future__ import annotations

from typing import Any

MITRE_CATALOG: dict[str, dict[str, str]] = {
    "T1052.001": {"id": "T1052.001", "name": "Exfiltration Over Physical Medium: USB", "tactic": "Exfiltration"},
    "T1567": {"id": "T1567", "name": "Exfiltration Over Web Service", "tactic": "Exfiltration"},
    "T1071.004": {"id": "T1071.004", "name": "Application Layer Protocol: DNS Tunneling", "tactic": "Command and Control"},
    "T1486": {"id": "T1486", "name": "Data Encrypted for Impact (Ransomware)", "tactic": "Impact"},
    "T1490": {"id": "T1490", "name": "Inhibit System Recovery (Shadow Copy Wipe)", "tactic": "Impact"},
    "T1059.001": {"id": "T1059.001", "name": "Command & Scripting Interpreter: PowerShell", "tactic": "Execution"},
    "T1055": {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion / Privilege Escalation"},
    "T1566": {"id": "T1566", "name": "Phishing & Brand Impersonation", "tactic": "Initial Access"},
    "T1110": {"id": "T1110", "name": "Brute Force / Credential Stuffing", "tactic": "Credential Access"},
    "T1552.001": {"id": "T1552.001", "name": "Unsecured Credentials in Files", "tactic": "Credential Access"},
    "T1548": {"id": "T1548", "name": "Abuse Elevation Control / Privilege Escalation", "tactic": "Privilege Escalation"},
    "T1219": {"id": "T1219", "name": "Remote Access Software", "tactic": "Command and Control"},
    "T1036.005": {"id": "T1036.005", "name": "Masquerading: Double Ext / Renamed File", "tactic": "Defense Evasion"},
    "T1005": {"id": "T1005", "name": "Data from Local System / Canary Honeyfile", "tactic": "Collection"},
    "T1115": {"id": "T1115", "name": "Clipboard Data", "tactic": "Collection"},
    "T1020": {"id": "T1020", "name": "Automated Exfiltration / Bulk File Copy", "tactic": "Exfiltration"},
}


def map_signals_to_mitre(
    *,
    event_type: str = "",
    source_channel: str = "",
    policy_floors: list[str] | None = None,
    rule_ids: list[str] | None = None,
    text_hints: str = "",
) -> list[dict[str, str]]:
    """Map observed DLP/cyber rules cleanly to canonical MITRE ATT&CK technique entries."""
    matched_ids: list[str] = []

    def _add(tid: str) -> None:
        if tid in MITRE_CATALOG and tid not in matched_ids:
            matched_ids.append(tid)

    ev = (event_type or "").lower()
    ch = (source_channel or "").lower()
    floors = [str(f).lower() for f in (policy_floors or [])]
    rules = [str(r).lower() for r in (rule_ids or [])]
    blob = " ".join([ev, ch, *floors, *rules, (text_hints or "").lower()])

    if "usb" in ch or "usb" in ev or any("usb" in f for f in floors):
        _add("T1052.001")
    if "network" in ch or "cloud" in blob or "upload" in blob or "rclone" in blob:
        _add("T1567")
    if "dns_tunnel" in blob or "tunneling" in blob:
        _add("T1071.004")
    if "ransomware" in blob or "shadow" in blob or "vssadmin" in blob:
        _add("T1486")
        _add("T1490")
    if "powershell" in blob or "lolbin" in blob or "encodedcommand" in blob:
        _add("T1059.001")
    if "injection" in blob or "virtualallocex" in blob:
        _add("T1055")
    if "phish" in blob or "typosquat" in blob or "urlhaus" in blob or "link" in ch:
        _add("T1566")
    if "brute" in blob or "failed_login" in blob or "account_compromise" in blob:
        _add("T1110")
    if "private_key" in blob or "credential" in blob or "api_key" in blob:
        _add("T1552.001")
    if "privilege_escalation" in blob or "localgroup" in blob:
        _add("T1548")
    if "remote_access" in blob or "anydesk" in blob or "teamviewer" in blob or "ngrok" in blob:
        _add("T1219")
    if "double_ext" in blob or "extension_mismatch" in blob or "renamed_sensitive" in blob:
        _add("T1036.005")
    if "honeyfile" in blob or "decoy" in blob or "pii" in blob:
        _add("T1005")
    if "clipboard" in ch or "clipboard" in ev:
        _add("T1115")
    if "bulk" in blob:
        _add("T1020")

    return [MITRE_CATALOG[tid] for tid in matched_ids[:8]]
