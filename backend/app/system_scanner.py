"""Local system, process, network socket, startup, USB, and URL/link threat & prevention scanner."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import string
import sys
from typing import Any
from urllib.parse import unquote, urlparse

import psutil

from app.threat_intel import (
    detect_brand_typosquatting,
    inspect_domain_dns_and_tls,
    is_any_official_domain,
    lookup_urlhaus_url_or_host,
    should_run_live_network_intel,
)
from app.threat_scanner import MAX_SCAN_FILE_BYTES, scan_uploaded_file_bytes

SUSPICIOUS_PORTS = frozenset({21, 22, 23, 873, 989, 990, 1337, 4444, 5555, 6667, 31337})
WATCHED_TRANSFER_PROCESSES = frozenset(
    {"filezilla.exe", "winscp.exe", "rclone.exe", "7z.exe", "7zfm.exe", "winrar.exe", "ftp.exe"}
)
PROTECTED_OS_PROCESSES = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "svchost.exe",
        "explorer.exe",
        "dwm.exe",
        "sihost.exe",
        "taskhostw.exe",
        "python.exe",
        "pythonw.exe",
        "uvicorn.exe",
    }
)

SUSPICIOUS_CMDLINE_PATTERNS: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    (
        "proc_lolbin_encoded_exec",
        "Obfuscated PowerShell / Living-off-the-Land Execution",
        88,
        re.compile(
            r"(powershell(\.exe)?[^\n]{0,80}(-enc\b|-encodedcommand\b)|"
            r"frombase64string\s*\(|invoke-expression|\biex\s*\(|"
            r"certutil(\.exe)?\s+-urlcache|bitsadmin(\.exe)?\s+/transfer|"
            r"mshta(\.exe)?\s+https?://|regsvr32(\.exe)?\s+/s\s+/u\s+/i:)",
            re.IGNORECASE,
        ),
    ),
    (
        "proc_ransomware_recovery_disable",
        "Ransomware Recovery / Shadow Copy Tampering",
        95,
        re.compile(
            r"(vssadmin(\.exe)?\s+delete\s+shadows|wbadmin\s+delete|bcdedit\s+/set\s+\{default\}\s+recoveryenabled\s+no)",
            re.IGNORECASE,
        ),
    ),
    (
        "proc_reverse_shell",
        "Reverse Shell / Remote Interactive Socket",
        92,
        re.compile(
            r"(bash\s+-i\s+>&\s*/dev/tcp/|\bnc(at)?\b[^\n]{0,40}\s+-e\s+)",
            re.IGNORECASE,
        ),
    ),
)

SUSPICIOUS_TLDS = frozenset({".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".top", ".click", ".xyz", ".work"})
DANGEROUS_LINK_EXTS = (".exe", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".scr", ".dll", ".msi", ".iso", ".apk")
PHISHING_BRAND_HINTS = ("paypal", "microsoft", "office365", "google", "sbi", "hdfc", "icici", "uidai", "aadhaar", "verify-login", "secure-update")
URL_ATTACK_PARAM_RE = re.compile(r"(<script\b|javascript:|onerror=|onload=|\bunion\s+select\b|\.\./|\bcmd=|powershell\b)", re.IGNORECASE)
IPV4_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def scan_url_for_threats(
    url_input: str,
    *,
    check_live_intel: bool = True,
    live_intel_enabled: bool = True,
) -> dict[str, Any]:
    """Scan a URL/link for phishing, typosquatting, SSRF, payloads, DNS/TLS validity, and URLhaus IOCs."""
    raw = url_input.strip()
    if not raw:
        raise ValueError("URL / link cannot be empty.")

    lower = raw.lower()
    decoded = unquote(raw)
    findings: list[dict[str, Any]] = []

    if lower.startswith(("javascript:", "vbscript:", "data:text/html")):
        findings.append(
            {
                "rule_id": "link_active_script_scheme",
                "category": "XSS / Script Execution Link",
                "severity": "critical",
                "points": 90,
                "title": "Executable script URI scheme detected",
                "detail": "Link uses javascript:, vbscript:, or data:text/html instead of safe https:// navigation.",
            }
        )
    elif lower.startswith(("file://", "\\\\")):
        findings.append(
            {
                "rule_id": "link_local_unc_smb_leak",
                "category": "NTLM / Local File Exfiltration Link",
                "severity": "high",
                "points": 72,
                "title": "Local file:// or UNC SMB share link",
                "detail": "UNC/file links can trigger SMB NTLM hash theft or unsafe local file execution.",
            }
        )

    parsed = urlparse(raw if "://" in raw or lower.startswith(("javascript:", "vbscript:", "data:", "file:", "\\\\")) else f"https://{raw}")
    host = (parsed.hostname or "").lower()
    path_q = f"{parsed.path or ''} {parsed.query or ''}".lower()

    if "@" in (parsed.netloc or ""):
        findings.append(
            {
                "rule_id": "link_userinfo_at_spoof",
                "category": "Phishing / Authority Spoofing",
                "severity": "critical",
                "points": 85,
                "title": "URL contains '@' authority trick to mask real destination",
                "detail": f"Actual target host is '{host or 'hidden'}' behind the '@' delimiter.",
            }
        )

    if host in ("169.254.169.254", "metadata.google.internal") or host.startswith("169.254."):
        findings.append(
            {
                "rule_id": "link_cloud_imds_ssrf",
                "category": "SSRF / Cloud Credential Theft",
                "severity": "critical",
                "points": 92,
                "title": "Cloud instance metadata SSRF target",
                "detail": "Targets cloud metadata service IP/host to harvest IAM credentials.",
            }
        )
    elif host and (IPV4_HOST_RE.match(host) or host.startswith("0x")):
        findings.append(
            {
                "rule_id": "link_raw_ip_host",
                "category": "Suspicious Direct-IP Host",
                "severity": "high",
                "points": 62,
                "title": f"URL connects directly to raw/obfuscated IP ({host})",
                "detail": "Direct IP URLs often host staging C2 payloads without legitimate domain identity.",
            }
        )

    if "xn--" in host:
        findings.append(
            {
                "rule_id": "link_punycode_homograph",
                "category": "Phishing / IDN Homograph",
                "severity": "high",
                "points": 70,
                "title": "Internationalized Punycode (xn--) domain detected",
                "detail": f"Domain '{host}' may use lookalike Unicode characters to impersonate trusted sites.",
            }
        )

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        findings.append(
            {
                "rule_id": "link_high_risk_tld",
                "category": "Suspicious Phishing / Malware TLD",
                "severity": "medium",
                "points": 45,
                "title": f"High-abuse domain extension in '{host}'",
                "detail": "Domain uses a TLD frequently associated with phishing campaigns or malware droppers.",
            }
        )

    if host and not is_any_official_domain(host) and any(brand in path_q or brand in host.split(".")[0] for brand in PHISHING_BRAND_HINTS):
        if host.count(".") >= 3 or any(host.endswith(tld) for tld in SUSPICIOUS_TLDS) or IPV4_HOST_RE.match(host):
            findings.append(
                {
                    "rule_id": "link_brand_impersonation",
                    "category": "Phishing / Brand Impersonation",
                    "severity": "high",
                    "points": 72,
                    "title": "Suspected login/brand impersonation URL",
                    "detail": f"Trusted brand/auth keyword combined with untrusted host structure '{host}'.",
                }
            )

    clean_path = (parsed.path or "").lower()
    if clean_path.endswith(DANGEROUS_LINK_EXTS):
        findings.append(
            {
                "rule_id": "link_executable_payload_download",
                "category": "Malware Payload Download Link",
                "severity": "critical",
                "points": 84,
                "title": "Direct executable or script download link",
                "detail": f"URL points directly to a dangerous file download path ({parsed.path}).",
            }
        )

    if URL_ATTACK_PARAM_RE.search(decoded):
        findings.append(
            {
                "rule_id": "link_embedded_exploit_query",
                "category": "Web Attack / Injection URL",
                "severity": "high",
                "points": 68,
                "title": "URL contains embedded script, SQLi, traversal, or shell command payload",
                "detail": "Malicious query/fragment parameter detected in link.",
            }
        )

    if parsed.scheme == "http" and any(k in lower for k in ("login", "password", "otp", "aadhaar", "bank")):
        findings.append(
            {
                "rule_id": "link_insecure_http_credentials",
                "category": "Insecure Transport / Phishing",
                "severity": "medium",
                "points": 42,
                "title": "Sensitive authentication/banking link uses unencrypted HTTP",
                "detail": "Legitimate credential flows require HTTPS encryption.",
            }
        )

    typo = detect_brand_typosquatting(host)
    if typo is not None:
        findings.append(
            {
                "rule_id": "link_brand_typosquatting",
                "category": "Phishing / Lookalike Domain",
                "severity": "critical",
                "points": 86,
                "title": f"Brand impersonation / typosquatting ({typo['brand']})",
                "detail": typo["reason"],
            }
        )

    intel_sources = ["Static Heuristic Engine", "Brand Typosquat & Homoglyph Matcher"]
    dns_tls: dict[str, Any] = {}
    if should_run_live_network_intel(requested=check_live_intel, configured=live_intel_enabled) and host not in ("(none)", "localhost"):
        intel_sources.append("Public DNS & TLS Certificate Check")
        dns_tls = inspect_domain_dns_and_tls(host, parsed.scheme or "https")
        if dns_tls.get("tls_checked") and dns_tls.get("tls_valid") is False:
            findings.append(
                {
                    "rule_id": "link_invalid_tls_certificate",
                    "category": "Untrusted / Invalid HTTPS Certificate",
                    "severity": "high",
                    "points": 64,
                    "title": "TLS / SSL certificate verification failed",
                    "detail": dns_tls.get("tls_error") or "Self-signed, expired, or hostname-mismatched certificate.",
                }
            )
        if not dns_tls.get("private_ip_blocked"):
            urlhaus_hit = lookup_urlhaus_url_or_host(raw, host)
            intel_sources.append("abuse.ch URLhaus")
            if urlhaus_hit is not None:
                findings.append(
                    {
                        "rule_id": "link_urlhaus_threat_intel_hit",
                        "category": "Real Threat-Intel Match (URLhaus)",
                        "severity": "critical",
                        "points": 96,
                        "title": f"Flagged by {urlhaus_hit['source']}: {urlhaus_hit['threat']}",
                        "detail": f"Status: {urlhaus_hit.get('status')} | Tags: {', '.join(urlhaus_hit.get('tags') or []) or 'none'}",
                    }
                )

    max_pts = max((int(f["points"]) for f in findings), default=0)
    extra = min(15, max(0, len(findings) - 1) * 6) if findings else 0
    score = min(100, max_pts + extra)
    verdict = "malicious" if score >= 70 else ("suspicious" if score >= 35 else "clean")
    severity = "critical" if score >= 80 else ("high" if score >= 60 else ("medium" if score >= 42 else "low"))
    category = findings[0]["category"] if findings else "Safe Link"
    recommendation = (
        "BLOCK / DO NOT OPEN this link. Warn the user and purge from messages/documents."
        if verdict == "malicious"
        else (
            "Verify sender authenticity in a sandbox before opening."
            if verdict == "suspicious"
            else "No phishing, typosquatting, TLS failure, or URLhaus malware indicators detected."
        )
    )
    return {
        "url": raw[:500],
        "host": host or "(none)",
        "scheme": parsed.scheme or "unknown",
        "verdict": verdict,
        "severity": severity,
        "threat_score": score,
        "threat_category": category,
        "findings": findings,
        "intel_sources": intel_sources,
        "dns_tls": dns_tls,
        "recommendation": recommendation,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


def list_removable_usb_drives() -> list[str]:
    """Enumerate Windows DRIVE_REMOVABLE drive letters safely using Win32 kernel32."""
    if sys.platform != "win32":
        return []
    import ctypes

    kernel32 = getattr(ctypes, "windll", None)
    if kernel32 is None:
        return []
    mask = kernel32.kernel32.GetLogicalDrives()
    drives: list[str] = []
    for idx, letter in enumerate(string.ascii_uppercase):
        if mask & (1 << idx):
            root = f"{letter}:\\"
            if kernel32.kernel32.GetDriveTypeW(root) == 2:
                drives.append(f"{letter}:")
    return drives


def _inspect_processes() -> tuple[int, list[dict[str, Any]]]:
    """Inspect active host processes for LOLBin attack commands, temp binaries, and transfer tools."""
    scanned = 0
    flagged: list[dict[str, Any]] = []
    current_pid = os.getpid()

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        scanned += 1
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "").strip()
            name_lower = name.lower()
            exe_path = str(info.get("exe") or "").strip()
            cmdline_list = info.get("cmdline") or []
            cmdline = " ".join(str(x) for x in cmdline_list) if cmdline_list else ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

        can_terminate = pid > 4 and pid != current_pid and name_lower not in PROTECTED_OS_PROCESSES

        # Skip command-line self-matches on the backend/agent Python test or uvicorn command itself
        if pid == current_pid:
            continue

        matched_rule = False
        for rule_id, category, score, pattern in SUSPICIOUS_CMDLINE_PATTERNS:
            if cmdline and pattern.search(cmdline):
                flagged.append(
                    {
                        "pid": pid,
                        "name": name or "unknown",
                        "exe_path": exe_path,
                        "cmdline_preview": cmdline[:180],
                        "rule_id": rule_id,
                        "category": category,
                        "severity": "critical" if score >= 80 else "high",
                        "threat_score": score,
                        "reason": f"Suspicious process command line matched {category}.",
                        "terminable": can_terminate,
                    }
                )
                matched_rule = True
                break

        if matched_rule:
            continue

        if name_lower in WATCHED_TRANSFER_PROCESSES:
            flagged.append(
                {
                    "pid": pid,
                    "name": name,
                    "exe_path": exe_path,
                    "cmdline_preview": cmdline[:180],
                    "rule_id": "proc_watched_transfer_tool",
                    "category": "Policy Flagged Transfer / Archiving Tool",
                    "severity": "high",
                    "threat_score": 72,
                    "reason": f"Watched data transfer/archiving tool '{name}' is actively running.",
                    "terminable": can_terminate,
                }
            )
            continue

        exe_lower = exe_path.lower()
        if exe_lower and any(
            frag in exe_lower for frag in ("\\appdata\\local\\temp\\", "\\users\\public\\", "/tmp/")
        ):
            flagged.append(
                {
                    "pid": pid,
                    "name": name or Path(exe_path).name,
                    "exe_path": exe_path,
                    "cmdline_preview": cmdline[:180],
                    "rule_id": "proc_temp_dir_execution",
                    "category": "Suspicious Execution Path",
                    "severity": "medium",
                    "threat_score": 58,
                    "reason": f"Process running directly from temporary/public folder: {exe_path}",
                    "terminable": can_terminate,
                }
            )

    return scanned, flagged


def _inspect_network_sockets() -> tuple[int, list[dict[str, Any]]]:
    """Inspect active TCP/UDP sockets for suspicious ports or external C2 connections."""
    scanned = 0
    flagged: list[dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return 0, []

    pid_name_cache: dict[int, str] = {}
    for c in conns:
        scanned += 1
        raddr = c.raddr
        laddr = c.laddr
        rport = int(raddr.port) if raddr else 0
        lport = int(laddr.port) if laddr else 0
        rip = str(raddr.ip) if raddr else ""
        pid = int(c.pid) if c.pid else 0

        suspicious = False
        reason = ""
        score = 50
        if rport in SUSPICIOUS_PORTS or lport in SUSPICIOUS_PORTS:
            suspicious = True
            port = rport if rport in SUSPICIOUS_PORTS else lport
            score = 78 if port in (4444, 1337, 31337, 6667) else 62
            reason = f"Socket active on flagged exfil/backdoor port {port}."
        elif c.status == "ESTABLISHED" and rip and not rip.startswith(("127.", "::1", "169.254.")):
            # Track external connections cleanly if using unencrypted non-web ports
            if rport not in (80, 443, 53, 8000):
                suspicious = True
                score = 55
                reason = f"Active non-standard external connection to {rip}:{rport}."

        if suspicious:
            if pid and pid not in pid_name_cache:
                try:
                    pid_name_cache[pid] = psutil.Process(pid).name()
                except Exception:
                    pid_name_cache[pid] = f"pid:{pid}"
            flagged.append(
                {
                    "pid": pid,
                    "process": pid_name_cache.get(pid, "system"),
                    "local": f"{laddr.ip}:{lport}" if laddr else "—",
                    "remote": f"{rip}:{rport}" if raddr else "LISTENING",
                    "status": str(c.status),
                    "severity": "high" if score >= 60 else "medium",
                    "threat_score": score,
                    "reason": reason,
                }
            )
    return scanned, flagged[:25]


def _inspect_windows_startup() -> tuple[int, list[dict[str, Any]]]:
    """Audit Windows Startup folders and HKCU Run entries for suspicious persistence."""
    items_checked = 0
    flagged: list[dict[str, Any]] = []
    if sys.platform != "win32":
        return 0, []

    appdata = os.environ.get("APPDATA", "")
    startup_dirs = [Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"] if appdata else []
    for sdir in startup_dirs:
        if not sdir.exists():
            continue
        for entry in sdir.iterdir():
            if not entry.is_file():
                continue
            items_checked += 1
            ext = entry.suffix.lower()
            if ext in (".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".js"):
                flagged.append(
                    {
                        "location": "Startup Folder",
                        "name": entry.name,
                        "target": str(entry),
                        "severity": "high",
                        "threat_score": 74,
                        "reason": f"Auto-start script ({ext}) found in Windows Startup folder.",
                    }
                )

    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\CurrentVersion\Run",
            0,
            winreg.KEY_READ,
        ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                    items_checked += 1
                    val_str = str(val)
                    lower_v = val_str.lower()
                    if any(tok in lower_v for tok in ("powershell", "mshta", "wscript", "cscript", "\\temp\\", ".vbs", ".ps1", ".bat")):
                        flagged.append(
                            {
                                "location": "HKCU\\...\\Run",
                                "name": str(name),
                                "target": val_str[:180],
                                "severity": "high",
                                "threat_score": 76,
                                "reason": "Suspicious script/command interpreter registered at user logon.",
                            }
                        )
                except OSError:
                    break
    except Exception:
        pass

    return items_checked, flagged


def run_host_security_sweep(
    *,
    protected_dirs: list[Path],
    max_files: int = 50,
    include_processes: bool = True,
    include_network: bool = True,
    include_startup: bool = True,
) -> dict[str, Any]:
    """Scan protected folders, running processes, active sockets, startup persistence, and USB drives."""
    files_scanned = 0
    flagged_files: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    for root in protected_dirs:
        if not root.exists():
            continue
        for candidate in root.rglob("*"):
            if files_scanned >= max_files:
                break
            if not candidate.is_file() or candidate.name.startswith("."):
                continue
            resolved_str = str(candidate.resolve())
            if resolved_str in seen_paths:
                continue
            seen_paths.add(resolved_str)
            try:
                size = candidate.stat().st_size
                if size == 0 or size > MAX_SCAN_FILE_BYTES:
                    continue
                data = candidate.read_bytes()
                res = scan_uploaded_file_bytes(file_name=candidate.name, data=data)
                files_scanned += 1
                if res["verdict"] != "clean":
                    flagged_files.append(
                        {
                            "file_name": res["file_name"],
                            "file_path": resolved_str,
                            "sha256": res["sha256"],
                            "magic_label": res["magic_label"],
                            "verdict": res["verdict"],
                            "severity": res["severity"],
                            "threat_score": res["threat_score"],
                            "threat_category": res["threat_category"],
                            "findings": res["findings"],
                            "recommendation": res["recommendation"],
                        }
                    )
            except Exception:
                continue

    proc_count, flagged_procs = _inspect_processes() if include_processes else (0, [])
    sock_count, flagged_socks = _inspect_network_sockets() if include_network else (0, [])
    startup_count, flagged_startup = _inspect_windows_startup() if include_startup else (0, [])
    usb_drives = list_removable_usb_drives()

    return {
        "files_scanned": files_scanned,
        "flagged_files": flagged_files,
        "processes_scanned": proc_count,
        "flagged_processes": flagged_procs,
        "sockets_scanned": sock_count,
        "flagged_sockets": flagged_socks,
        "startup_items_checked": startup_count,
        "flagged_startup": flagged_startup,
        "usb_drives": usb_drives,
    }


def terminate_flagged_process(pid: int) -> dict[str, Any]:
    """Terminate a verified suspicious/policy-flagged user-mode process safely."""
    current_pid = os.getpid()
    parent_pid = os.getppid()
    if pid <= 4 or pid in (current_pid, parent_pid):
        raise ValueError("Refusing to terminate protected system or SentinelDLP server process.")

    try:
        proc = psutil.Process(pid)
        name = proc.name()
        name_lower = name.lower()
        exe_path = ""
        cmdline = ""
        try:
            exe_path = proc.exe()
            cmdline = " ".join(proc.cmdline())
        except (psutil.AccessDenied, psutil.ZombieProcess):
            pass
    except psutil.NoSuchProcess as exc:
        raise ValueError(f"Process PID {pid} is no longer running.") from exc

    if name_lower in PROTECTED_OS_PROCESSES:
        raise ValueError(f"Refusing to terminate protected OS/runtime process '{name}'.")

    is_flagged = (
        name_lower in WATCHED_TRANSFER_PROCESSES
        or any(pat.search(cmdline) for _, _, _, pat in SUSPICIOUS_CMDLINE_PATTERNS)
        or any(frag in exe_path.lower() for frag in ("\\appdata\\local\\temp\\", "\\users\\public\\", "/tmp/"))
    )
    if not is_flagged:
        raise ValueError(
            f"Process '{name}' (PID {pid}) did not match an active threat or transfer-app rule."
        )

    proc.terminate()
    try:
        proc.wait(timeout=2.5)
    except psutil.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=1.5)

    return {
        "pid": pid,
        "name": name,
        "action": "process_terminated",
        "message": f"Terminated suspicious/flagged process '{name}' (PID {pid}).",
    }
