"""Local system, process, network socket, startup, USB, and URL/link threat & prevention scanner."""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import string
import sys
import tempfile
from typing import Any
from urllib.parse import urlparse

import psutil

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.malware_rules import inspect_file_threats_static  # noqa: E402
from dlp_ml.url_rules import analyze_url_static  # noqa: E402

from app.threat_intel import (
    inspect_domain_dns_and_tls,
    lookup_urlhaus_url_or_host,
    should_run_live_network_intel,
)
from app.threat_scanner import MAX_SCAN_FILE_BYTES, scan_uploaded_file_bytes

SUSPICIOUS_PORTS = frozenset({21, 22, 23, 873, 989, 990, 1337, 4444, 5555, 6667, 31337})
WATCHED_TRANSFER_PROCESSES = frozenset(
    {"filezilla.exe", "winscp.exe", "rclone.exe", "7z.exe", "7zfm.exe", "winrar.exe", "ftp.exe"}
)
STRONG_VIRUS_RULES = frozenset(
    {
        "eicar_test_signature",
        "malware_eicar_test_signature",
        "double_extension_masquerading",
        "ransomware_shadow_wipe",
        "powershell_obfuscated_cradle",
        "reverse_shell_payload",
        "pe_process_injection_api",
        "script_webshell_backdoor",
        "binary_extension_mismatch",
        "pdf_javascript_launch",
        "pdf_active_exploit_tags",
        "ooxml_vba_macro_project",
        "office_vba_macro",
        "zip_embedded_executable",
        "rtf_embedded_ole_object",
        "threat_intel_malwarebazaar_hit",
        "threat_intel_virustotal_hit",
        "threat_intel_local_ioc_match",
    }
)
UNWANTED_CLUTTER_EXTS = frozenset(
    {".tmp", ".temp", ".bak", ".old", ".crdownload", ".part", ".dmp", ".chk"}
)
UNWANTED_EXACT_NAMES = frozenset({"thumbs.db", "desktop.ini", ".ds_store"})
UNWANTED_DOWNLOAD_CLUTTER_EXTS = frozenset({".tmp", ".crdownload", ".part", ".bak"})
UNWANTED_TEMP_EXTRA_EXTS = frozenset({".log", ".msi", ".cab"})
UNWANTED_PUA_KEYWORDS = (
    "utorrent",
    "bittorrent",
    "driver booster",
    "pc cleaner",
    "optimizer pro",
    "segurazo",
    "xmrig",
    "minerd",
    "nicehash",
    "adware",
    "toolbar",
)
SKIP_SCAN_DIR_NAMES = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "$recycle.bin", "system volume information"}
)
REMOTE_ACCESS_PROCESSES = frozenset(
    {"teamviewer.exe", "rustdesk.exe", "ngrok.exe", "ammyy.exe", "supremo.exe"}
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
    (
        "proc_privilege_escalation",
        "Privilege Escalation / Credential Tool Indicator",
        74,
        re.compile(
            r"(net\s+localgroup\s+administrators\b[^\n]{0,60}/add|runas(\.exe)?\s+/user:|"
            r"Image\s+File\s+Execution\s+Options|mimikatz|sekurlsa::logonpasswords)",
            re.IGNORECASE,
        ),
    ),
)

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

    static = analyze_url_static(raw)
    findings: list[dict[str, Any]] = list(static["findings"])
    host = str(static["host"])
    scheme_val = str(static["scheme"])

    intel_sources = ["Static Heuristic Engine", "Brand Typosquat & Homoglyph Matcher"]
    dns_tls: dict[str, Any] = {}
    if should_run_live_network_intel(requested=check_live_intel, configured=live_intel_enabled) and host not in ("(none)", "localhost"):
        intel_sources.append("Public DNS & TLS Certificate Check")
        dns_tls = inspect_domain_dns_and_tls(host, scheme_val if scheme_val != "unknown" else "https")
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
        "scheme": scheme_val or "unknown",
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

        if name_lower in REMOTE_ACCESS_PROCESSES:
            flagged.append(
                {
                    "pid": pid,
                    "name": name,
                    "exe_path": exe_path,
                    "cmdline_preview": cmdline[:180],
                    "rule_id": "proc_remote_access_indicator",
                    "category": "Watched Remote Access / Tunnel Indicator",
                    "severity": "medium",
                    "threat_score": 64,
                    "reason": f"Remote access / tunnel software '{name}' is running (verify authorization).",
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


def discover_safe_host_user_dirs(exclude_roots: list[Path] | None = None) -> list[tuple[str, Path]]:
    """Return existing user Downloads, Desktop, Documents, and Temp folders for thorough device scanning."""
    excluded = [p.resolve() for p in (exclude_roots or [])]
    candidates = [
        ("downloads", Path.home() / "Downloads"),
        ("desktop", Path.home() / "Desktop"),
        ("documents", Path.home() / "Documents"),
        ("temp", Path(tempfile.gettempdir())),
    ]
    out: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for scope, folder in candidates:
        try:
            resolved = folder.expanduser().resolve()
        except Exception:
            continue
        if not resolved.exists() or not resolved.is_dir():
            continue
        key = str(resolved).lower()
        if key in seen or any(resolved == ex for ex in excluded):
            continue
        seen.add(key)
        out.append((scope, resolved))
    return out


def _classify_unwanted_file(candidate: Path, *, scope: str, size: int) -> dict[str, Any] | None:
    """Identify safe unwanted temp clutter, Office lock files, incomplete downloads, or zero-byte junk."""
    name_lower = candidate.name.lower()
    ext = candidate.suffix.lower()

    if name_lower == ".gitkeep":
        return None

    if ext in UNWANTED_CLUTTER_EXTS or name_lower in UNWANTED_EXACT_NAMES or name_lower.startswith("~$"):
        auto_ok = scope in ("protected", "temp") or ext in UNWANTED_DOWNLOAD_CLUTTER_EXTS
        return {
            "category": "Temp / Junk / Lock Clutter",
            "reason": f"Unwanted leftover clutter ({ext or name_lower}) occupying {size} bytes.",
            "auto_removable": auto_ok,
        }

    if size == 0 and scope in ("protected", "temp"):
        return {
            "category": "Zero-Byte Junk File",
            "reason": "Empty 0-byte leftover file with no payload content.",
            "auto_removable": True,
        }

    if scope == "temp" and ext in UNWANTED_TEMP_EXTRA_EXTS:
        return {
            "category": "Temporary Cache / Log Junk",
            "reason": f"Temporary installer/log file ({ext}) in host Temp folder.",
            "auto_removable": True,
        }

    return None


def _collect_bounded_files(root: Path, *, scope: str, max_items: int) -> list[Path]:
    """Collect up to max_items files cleanly, keeping user-folder scans shallow and fast."""
    if not root.exists() or not root.is_dir():
        return []
    collected: list[Path] = []
    if scope == "protected":
        for candidate in root.rglob("*"):
            if len(collected) >= max_items:
                break
            if any(part.lower() in SKIP_SCAN_DIR_NAMES for part in candidate.parts):
                continue
            if candidate.is_file():
                collected.append(candidate)
        return collected

    # User folders (Downloads / Desktop / Documents / Temp): shallow depth (root + 1 subfolder) sorted newest-first
    entries: list[tuple[float, Path]] = []
    try:
        for child in root.iterdir():
            try:
                if child.is_symlink() or child.name.lower() in SKIP_SCAN_DIR_NAMES:
                    continue
                if child.is_file():
                    entries.append((child.stat().st_mtime, child))
                elif child.is_dir():
                    sub_count = 0
                    for sub in child.iterdir():
                        try:
                            if not sub.is_symlink() and sub.is_file():
                                entries.append((sub.stat().st_mtime, sub))
                                sub_count += 1
                                if sub_count >= 10:
                                    break
                        except OSError:
                            continue
            except OSError:
                continue
    except OSError:
        return []
    entries.sort(key=lambda pair: pair[0], reverse=True)
    return [p for _, p in entries[:max_items]]


def _read_installed_windows_apps(max_apps: int = 120) -> list[dict[str, Any]]:
    """Read installed desktop applications from Windows Uninstall registry hives cleanly."""
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    hives = [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    apps: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for hive, subkey_path in hives:
        try:
            with winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ) as root_key:
                idx = 0
                while len(apps) < max_apps:
                    try:
                        sub_name = winreg.EnumKey(root_key, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_key, sub_name, 0, winreg.KEY_READ) as app_key:
                            display_name, _ = winreg.QueryValueEx(app_key, "DisplayName")
                            clean_name = str(display_name).strip()
                            if not clean_name or clean_name.lower() in seen_names:
                                continue
                            seen_names.add(clean_name.lower())
                            publisher = ""
                            version = ""
                            install_loc = ""
                            for kname, target in (("Publisher", "pub"), ("DisplayVersion", "ver"), ("InstallLocation", "loc")):
                                try:
                                    v, _ = winreg.QueryValueEx(app_key, kname)
                                    if target == "pub":
                                        publisher = str(v).strip()
                                    elif target == "ver":
                                        version = str(v).strip()
                                    else:
                                        install_loc = str(v).strip()
                                except OSError:
                                    pass
                            apps.append(
                                {
                                    "name": clean_name,
                                    "publisher": publisher or "Unknown Publisher",
                                    "version": version,
                                    "install_location": install_loc,
                                }
                            )
                    except OSError:
                        continue
        except OSError:
            continue
    return apps


def _audit_applications(flagged_procs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Perform application-by-application security audit across running & installed desktop apps."""
    flagged_by_pid = {int(p["pid"]): p for p in flagged_procs if p.get("pid") is not None}
    running_grouped: dict[str, dict[str, Any]] = {}

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            name = str(info.get("name") or "").strip()
            if not name:
                continue
            key = name.lower()
            exe_path = str(info.get("exe") or "").strip()
            mem_mb = 0.0
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

        existing = running_grouped.get(key)
        fproc = flagged_by_pid.get(pid)
        if existing is None:
            status = "trusted"
            severity = "low"
            score = 0
            reason = "Standard active desktop/system application."
            unwanted = False
            terminable = False

            if fproc is not None:
                is_transfer = fproc.get("rule_id") == "proc_watched_transfer_tool"
                status = "watched_dlp" if is_transfer else "threat"
                severity = str(fproc.get("severity", "high"))
                score = int(fproc.get("threat_score", 70))
                reason = str(fproc.get("reason", "Flagged by process analyzer."))
                terminable = bool(fproc.get("terminable", False))
            elif any(kw in key or kw in exe_path.lower() for kw in UNWANTED_PUA_KEYWORDS):
                status = "unwanted_pua"
                severity = "medium"
                score = 55
                reason = f"Potentially unwanted / PUA application pattern detected ('{name}')."
                unwanted = True
                terminable = key not in PROTECTED_OS_PROCESSES

            running_grouped[key] = {
                "app_name": name,
                "source": "running_process",
                "pid": pid,
                "instance_count": 1,
                "publisher": "Active Runtime",
                "version": "",
                "exe_path": exe_path,
                "memory_mb": mem_mb,
                "status": status,
                "severity": severity,
                "threat_score": score,
                "reason": reason,
                "unwanted": unwanted,
                "terminable": terminable,
            }
        else:
            existing["instance_count"] = int(existing["instance_count"]) + 1
            existing["memory_mb"] = round(float(existing["memory_mb"]) + mem_mb, 1)
            if fproc is not None and int(existing["threat_score"]) < int(fproc.get("threat_score", 0)):
                existing["pid"] = pid
                existing["status"] = "watched_dlp" if fproc.get("rule_id") == "proc_watched_transfer_tool" else "threat"
                existing["severity"] = str(fproc.get("severity", "high"))
                existing["threat_score"] = int(fproc.get("threat_score", 70))
                existing["reason"] = str(fproc.get("reason", ""))
                existing["terminable"] = bool(fproc.get("terminable", False))

    apps_list = list(running_grouped.values())
    running_names = set(running_grouped.keys())

    for inst in _read_installed_windows_apps(max_apps=120):
        iname = inst["name"]
        ilower = iname.lower()
        iloc_lower = inst["install_location"].lower()
        if any(r.startswith(ilower.split()[0]) for r in running_names if len(ilower.split()[0]) >= 5):
            # Keep distinct installed entries cleanly; skip only trivial exact matches
            pass
        status = "trusted"
        severity = "low"
        score = 0
        reason = f"Installed application ({inst['publisher']})."
        unwanted = False

        if any(kw in ilower for kw in UNWANTED_PUA_KEYWORDS):
            status = "unwanted_pua"
            severity = "medium"
            score = 54
            reason = f"Matched unwanted PUA / torrent / bloatware catalog ('{iname}')."
            unwanted = True
        elif any(t in ilower for t in ("filezilla", "winscp", "rclone", "7-zip", "winrar")):
            status = "watched_dlp"
            severity = "medium"
            score = 45
            reason = "Data-transfer / archive utility monitored by DLP policy."
        elif iloc_lower and any(frag in iloc_lower for frag in ("\\appdata\\local\\temp\\", "\\users\\public\\")):
            status = "unwanted_pua"
            severity = "high"
            score = 65
            reason = f"Installed inside non-standard temporary/public directory: {inst['install_location']}"
            unwanted = True

        apps_list.append(
            {
                "app_name": iname,
                "source": "installed_program",
                "pid": None,
                "instance_count": 1,
                "publisher": inst["publisher"],
                "version": inst["version"],
                "exe_path": inst["install_location"],
                "memory_mb": 0.0,
                "status": status,
                "severity": severity,
                "threat_score": score,
                "reason": reason,
                "unwanted": unwanted,
                "terminable": False,
            }
        )

    rank = {"threat": 0, "unwanted_pua": 1, "watched_dlp": 2, "trusted": 3}
    apps_list.sort(key=lambda a: (rank.get(str(a["status"]), 9), -int(a["threat_score"]), str(a["app_name"]).lower()))
    unwanted_apps_found = sum(1 for a in apps_list if a["status"] in ("threat", "unwanted_pua"))
    return apps_list[:150], unwanted_apps_found


def remove_unwanted_files_safe(
    *,
    protected_dirs: list[Path],
    target_paths: list[str] | None = None,
    include_user_dirs: bool = True,
) -> dict[str, Any]:
    """Safely delete verified unwanted clutter/temp files inside allowed roots only."""
    prot_roots = [p.expanduser().resolve() for p in protected_dirs]
    user_dirs = discover_safe_host_user_dirs(exclude_roots=prot_roots) if include_user_dirs else []
    temp_roots = [p for scope, p in user_dirs if scope == "temp"]
    dl_roots = [p for scope, p in user_dirs if scope == "downloads"]

    candidates: list[tuple[str, Path, int, str]] = []
    seen: set[str] = set()
    skipped: list[dict[str, Any]] = []

    def _is_safe_to_delete(p: Path) -> tuple[bool, str]:
        try:
            rp = p.resolve()
        except OSError:
            return False, ""
        if rp.is_symlink() or not rp.is_file():
            return False, ""
        name_lower = rp.name.lower()
        ext = rp.suffix.lower()
        if name_lower == ".gitkeep" or ext in (".py", ".dart", ".html", ".db", ".env"):
            return False, ""
        if any(rp.is_relative_to(r) for r in prot_roots):
            scope = "protected"
        elif any(rp.is_relative_to(r) for r in temp_roots):
            scope = "temp"
        elif any(rp.is_relative_to(r) for r in dl_roots) and ext in UNWANTED_DOWNLOAD_CLUTTER_EXTS:
            scope = "downloads"
        else:
            return False, ""
        info = _classify_unwanted_file(rp, scope=scope, size=rp.stat().st_size)
        if not info or not info.get("auto_removable"):
            return False, ""
        return True, str(info["category"])

    if target_paths:
        for raw in target_paths:
            p = Path(raw).expanduser()
            ok, cat = _is_safe_to_delete(p)
            if ok:
                rp = p.resolve()
                key = str(rp).lower()
                if key not in seen:
                    seen.add(key)
                    candidates.append((cat, rp, int(rp.stat().st_size), str(rp)))
            else:
                skipped.append({"file_path": raw, "reason": "Blocked by safety allowlist (not removable clutter)."})
    else:
        scan_roots: list[tuple[str, Path]] = [("protected", r) for r in prot_roots]
        scan_roots.extend((s, r) for s, r in user_dirs if s in ("temp", "downloads"))
        for scope, root in scan_roots:
            for item in _collect_bounded_files(root, scope=scope, max_items=80 if scope != "protected" else 200):
                ok, cat = _is_safe_to_delete(item)
                if ok:
                    rp = item.resolve()
                    key = str(rp).lower()
                    if key not in seen:
                        seen.add(key)
                        candidates.append((cat, rp, int(rp.stat().st_size), str(rp)))

    removed: list[dict[str, Any]] = []
    bytes_freed = 0
    for cat, rp, size_b, rp_str in candidates:
        try:
            rp.unlink()
            bytes_freed += size_b
            removed.append(
                {
                    "file_name": rp.name,
                    "file_path": rp_str,
                    "file_size_bytes": size_b,
                    "category": cat,
                }
            )
        except OSError as exc:
            skipped.append({"file_name": rp.name, "file_path": rp_str, "reason": f"In use or locked ({exc})"})

    return {
        "removed_count": len(removed),
        "bytes_freed": bytes_freed,
        "skipped_count": len(skipped),
        "removed_files": removed[:100],
        "skipped_files": skipped[:50],
    }


def run_host_security_sweep(
    *,
    protected_dirs: list[Path],
    max_files: int = 120,
    include_processes: bool = True,
    include_network: bool = True,
    include_startup: bool = True,
    include_user_dirs: bool = False,
    include_applications: bool = True,
    known_bad_hashes: set[str] | None = None,
) -> dict[str, Any]:
    """Perform genuine file-by-file, app-by-app, unwanted clutter, process, socket, startup & USB sweep."""
    files_scanned = 0
    flagged_files: list[dict[str, Any]] = []
    virus_findings: list[dict[str, Any]] = []
    unwanted_files: list[dict[str, Any]] = []
    scanned_files: list[dict[str, Any]] = []
    unwanted_bytes = 0
    seen_paths: set[str] = set()
    hash_owner_map: dict[str, tuple[str, str]] = {}
    bad_hashes = {h.lower() for h in (known_bad_hashes or set())}

    resolved_prot = [p.expanduser().resolve() for p in protected_dirs]
    scan_targets: list[tuple[str, Path]] = [("protected", r) for r in resolved_prot]
    if include_user_dirs:
        scan_targets.extend(discover_safe_host_user_dirs(exclude_roots=resolved_prot))

    for scope, root in scan_targets:
        per_root_cap = max_files if scope == "protected" else 25
        for candidate in _collect_bounded_files(root, scope=scope, max_items=per_root_cap):
            if files_scanned >= max_files and scope == "protected":
                break
            if candidate.name == ".gitkeep":
                continue
            if candidate.name.startswith(".") and candidate.name.lower() not in UNWANTED_EXACT_NAMES:
                continue
            try:
                resolved_str = str(candidate.resolve())
                if resolved_str in seen_paths:
                    continue
                seen_paths.add(resolved_str)
                size = int(candidate.stat().st_size)
            except OSError:
                continue

            unwanted_meta = _classify_unwanted_file(candidate, scope=scope, size=size)
            if size == 0:
                if unwanted_meta:
                    unwanted_files.append(
                        {
                            "file_name": candidate.name,
                            "file_path": resolved_str,
                            "location_scope": scope,
                            "file_size_bytes": 0,
                            "category": unwanted_meta["category"],
                            "reason": unwanted_meta["reason"],
                            "auto_removable": unwanted_meta["auto_removable"],
                        }
                    )
                    scanned_files.append(
                        {
                            "file_name": candidate.name,
                            "file_path": resolved_str,
                            "location_scope": scope,
                            "file_size_bytes": 0,
                            "sha256": "",
                            "magic_label": "empty_file",
                            "status": "unwanted",
                            "threat_score": 15,
                            "threat_category": unwanted_meta["category"],
                        }
                    )
                continue

            if size > MAX_SCAN_FILE_BYTES:
                continue

            try:
                data = candidate.read_bytes()
                if scope == "protected":
                    res = scan_uploaded_file_bytes(
                        file_name=candidate.name,
                        data=data,
                        check_live_intel=False,
                    )
                else:
                    st = inspect_file_threats_static(
                        candidate.name,
                        data,
                        extract_deep_text=False,
                    )
                    sc = int(st["static_threat_score"])
                    res = {
                        "file_name": st["file_name"],
                        "sha256": st["sha256"],
                        "magic_label": st["magic_label"],
                        "verdict": st["verdict"],
                        "severity": "critical" if sc >= 80 else ("high" if sc >= 60 else ("medium" if sc >= 42 else "low")),
                        "threat_score": sc,
                        "threat_category": st["threat_category"],
                        "findings": st["findings"],
                        "recommendation": (
                            "Quarantine & isolate payload immediately."
                            if sc >= 70
                            else ("Verify payload origin before opening." if sc >= 35 else "No virus indicators detected.")
                        ),
                    }
            except Exception:
                continue

            files_scanned += 1
            file_sha = str(res["sha256"]).lower()
            findings = list(res["findings"])

            # Check local Threat-Intel SHA-256 cache match if provided
            if file_sha in bad_hashes and not any(f.get("rule_id") == "threat_intel_local_ioc_match" for f in findings):
                findings.insert(
                    0,
                    {
                        "rule_id": "threat_intel_local_ioc_match",
                        "category": "Known Virus / Threat-Intel IOC",
                        "severity": "critical",
                        "points": 98,
                        "title": "Matched known malicious SHA-256 hash in Threat-Intel IOCs",
                        "detail": f"File SHA-256 ({file_sha[:16]}...) is blocked in SentinelDLP IOC database.",
                    },
                )
                res["verdict"] = "malicious"
                res["severity"] = "critical"
                res["threat_score"] = max(int(res["threat_score"]), 98)
                res["threat_category"] = "Known Virus / Threat-Intel IOC"

            is_virus = (res["verdict"] == "malicious") or any(
                f.get("rule_id") in STRONG_VIRUS_RULES for f in findings
            )

            # Duplicate copy check inside same scope folder (review-only unwanted metadata)
            if not unwanted_meta and scope in ("protected", "downloads") and res["verdict"] == "clean":
                prev = hash_owner_map.get(file_sha)
                if prev is not None and prev[0] == scope:
                    unwanted_meta = {
                        "category": "Duplicate File Copy",
                        "reason": f"Identical SHA-256 duplicate of '{prev[1]}' ({size} bytes).",
                        "auto_removable": False,
                    }
                else:
                    hash_owner_map[file_sha] = (scope, candidate.name)

            file_status = "clean"
            if is_virus:
                file_status = "virus"
            elif res["verdict"] != "clean":
                file_status = "threat"
            elif unwanted_meta is not None:
                file_status = "unwanted"

            if unwanted_meta is not None:
                unwanted_bytes += size
                unwanted_files.append(
                    {
                        "file_name": res["file_name"],
                        "file_path": resolved_str,
                        "location_scope": scope,
                        "file_size_bytes": size,
                        "category": unwanted_meta["category"],
                        "reason": unwanted_meta["reason"],
                        "auto_removable": unwanted_meta["auto_removable"],
                    }
                )

            if res["verdict"] != "clean":
                entry = {
                    "file_name": res["file_name"],
                    "file_path": resolved_str,
                    "location_scope": scope,
                    "file_size_bytes": size,
                    "sha256": res["sha256"],
                    "magic_label": res["magic_label"],
                    "verdict": res["verdict"],
                    "severity": res["severity"],
                    "threat_score": res["threat_score"],
                    "threat_category": res["threat_category"],
                    "findings": findings,
                    "recommendation": res["recommendation"],
                    "is_virus": is_virus,
                    "prevented": False,
                    "quarantined_path": "",
                }
                flagged_files.append(entry)
                if is_virus:
                    virus_findings.append(dict(entry))

            if len(scanned_files) < 150:
                scanned_files.append(
                    {
                        "file_name": res["file_name"],
                        "file_path": resolved_str,
                        "location_scope": scope,
                        "file_size_bytes": size,
                        "sha256": res["sha256"],
                        "magic_label": res["magic_label"],
                        "status": file_status,
                        "threat_score": int(res["threat_score"]),
                        "threat_category": res["threat_category"],
                    }
                )

    proc_count, flagged_procs = _inspect_processes() if include_processes else (0, [])
    sock_count, flagged_socks = _inspect_network_sockets() if include_network else (0, [])
    startup_count, flagged_startup = _inspect_windows_startup() if include_startup else (0, [])
    applications, unwanted_apps_found = (
        _audit_applications(flagged_procs) if include_applications else ([], 0)
    )
    usb_drives = list_removable_usb_drives()

    return {
        "files_scanned": files_scanned,
        "flagged_files": flagged_files,
        "virus_findings": virus_findings,
        "viruses_found": len(virus_findings),
        "unwanted_files": unwanted_files[:120],
        "unwanted_files_found": len(unwanted_files),
        "unwanted_bytes": unwanted_bytes,
        "scanned_files": scanned_files,
        "processes_scanned": proc_count,
        "flagged_processes": flagged_procs,
        "sockets_scanned": sock_count,
        "flagged_sockets": flagged_socks,
        "startup_items_checked": startup_count,
        "flagged_startup": flagged_startup,
        "applications": applications,
        "applications_audited": len(applications),
        "unwanted_apps_found": unwanted_apps_found,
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
        or name_lower in REMOTE_ACCESS_PROCESSES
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
