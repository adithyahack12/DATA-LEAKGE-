"""Endpoint device scanner executed locally on enrolled workstations for remote/scheduled sweeps."""

from __future__ import annotations

import ctypes
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import shutil
import string
import sys
import tempfile
from typing import Any

import psutil

from dlp_agent.linux_monitor import (
    list_linux_installed_apps,
    list_linux_removable_mounts,
    read_linux_auditd_events,
    scan_linux_startup_items,
)

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.malware_rules import inspect_file_threats_static  # noqa: E402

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
        "python.exe",
        "pythonw.exe",
        "uvicorn.exe",
    }
)
SKIP_SCAN_DIR_NAMES = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", "$recycle.bin", "system volume information"}
)
SUSPICIOUS_PORTS = frozenset({21, 22, 23, 873, 989, 990, 1337, 4444, 5555, 6667, 31337})
SUSPICIOUS_CMD_PATTERNS: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    (
        "proc_lolbin_encoded_exec",
        "Obfuscated PowerShell / Living-off-the-Land Execution",
        88,
        re.compile(
            r"(powershell(\.exe)?[^\n]{0,80}(-enc\b|-encodedcommand\b)|"
            r"frombase64string\s*\(|invoke-expression|\biex\s*\(|"
            r"certutil(\.exe)?\s+-urlcache|bitsadmin(\.exe)?\s+/transfer|"
            r"mshta(\.exe)?\s+https?://)",
            re.IGNORECASE,
        ),
    ),
    (
        "proc_ransomware_recovery_disable",
        "Ransomware Recovery / Shadow Copy Tampering",
        95,
        re.compile(r"(vssadmin(\.exe)?\s+delete\s+shadows|wbadmin\s+delete)", re.IGNORECASE),
    ),
)
MAX_SCAN_BYTES = 10 * 1024 * 1024


def _discover_user_dirs(excluded: list[Path]) -> list[tuple[str, Path]]:
    candidates = [
        ("downloads", Path.home() / "Downloads"),
        ("desktop", Path.home() / "Desktop"),
        ("documents", Path.home() / "Documents"),
        ("temp", Path(tempfile.gettempdir())),
    ]
    out: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for scope, d in candidates:
        try:
            rd = d.expanduser().resolve()
        except Exception:
            continue
        if not rd.exists() or not rd.is_dir():
            continue
        key = str(rd).lower()
        if key in seen or any(rd == ex for ex in excluded):
            continue
        seen.add(key)
        out.append((scope, rd))
    return out


def _classify_unwanted(candidate: Path, *, scope: str, size: int) -> dict[str, Any] | None:
    name_lower = candidate.name.lower()
    ext = candidate.suffix.lower()
    if name_lower == ".gitkeep":
        return None
    if ext in UNWANTED_CLUTTER_EXTS or name_lower in UNWANTED_EXACT_NAMES or name_lower.startswith("~$"):
        return {
            "category": "Temp / Junk / Lock Clutter",
            "reason": f"Unwanted leftover clutter ({ext or name_lower}) occupying {size} bytes.",
            "auto_removable": scope in ("protected", "temp") or ext in UNWANTED_DOWNLOAD_CLUTTER_EXTS,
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


def _collect_files(root: Path, *, scope: str, limit: int) -> list[Path]:
    if not root.exists() or not root.is_dir():
        return []
    if scope == "protected":
        out: list[Path] = []
        for p in root.rglob("*"):
            if len(out) >= limit:
                break
            if any(part.lower() in SKIP_SCAN_DIR_NAMES for part in p.parts):
                continue
            if p.is_file():
                out.append(p)
        return out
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
    return [p for _, p in entries[:limit]]


def _list_usb_drives() -> list[str]:
    if sys.platform.startswith("linux"):
        return sorted(list_linux_removable_mounts().keys())
    if sys.platform != "win32":
        return []
    kernel32 = getattr(ctypes, "windll", None)
    if kernel32 is None:
        return []
    mask = kernel32.kernel32.GetLogicalDrives()
    return [
        f"{letter}:"
        for idx, letter in enumerate(string.ascii_uppercase)
        if (mask & (1 << idx)) and kernel32.kernel32.GetDriveTypeW(f"{letter}:\\") == 2
    ]


def _read_installed_apps(max_apps: int = 120) -> list[dict[str, Any]]:
    if sys.platform.startswith("linux"):
        return list_linux_installed_apps(max_apps=max_apps)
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
    seen: set[str] = set()
    for hive, subkey in hives:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as root_key:
                idx = 0
                while len(apps) < max_apps:
                    try:
                        sub = winreg.EnumKey(root_key, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_key, sub, 0, winreg.KEY_READ) as ak:
                            name_val, _ = winreg.QueryValueEx(ak, "DisplayName")
                            cname = str(name_val).strip()
                            if not cname or cname.lower() in seen:
                                continue
                            seen.add(cname.lower())
                            pub, ver, loc = "Unknown Publisher", "", ""
                            for k, tgt in (("Publisher", "pub"), ("DisplayVersion", "ver"), ("InstallLocation", "loc")):
                                try:
                                    v, _ = winreg.QueryValueEx(ak, k)
                                    if tgt == "pub":
                                        pub = str(v).strip() or pub
                                    elif tgt == "ver":
                                        ver = str(v).strip()
                                    else:
                                        loc = str(v).strip()
                                except OSError:
                                    pass
                            apps.append({"name": cname, "publisher": pub, "version": ver, "install_location": loc})
                    except OSError:
                        continue
        except OSError:
            continue
    return apps


def run_agent_device_sweep(
    *,
    device_id: str,
    protected_dirs: list[Path],
    watched_apps: list[str],
    quarantine_dir: Path,
    command_id: int | None = None,
    auto_quarantine: bool = True,
    include_user_dirs: bool = True,
    include_processes: bool = True,
    include_network: bool = True,
    include_startup: bool = True,
    include_applications: bool = True,
) -> dict[str, Any]:
    """Execute genuine file-by-file, app-by-app, unwanted clutter & virus scan on endpoint workstation."""
    prot_resolved = [p.expanduser().resolve() for p in protected_dirs]
    user_dirs = _discover_user_dirs(prot_resolved) if include_user_dirs else []
    q_dir_resolved = quarantine_dir.expanduser().resolve()
    allowed_q_roots = list(prot_resolved) + [p for _, p in user_dirs]

    files_scanned = 0
    flagged_files: list[dict[str, Any]] = []
    virus_findings: list[dict[str, Any]] = []
    unwanted_files: list[dict[str, Any]] = []
    scanned_files: list[dict[str, Any]] = []
    quarantined_files: list[dict[str, Any]] = []
    unwanted_bytes = 0
    viruses_prevented = 0
    seen_paths: set[str] = set()
    hash_owner: dict[str, tuple[str, str]] = {}

    scan_targets = [("protected", r) for r in prot_resolved] + user_dirs
    for scope, root in scan_targets:
        for cand in _collect_files(root, scope=scope, limit=120 if scope == "protected" else 25):
            if cand.name == ".gitkeep":
                continue
            if cand.name.startswith(".") and cand.name.lower() not in UNWANTED_EXACT_NAMES:
                continue
            try:
                rp = cand.resolve()
                rp_str = str(rp)
                if rp_str in seen_paths or rp.is_relative_to(q_dir_resolved):
                    continue
                seen_paths.add(rp_str)
                size = int(rp.stat().st_size)
            except OSError:
                continue

            unwanted = _classify_unwanted(rp, scope=scope, size=size)
            if size == 0:
                if unwanted:
                    unwanted_files.append(
                        {
                            "file_name": rp.name,
                            "file_path": rp_str,
                            "location_scope": scope,
                            "file_size_bytes": 0,
                            "category": unwanted["category"],
                            "reason": unwanted["reason"],
                            "auto_removable": unwanted["auto_removable"],
                        }
                    )
                    scanned_files.append(
                        {
                            "file_name": rp.name,
                            "file_path": rp_str,
                            "location_scope": scope,
                            "file_size_bytes": 0,
                            "sha256": "",
                            "magic_label": "empty_file",
                            "status": "unwanted",
                            "threat_score": 15,
                            "threat_category": unwanted["category"],
                        }
                    )
                continue
            if size > MAX_SCAN_BYTES:
                continue
            try:
                data = rp.read_bytes()
            except OSError:
                continue
            static = inspect_file_threats_static(
                rp.name,
                data,
                extract_deep_text=(scope == "protected"),
            )
            files_scanned += 1
            score = int(static["static_threat_score"])
            verdict = str(static["verdict"])
            findings = list(static["findings"])
            sev = "critical" if score >= 80 else ("high" if score >= 60 else ("medium" if score >= 42 else "low"))
            is_virus = (verdict == "malicious") or any(
                f.get("rule_id") in STRONG_VIRUS_RULES for f in findings
            )
            file_sha = str(static["sha256"]).lower()
            if not unwanted and scope in ("protected", "downloads") and verdict == "clean":
                prev = hash_owner.get(file_sha)
                if prev and prev[0] == scope:
                    unwanted = {
                        "category": "Duplicate File Copy",
                        "reason": f"Identical SHA-256 duplicate of '{prev[1]}' ({size} bytes).",
                        "auto_removable": False,
                    }
                else:
                    hash_owner[file_sha] = (scope, rp.name)

            if unwanted:
                unwanted_bytes += size
                unwanted_files.append(
                    {
                        "file_name": rp.name,
                        "file_path": rp_str,
                        "location_scope": scope,
                        "file_size_bytes": size,
                        "category": unwanted["category"],
                        "reason": unwanted["reason"],
                        "auto_removable": unwanted["auto_removable"],
                    }
                )

            f_status = "virus" if is_virus else ("threat" if verdict != "clean" else ("unwanted" if unwanted else "clean"))
            if verdict != "clean":
                prevented = False
                q_path = ""
                if auto_quarantine and verdict == "malicious" and any(rp.is_relative_to(r) for r in allowed_q_roots):
                    try:
                        q_dir_resolved.mkdir(parents=True, exist_ok=True)
                        dest = q_dir_resolved / f"agent_{rp.name}"
                        cnt = 1
                        while dest.exists():
                            dest = q_dir_resolved / f"agent_{cnt}_{rp.name}"
                            cnt += 1
                        shutil.move(str(rp), str(dest))
                        prevented = True
                        q_path = str(dest)
                        quarantined_files.append(
                            {
                                "file_name": rp.name,
                                "original_path": rp_str,
                                "quarantined_path": q_path,
                                "quarantined_at": datetime.now(timezone.utc).isoformat(),
                            }
                        )
                        if is_virus:
                            viruses_prevented += 1
                    except OSError:
                        pass
                entry = {
                    "file_name": rp.name,
                    "file_path": rp_str,
                    "location_scope": scope,
                    "file_size_bytes": size,
                    "sha256": static["sha256"],
                    "magic_label": static["magic_label"],
                    "verdict": verdict,
                    "severity": sev,
                    "threat_score": score,
                    "threat_category": static["threat_category"],
                    "findings": findings,
                    "recommendation": (
                        "Quarantined by endpoint agent." if prevented else "Inspect & quarantine this payload."
                    ),
                    "is_virus": is_virus,
                    "prevented": prevented,
                    "quarantined_path": q_path,
                }
                flagged_files.append(entry)
                if is_virus:
                    virus_findings.append(dict(entry))

            if len(scanned_files) < 150:
                scanned_files.append(
                    {
                        "file_name": rp.name,
                        "file_path": rp_str,
                        "location_scope": scope,
                        "file_size_bytes": size,
                        "sha256": static["sha256"],
                        "magic_label": static["magic_label"],
                        "status": f_status,
                        "threat_score": score,
                        "threat_category": static["threat_category"],
                    }
                )

    procs_scanned = 0
    flagged_procs: list[dict[str, Any]] = []
    apps_grouped: dict[str, dict[str, Any]] = {}
    watched_set = {w.lower() for w in watched_apps}
    cur_pid = os.getpid()

    if include_processes or include_applications:
        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            procs_scanned += 1
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                name = str(info.get("name") or "").strip()
                if not name:
                    continue
                key = name.lower()
                exe_path = str(info.get("exe") or "").strip()
                cmdline = " ".join(str(x) for x in (info.get("cmdline") or []))
                mem_mb = 0.0
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

            can_term = pid > 4 and pid != cur_pid and key not in PROTECTED_OS_PROCESSES
            fproc: dict[str, Any] | None = None
            if pid != cur_pid:
                for rid, cat, sc, pat in SUSPICIOUS_CMD_PATTERNS:
                    if cmdline and pat.search(cmdline):
                        fproc = {
                            "pid": pid,
                            "name": name,
                            "exe_path": exe_path,
                            "cmdline_preview": cmdline[:180],
                            "rule_id": rid,
                            "category": cat,
                            "severity": "critical" if sc >= 80 else "high",
                            "threat_score": sc,
                            "reason": f"Suspicious process command line matched {cat}.",
                            "terminable": can_term,
                        }
                        break
                if fproc is None and key in watched_set:
                    fproc = {
                        "pid": pid,
                        "name": name,
                        "exe_path": exe_path,
                        "cmdline_preview": cmdline[:180],
                        "rule_id": "proc_watched_transfer_tool",
                        "category": "Policy Flagged Transfer / Archiving Tool",
                        "severity": "high",
                        "threat_score": 72,
                        "reason": f"Watched data transfer/archiving tool '{name}' is actively running.",
                        "terminable": can_term,
                    }
                elif fproc is None and exe_path and any(
                    frag in exe_path.lower() for frag in ("\\appdata\\local\\temp\\", "\\users\\public\\", "/tmp/")
                ):
                    fproc = {
                        "pid": pid,
                        "name": name,
                        "exe_path": exe_path,
                        "cmdline_preview": cmdline[:180],
                        "rule_id": "proc_temp_dir_execution",
                        "category": "Suspicious Execution Path",
                        "severity": "medium",
                        "threat_score": 58,
                        "reason": f"Running from temporary folder: {exe_path}",
                        "terminable": can_term,
                    }
                if fproc and include_processes:
                    flagged_procs.append(fproc)

            if include_applications:
                ex = apps_grouped.get(key)
                st = "trusted"
                sv = "low"
                sc_val = 0
                rsn = "Standard active desktop/system application."
                unw = False
                if fproc:
                    st = "watched_dlp" if fproc["rule_id"] == "proc_watched_transfer_tool" else "threat"
                    sv = str(fproc["severity"])
                    sc_val = int(fproc["threat_score"])
                    rsn = str(fproc["reason"])
                elif any(kw in key or kw in exe_path.lower() for kw in UNWANTED_PUA_KEYWORDS):
                    st = "unwanted_pua"
                    sv = "medium"
                    sc_val = 55
                    rsn = f"Potentially unwanted / PUA application pattern detected ('{name}')."
                    unw = True
                if ex is None:
                    apps_grouped[key] = {
                        "app_name": name,
                        "source": "running_process",
                        "pid": pid,
                        "instance_count": 1,
                        "publisher": "Active Runtime",
                        "version": "",
                        "exe_path": exe_path,
                        "memory_mb": mem_mb,
                        "status": st,
                        "severity": sv,
                        "threat_score": sc_val,
                        "reason": rsn,
                        "unwanted": unw,
                        "terminable": can_term if st != "trusted" else False,
                    }
                else:
                    ex["instance_count"] = int(ex["instance_count"]) + 1
                    ex["memory_mb"] = round(float(ex["memory_mb"]) + mem_mb, 1)

    apps_list = list(apps_grouped.values())
    if include_applications:
        for inst in _read_installed_apps():
            ilower = inst["name"].lower()
            st, sv, sc_val, unw = "trusted", "low", 0, False
            rsn = f"Installed application ({inst['publisher']})."
            if any(kw in ilower for kw in UNWANTED_PUA_KEYWORDS):
                st, sv, sc_val, unw = "unwanted_pua", "medium", 54, True
                rsn = f"Matched unwanted PUA / torrent / bloatware catalog ('{inst['name']}')."
            elif any(t in ilower for t in ("filezilla", "winscp", "rclone", "7-zip", "winrar")):
                st, sv, sc_val = "watched_dlp", "medium", 45
                rsn = "Data-transfer / archive utility monitored by DLP policy."
            apps_list.append(
                {
                    "app_name": inst["name"],
                    "source": "installed_program",
                    "pid": None,
                    "instance_count": 1,
                    "publisher": inst["publisher"],
                    "version": inst["version"],
                    "exe_path": inst["install_location"],
                    "memory_mb": 0.0,
                    "status": st,
                    "severity": sv,
                    "threat_score": sc_val,
                    "reason": rsn,
                    "unwanted": unw,
                    "terminable": False,
                }
            )
        rank = {"threat": 0, "unwanted_pua": 1, "watched_dlp": 2, "trusted": 3}
        apps_list.sort(key=lambda a: (rank.get(str(a["status"]), 9), -int(a["threat_score"]), str(a["app_name"]).lower()))

    socks_scanned = 0
    flagged_socks: list[dict[str, Any]] = []
    if include_network:
        try:
            for c in psutil.net_connections(kind="inet"):
                socks_scanned += 1
                rp = int(c.raddr.port) if c.raddr else 0
                lp = int(c.laddr.port) if c.laddr else 0
                if rp in SUSPICIOUS_PORTS or lp in SUSPICIOUS_PORTS:
                    port = rp if rp in SUSPICIOUS_PORTS else lp
                    flagged_socks.append(
                        {
                            "pid": int(c.pid) if c.pid else 0,
                            "process": f"pid:{c.pid}" if c.pid else "system",
                            "local": f"{c.laddr.ip}:{lp}" if c.laddr else "—",
                            "remote": f"{c.raddr.ip}:{rp}" if c.raddr else "LISTENING",
                            "status": str(c.status),
                            "severity": "high",
                            "threat_score": 72,
                            "reason": f"Socket active on flagged exfil/backdoor port {port}.",
                        }
                    )
        except OSError:
            pass

    startup_checked = 0
    flagged_startup: list[dict[str, Any]] = []
    if include_startup and sys.platform.startswith("linux"):
        startup_checked, flagged_startup = scan_linux_startup_items()
        for aev in read_linux_auditd_events(max_lines=100):
            if aev.get("suspicious"):
                flagged_startup.append(
                    {
                        "location": "Linux Auditd",
                        "name": aev.get("comm") or aev.get("exe") or "auditd_exec",
                        "target": str(aev.get("exe") or aev.get("target_path") or ""),
                        "severity": "high",
                        "threat_score": 78,
                        "reason": f"Suspicious auditd event: {aev.get('raw', '')[:120]}",
                    }
                )
    elif include_startup and sys.platform == "win32":
        appdata = os.environ.get("APPDATA", "")
        sdir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" if appdata else None
        if sdir and sdir.exists():
            for entry in sdir.iterdir():
                if entry.is_file():
                    startup_checked += 1
                    if entry.suffix.lower() in (".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".js"):
                        flagged_startup.append(
                            {
                                "location": "Startup Folder",
                                "name": entry.name,
                                "target": str(entry),
                                "severity": "high",
                                "threat_score": 74,
                                "reason": f"Auto-start script ({entry.suffix.lower()}) found in Startup folder.",
                            }
                        )

    apps_top = apps_list[:150]
    unwanted_apps_found = sum(1 for a in apps_top if a["status"] in ("threat", "unwanted_pua"))
    return {
        "device_id": device_id,
        "command_id": command_id,
        "files_scanned": files_scanned,
        "files_quarantined": len(quarantined_files),
        "viruses_found": len(virus_findings),
        "viruses_prevented": viruses_prevented,
        "unwanted_files_found": len(unwanted_files),
        "unwanted_bytes": unwanted_bytes,
        "processes_scanned": procs_scanned,
        "sockets_scanned": socks_scanned,
        "startup_items_checked": startup_checked,
        "applications_audited": len(apps_top),
        "unwanted_apps_found": unwanted_apps_found,
        "usb_drives": _list_usb_drives(),
        "virus_findings": virus_findings,
        "flagged_files": flagged_files,
        "unwanted_files": unwanted_files[:120],
        "scanned_files": scanned_files,
        "flagged_processes": flagged_procs,
        "flagged_sockets": flagged_socks[:25],
        "flagged_startup": flagged_startup,
        "applications": apps_top,
        "quarantined_files": quarantined_files,
    }


def remove_agent_unwanted_files(
    *,
    protected_dirs: list[Path],
    target_paths: list[str] | None = None,
    include_user_dirs: bool = True,
) -> dict[str, Any]:
    """Delete verified unwanted clutter on endpoint workstation safely inside allowed roots."""
    prot_resolved = [p.expanduser().resolve() for p in protected_dirs]
    user_dirs = _discover_user_dirs(prot_resolved) if include_user_dirs else []
    temp_roots = [p for s, p in user_dirs if s == "temp"]
    dl_roots = [p for s, p in user_dirs if s == "downloads"]

    def _allowed(p: Path) -> tuple[bool, str]:
        try:
            rp = p.resolve()
        except OSError:
            return False, ""
        if rp.is_symlink() or not rp.is_file():
            return False, ""
        ext = rp.suffix.lower()
        if rp.name.lower() == ".gitkeep" or ext in (".py", ".dart", ".html", ".db", ".env"):
            return False, ""
        if any(rp.is_relative_to(r) for r in prot_resolved):
            scope = "protected"
        elif any(rp.is_relative_to(r) for r in temp_roots):
            scope = "temp"
        elif any(rp.is_relative_to(r) for r in dl_roots) and ext in UNWANTED_DOWNLOAD_CLUTTER_EXTS:
            scope = "downloads"
        else:
            return False, ""
        meta = _classify_unwanted(rp, scope=scope, size=int(rp.stat().st_size))
        if not meta or not meta.get("auto_removable"):
            return False, ""
        return True, str(meta["category"])

    removed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    bytes_freed = 0
    seen: set[str] = set()
    to_remove: list[tuple[str, Path, int]] = []

    if target_paths:
        for raw in target_paths:
            ok, cat = _allowed(Path(raw).expanduser())
            if ok:
                rp = Path(raw).expanduser().resolve()
                key = str(rp).lower()
                if key not in seen:
                    seen.add(key)
                    to_remove.append((cat, rp, int(rp.stat().st_size)))
            else:
                skipped.append({"file_path": raw, "reason": "Blocked by safety allowlist."})
    else:
        for scope, root in [("protected", r) for r in prot_resolved] + [x for x in user_dirs if x[0] in ("temp", "downloads")]:
            for item in _collect_files(root, scope=scope, limit=80):
                ok, cat = _allowed(item)
                if ok:
                    rp = item.resolve()
                    key = str(rp).lower()
                    if key not in seen:
                        seen.add(key)
                        to_remove.append((cat, rp, int(rp.stat().st_size)))

    for cat, rp, sz in to_remove:
        try:
            rp.unlink()
            bytes_freed += sz
            removed.append({"file_name": rp.name, "file_path": str(rp), "file_size_bytes": sz, "category": cat})
        except OSError as exc:
            skipped.append({"file_name": rp.name, "file_path": str(rp), "reason": str(exc)})

    return {
        "removed_count": len(removed),
        "bytes_freed": bytes_freed,
        "skipped_count": len(skipped),
        "removed_files": removed[:100],
        "skipped_files": skipped[:50],
        "message": f"Removed {len(removed)} unwanted file(s) from endpoint, freeing {bytes_freed} bytes.",
        "cleaned_at": datetime.now(timezone.utc).isoformat(),
    }
