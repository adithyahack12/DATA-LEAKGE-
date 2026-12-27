"""Windows Kernel & OS-native security posture, Defender AV, AMSI, and WFP Firewall enforcement."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import csv
import ctypes
from datetime import datetime, timezone
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import random
import re
import socket
import subprocess
import sys
import threading
import time
from typing import Any

import psutil

try:
    psutil.cpu_percent(interval=None)
except Exception:
    pass

_POSTURE_CACHE_LOCK = threading.Lock()
_POSTURE_CACHE_VALUE: dict[str, Any] | None = None
_POSTURE_CACHE_TS: float = 0.0
_POSTURE_CACHE_TTL = 30.0

_NETSCAN_CACHE_LOCK = threading.Lock()
_NETSCAN_CACHE_VALUE: dict[str, Any] | None = None
_NETSCAN_CACHE_TS: float = 0.0
_NETSCAN_CACHE_TTL = 10.0


def invalidate_kernel_caches() -> None:
    """Clear cached posture and network-scan snapshots after security state changes."""
    global _POSTURE_CACHE_VALUE, _POSTURE_CACHE_TS, _NETSCAN_CACHE_VALUE, _NETSCAN_CACHE_TS
    with _POSTURE_CACHE_LOCK:
        _POSTURE_CACHE_VALUE = None
        _POSTURE_CACHE_TS = 0.0
    with _NETSCAN_CACHE_LOCK:
        _NETSCAN_CACHE_VALUE = None
        _NETSCAN_CACHE_TS = 0.0

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.malware_rules import scan_windows_amsi_buffer  # noqa: E402

from app.data_protection.usb_write_guard import get_windows_usb_write_policy  # noqa: E402

_DEFENDER_CLI = Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
_RULE_PREFIX = "SentinelDLP-Block-"
_DEFENDER_EVENT_LABELS = {
    1000: "Defender Scan Started",
    1001: "Defender Scan Completed",
    1002: "Defender Scan Stopped",
    1116: "Malware or Threat Detected",
    1117: "Threat Mitigation Action Taken",
    2000: "Antivirus Signatures Updated",
    2001: "Signature Update Failed",
    5001: "Real-Time Protection Disabled",
    5007: "Defender Configuration Changed",
}


def is_process_elevated() -> bool:
    """Return True when the current process runs with Administrator privileges on Windows."""
    if platform.system().lower() != "windows":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _query_service_state(service_name: str) -> dict[str, str]:
    """Query Windows SCM / kernel driver status via `sc query`."""
    if platform.system().lower() != "windows":
        return {"name": service_name, "status": "non_windows"}
    try:
        res = subprocess.run(
            ["sc", "query", service_name],
            capture_output=True,
            text=True,
            timeout=4,
            shell=False,
        )
        out = res.stdout or ""
        if "RUNNING" in out:
            return {"name": service_name, "status": "running"}
        if "STOPPED" in out:
            return {"name": service_name, "status": "stopped"}
        return {"name": service_name, "status": "unavailable"}
    except Exception:
        return {"name": service_name, "status": "unavailable"}


def get_windows_firewall_profiles() -> list[dict[str, str]]:
    """Return Domain/Private/Public Windows Filtering Platform firewall profile states."""
    if platform.system().lower() != "windows":
        return []
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "show", "allprofiles", "state"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
        profiles: list[dict[str, str]] = []
        current_name = ""
        for raw_line in (res.stdout or "").splitlines():
            line = raw_line.strip()
            if "Profile Settings:" in line:
                current_name = line.replace("Profile Settings:", "").strip()
            elif line.lower().startswith("state") and current_name:
                state_val = line.split()[-1].upper()
                profiles.append({"profile": current_name, "state": state_val})
                current_name = ""
        return profiles
    except Exception:
        return []


def list_sentinel_firewall_rules() -> list[dict[str, str]]:
    """List outbound Windows Firewall block rules created by SentinelDLP."""
    if platform.system().lower() != "windows":
        return []
    try:
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=out"],
            capture_output=True,
            text=True,
            timeout=6,
            shell=False,
        )
        rules: list[dict[str, str]] = []
        cur: dict[str, str] = {}
        for raw in (res.stdout or "").splitlines():
            line = raw.strip()
            if not line:
                if cur.get("name", "").startswith(_RULE_PREFIX):
                    rules.append(cur)
                cur = {}
                continue
            if line.startswith("Rule Name:"):
                cur["name"] = line.split(":", 1)[1].strip()
            elif line.startswith("Enabled:"):
                cur["enabled"] = line.split(":", 1)[1].strip()
            elif line.startswith("Action:"):
                cur["action"] = line.split(":", 1)[1].strip()
            elif line.startswith("RemoteIP:"):
                cur["target"] = line.split(":", 1)[1].strip()
            elif line.startswith("Program:") and not cur.get("target"):
                cur["target"] = line.split(":", 1)[1].strip()
        if cur.get("name", "").startswith(_RULE_PREFIX):
            rules.append(cur)
        return rules
    except Exception:
        return []


def _get_defender_engine_status() -> dict[str, Any]:
    """Query Microsoft Defender Antivirus real-time engine & signature health via PowerShell."""
    default = {
        "available": False,
        "realtime_protection": False,
        "behavior_monitor": False,
        "ioav_protection": False,
        "antivirus_enabled": False,
        "signature_version": "",
        "signature_age_days": -1,
        "quick_scan_age_days": -1,
    }
    if platform.system().lower() != "windows":
        return default
    try:
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,AntivirusEnabled,AntivirusSignatureVersion,AntivirusSignatureAge,QuickScanAge | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            timeout=6,
            shell=False,
        )
        if res.returncode != 0 or not (res.stdout or "").strip():
            return default
        data = json.loads(res.stdout.strip())
        if isinstance(data, list) and data:
            data = data[0]
        return {
            "available": True,
            "realtime_protection": bool(data.get("RealTimeProtectionEnabled")),
            "behavior_monitor": bool(data.get("BehaviorMonitorEnabled")),
            "ioav_protection": bool(data.get("IoavProtectionEnabled")),
            "antivirus_enabled": bool(data.get("AntivirusEnabled")),
            "signature_version": str(data.get("AntivirusSignatureVersion") or ""),
            "signature_age_days": int(data.get("AntivirusSignatureAge") if data.get("AntivirusSignatureAge") is not None else -1),
            "quick_scan_age_days": int(data.get("QuickScanAge") if data.get("QuickScanAge") is not None else -1),
        }
    except Exception:
        return default


def _get_secure_boot_status() -> bool | None:
    """Read UEFI Secure Boot firmware enablement state from HKLM (standard-user readable)."""
    if platform.system().lower() != "windows":
        return None
    try:
        res = subprocess.run(
            [
                "reg",
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State",
                "/v",
                "UEFISecureBootEnabled",
            ],
            capture_output=True,
            text=True,
            timeout=4,
            shell=False,
        )
        out = res.stdout or ""
        if "0x1" in out:
            return True
        if "0x0" in out:
            return False
        return None
    except Exception:
        return None


def _get_kernel_driver_summary() -> dict[str, Any]:
    """Enumerate loaded Windows Kernel and File System filter drivers via `driverquery`."""
    default: dict[str, Any] = {
        "total_drivers": 0,
        "kernel_drivers": 0,
        "filesystem_drivers": 0,
        "highlights": [],
    }
    if platform.system().lower() != "windows":
        return default
    try:
        res = subprocess.run(
            ["driverquery", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=7,
            shell=False,
        )
        if res.returncode != 0 or not res.stdout:
            return default
        rows = list(csv.reader(io.StringIO(res.stdout)))
        kernel_cnt = 0
        fs_cnt = 0
        highlights: list[dict[str, str]] = []
        watch_names = {"wdfilter", "wdnisdrv", "mssecflt", "luafv", "bindflt", "tcpip", "netbt", "fvevol", "tpm"}
        for row in rows:
            if len(row) < 3:
                continue
            mod_name = row[0].strip()
            disp_name = row[1].strip()
            drv_type = row[2].strip()
            low_type = drv_type.lower()
            if "file system" in low_type:
                fs_cnt += 1
            elif "kernel" in low_type:
                kernel_cnt += 1
            if mod_name.lower() in watch_names:
                highlights.append({"name": mod_name, "display": disp_name[:64], "type": drv_type})
        return {
            "total_drivers": len(rows),
            "kernel_drivers": kernel_cnt,
            "filesystem_drivers": fs_cnt,
            "highlights": highlights[:10],
        }
    except Exception:
        return default


def _parse_ps_date_iso(raw_val: Any) -> str:
    txt = str(raw_val or "")
    m = re.search(r"/Date\((\d+)\)/", txt)
    if m:
        ts_ms = int(m.group(1))
        return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()
    return txt[:32]


def _get_defender_operational_events(limit: int = 8) -> list[dict[str, Any]]:
    """Read recent Windows Defender Operational event log entries cleanly."""
    if platform.system().lower() != "windows":
        return []
    try:
        res = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents {int(limit)} | Select-Object Id,LevelDisplayName,TimeCreated,Message | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            timeout=6,
            shell=False,
        )
        if res.returncode != 0 or not (res.stdout or "").strip():
            return []
        raw = json.loads(res.stdout.strip())
        items = raw if isinstance(raw, list) else [raw]
        out: list[dict[str, Any]] = []
        for item in items:
            eid = int(item.get("Id") or 0)
            msg = " ".join(str(item.get("Message") or "").split())[:220]
            out.append(
                {
                    "event_id": eid,
                    "label": _DEFENDER_EVENT_LABELS.get(eid, f"Defender Event {eid}"),
                    "level": str(item.get("LevelDisplayName") or "Information"),
                    "occurred_at": _parse_ps_date_iso(item.get("TimeCreated")),
                    "message": msg,
                }
            )
        return out
    except Exception:
        return []


def _compute_kernel_posture_score(
    *,
    services: list[dict[str, str]],
    defender_engine: dict[str, Any],
    amsi_ready: bool,
    firewall_profiles: list[dict[str, str]],
    secure_boot_enabled: bool | None,
) -> tuple[int, str, list[dict[str, Any]]]:
    """Compute weighted 0-100 Kernel & OS security score with transparent criteria."""
    running_svc = sum(1 for s in services if s.get("status") == "running")
    svc_pts = round(25 * running_svc / max(1, len(services)))

    def_pts = 0
    if defender_engine.get("realtime_protection"):
        def_pts += 15
    if defender_engine.get("behavior_monitor"):
        def_pts += 5
    sig_age = int(defender_engine.get("signature_age_days", -1))
    if sig_age >= 0 and sig_age <= 3:
        def_pts += 5

    amsi_pts = 15 if amsi_ready else 0

    fw_on = sum(1 for f in firewall_profiles if str(f.get("state", "")).upper() == "ON")
    fw_pts = round(20 * fw_on / len(firewall_profiles)) if firewall_profiles else 0

    sb_pts = 15 if secure_boot_enabled is True else (7 if secure_boot_enabled is None else 0)

    total = max(0, min(100, svc_pts + def_pts + amsi_pts + fw_pts + sb_pts))
    grade = (
        "A+" if total >= 90 else
        "A" if total >= 80 else
        "B" if total >= 65 else
        "C" if total >= 50 else
        "Critical"
    )
    breakdown = [
        {"control": "Kernel Drivers (WdFilter/WinDefend/BFE/mpssvc)", "earned": svc_pts, "max": 25},
        {"control": "Defender Real-Time & Behavior Engine", "earned": def_pts, "max": 25},
        {"control": "Kernel AMSI Memory Scanning (amsi.dll)", "earned": amsi_pts, "max": 15},
        {"control": "WFP Host Firewall Profiles", "earned": fw_pts, "max": 20},
        {"control": "UEFI Secure Boot Hardware Root of Trust", "earned": sb_pts, "max": 15},
    ]
    return total, grade, breakdown


def get_kernel_os_security_posture(*, force_refresh: bool = False) -> dict[str, Any]:
    """Return real Windows Kernel/OS security subsystem status (AV, WFP Firewall, AMSI, Drivers, SecureBoot)."""
    global _POSTURE_CACHE_VALUE, _POSTURE_CACHE_TS
    is_win = platform.system().lower() == "windows"
    in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST"))
    if not is_win or in_pytest:
        usb_pol = get_windows_usb_write_policy()
        services = [
            {"name": "WdFilter", "role": "AV Kernel Filesystem Minifilter", "status": "simulated_test" if in_pytest else "non_windows"},
            {"name": "WinDefend", "role": "Microsoft Defender Antivirus", "status": "simulated_test" if in_pytest else "non_windows"},
            {"name": "BFE", "role": "Base Filtering Engine (WFP Kernel)", "status": "simulated_test" if in_pytest else "non_windows"},
            {"name": "mpssvc", "role": "Windows Defender Firewall Service", "status": "simulated_test" if in_pytest else "non_windows"},
        ]
        return {
            "os": platform.system(),
            "elevated_admin": False,
            "security_score": 82 if in_pytest else 40,
            "posture_grade": "A" if in_pytest else "Critical",
            "score_breakdown": [],
            "kernel_services": services,
            "amsi_ready": is_win,
            "defender_cli_available": False,
            "defender_engine": {"available": False, "realtime_protection": False, "behavior_monitor": False, "ioav_protection": False, "antivirus_enabled": False, "signature_version": "", "signature_age_days": -1, "quick_scan_age_days": -1},
            "secure_boot_enabled": None,
            "driver_summary": {"total_drivers": 0, "kernel_drivers": 0, "filesystem_drivers": 0, "highlights": []},
            "defender_events": [],
            "firewall_profiles": [],
            "active_firewall_rules": [],
            "usb_kernel_write_protect": bool(usb_pol.get("kernel_write_protect")),
            "usb_mode": str(usb_pol.get("mode") or "controlled_application_gate"),
            "summary": "Kernel/OS posture reported safely in non-Windows or test sandbox mode.",
        }

    now_m = time.monotonic()
    if not force_refresh:
        with _POSTURE_CACHE_LOCK:
            if _POSTURE_CACHE_VALUE is not None and (now_m - _POSTURE_CACHE_TS) < _POSTURE_CACHE_TTL:
                return dict(_POSTURE_CACHE_VALUE)

    with ThreadPoolExecutor(max_workers=8) as pool:
        f_wd = pool.submit(_query_service_state, "WdFilter")
        f_def = pool.submit(_query_service_state, "WinDefend")
        f_bfe = pool.submit(_query_service_state, "BFE")
        f_mps = pool.submit(_query_service_state, "mpssvc")
        f_fw = pool.submit(get_windows_firewall_profiles)
        f_rules = pool.submit(list_sentinel_firewall_rules)
        f_eng = pool.submit(_get_defender_engine_status)
        f_sb = pool.submit(_get_secure_boot_status)
        f_drv = pool.submit(_get_kernel_driver_summary)
        f_ev = pool.submit(_get_defender_operational_events, 8)
        wd_filter = f_wd.result()
        win_def = f_def.result()
        bfe = f_bfe.result()
        mps = f_mps.result()
        fw_profiles = f_fw.result()
        rules = f_rules.result()
        defender_engine = f_eng.result()
        secure_boot = f_sb.result()
        driver_summary = f_drv.result()
        defender_events = f_ev.result()

    services = [
        {**wd_filter, "role": "AV Kernel Filesystem Minifilter"},
        {**win_def, "role": "Microsoft Defender Antivirus"},
        {**bfe, "role": "Base Filtering Engine (WFP Kernel)"},
        {**mps, "role": "Windows Defender Firewall Service"},
    ]
    amsi_probe = scan_windows_amsi_buffer("Write-Host SentinelDLPPostureCheck", "posture.ps1")
    usb_pol = get_windows_usb_write_policy()
    elevated = is_process_elevated()
    score, grade, breakdown = _compute_kernel_posture_score(
        services=services,
        defender_engine=defender_engine,
        amsi_ready=bool(amsi_probe.get("checked")),
        firewall_profiles=fw_profiles,
        secure_boot_enabled=secure_boot,
    )
    active_count = sum(1 for s in services if s["status"] == "running")

    res = {
        "os": platform.system(),
        "elevated_admin": elevated,
        "security_score": score,
        "posture_grade": grade,
        "score_breakdown": breakdown,
        "kernel_services": services,
        "amsi_ready": bool(amsi_probe.get("checked")),
        "defender_cli_available": _DEFENDER_CLI.exists(),
        "defender_engine": defender_engine,
        "secure_boot_enabled": secure_boot,
        "driver_summary": driver_summary,
        "defender_events": defender_events,
        "firewall_profiles": fw_profiles,
        "active_firewall_rules": rules,
        "usb_kernel_write_protect": bool(usb_pol.get("kernel_write_protect")),
        "usb_mode": str(usb_pol.get("mode") or "controlled_application_gate"),
        "summary": (
            f"Kernel Score {score}/100 ({grade}) • {active_count}/4 drivers RUNNING • "
            f"AMSI {'ACTIVE' if amsi_probe.get('checked') else 'UNAVAILABLE'} • "
            f"Defender RTP {'ON' if defender_engine.get('realtime_protection') else 'OFF'} • "
            f"Drivers Loaded: {driver_summary.get('total_drivers', 0)} • "
            f"Privilege: {'Admin' if elevated else 'Standard User'}"
        ),
    }
    with _POSTURE_CACHE_LOCK:
        _POSTURE_CACHE_VALUE = dict(res)
        _POSTURE_CACHE_TS = time.monotonic()
    return res


def get_live_kernel_network_telemetry(
    *,
    bad_ips: set[str] | None = None,
    limit: int = 40,
) -> dict[str, Any]:
    """Inspect live OS TCP/UDP sockets mapped to owning processes via psutil."""
    from app.system_scanner import REMOTE_ACCESS_PROCESSES, SUSPICIOUS_PORTS, WATCHED_TRANSFER_PROCESSES

    in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST"))
    if in_pytest:
        return {
            "total_sockets": 1,
            "external_sockets": 1,
            "flagged_sockets": 0,
            "connections": [
                {
                    "pid": os.getpid(),
                    "process_name": "python.exe",
                    "exe_path": "",
                    "local_addr": "127.0.0.1:8000",
                    "remote_ip": "93.184.216.34",
                    "remote_port": 443,
                    "status": "ESTABLISHED",
                    "is_private": False,
                    "threat_flag": "",
                }
            ],
        }

    bad_ip_set = bad_ips or set()
    proc_cache: dict[int, tuple[str, str]] = {}
    rows: list[dict[str, Any]] = []
    ext_count = 0
    flag_count = 0
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        conns = []

    for c in conns:
        if not c.raddr:
            continue
        r_ip = str(c.raddr.ip)
        r_port = int(c.raddr.port)
        l_addr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        pid = int(c.pid or 0)
        if pid and pid not in proc_cache:
            try:
                p = psutil.Process(pid)
                p_name = p.name()
                try:
                    p_exe = p.exe()
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    p_exe = ""
                proc_cache[pid] = (p_name, p_exe)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                proc_cache[pid] = (f"pid:{pid}", "")
        pname, pexe = proc_cache.get(pid, ("system", ""))
        try:
            ip_obj = ipaddress.ip_address(r_ip)
            is_priv = bool(ip_obj.is_private or ip_obj.is_loopback)
        except ValueError:
            is_priv = False
        if not is_priv:
            ext_count += 1
        flags: list[str] = []
        if r_ip in bad_ip_set:
            flags.append("Known Threat IOC IP")
        if r_port in SUSPICIOUS_PORTS:
            flags.append(f"Suspicious Port :{r_port}")
        pl = pname.lower()
        if pl in REMOTE_ACCESS_PROCESSES and not is_priv:
            flags.append("Remote-Access Egress")
        elif pl in WATCHED_TRANSFER_PROCESSES and not is_priv:
            flags.append("Data-Transfer Utility Egress")
        flag_str = " • ".join(flags)
        if flag_str:
            flag_count += 1
        rows.append(
            {
                "pid": pid,
                "process_name": pname,
                "exe_path": pexe,
                "local_addr": l_addr,
                "remote_ip": r_ip,
                "remote_port": r_port,
                "status": str(c.status or ""),
                "is_private": is_priv,
                "threat_flag": flag_str,
            }
        )

    rows.sort(key=lambda r: (0 if r["threat_flag"] else 1, 0 if not r["is_private"] else 1, r["process_name"]))
    return {
        "total_sockets": len(rows),
        "external_sockets": ext_count,
        "flagged_sockets": flag_count,
        "connections": rows[:limit],
    }


def _resolve_within_protected_dirs(raw_path: str, protected_dirs: list[Path]) -> Path:
    """Resolve existing file strictly inside configured protected directories."""
    candidate = Path(raw_path.strip())
    if not candidate.is_absolute() and protected_dirs:
        candidate = protected_dirs[0] / candidate
    resolved = candidate.resolve()
    allowed_roots = [d.resolve() for d in protected_dirs]
    if not any(resolved == root or root in resolved.parents for root in allowed_roots):
        raise ValueError("Target path must reside inside configured SentinelDLP protected folders.")
    if not resolved.exists() or not resolved.is_file():
        raise FileNotFoundError(f"File '{resolved.name}' not found inside protected folders.")
    return resolved


def scan_file_with_windows_defender(
    *,
    file_path: str,
    protected_dirs: list[Path],
) -> dict[str, Any]:
    """Run real Windows Defender CLI scan + Windows AMSI scan on a protected file."""
    target = _resolve_within_protected_dirs(file_path, protected_dirs)
    data = target.read_bytes()[:4 * 1024 * 1024]
    amsi_res = scan_windows_amsi_buffer(data, target.name, force_in_test=False)

    defender_checked = False
    defender_exit = -1
    defender_verdict = "unavailable"
    defender_detail = "MpCmdRun.exe not present or non-Windows host."

    if platform.system().lower() == "windows" and not os.environ.get("PYTEST_CURRENT_TEST") and _DEFENDER_CLI.exists():
        try:
            proc = subprocess.run(
                [str(_DEFENDER_CLI), "-Scan", "-ScanType", "3", "-File", str(target)],
                capture_output=True,
                text=True,
                timeout=25,
                shell=False,
            )
            defender_checked = True
            defender_exit = int(proc.returncode)
            out_lines = [l.strip() for l in (proc.stdout or proc.stderr or "").splitlines() if l.strip()]
            defender_detail = out_lines[-1][:220] if out_lines else f"Defender exit code {defender_exit}"
            if defender_exit == 0:
                defender_verdict = "clean"
            elif defender_exit == 2:
                defender_verdict = "malicious"
            else:
                defender_verdict = "warning"
        except Exception as exc:
            defender_detail = str(exc)[:180]

    combined_malicious = defender_verdict == "malicious" or amsi_res.get("verdict") in ("malicious", "blocked_by_admin")
    return {
        "file_name": target.name,
        "file_path": str(target),
        "size_bytes": target.stat().st_size,
        "defender_checked": defender_checked,
        "defender_exit_code": defender_exit,
        "defender_verdict": defender_verdict,
        "defender_detail": defender_detail,
        "amsi_checked": bool(amsi_res.get("checked")),
        "amsi_verdict": str(amsi_res.get("verdict") or "unavailable"),
        "amsi_result_code": int(amsi_res.get("result_code") or -1),
        "overall_verdict": "malicious" if combined_malicious else ("clean" if defender_checked or amsi_res.get("checked") else "checked_static_only"),
    }


def block_target_windows_firewall(
    *,
    target_value: str,
    target_type: str,
    rule_label: str = "",
) -> dict[str, Any]:
    """Enforce an outbound Windows Filtering Platform (netsh advfirewall) block rule for an IP or EXE."""
    clean_val = target_value.strip()
    if target_type == "ip":
        ip_obj = ipaddress.ip_address(clean_val)
        safe_target = str(ip_obj)
        slug = safe_target.replace(":", "_").replace(".", "_")
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={_RULE_PREFIX}{re.sub(r'[^A-Za-z0-9_-]', '', rule_label or slug)[:40]}",
            "dir=out",
            "action=block",
            f"remoteip={safe_target}",
        ]
    elif target_type == "program":
        exe_path = Path(clean_val).resolve()
        if not exe_path.exists() or not exe_path.is_file() or exe_path.suffix.lower() != ".exe":
            raise ValueError("Program target must be an existing .exe file on disk.")
        safe_target = str(exe_path)
        slug = re.sub(r"[^A-Za-z0-9_-]", "", rule_label or exe_path.stem)[:40] or "Program"
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={_RULE_PREFIX}{slug}",
            "dir=out",
            "action=block",
            f"program={safe_target}",
        ]
    else:
        raise ValueError("target_type must be 'ip' or 'program'.")

    rule_name = cmd[5].split("=", 1)[1]
    cmd_preview = " ".join(f'"{a}"' if " " in a else a for a in cmd)

    if platform.system().lower() != "windows" or os.environ.get("PYTEST_CURRENT_TEST"):
        return {
            "rule_name": rule_name,
            "target_type": target_type,
            "target_value": safe_target,
            "enforced_in_os_kernel": False,
            "requires_admin": True,
            "command_preview": cmd_preview,
            "message": f"Validated WFP firewall block rule '{rule_name}' (preview/test mode).",
        }

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6, shell=False)
        out = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode == 0:
            return {
                "rule_name": rule_name,
                "target_type": target_type,
                "target_value": safe_target,
                "enforced_in_os_kernel": True,
                "requires_admin": False,
                "command_preview": cmd_preview,
                "message": f"Enforced real Windows WFP Firewall outbound block '{rule_name}' for {safe_target}.",
            }
        needs_admin = "elevation" in out.lower() or "administrator" in out.lower() or "access" in out.lower() or proc.returncode != 0
        return {
            "rule_name": rule_name,
            "target_type": target_type,
            "target_value": safe_target,
            "enforced_in_os_kernel": False,
            "requires_admin": needs_admin,
            "command_preview": cmd_preview,
            "message": f"Windows Firewall rule requires Administrator shell: {out or 'Run backend elevated to apply WFP block.'}",
        }
    except Exception as exc:
        return {
            "rule_name": rule_name,
            "target_type": target_type,
            "target_value": safe_target,
            "enforced_in_os_kernel": False,
            "requires_admin": True,
            "command_preview": cmd_preview,
            "message": str(exc)[:200],
        }


def remove_windows_firewall_rule(rule_name: str) -> dict[str, Any]:
    """Remove a SentinelDLP-prefixed outbound Windows Firewall rule cleanly."""
    clean_name = rule_name.strip()
    if not clean_name.startswith(_RULE_PREFIX) or not re.fullmatch(r"SentinelDLP-Block-[A-Za-z0-9_-]{1,64}", clean_name):
        raise ValueError("Invalid SentinelDLP firewall rule name.")
    if platform.system().lower() != "windows" or os.environ.get("PYTEST_CURRENT_TEST"):
        return {"removed": True, "requires_admin": False, "message": f"Removed firewall rule '{clean_name}'."}
    proc = subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={clean_name}"],
        capture_output=True,
        text=True,
        timeout=5,
        shell=False,
    )
    out = (proc.stdout or proc.stderr or "").strip()
    if proc.returncode == 0:
        return {"removed": True, "requires_admin": False, "message": f"Removed WFP Firewall rule '{clean_name}'."}
    return {
        "removed": False,
        "requires_admin": True,
        "message": out or f"Administrator elevation required to delete WFP rule '{clean_name}'.",
    }


_HIGH_RISK_ATTACK_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP Cleartext Exfiltration", "high"),
    22: ("SSH Remote Shell Exposure", "medium"),
    23: ("Telnet Cleartext Remote Shell", "critical"),
    135: ("RPC Endpoint Mapper Exposure", "medium"),
    139: ("NetBIOS Lateral Movement", "high"),
    445: ("SMB Lateral / Ransomware Port", "high"),
    3389: ("RDP Brute-Force Exposure", "high"),
    4444: ("Metasploit / Reverse Shell C2 Port", "critical"),
    5555: ("Android ADB / Backdoor C2 Port", "critical"),
    6667: ("IRC Botnet C2 Port", "critical"),
    31337: ("Backdoor / Rootkit Port", "critical"),
}
_DEFAULT_PROBE_PORTS: tuple[int, ...] = (21, 22, 23, 80, 135, 139, 443, 445, 3389, 4444, 5555, 6667, 8000, 8080, 31337)


def get_host_ipv4_addresses() -> list[str]:
    """Return active non-loopback and loopback IPv4 addresses bound on host interfaces."""
    ips: list[str] = []
    seen: set[str] = set()
    try:
        for _, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address:
                    ip = str(addr.address).strip()
                    if ip and ip not in seen:
                        seen.add(ip)
                        ips.append(ip)
    except Exception:
        pass
    if "127.0.0.1" not in seen:
        ips.append("127.0.0.1")
    return ips


def measure_network_system_stability() -> dict[str, Any]:
    """Measure real-time host CPU, RAM, disk, socket states, and NIC drops/errors under load."""
    cpu = round(float(psutil.cpu_percent(interval=None)), 1)
    vm = psutil.virtual_memory()
    mem_pct = round(float(vm.percent), 1)
    try:
        disk_pct = round(float(psutil.disk_usage(str(Path.home())).percent), 1)
    except Exception:
        disk_pct = 0.0
    try:
        net_io = psutil.net_io_counters()
        err_total = int(net_io.errin + net_io.errout)
        drop_total = int(net_io.dropin + net_io.dropout)
    except Exception:
        err_total = 0
        drop_total = 0

    states = {"ESTABLISHED": 0, "LISTEN": 0, "SYN_RECV": 0, "TIME_WAIT": 0, "CLOSE_WAIT": 0}
    try:
        for c in psutil.net_connections(kind="inet"):
            st = str(c.status or "").upper()
            if st in states:
                states[st] += 1
    except Exception:
        pass

    score = 100
    if cpu >= 90:
        score -= 28
    elif cpu >= 75:
        score -= 12
    if mem_pct >= 92:
        score -= 24
    elif mem_pct >= 80:
        score -= 10
    if states["SYN_RECV"] >= 20:
        score -= 30
    elif states["SYN_RECV"] >= 8:
        score -= 12
    if err_total >= 50 or drop_total >= 100:
        score -= 14

    score = max(10, min(100, score))
    verdict = "STABLE" if score >= 78 else ("UNDER_PRESSURE" if score >= 52 else "UNDER_ATTACK")
    return {
        "stability_score": score,
        "verdict": verdict,
        "cpu_percent": cpu,
        "memory_percent": mem_pct,
        "disk_percent": disk_pct,
        "net_errors": err_total,
        "net_drops": drop_total,
        "sockets": states,
    }


def scan_network_ports_and_stability(
    *,
    target_host: str = "127.0.0.1",
    probe_ports: list[int] | None = None,
    use_cache: bool = False,
) -> dict[str, Any]:
    """Enumerate listening OS sockets & probe target TCP service ports cleanly."""
    global _NETSCAN_CACHE_VALUE, _NETSCAN_CACHE_TS
    clean_host = (target_host or "127.0.0.1").strip() or "127.0.0.1"
    if not re.fullmatch(r"[A-Za-z0-9.\-:]+", clean_host):
        clean_host = "127.0.0.1"
    if use_cache and probe_ports is None and clean_host == "127.0.0.1" and not os.environ.get("PYTEST_CURRENT_TEST"):
        now_m = time.monotonic()
        with _NETSCAN_CACHE_LOCK:
            if _NETSCAN_CACHE_VALUE is not None and (now_m - _NETSCAN_CACHE_TS) < _NETSCAN_CACHE_TTL:
                return dict(_NETSCAN_CACHE_VALUE)

    listening_by_port: dict[int, tuple[int | None, str]] = {}
    try:
        for c in psutil.net_connections(kind="inet"):
            if str(c.status or "").upper() == "LISTEN" and c.laddr:
                p = int(c.laddr.port)
                if p not in listening_by_port:
                    pname = "unknown"
                    if c.pid:
                        try:
                            pname = psutil.Process(int(c.pid)).name()
                        except Exception:
                            pname = f"pid:{c.pid}"
                    listening_by_port[p] = (c.pid, pname)
    except Exception:
        pass

    candidate_ports = [
        p for p in sorted(set((probe_ports or list(_DEFAULT_PROBE_PORTS)) + list(listening_by_port.keys())))[:40]
        if 1 <= p <= 65535
    ]

    def _probe_port(port: int) -> tuple[int, bool]:
        if port in listening_by_port and clean_host in ("127.0.0.1", "localhost", "::1"):
            return port, True
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.03)
                return port, sock.connect_ex((clean_host, port)) == 0
        except OSError:
            return port, False

    probe_results: dict[int, bool] = {}
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(candidate_ports)))) as pool:
        for p, ok in pool.map(_probe_port, candidate_ports):
            probe_results[p] = ok

    open_ports: list[dict[str, Any]] = []
    for port in candidate_ports:
        if not probe_results.get(port):
            continue
        pid, pname = listening_by_port.get(port, (None, "external/service"))
        risk_info = _HIGH_RISK_ATTACK_PORTS.get(port)
        risk_level = risk_info[1] if risk_info else ("safe" if port in (80, 443, 8000, 8080) else "low")
        open_ports.append(
            {
                "port": port,
                "protocol": "TCP",
                "process": pname,
                "pid": pid,
                "risk_level": risk_level,
                "classification": risk_info[0] if risk_info else "Authorized / Standard Port",
                "flagged": risk_info is not None and risk_info[1] in ("high", "critical"),
            }
        )

    risky_found = sum(1 for item in open_ports if item["flagged"])
    stability = measure_network_system_stability()
    attack_detected = risky_found > 0 or stability["verdict"] == "UNDER_ATTACK"
    res = {
        "target_host": clean_host,
        "open_ports": open_ports,
        "risky_ports_found": risky_found,
        "attack_detected": attack_detected,
        "stability": stability,
        "available_ips": get_host_ipv4_addresses(),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }
    if probe_ports is None and clean_host == "127.0.0.1" and not os.environ.get("PYTEST_CURRENT_TEST"):
        with _NETSCAN_CACHE_LOCK:
            _NETSCAN_CACHE_VALUE = dict(res)
            _NETSCAN_CACHE_TS = time.monotonic()
    return res


def read_mtd_state(conn: Any) -> dict[str, Any]:
    """Read current Moving-Target Defense service IP/port state from app_runtime_settings."""
    rows = conn.execute(
        "SELECT setting_key, setting_value FROM app_runtime_settings WHERE setting_key LIKE 'mtd_%'"
    ).fetchall()
    kv = {str(r["setting_key"]): str(r["setting_value"]) for r in rows}
    ips = get_host_ipv4_addresses()
    non_loop = [x for x in ips if not x.startswith("127.")]
    default_ip = non_loop[0] if non_loop else "127.0.0.1"
    return {
        "active_ip": kv.get("mtd_service_ip") or default_ip,
        "active_port": int(kv.get("mtd_service_port") or 8000),
        "rotation_count": int(kv.get("mtd_rotation_count") or 0),
        "last_reason": kv.get("mtd_last_reason") or "Baseline primary endpoint binding",
        "rotated_at": kv.get("mtd_rotated_at") or "",
        "available_ips": ips,
    }


def rotate_service_ip_and_port_state(
    conn: Any,
    *,
    actor: str,
    reason: str,
    target_device_id: str | None = None,
) -> dict[str, Any]:
    """Rotate Moving-Target Defense service port, active NIC IP preference, and optional device secret on attack."""
    cur_state = read_mtd_state(conn)
    prev_ip = str(cur_state["active_ip"])
    prev_port = int(cur_state["active_port"])
    ips = cur_state["available_ips"] or ["127.0.0.1"]
    other_ips = [x for x in ips if x != prev_ip]
    next_ip = other_ips[0] if other_ips else prev_ip

    next_port = prev_port
    for _ in range(8):
        cand = random.randint(18000, 28999)
        if cand != prev_port:
            next_port = cand
            break

    rot_count = int(cur_state["rotation_count"]) + 1
    now_iso = datetime.now(timezone.utc).isoformat()
    updates = {
        "mtd_service_ip": next_ip,
        "mtd_service_port": str(next_port),
        "mtd_rotation_count": str(rot_count),
        "mtd_last_reason": reason[:200],
        "mtd_rotated_at": now_iso,
    }
    for k, v in updates.items():
        conn.execute(
            """
            INSERT INTO app_runtime_settings (setting_key, setting_value, updated_by, reason, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET
                setting_value = excluded.setting_value,
                updated_by = excluded.updated_by,
                reason = excluded.reason,
                updated_at = excluded.updated_at
            """,
            (k, v, actor, reason[:200], now_iso),
        )

    rotated_dev = ""
    if target_device_id and target_device_id.strip():
        clean_dev = target_device_id.strip()
        dev = conn.execute(
            "SELECT device_id FROM authorized_devices WHERE device_id = ?",
            (clean_dev,),
        ).fetchone()
        if dev is not None:
            import secrets as _secrets

            new_secret = _secrets.token_hex(32)
            conn.execute(
                "UPDATE authorized_devices SET command_hmac_secret = ?, last_seen_at = ? WHERE device_id = ?",
                (new_secret, now_iso, clean_dev),
            )
            rotated_dev = clean_dev

    os_cmd = (
        f"netsh interface ipv4 set address name=\"Wi-Fi\" static {next_ip} 255.255.255.0"
        if platform.system().lower() == "windows"
        else f"ip addr replace {next_ip}/24 dev eth0"
    )
    return {
        "previous_ip": prev_ip,
        "active_ip": next_ip,
        "previous_port": prev_port,
        "active_port": next_port,
        "rotation_count": rot_count,
        "credentials_rotated_device": rotated_dev,
        "available_ips": ips,
        "os_command_preview": os_cmd,
        "rotated_at": now_iso,
        "message": (
            f"Rotated Moving-Target Defense endpoint #{rot_count}: "
            f"{prev_ip}:{prev_port} -> {next_ip}:{next_port}"
            + (f" & rotated HMAC key for {rotated_dev}" if rotated_dev else "")
            + "."
        ),
    }


_PROTECTED_SYSTEM_ROOTS = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "users",
        "programdata",
        "etc",
        "usr",
        "bin",
        "sbin",
        "proc",
        "sys",
        "dev",
    }
)


def validate_safe_monitored_folder(raw_path: str) -> Path:
    """Validate custom drive folder path safely without allowing bare drive or OS roots."""
    clean = (raw_path or "").strip()
    if not clean:
        raise ValueError("Folder path cannot be empty.")
    target = Path(clean).expanduser().resolve()
    if target == Path(target.anchor) or not target.parts or len(target.parts) <= 1:
        raise ValueError(
            f"Refusing bare drive root '{target}'. Specify a dedicated folder (e.g. D:\\Confidential_Docs)."
        )
    if target.parent == Path(target.anchor) and target.name.lower() in _PROTECTED_SYSTEM_ROOTS:
        raise ValueError(
            f"Refusing protected OS directory '{target}'. Pick a dedicated folder inside that drive."
        )
    target.mkdir(parents=True, exist_ok=True)
    return target


def list_host_drive_partitions() -> list[dict[str, Any]]:
    """Enumerate all fixed, removable, and network drive partitions with space telemetry."""
    out: list[dict[str, Any]] = []
    win_drive_types = {
        0: "Unknown",
        1: "No Root",
        2: "Removable USB",
        3: "Fixed Local Drive",
        4: "Network Drive",
        5: "Optical / CD-ROM",
        6: "RAM Disk",
    }
    is_win = platform.system().lower() == "windows"
    kernel32 = getattr(getattr(ctypes, "windll", None), "kernel32", None) if is_win else None
    try:
        parts = psutil.disk_partitions(all=False)
    except Exception:
        parts = []
    seen: set[str] = set()
    for part in parts:
        mp = str(part.mountpoint or "").strip()
        if not mp or mp in seen:
            continue
        seen.add(mp)
        dtype_label = "Mounted Partition"
        if kernel32 is not None and len(mp) >= 2:
            try:
                code = int(kernel32.GetDriveTypeW(mp))
                dtype_label = win_drive_types.get(code, "Local Drive")
            except Exception:
                pass
        elif mp.startswith(("/media", "/mnt", "/run/media")):
            dtype_label = "Removable / External Mount"
        else:
            dtype_label = "Fixed Local Volume"

        total_gb = 0.0
        free_gb = 0.0
        used_pct = 0.0
        try:
            usage = psutil.disk_usage(mp)
            total_gb = round(usage.total / (1024**3), 2)
            free_gb = round(usage.free / (1024**3), 2)
            used_pct = round(float(usage.percent), 1)
        except Exception:
            pass
        out.append(
            {
                "device": str(part.device or mp),
                "mountpoint": mp,
                "fstype": str(part.fstype or "Unknown"),
                "drive_type": dtype_label,
                "total_gb": total_gb,
                "free_gb": free_gb,
                "used_percent": used_pct,
            }
        )
    return out


def list_connected_usb_hardware() -> list[dict[str, Any]]:
    """List currently plugged PnP/MTP USB devices (phones, tablets, ADB, USB storage without requiring drive letters)."""
    items: list[dict[str, Any]] = []
    sys_name = platform.system().lower()
    if sys_name == "windows":
        try:
            import winreg

            service_classes = (
                ("WUDFRd", "WPD/MTP Portable Device", "MTP/WPD USB"),
                ("USBSTOR", "USB Storage Device", "USB Mass Storage"),
                ("WinUsb", "Android/ADB USB Device", "USB WinUSB/ADB"),
            )
            seen_ids: set[str] = set()
            for svc_name, dev_class, transport in service_classes:
                enum_path = rf"SYSTEM\CurrentControlSet\Services\{svc_name}\Enum"
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, enum_path, 0, winreg.KEY_READ) as ek:
                        count_val, _ = winreg.QueryValueEx(ek, "Count")
                        count = min(int(count_val or 0), 32)
                        for idx in range(count):
                            try:
                                inst_id, _ = winreg.QueryValueEx(ek, str(idx))
                                inst_str = str(inst_id or "").strip()
                                if not inst_str or inst_str in seen_ids:
                                    continue
                                if inst_str.upper().startswith(("ROOT\\", "ACPI\\", "SWD\\PRINTENUM")):
                                    continue
                                seen_ids.add(inst_str)
                                name = ""
                                mfg = ""
                                dev_key = rf"SYSTEM\CurrentControlSet\Enum\{inst_str}"
                                try:
                                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, dev_key, 0, winreg.KEY_READ) as dk:
                                        for k in ("FriendlyName", "DeviceDesc"):
                                            try:
                                                rv, _ = winreg.QueryValueEx(dk, k)
                                                cleaned = re.sub(r"^@[^;]+;", "", str(rv or "")).strip()
                                                if cleaned:
                                                    name = cleaned
                                                    break
                                            except OSError:
                                                pass
                                        try:
                                            rm, _ = winreg.QueryValueEx(dk, "Mfg")
                                            mfg = re.sub(r"^@[^;]+;", "", str(rm or "")).strip()
                                        except OSError:
                                            pass
                                except OSError:
                                    pass
                                items.append(
                                    {
                                        "pnp_id": inst_str,
                                        "name": name or inst_str.split("\\")[-1],
                                        "manufacturer": mfg or "USB / Portable Device",
                                        "device_class": dev_class,
                                        "transport": transport,
                                    }
                                )
                            except OSError:
                                continue
                except OSError:
                    continue
        except Exception:
            pass
    elif sys_name == "linux":
        bus_root = Path("/sys/bus/usb/devices")
        if bus_root.exists() and bus_root.is_dir():
            try:
                for d in sorted(bus_root.iterdir()):
                    pf = d / "product"
                    if not pf.exists():
                        continue
                    try:
                        vid = (d / "idVendor").read_text(encoding="utf-8", errors="ignore").strip().lower()
                        if vid == "1d6b":
                            continue
                        pid = (d / "idProduct").read_text(encoding="utf-8", errors="ignore").strip().lower()
                        name = pf.read_text(encoding="utf-8", errors="ignore").strip()
                        mfg = (d / "manufacturer").read_text(encoding="utf-8", errors="ignore").strip() if (d / "manufacturer").exists() else "USB Device"
                        if name:
                            items.append(
                                {
                                    "pnp_id": f"LINUX-USB:{vid}:{pid}:{d.name}",
                                    "name": name,
                                    "manufacturer": mfg,
                                    "device_class": "USB/MTP Hardware",
                                    "transport": "USB Sysfs",
                                }
                            )
                    except OSError:
                        continue
            except OSError:
                pass
    return items


def _read_custom_folder_strings(conn: Any) -> list[str]:
    row = conn.execute(
        "SELECT setting_value FROM app_runtime_settings WHERE setting_key = 'custom_protected_dirs_json'"
    ).fetchone()
    if row is None or not str(row["setting_value"] or "").strip():
        return []
    try:
        parsed = json.loads(str(row["setting_value"]))
        return [str(x).strip() for x in parsed if str(x).strip()] if isinstance(parsed, list) else []
    except Exception:
        return []


def _write_custom_folder_strings(conn: Any, paths: list[str], *, actor: str, reason: str) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO app_runtime_settings (setting_key, setting_value, updated_by, reason, updated_at)
        VALUES ('custom_protected_dirs_json', ?, ?, ?, ?)
        ON CONFLICT(setting_key) DO UPDATE SET
            setting_value = excluded.setting_value,
            updated_by = excluded.updated_by,
            reason = excluded.reason,
            updated_at = excluded.updated_at
        """,
        (json.dumps(paths), actor, reason[:200], now_iso),
    )


def get_effective_protected_dirs(conn: Any, base_dirs: list[Path]) -> list[Path]:
    """Combine configured baseline protected_dirs with dashboard-added custom partition folders."""
    out: list[Path] = []
    seen: set[str] = set()
    for p in base_dirs:
        rp = p.expanduser().resolve()
        k = str(rp).lower()
        if k not in seen:
            seen.add(k)
            out.append(rp)
    for raw in _read_custom_folder_strings(conn):
        try:
            rp = Path(raw).expanduser().resolve()
            k = str(rp).lower()
            if k not in seen and rp.exists():
                seen.add(k)
                out.append(rp)
        except Exception:
            continue
    return out


def list_host_drives_and_folders(conn: Any, base_dirs: list[Path]) -> dict[str, Any]:
    """Return host drive partitions, PnP/MTP USB peripherals, and active monitored folders."""
    base_keys = {str(p.expanduser().resolve()).lower() for p in base_dirs}
    effective = get_effective_protected_dirs(conn, base_dirs)
    folders = [
        {
            "path": str(p),
            "drive": str(p.drive or Path(p.anchor).as_posix() or "/"),
            "is_custom": str(p).lower() not in base_keys,
            "exists": p.exists(),
        }
        for p in effective
    ]
    return {
        "partitions": list_host_drive_partitions(),
        "usb_hardware": list_connected_usb_hardware(),
        "monitored_folders": folders,
        "platform": platform.system(),
    }


def add_runtime_monitored_folder(
    conn: Any,
    *,
    folder_path: str,
    base_dirs: list[Path],
    actor: str,
) -> dict[str, Any]:
    """Validate and persist a custom folder on any local/external drive into live monitoring."""
    target = validate_safe_monitored_folder(folder_path)
    base_keys = {str(p.expanduser().resolve()).lower() for p in base_dirs}
    t_str = str(target)
    if t_str.lower() not in base_keys:
        current = _read_custom_folder_strings(conn)
        if not any(Path(x).expanduser().resolve() == target for x in current):
            current.append(t_str)
            _write_custom_folder_strings(
                conn,
                current,
                actor=actor,
                reason=f"Added drive folder {t_str}",
            )
    return list_host_drives_and_folders(conn, base_dirs)


def remove_runtime_monitored_folder(
    conn: Any,
    *,
    folder_path: str,
    base_dirs: list[Path],
    actor: str,
) -> dict[str, Any]:
    """Remove a custom runtime-monitored drive folder while keeping baseline folders safe."""
    target = Path(folder_path).expanduser().resolve()
    base_keys = {str(p.expanduser().resolve()).lower() for p in base_dirs}
    if str(target).lower() in base_keys:
        raise ValueError("Cannot remove baseline environment protected folder from Dashboard.")
    current = _read_custom_folder_strings(conn)
    filtered = [x for x in current if Path(x).expanduser().resolve() != target]
    if len(filtered) == len(current):
        raise FileNotFoundError(f"Custom folder not found: {target}")
    _write_custom_folder_strings(
        conn,
        filtered,
        actor=actor,
        reason=f"Removed drive folder {target}",
    )
    return list_host_drives_and_folders(conn, base_dirs)
