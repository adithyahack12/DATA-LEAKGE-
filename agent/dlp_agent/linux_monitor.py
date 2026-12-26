"""Cross-platform Linux endpoint monitoring adapter (/proc, removable block mounts, auditd, autostart)."""

from __future__ import annotations

import logging
from pathlib import Path
import re
from typing import Any

logger = logging.getLogger(__name__)

_AUDIT_KV_RE = re.compile(r'([a-zA-Z0-9_]+)=("([^"]*)"|\S+)')
_SUSPICIOUS_LINUX_EXEC_RE = re.compile(
    r"(/tmp/|/dev/shm/|curl\s+.*\|\s*(sh|bash)|wget\s+.*\|\s*(sh|bash)|base64\s+-d|nc\s+-e|/dev/tcp/)",
    re.IGNORECASE,
)


def list_linux_process_names(proc_root: Path = Path("/proc")) -> set[str]:
    """Enumerate running Linux process names (lowercase) from /proc/<pid>/comm."""
    if not proc_root.exists() or not proc_root.is_dir():
        return set()
    names: set[str] = set()
    try:
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            comm_file = entry / "comm"
            try:
                if comm_file.exists():
                    val = comm_file.read_text(encoding="utf-8", errors="ignore").strip().lower()
                    if val:
                        names.add(val)
                        continue
                cmd_file = entry / "cmdline"
                if cmd_file.exists():
                    raw = cmd_file.read_bytes().split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                    if raw:
                        names.add(Path(raw).name.lower())
            except OSError:
                continue
    except OSError:
        return names
    return names


def list_linux_removable_mounts(
    sys_block_root: Path = Path("/sys/block"),
    proc_mounts_path: Path = Path("/proc/mounts"),
) -> dict[str, Path]:
    """Discover removable USB block devices and their mounted directories on Linux."""
    removable_devs: set[str] = set()
    if sys_block_root.exists() and sys_block_root.is_dir():
        try:
            for blk in sys_block_root.iterdir():
                rem_flag = blk / "removable"
                try:
                    if rem_flag.exists() and rem_flag.read_text(encoding="utf-8").strip() == "1":
                        removable_devs.add(blk.name)
                except OSError:
                    continue
        except OSError:
            pass

    if not removable_devs or not proc_mounts_path.exists():
        return {}

    mounts: dict[str, Path] = {}
    try:
        for line in proc_mounts_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            src_dev, mnt_point = parts[0], parts[1].replace("\\040", " ")
            if not src_dev.startswith("/dev/"):
                continue
            dev_node = src_dev[len("/dev/") :]
            if any(dev_node == base or dev_node.startswith(base) for base in removable_devs):
                mnt_path = Path(mnt_point)
                if mnt_path.exists():
                    mounts[dev_node] = mnt_path
    except OSError:
        return mounts
    return mounts


def parse_auditd_line(line: str) -> dict[str, Any] | None:
    """Parse a single /var/log/audit/audit.log line and tag suspicious indicators."""
    raw = line.strip()
    if not raw or "type=" not in raw:
        return None
    fields: dict[str, str] = {}
    for m in _AUDIT_KV_RE.finditer(raw):
        key = m.group(1)
        val = m.group(3) if m.group(3) is not None else m.group(2)
        fields[key] = val

    record_type = fields.get("type", "").upper()
    exe = fields.get("exe", "")
    comm = fields.get("comm", "")
    target_path = fields.get("name", "")
    cmd_blob = " ".join(v for k, v in fields.items() if k.startswith("a") or k in ("exe", "comm", "name"))
    suspicious = bool(_SUSPICIOUS_LINUX_EXEC_RE.search(cmd_blob)) or (
        target_path in ("/etc/shadow", "/etc/sudoers")
    )
    return {
        "record_type": record_type,
        "pid": fields.get("pid", ""),
        "uid": fields.get("uid", ""),
        "comm": comm,
        "exe": exe,
        "target_path": target_path,
        "key": fields.get("key", ""),
        "suspicious": suspicious,
        "raw": raw[:240],
    }


def read_linux_auditd_events(
    log_path: Path = Path("/var/log/audit/audit.log"),
    *,
    max_lines: int = 200,
) -> list[dict[str, Any]]:
    """Read tail of auditd log safely (returns empty list when unprivileged or absent)."""
    if not log_path.exists() or not log_path.is_file():
        return []
    try:
        lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()[-max_lines:]
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for ln in lines:
        parsed = parse_auditd_line(ln)
        if parsed is not None:
            out.append(parsed)
    return out


def scan_linux_startup_items(
    *,
    user_autostart_dir: Path | None = None,
    system_autostart_dir: Path | None = None,
    systemd_user_dir: Path | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """Inspect XDG autostart entries and user systemd units for suspicious auto-launch scripts."""
    u_auto = user_autostart_dir or (Path.home() / ".config" / "autostart")
    s_auto = system_autostart_dir or Path("/etc/xdg/autostart")
    sysd = systemd_user_dir or (Path.home() / ".config" / "systemd" / "user")
    checked = 0
    flagged: list[dict[str, Any]] = []

    for scope_label, folder in (("XDG Autostart", u_auto), ("System Autostart", s_auto), ("Systemd User Unit", sysd)):
        if not folder.exists() or not folder.is_dir():
            continue
        try:
            for item in folder.iterdir():
                if not item.is_file() or item.suffix.lower() not in (".desktop", ".service", ".sh"):
                    continue
                checked += 1
                try:
                    txt = item.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if _SUSPICIOUS_LINUX_EXEC_RE.search(txt):
                    flagged.append(
                        {
                            "location": scope_label,
                            "name": item.name,
                            "target": str(item),
                            "severity": "high",
                            "threat_score": 76,
                            "reason": f"Suspicious auto-start execution pattern detected in {item.name}.",
                        }
                    )
        except OSError:
            continue
    return checked, flagged


def list_linux_installed_apps(
    dpkg_status_path: Path = Path("/var/lib/dpkg/status"),
    *,
    max_apps: int = 120,
) -> list[dict[str, Any]]:
    """Enumerate installed Linux packages cleanly from /var/lib/dpkg/status or .desktop entries."""
    apps: list[dict[str, Any]] = []
    if dpkg_status_path.exists() and dpkg_status_path.is_file():
        try:
            content = dpkg_status_path.read_text(encoding="utf-8", errors="ignore")
            for block in content.split("\n\n"):
                if len(apps) >= max_apps:
                    break
                if "Status: install ok installed" not in block:
                    continue
                pkg, ver, maint = "", "", "Linux Package"
                for line in block.splitlines():
                    if line.startswith("Package: "):
                        pkg = line[len("Package: ") :].strip()
                    elif line.startswith("Version: "):
                        ver = line[len("Version: ") :].strip()
                    elif line.startswith("Maintainer: "):
                        maint = line[len("Maintainer: ") :].strip()
                if pkg:
                    apps.append(
                        {
                            "name": pkg,
                            "publisher": maint,
                            "version": ver,
                            "install_location": "/usr/bin",
                        }
                    )
            return apps
        except OSError:
            pass

    desktop_dir = Path("/usr/share/applications")
    if desktop_dir.exists() and desktop_dir.is_dir():
        try:
            for item in sorted(desktop_dir.glob("*.desktop"))[:max_apps]:
                apps.append(
                    {
                        "name": item.stem,
                        "publisher": "Linux Desktop App",
                        "version": "",
                        "install_location": str(item),
                    }
                )
        except OSError:
            pass
    return apps
