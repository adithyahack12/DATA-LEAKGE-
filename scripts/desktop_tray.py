"""Silent Windows System Tray Controller and Frameless Desktop App Launcher for SentinelDLP."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import threading
import time
import webbrowser

import httpx
from PIL import Image, ImageDraw

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
STATIC_DIR = BACKEND_DIR / "app" / "static"
CERTS_DIR = BACKEND_DIR / "data" / "certs"
ICON_PNG = STATIC_DIR / "sentinel_icon.png"
ICON_ICO = STATIC_DIR / "sentinel_icon.ico"
LOGS_DIR = REPO_ROOT / "logs"

VENV_PY = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
VENV_PYW = REPO_ROOT / ".venv" / "Scripts" / "pythonw.exe"
VENV_UVI = REPO_ROOT / ".venv" / "Scripts" / "uvicorn.exe"

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.tls_cert import ensure_local_tls_cert, install_windows_user_root_cert  # noqa: E402


def load_env_file(env_path: Path | None = None) -> dict[str, str]:
    """Load key=value settings from .env into a clean dictionary."""
    target = env_path or (REPO_ROOT / ".env")
    loaded: dict[str, str] = {}
    if not target.exists():
        return loaded
    for raw in target.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'")
        if key:
            loaded[key] = val
    return loaded


def ensure_ico_asset(png_path: Path = ICON_PNG, ico_path: Path = ICON_ICO) -> Path | None:
    """Create a multi-resolution Windows .ico asset from sentinel_icon.png."""
    if ico_path.exists():
        return ico_path
    if not png_path.exists():
        return None
    try:
        img = Image.open(png_path).convert("RGBA")
        ico_path.parent.mkdir(parents=True, exist_ok=True)
        img.save(str(ico_path), format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128)])
        return ico_path
    except Exception:
        return None


def build_tray_icon_image(png_path: Path = ICON_PNG) -> Image.Image:
    """Load SentinelDLP tray icon image or synthesize a crisp dark emerald shield fallback."""
    if png_path.exists():
        try:
            img = Image.open(png_path).convert("RGBA")
            img.thumbnail((64, 64), Image.Resampling.LANCZOS)
            return img
        except Exception:
            pass
    canvas = Image.new("RGBA", (64, 64), (7, 11, 10, 255))
    draw = ImageDraw.Draw(canvas)
    draw.polygon([(32, 6), (54, 15), (54, 34), (32, 58), (10, 34), (10, 15)], outline=(45, 212, 191, 255), fill=(16, 65, 52, 255))
    draw.rectangle([(24, 29), (40, 42)], outline=(16, 185, 129, 255), width=2)
    return canvas


def find_app_browser() -> str | None:
    """Return path to Chromium-based browser supporting frameless --app desktop mode."""
    candidates = [
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "Application" / "chrome.exe",
    ]
    for path in candidates:
        if str(path) and path.exists() and path.is_file():
            return str(path)
    return None


def open_desktop_window(url: str = "http://127.0.0.1:8000/dashboard", *, https_mode: bool = False) -> bool:
    """Launch SentinelDLP UI in a standalone frameless desktop browser window."""
    browser = find_app_browser()
    if browser:
        try:
            cmd = [browser, f"--app={url}", "--window-size=1360,860", "--new-window"]
            if https_mode:
                cmd.append("--allow-insecure-localhost")
            subprocess.Popen(
                cmd,
                creationflags=CREATE_NO_WINDOW if platform.system().lower() == "windows" else 0,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except Exception:
            pass
    try:
        return bool(webbrowser.open(url))
    except Exception:
        return False


def is_elevated_admin() -> bool:
    """Return True if current Windows process runs with Administrator privileges."""
    if platform.system().lower() != "windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.6)
        return sock.connect_ex((host, port)) == 0


def fetch_tray_status_summary(base_url: str, api_key: str, *, verify: str | bool = True) -> str:
    """Query live backend health and Windows Kernel posture for tray status alerts."""
    try:
        h = httpx.get(f"{base_url}/health", timeout=4.0, verify=verify)
        if h.status_code != 200:
            return f"Backend HTTP {h.status_code}"
        if api_key:
            p = httpx.get(
                f"{base_url}/api/v1/kernel-os/posture",
                headers={"X-API-Key": api_key},
                timeout=8.0,
                verify=verify,
            )
            if p.status_code == 200:
                d = p.json()
                priv = "Admin" if d.get("elevated_admin") else "Standard User"
                return f"Kernel {d.get('security_score', 0)}/100 ({d.get('posture_grade', 'A')}) • AMSI {'ON' if d.get('amsi_ready') else 'OFF'} • {priv}"
        return "Backend Online (Port 8000) • Endpoint Agent Active"
    except Exception as exc:
        return f"Backend unreachable: {str(exc)[:80]}"


def trigger_quick_scan(base_url: str, api_key: str, *, verify: str | bool = True) -> str:
    """Run an immediate system & endpoint malware sweep via backend API."""
    try:
        resp = httpx.post(
            f"{base_url}/api/v1/scanner/system-scan",
            headers={"X-API-Key": api_key},
            json={"include_user_dirs": True, "auto_quarantine": True},
            timeout=25.0,
            verify=verify,
        )
        if resp.status_code not in (200, 201):
            return f"Scan returned HTTP {resp.status_code}"
        d = resp.json()
        return (
            f"Verdict: {str(d.get('verdict', 'clean')).upper()} • "
            f"Viruses: {d.get('viruses_found', 0)} • "
            f"Clutter: {d.get('unwanted_files_found', 0)}"
        )
    except Exception as exc:
        return f"Scan request failed: {str(exc)[:90]}"


def create_desktop_shortcut(repo_root: Path = REPO_ROOT, ico_path: Path | None = None) -> Path:
    """Create a native Windows Desktop shortcut (.lnk) pointing silently to run.bat."""
    if platform.system().lower() != "windows":
        raise RuntimeError("Desktop shortcuts are only supported on Windows.")
    desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"
    lnk_path = desktop / "SentinelDLP.lnk"
    icon_target = ensure_ico_asset() if ico_path is None else ico_path
    ps_script = (
        f"$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut('{str(lnk_path)}'); "
        f"$sc.TargetPath = '{str(repo_root / 'run.bat')}'; "
        f"$sc.WorkingDirectory = '{str(repo_root)}'; "
        f"$sc.WindowStyle = 7; "
        f"$sc.Description = 'SentinelDLP Security Operations Platform'; "
        + (f"$sc.IconLocation = '{str(icon_target)},0'; " if icon_target and icon_target.exists() else "")
        + "$sc.Save()"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=8,
        shell=False,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or "Failed creating shortcut.")
    return lnk_path


class SentinelDesktopController:
    """Manages silent child daemons (Backend, Agent, Web Console) and System Tray UI."""

    def __init__(self, *, open_window: bool = True, enable_https: bool | None = None) -> None:
        self.open_window = open_window
        self.env = os.environ.copy()
        self.env.update(load_env_file())
        self.env["PYTHONPATH"] = f"{REPO_ROOT / 'agent'};{REPO_ROOT / 'ml_engine'}"
        if enable_https is None:
            self.https_mode = self.env.get("DLP_ENABLE_HTTPS", "").strip().lower() in {"1", "true", "yes"}
        else:
            self.https_mode = enable_https
        self.api_key = self.env.get("DLP_AGENT_API_KEY", "").strip()
        self.cert_info = ensure_local_tls_cert(CERTS_DIR)
        if self.https_mode:
            self.base_url = "https://localhost:8000"
            self.tls_verify: str | bool = self.cert_info["cert_path"]
            self.env["DLP_ENABLE_HTTPS"] = "true"
            self.env["DLP_TLS_CA_BUNDLE"] = self.cert_info["cert_path"]
        else:
            self.base_url = "http://127.0.0.1:8000"
            self.tls_verify = True
            self.env["DLP_ENABLE_HTTPS"] = "false"
        self.procs: list[subprocess.Popen[bytes]] = []
        self.icon = None
        self._tray_stop = threading.Event()
        self.protection_enabled = True
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(
            filename=str(LOGS_DIR / "tray.log"),
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
        )
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.WARNING)

    def _spawn(self, args: list[str], cwd: Path, log_name: str) -> None:
        log_f = (LOGS_DIR / log_name).open("ab")
        proc = subprocess.Popen(
            args,
            cwd=str(cwd),
            env=self.env,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            creationflags=CREATE_NO_WINDOW if platform.system().lower() == "windows" else 0,
        )
        self.procs.append(proc)

    def start_services(self) -> None:
        py_exec = str(VENV_PY if VENV_PY.exists() else Path(sys.executable))
        if not _port_open(8000):
            uvi_cmd = [str(VENV_UVI)] if VENV_UVI.exists() else [py_exec, "-m", "uvicorn"]
            uvi_args = [*uvi_cmd, "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
            if self.https_mode:
                uvi_args.extend(
                    [
                        "--ssl-certfile",
                        self.cert_info["cert_path"],
                        "--ssl-keyfile",
                        self.cert_info["key_path"],
                    ]
                )
            self._spawn(
                uvi_args,
                cwd=BACKEND_DIR,
                log_name="backend.log",
            )
            for _ in range(50):
                try:
                    if httpx.get(f"{self.base_url}/health", timeout=1.5, verify=self.tls_verify).status_code == 200:
                        break
                except Exception:
                    pass
                time.sleep(0.5)

        self._spawn(
            [py_exec, "-m", "dlp_agent.main", "--backend-url", self.base_url],
            cwd=REPO_ROOT,
            log_name="agent.log",
        )

        web_dir = REPO_ROOT / "mobile_app" / "build" / "web"
        if web_dir.exists() and (web_dir / "index.html").exists() and not _port_open(8080):
            self._spawn(
                [py_exec, "-m", "http.server", "8080", "--bind", "0.0.0.0", "--directory", str(web_dir)],
                cwd=REPO_ROOT,
                log_name="web.log",
            )

    def stop_all(self) -> None:
        self._tray_stop.set()
        for proc in self.procs:
            try:
                proc.terminate()
            except Exception:
                pass
        for proc in self.procs:
            try:
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if platform.system().lower() == "windows":
            for port in (8000, 8080):
                subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-Command",
                        f"Get-NetTCPConnection -LocalPort {port} -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{ Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }}",
                    ],
                    capture_output=True,
                    creationflags=CREATE_NO_WINDOW,
                )

    def _notify(self, title: str, msg: str) -> None:
        logging.info("%s: %s", title, msg)
        if self.icon is not None:
            try:
                self.icon.notify(msg, title)
            except Exception:
                pass

    def _notif_watcher_loop(self) -> None:
        last_seen_id = 0
        try:
            if self.api_key:
                init_r = httpx.get(
                    f"{self.base_url}/api/v1/notifications?limit=10",
                    headers={"X-API-Key": self.api_key},
                    timeout=4.0,
                    verify=self.tls_verify,
                )
                if init_r.status_code == 200 and init_r.json():
                    last_seen_id = int(init_r.json()[0].get("id", 0))
        except Exception:
            pass

        while not self._tray_stop.wait(timeout=6.0):
            if not self.api_key:
                continue
            try:
                resp = httpx.get(
                    f"{self.base_url}/api/v1/notifications?limit=10",
                    headers={"X-API-Key": self.api_key},
                    timeout=4.0,
                    verify=self.tls_verify,
                )
                if resp.status_code != 200:
                    continue
                items = resp.json()
                fresh = [n for n in items if int(n.get("id", 0)) > last_seen_id and not n.get("is_read")]
                if fresh:
                    last_seen_id = max(int(n["id"]) for n in fresh)
                    for n in reversed(fresh[-2:]):
                        self._notify(str(n.get("title", "SentinelDLP"))[:64], str(n.get("message", ""))[:180])
            except Exception:
                continue

    def run_tray(self) -> None:
        import pystray

        self.start_services()
        threading.Thread(target=self._notif_watcher_loop, name="sentinel-tray-notifs", daemon=True).start()
        if self.open_window:
            threading.Thread(
                target=lambda: (time.sleep(0.4), open_desktop_window(f"{self.base_url}/dashboard", https_mode=self.https_mode)),
                daemon=True,
            ).start()

        def on_open_app(icon, item) -> None:
            open_desktop_window(f"{self.base_url}/dashboard", https_mode=self.https_mode)

        def on_open_website(icon, item) -> None:
            open_desktop_window(f"{self.base_url}/site/", https_mode=self.https_mode)

        def on_open_mobile(icon, item) -> None:
            open_desktop_window("http://127.0.0.1:8080/")

        def on_open_folder(icon, item) -> None:
            target = REPO_ROOT / "protected_files"
            target.mkdir(parents=True, exist_ok=True)
            if hasattr(os, "startfile"):
                os.startfile(str(target))

        def on_quick_scan(icon, item) -> None:
            def _bg() -> None:
                self._notify("SentinelDLP", "Running background Malware & DLP scan...")
                msg = trigger_quick_scan(self.base_url, self.api_key, verify=self.tls_verify)
                self._notify("SentinelDLP Scan Complete", msg)
            threading.Thread(target=_bg, daemon=True).start()

        def on_status(icon, item) -> None:
            def _bg() -> None:
                self._notify("SentinelDLP Status", fetch_tray_status_summary(self.base_url, self.api_key, verify=self.tls_verify))
            threading.Thread(target=_bg, daemon=True).start()

        def on_toggle_https(icon, item) -> None:
            self.stop_all()
            py_target = str(VENV_PYW if VENV_PYW.exists() else Path(sys.executable))
            next_args = [py_target, str(Path(__file__).resolve())]
            if not self.https_mode:
                next_args.append("--https")
            env_next = os.environ.copy()
            env_next["DLP_ENABLE_HTTPS"] = "false" if self.https_mode else "true"
            subprocess.Popen(
                next_args,
                cwd=str(REPO_ROOT),
                env=env_next,
                creationflags=CREATE_NO_WINDOW if platform.system().lower() == "windows" else 0,
            )
            icon.stop()

        def on_trust_local_cert(icon, item) -> None:
            def _bg() -> None:
                ok, msg = install_windows_user_root_cert(Path(self.cert_info["cert_path"]))
                self._notify("SentinelDLP TLS Certificate", msg if ok else f"Skipped: {msg}")
            threading.Thread(target=_bg, daemon=True).start()

        def on_restart_admin(icon, item) -> None:
            if platform.system().lower() != "windows":
                return
            self.stop_all()
            py_target = str(VENV_PYW if VENV_PYW.exists() else Path(sys.executable))
            extra = " --https" if self.https_mode else ""
            ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                py_target,
                f'"{Path(__file__).resolve()}" --no-window{extra}',
                str(REPO_ROOT),
                1,
            )
            icon.stop()

        def on_toggle_power(icon, item) -> None:
            def _bg() -> None:
                if not self.api_key:
                    self._notify("SentinelDLP Power", "API key missing in .env; toggle from Dashboard.")
                    return
                next_val = not self.protection_enabled
                try:
                    r = httpx.post(
                        f"{self.base_url}/api/v1/system/power",
                        headers={"X-API-Key": self.api_key},
                        json={"enabled": next_val, "reason": "Toggled from Windows System Tray"},
                        timeout=6.0,
                        verify=self.tls_verify,
                    )
                    if r.status_code == 200:
                        self.protection_enabled = bool(r.json().get("protection_enabled", next_val))
                        self._notify(
                            "SentinelDLP Protection " + ("ON" if self.protection_enabled else "OFF"),
                            "Monitoring and prevention active."
                            if self.protection_enabled
                            else "Monitoring paused in standby. Click tray toggle to turn ON.",
                        )
                except Exception as exc:
                    self._notify("SentinelDLP Power Error", str(exc)[:140])
            threading.Thread(target=_bg, daemon=True).start()

        def on_exit(icon, item) -> None:
            self.stop_all()
            icon.stop()

        priv_label = "Privilege: Administrator (Full Kernel)" if is_elevated_admin() else "Restart Elevated (Full WFP/USB Admin)"
        tls_label = "Switch to HTTP Mode (Port 8000)" if self.https_mode else "Switch to HTTPS/TLS Mode (Port 8000)"
        menu = pystray.Menu(
            pystray.MenuItem("Open SentinelDLP Console", on_open_app, default=True),
            pystray.MenuItem("Open AstraSentinex Website (/site)", on_open_website),
            pystray.MenuItem("Open Mobile Web App (8080)", on_open_mobile),
            pystray.MenuItem("Open Protected Files Folder", on_open_folder),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                lambda item: f"Protection: {'ON (Click to Turn OFF)' if self.protection_enabled else 'OFF (Click to Turn ON)'}",
                on_toggle_power,
            ),
            pystray.MenuItem("Quick Endpoint Virus Scan", on_quick_scan),
            pystray.MenuItem("Kernel & Server Status", on_status),
            pystray.MenuItem(tls_label, on_toggle_https),
            pystray.MenuItem("Trust Local HTTPS Root Cert (User Store)", on_trust_local_cert),
            pystray.MenuItem(priv_label, on_restart_admin, enabled=not is_elevated_admin()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Stop All & Exit", on_exit),
        )
        self.icon = pystray.Icon(
            "SentinelDLP",
            build_tray_icon_image(),
            f"SentinelDLP Security Engine ({'HTTPS' if self.https_mode else 'HTTP'})",
            menu,
        )
        self.icon.run()


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelDLP Silent Desktop Controller")
    parser.add_argument("--no-window", action="store_true", help="Do not auto-open desktop app window at startup.")
    parser.add_argument("--no-tray", action="store_true", help="Skip tray event loop (for diagnostics).")
    parser.add_argument("--https", action="store_true", help="Run local FastAPI backend over HTTPS/TLS with generated SAN cert.")
    parser.add_argument("--check-only", action="store_true", help="Verify tray assets and browser detection cleanly.")
    parser.add_argument("--install-shortcut", action="store_true", help="Create SentinelDLP Desktop shortcut (.lnk).")
    args = parser.parse_args()

    ensure_ico_asset()
    cert_info = ensure_local_tls_cert(CERTS_DIR)
    if args.install_shortcut:
        lnk = create_desktop_shortcut()
        print(f"Created desktop shortcut: {lnk}")
        return

    if args.check_only or args.no_tray:
        print(
            json.dumps(
                {
                    "icon_png_exists": ICON_PNG.exists(),
                    "icon_ico_exists": ICON_ICO.exists(),
                    "tls_cert_exists": cert_info["cert_exists"],
                    "tls_san_ips": cert_info["san_ips"],
                    "app_browser": find_app_browser(),
                    "pythonw_exists": VENV_PYW.exists(),
                    "elevated_admin": is_elevated_admin(),
                },
                indent=2,
            )
        )
        return

    controller = SentinelDesktopController(open_window=not args.no_window, enable_https=True if args.https else None)
    controller.run_tray()


if __name__ == "__main__":
    main()
