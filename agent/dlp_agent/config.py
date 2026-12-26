"""Endpoint agent configuration loaded from environment variables."""

from functools import lru_cache
import getpass
from pathlib import Path
import socket
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DISALLOWED_ROOT_NAMES = {"windows", "program files", "program files (x86)", "users"}
DEFAULT_WATCHED_TRANSFER_APPS = (
    "filezilla.exe,winscp.exe,rclone.exe,7z.exe,7zfm.exe,winrar.exe,ftp.exe"
)


class AgentSettings(BaseSettings):
    """Runtime settings for the Windows endpoint monitoring agent."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="DLP_",
        case_sensitive=False,
        extra="ignore",
    )

    backend_url: str = "http://127.0.0.1:8000"
    agent_api_key: str = Field(default="")
    device_token: str = Field(default="")
    command_hmac_secret: str = Field(default="")
    tls_ca_bundle: str = Field(default="")
    identity_file: str = str(Path(__file__).resolve().parents[1] / ".agent_identity.json")
    enable_ws_agent: bool = True
    device_id: str = Field(default_factory=socket.gethostname)
    username: str = Field(default_factory=getpass.getuser)
    monitored_dir: str = "./protected_files"
    protected_dirs: str = ""
    watched_transfer_apps: str = DEFAULT_WATCHED_TRANSFER_APPS
    usb_poll_seconds: float = 2.0
    app_poll_seconds: float = 5.0
    request_timeout_seconds: float = 5.0
    write_stabilize_timeout_seconds: float = 4.0
    debounce_seconds: float = 0.75
    enable_desktop_toast: bool = False
    enable_app_monitor: bool = True
    enable_clipboard_monitor: bool = True
    clipboard_poll_seconds: float = 2.0
    enable_network_monitor: bool = True
    network_poll_seconds: float = 5.0
    network_burst_bytes_threshold: int = 5 * 1024 * 1024
    scheduled_discovery_interval_seconds: float = 1800.0
    allow_unsafe_root: bool = False

    def _validate_and_prepare_dir(self, raw_path: str) -> Path:
        target = Path(raw_path).expanduser().resolve()
        if not self.allow_unsafe_root:
            if target == Path(target.anchor):
                raise ValueError(
                    f"Refusing to monitor drive root '{target}'. Configure a dedicated protected folder."
                )
            if target.parent == Path(target.anchor) and target.name.lower() in DISALLOWED_ROOT_NAMES:
                raise ValueError(
                    f"Refusing to monitor system directory '{target}'. Configure a dedicated protected folder."
                )
        target.mkdir(parents=True, exist_ok=True)
        return target

    def resolve_monitored_dir(self) -> Path:
        """Validate and return the primary configured directory path."""
        return self._validate_and_prepare_dir(self.monitored_dir)

    def resolve_protected_dirs(self) -> list[Path]:
        """Return deduplicated list of validated protected directories."""
        raw_items = [
            item.strip()
            for item in self.protected_dirs.replace(";", ",").split(",")
            if item.strip()
        ]
        if not raw_items:
            raw_items = [self.monitored_dir]

        resolved: list[Path] = []
        seen: set[str] = set()
        for raw in raw_items:
            p = self._validate_and_prepare_dir(raw)
            key = str(p).lower()
            if key not in seen:
                seen.add(key)
                resolved.append(p)
        return resolved

    def resolve_watched_apps(self) -> list[str]:
        """Return lowercase executable names monitored for unauthorized transfer activity."""
        return [
            item.strip().lower()
            for item in self.watched_transfer_apps.split(",")
            if item.strip()
        ]


@lru_cache(maxsize=1)
def get_agent_settings() -> AgentSettings:
    """Return cached agent settings."""
    return AgentSettings()
