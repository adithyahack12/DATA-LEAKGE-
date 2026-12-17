"""Endpoint agent configuration loaded from environment variables."""

from functools import lru_cache
import getpass
from pathlib import Path
import socket
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DISALLOWED_ROOT_NAMES = {"windows", "program files", "program files (x86)", "users"}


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
    device_id: str = Field(default_factory=socket.gethostname)
    username: str = Field(default_factory=getpass.getuser)
    monitored_dir: str = "./demo_monitored"
    usb_poll_seconds: float = 2.0
    request_timeout_seconds: float = 5.0
    write_stabilize_timeout_seconds: float = 4.0
    debounce_seconds: float = 0.75
    enable_desktop_toast: bool = False
    allow_unsafe_root: bool = False

    def resolve_monitored_dir(self) -> Path:
        """Validate and return the configured demo directory path."""
        target = Path(self.monitored_dir).expanduser().resolve()
        if not self.allow_unsafe_root:
            # Prevent accidental full-drive or OS-directory monitoring.
            if target == Path(target.anchor):
                raise ValueError(
                    f"Refusing to monitor drive root '{target}'. Configure a dedicated demo folder."
                )
            if target.parent == Path(target.anchor) and target.name.lower() in DISALLOWED_ROOT_NAMES:
                raise ValueError(
                    f"Refusing to monitor system directory '{target}'. Configure a dedicated demo folder."
                )
        target.mkdir(parents=True, exist_ok=True)
        return target


@lru_cache(maxsize=1)
def get_agent_settings() -> AgentSettings:
    """Return cached agent settings."""
    return AgentSettings()
