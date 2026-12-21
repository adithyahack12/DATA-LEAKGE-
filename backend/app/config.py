"""Application configuration loaded strictly from environment variables."""

from functools import lru_cache
import os
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


_REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings for the FastAPI backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="DLP_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "AI-DLP Backend"
    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    database_path: str = "./data/dlp.db"
    quarantine_dir: str = str(_REPO_ROOT / "quarantine_demo")
    protected_dirs: str = (
        f"{_REPO_ROOT / 'protected_files'},{_REPO_ROOT / 'demo_monitored'}"
    )
    agent_api_key: str = Field(default="")
    jwt_secret: str = Field(default="")
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    allow_self_register: bool = True
    cors_allow_origins: str = "http://localhost,http://127.0.0.1"
    firebase_credentials_path: str = Field(default="")
    enable_live_threat_intel: bool = True
    virustotal_api_key: str = Field(default="")
    openai_api_key: str = Field(default="")
    openai_model: str = "gpt-4o-mini"
    max_excerpt_chars: int = 240

    def resolved_openai_api_key(self) -> str:
        """Return OpenAI/ChatGPT API key from DLP_OPENAI_API_KEY or fallback OPENAI_API_KEY env var."""
        return (self.openai_api_key or os.getenv("OPENAI_API_KEY", "")).strip()

    def resolved_database_path(self) -> Path:
        """Return resolved filesystem path for the SQLite database."""
        return Path(self.database_path).expanduser().resolve()

    def resolved_quarantine_dir(self) -> Path:
        """Return resolved filesystem path for controlled folder quarantine."""
        p = Path(self.quarantine_dir).expanduser()
        return p.resolve() if p.is_absolute() else (_REPO_ROOT / p).resolve()

    def resolved_protected_dirs(self) -> list[Path]:
        """Return validated list of protected folder roots allowed for quarantine/restore."""
        items = [s.strip() for s in self.protected_dirs.replace(";", ",").split(",") if s.strip()]
        out: list[Path] = []
        for item in items:
            p = Path(item).expanduser()
            out.append(p.resolve() if p.is_absolute() else (_REPO_ROOT / p).resolve())
        return out


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
