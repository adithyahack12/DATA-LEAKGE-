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
    bootstrap_first_user_admin: bool = False
    cors_allow_origins: str = "http://localhost,http://127.0.0.1"
    firebase_credentials_path: str = Field(default="")
    data_master_key: str = Field(default="")
    protected_vault_dir: str = str(_REPO_ROOT / "backend" / "data" / "protected_vault")
    enable_live_threat_intel: bool = True
    virustotal_api_key: str = Field(default="")
    gemini_api_key: str = Field(default="")
    gemini_model: str = "gemini-4-hydrogen"
    max_excerpt_chars: int = 240

    def resolved_gemini_api_key(self) -> str:
        """Return Google Gemini API key from DLP_GEMINI_API_KEY or fallback GEMINI_API_KEY env var."""
        return (self.gemini_api_key or os.getenv("GEMINI_API_KEY", "")).strip()

    def resolved_ai_provider_and_model(self) -> tuple[str, str]:
        """Return active external AI provider/model pair or ('local_grounded', 'sqlite-ml-rules')."""
        if self.resolved_gemini_api_key():
            return "gemini", (self.gemini_model or "gemini-4-hydrogen")
        return "local_grounded", "sqlite-ml-rules"

    def resolved_database_path(self) -> Path:
        """Return resolved filesystem path for the SQLite database."""
        return Path(self.database_path).expanduser().resolve()

    def resolved_quarantine_dir(self) -> Path:
        """Return resolved filesystem path for controlled folder quarantine."""
        p = Path(self.quarantine_dir).expanduser()
        return p.resolve() if p.is_absolute() else (_REPO_ROOT / p).resolve()

    def resolved_protected_vault_dir(self) -> Path:
        """Return resolved directory for Intelligent Data Vault encrypted .sdlp containers."""
        p = Path(self.protected_vault_dir).expanduser()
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
