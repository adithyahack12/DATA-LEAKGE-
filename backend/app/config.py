"""Application configuration loaded strictly from environment variables."""

from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    agent_api_key: str = Field(default="")
    jwt_secret: str = Field(default="")
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    allow_self_register: bool = True
    cors_allow_origins: str = "http://localhost,http://127.0.0.1"
    firebase_credentials_path: str = Field(default="")
    max_excerpt_chars: int = 240

    def resolved_database_path(self) -> Path:
        """Return resolved filesystem path for the SQLite database."""
        return Path(self.database_path).expanduser().resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
