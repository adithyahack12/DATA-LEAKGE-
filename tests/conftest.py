"""Shared pytest fixtures for Phase 1 backend and endpoint agent tests."""

from pathlib import Path
import sys
from typing import Iterator

from fastapi.testclient import TestClient
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
for sub in ("backend", "agent", "ml_engine"):
    sub_str = str(ROOT_DIR / sub)
    if sub_str not in sys.path:
        sys.path.insert(0, sub_str)

from app.config import get_settings  # noqa: E402
from app.main import create_app  # noqa: E402

TEST_API_KEY = "test-synthetic-phase1-key"
TEST_JWT_SECRET = "test-synthetic-phase3-jwt-secret-key"


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Create an isolated FastAPI TestClient backed by a temp SQLite database."""
    db_file = tmp_path / "test_dlp.db"
    monkeypatch.setenv("DLP_DATABASE_PATH", str(db_file))
    monkeypatch.setenv("DLP_AGENT_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("DLP_JWT_SECRET", TEST_JWT_SECRET)
    get_settings.cache_clear()
    app = create_app()
    with TestClient(app) as client:
        yield client
    get_settings.cache_clear()


@pytest.fixture()
def auth_headers() -> dict[str, str]:
    """Return synthetic API key header for authenticated test calls."""
    return {"X-API-Key": TEST_API_KEY}
