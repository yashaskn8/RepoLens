"""Tests for application settings and configuration."""

import os
import pytest
from app.core.config import Settings, get_settings


def test_settings_defaults(monkeypatch):
    """Verify default configuration values."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    settings = Settings()
    assert settings.PROJECT_NAME == "RepoLens"
    assert settings.VERSION == "1.0.1"
    assert settings.API_V1_STR == "/api/v1"
    assert settings.DATABASE_URL == "sqlite:///./repolens.db"
    assert settings.is_sqlite is True
    assert "http://localhost:3000" in settings.CORS_ORIGINS


def test_settings_cors_string_parsing():
    """Verify that comma-separated CORS strings are properly converted to lists."""
    settings = Settings(CORS_ORIGINS="http://localhost:3000,http://app.repolens.io")
    assert isinstance(settings.CORS_ORIGINS, list)
    assert len(settings.CORS_ORIGINS) == 2
    assert "http://localhost:3000" in settings.CORS_ORIGINS
    assert "http://app.repolens.io" in settings.CORS_ORIGINS


def test_settings_postgres_url():
    """Verify that PostgreSQL URL is recognized properly and is_sqlite is False."""
    pg_url = "postgresql://user:pass@localhost:5432/repolens"
    settings = Settings(DATABASE_URL=pg_url)
    assert settings.DATABASE_URL == pg_url
    assert settings.is_sqlite is False


def test_cached_get_settings():
    """Verify that get_settings returns a valid singleton."""
    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2


def test_review_reconciliation_publisher_login_is_operator_pinned_and_validated():
    settings = Settings(_env_file=None, GITHUB_REVIEW_PUBLISHER_LOGIN=" repolens[bot] ")
    assert settings.GITHUB_REVIEW_PUBLISHER_LOGIN == "repolens[bot]"
    with pytest.raises(ValueError, match="GitHub account login"):
        Settings(_env_file=None, GITHUB_REVIEW_PUBLISHER_LOGIN="not a login")


def test_example_configuration_tracks_operational_defaults():
    """Copying the example must not undo repaired scan limits or storage identity."""
    from pathlib import Path
    from dotenv import dotenv_values

    template = Path(__file__).resolve().parents[2] / ".env.example"
    example = dotenv_values(template)
    for name in (
        "MAX_SCAN_DURATION_SECONDS",
        "MODEL_ARCHITECTURE",
        "REPORT_ARTIFACT_DIR",
    ):
        assert example[name] == str(Settings.model_fields[name].default)


def test_model_free_is_the_unconfigured_runtime_default(monkeypatch):
    for name in ("AI_EXECUTION_MODE", "LOCAL_LLM_ENABLED", "LOCAL_EMBEDDING_ENABLED"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings(_env_file=None)
    assert settings.AI_EXECUTION_MODE == "DETERMINISTIC"
    assert not settings.LOCAL_LLM_ENABLED
    assert not settings.LOCAL_EMBEDDING_ENABLED
