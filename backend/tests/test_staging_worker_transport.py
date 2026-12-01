from types import SimpleNamespace

import pytest

from app.ingestion import clone


def test_staging_git_proxy_does_not_inherit_ambient_proxies(monkeypatch):
    monkeypatch.setattr(clone, "get_settings", lambda: SimpleNamespace(is_production=False))
    monkeypatch.setenv("REPOLENS_STAGING_PUBLIC_GIT", "1")
    monkeypatch.setenv("REPOLENS_STAGING_GIT_PROXY", "10.96.0.20")
    monkeypatch.setenv("ALL_PROXY", "http://unexpected.invalid:3128")
    monkeypatch.setenv("NO_PROXY", "*")
    env = clone.safe_git_environment()
    assert env["HTTPS_PROXY"] == "http://10.96.0.20:3128"
    assert env["GIT_ALLOW_PROTOCOL"] == "https"
    assert env["GIT_CONFIG_KEY_0"] == "http.followRedirects"
    assert env["GIT_CONFIG_VALUE_0"] == "false"
    assert "ALL_PROXY" not in env and "NO_PROXY" not in env


def test_production_never_accepts_staging_proxy(monkeypatch):
    monkeypatch.setattr(clone, "get_settings", lambda: SimpleNamespace(is_production=True))
    monkeypatch.setenv("REPOLENS_STAGING_PUBLIC_GIT", "1")
    monkeypatch.setenv("REPOLENS_STAGING_GIT_PROXY", "10.96.0.20")
    monkeypatch.setenv("HTTPS_PROXY", "http://unexpected.invalid:3128")
    assert "HTTPS_PROXY" not in clone.safe_git_environment()


def test_staging_missing_proxy_fails_closed(monkeypatch):
    monkeypatch.setattr(clone, "get_settings", lambda: SimpleNamespace(is_production=False))
    monkeypatch.setenv("REPOLENS_STAGING_PUBLIC_GIT", "1")
    monkeypatch.delenv("REPOLENS_STAGING_GIT_PROXY", raising=False)
    with pytest.raises(clone.IngestionError):
        clone.safe_git_environment()
