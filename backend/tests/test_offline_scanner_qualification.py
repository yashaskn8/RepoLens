"""Defensive tests for explicitly provisioned offline scanner mode and literal facts."""
from unittest.mock import patch
from app.core.config import Settings
from app.analysis.adapters.trivy import TrivyAdapter
from app.analysis.adapters.osv import OSVScannerAdapter
from app.analysis.base import external_scanner_execution_allowed
from app.evaluation.campaign.local_code_probe import source_literal_facts


def test_offline_trivy_requires_database(tmp_path):
    s = Settings(_env_file=None, SCANNER_OFFLINE=True, TRIVY_CACHE_DIR=str(tmp_path))
    with patch("app.analysis.adapters.trivy.get_settings", return_value=s), patch("shutil.which", return_value="/scanner"):
        assert not TrivyAdapter().is_available()
        (tmp_path / "db").mkdir()
        (tmp_path / "db" / "trivy.db").touch()
        assert TrivyAdapter().is_available()
        cmd = TrivyAdapter()._build_command(str(tmp_path))
        assert "--offline-scan" in cmd and "--skip-db-update" in cmd


def test_offline_osv_requires_cache_and_uses_explicit_environment(tmp_path):
    s = Settings(_env_file=None, SCANNER_OFFLINE=True, OSV_OFFLINE_CACHE_DIR=str(tmp_path))
    with patch("app.analysis.adapters.osv.get_settings", return_value=s), patch("shutil.which", return_value="/scanner"):
        assert not OSVScannerAdapter().is_available()
        (tmp_path / "provisioned").mkdir()
        assert OSVScannerAdapter().is_available()
        assert "--offline" in OSVScannerAdapter()._build_command(str(tmp_path))
        assert OSVScannerAdapter()._process_environment()["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str(tmp_path)


def test_offline_configuration_does_not_unlock_production():
    from types import SimpleNamespace
    assert not external_scanner_execution_allowed(SimpleNamespace(is_production=True, SCANNER_OFFLINE=True))


def test_literal_fact_computation_is_generic_and_conservative():
    assert "2 distinct keys" in source_literal_facts("d = {1: 'a', True: 'b', 3: 'c'}")[0]
    assert "2 distinct keys" in source_literal_facts("d = {'a': 1, 'b': 2}")[0]
    assert "1 distinct keys" in source_literal_facts("d = {0: 1, False: 2, 0.0: 3}")[0]
    assert not source_literal_facts("d = {external(): 1}")
    assert not source_literal_facts("d = {**external}")


def test_requirements_variants_are_eligible_passive_metadata():
    from app.ingestion.classification import classify_file, FileClass
    for path in ("requirements-devel.txt", "requirements-test.txt", "docs/requirements.txt"):
        result = classify_file(path, language=None)
        assert result.eligible and result.classification == FileClass.CONFIG
    assert not classify_file("README.txt", language=None).eligible
    assert not classify_file("vendor/requirements-devel.txt", language=None).eligible
    assert not classify_file("requirements-devel.txt", language=None, mode="120000").eligible
