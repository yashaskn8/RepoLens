"""Synthetic independent advisory validation; no live services or real CVEs."""
import hashlib
import json

import pytest

from app.analysis.advisory_context import evaluate_advisory, load_catalog
from app.analysis.dependency_context import exact_pypi_pin_note


def fixture(events=None, versions=None, **kwargs):
    return {"id": "SYNTHETIC-ADVISORY-001", "aliases": ["SYNTHETIC-ALIAS-001"], "affected": [{
        "package": {"ecosystem": "PyPI", "name": "fixture-package"},
        "versions": versions or [],
        "ranges": [{"type": "ECOSYSTEM", "events": events}] if events is not None else [],
        **kwargs,
    }]}


def observation(version):
    return {"ecosystem": "PyPI", "pkg_name": "fixture_package", "installed": version}


@pytest.mark.parametrize("version,state", [
    ("0.9", "NO_RANGE_MATCH"), ("1.0", "RANGE_MATCH"),
    ("1.5", "RANGE_MATCH"), ("2.0", "NO_RANGE_MATCH"),
])
def test_range_boundaries(version, state):
    records = [fixture([{"introduced": "1.0"}, {"fixed": "2.0"}])]
    assert evaluate_advisory(records, "SYNTHETIC-ALIAS-001", observation(version)).state == state


@pytest.mark.parametrize("events", [
    [{"fixed": "2.0"}],
    [{"introduced": "2.0"}, {"fixed": "1.0"}],
    [{"introduced": "1.0"}, {"limit": "2.0"}],
])
def test_unsupported_range_remains_unknown(events):
    assert evaluate_advisory([fixture(events)], "SYNTHETIC-ADVISORY-001", observation("1.5")) is None


def test_local_variants_and_qualifiers_are_not_assumed():
    record = fixture([{"introduced": "1.0"}, {"fixed": "2.0"}])
    assert evaluate_advisory([record], record["id"], observation("1.5+cpu")) is None
    record = fixture(versions=["1.5+cpu"])
    assert evaluate_advisory([record], record["id"], observation("1.5+cpu")).state == "RANGE_MATCH"
    qualified = fixture(versions=["1.5"], ecosystem_specific={"platform": "fixture"})
    assert evaluate_advisory([qualified], qualified["id"], observation("1.5")) is None


def test_catalog_must_be_independent_and_digest_pinned(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    payload = json.dumps([fixture(versions=["1.0"])]).encode()
    digest = hashlib.sha256(payload).hexdigest()
    catalog = tmp_path / "catalog.json"
    catalog.write_bytes(payload)
    assert len(load_catalog(str(catalog), digest, str(workspace))) == 1
    assert not load_catalog(str(catalog), "0" * 64, str(workspace))
    inside = workspace / "catalog.json"
    inside.write_bytes(payload)
    assert not load_catalog(str(inside), digest, str(workspace))


def test_incomplete_requirements_do_not_establish_unique_pin():
    obs = observation("1.0")
    assert exact_pypi_pin_note("requirements.txt", "fixture-package==1.0\nother-package==2.0 \\", obs) is None


def test_indexed_advisory_lookup_matches_direct_lookup_and_retains_ambiguity():
    from app.analysis.advisory_context import AdvisoryIndex
    records = [fixture(versions=["1.0"])]
    index = AdvisoryIndex(records)
    assert evaluate_advisory(index, records[0]["id"], observation("1.0")) == evaluate_advisory(records, records[0]["id"], observation("1.0"))
    second = dict(records[0], id="SYNTHETIC-OTHER")
    assert evaluate_advisory(AdvisoryIndex([records[0], second]), "SYNTHETIC-ALIAS-001", observation("1.0")) is None


def test_reusable_pin_index_preserves_duplicate_and_variant_ambiguity():
    from app.analysis.dependency_context import PythonPinIndex
    pins = PythonPinIndex("requirements.txt", "fixture-package==1.0\nfixture-package==1.0+cpu")
    assert "line 1" in pins.note(observation("1.0"))
    assert "line 2" in pins.note(observation("1.0+cpu"))
    duplicate = PythonPinIndex("requirements.txt", "fixture-package==1.0\nfixture-package==1.0")
    assert duplicate.note(observation("1.0")) is None

def test_empty_matching_affected_entry_does_not_prove_exclusion():
    record = fixture(versions=["1.0"])
    record["affected"].append({"package": {"ecosystem": "PyPI", "name": "fixture-package"}})
    assert evaluate_advisory([record], record["id"], observation("2.0")) is None
    assert evaluate_advisory([record], record["id"], observation("1.0")) is None
