"""Real parser/graph/patch tests on explicitly controlled cross-language fixtures."""
from uuid import uuid4

import pytest

from app.graph.builder import build_repository_graph
from app.graph.schemas import ContractMatchStatus
from app.ingestion.manifest import build_manifest
from app.patching.applier import apply_unified_diff_to_directory
from app.patching.model_free import build_model_free_patch
from app.planning.model_free import build_model_free_plan
from app.schemas.enums import Severity, VerificationVerdict
from app.schemas.evidence import Evidence
from app.schemas.finding import Finding


def fixture(root, extension, target_method):
    frontend = f"client.{extension}"
    (root / frontend).write_bytes(b"export async function load() {\n    return fetch('/api/users', { method: 'HEAD' });\n}\n")
    (root / "routes.py").write_bytes(
        ("from fastapi import APIRouter\nrouter = APIRouter()\n"
         f"@router.{target_method.lower()}('/api/users')\n"
         "def users():\n    return []\n").encode())
    manifest = build_manifest(str(root), "https://github.com/example/fixture", "a" * 40)
    finding = Finding(scan_id=uuid4(), title="Read method mismatch", description="Recorded mismatch",
        severity=Severity.MEDIUM, verification_verdict=VerificationVerdict.CONFIRMED,
        source_tool="route_contract", detector_kind="contract_matcher",
        detector_id=f"route_contract:{frontend}:HEAD:/api/users",
        evidences=[Evidence(file_path=frontend, start_line=2, end_line=2)])
    return finding, manifest, frontend


@pytest.mark.parametrize("extension", ["js", "ts"])
def test_cross_language_candidate_matches_actual_python_route(tmp_path, extension):
    finding, manifest, frontend = fixture(tmp_path, extension, "GET")
    plan = build_model_free_plan(finding, manifest=manifest)
    source = (tmp_path / frontend).read_text()
    proposal = build_model_free_patch(finding, plan, {frontend: source}, manifest)
    assert proposal.validation_report.is_valid
    assert "method: 'GET'" in proposal.unified_diff
    assert "response-body" in proposal.expected_behavior_change
    assert (tmp_path / frontend).read_text() == source
    apply_unified_diff_to_directory(proposal.unified_diff, str(tmp_path))
    patched = build_manifest(str(tmp_path), manifest.repository_url, manifest.commit_hash)
    matches = build_repository_graph(patched).evaluate_route_contracts().matches
    assert any(m.frontend_file == frontend and m.frontend_url == "/api/users"
               and m.status == ContractMatchStatus.MATCHED for m in matches)


def test_cross_language_candidate_does_not_invent_write_method(tmp_path):
    finding, manifest, _ = fixture(tmp_path, "ts", "POST")
    with pytest.raises(ValueError, match="authorized source"):
        build_model_free_plan(finding, manifest=manifest)
