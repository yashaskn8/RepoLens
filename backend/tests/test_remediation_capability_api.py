from uuid import uuid4

from app.core.config import get_settings
from app.models.finding import FindingModel
from app.models.scan import ScanModel
from app.models.execution import WorkItemModel


def test_retired_rule_availability_and_submission_agree(client, db_session, monkeypatch):
    monkeypatch.setattr(get_settings(), "AI_EXECUTION_MODE", "DETERMINISTIC")
    scan = ScanModel(id=str(uuid4()), repository_url="https://github.com/example/repo",
                     commit_hash="a" * 40, status="COMPLETED")
    finding = FindingModel(id=str(uuid4()), scan_id=scan.id, title="Legacy identifier",
        description="Historical record", severity="HIGH", status="OPEN",
        verification_verdict="CONFIRMED", category="secret",
        detector_id="iac.security.hardcoded-credentialid", source_tool="repolens-secret",
        detector_kind="deterministic_secret")
    db_session.add_all([scan, finding])
    db_session.commit()
    url = f"/api/v1/findings/{finding.id}"
    result = client.get(url + "/remediation-capability")
    assert result.status_code == 200
    assert result.json()["patch"] is False
    assert "Rescan" in result.json()["reason"]
    for suffix in ("/research", "/plan", "/patch"):
        response = client.post(url + suffix)
        assert response.status_code == 503
    assert db_session.query(WorkItemModel).filter_by(resource_id=finding.id).count() == 0
    assert client.get(f"/api/v1/findings/{uuid4()}/remediation-capability").status_code == 404


def test_failed_default_request_has_stable_retry_identity(db_session):
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from app.api.routes.findings import _remediation_request_identity
    from app.execution.types import WorkKind

    db = MagicMock()
    query = db.query.return_value.filter.return_value.order_by.return_value
    kwargs = dict(tenant_id="tenant", kind=WorkKind.FIX_PLAN,
                  finding_id="fixture", revision="a" * 40, client_identity=None)
    query.first.return_value = None
    base = _remediation_request_identity(db, **kwargs)
    previous = SimpleNamespace(id="failed-job", state="FAILED", output_artifact_id=None,
        reconciliation_required=False, side_effect_class="SAFE_RECOMPUTATION", idempotency_key=base)
    query.first.return_value = previous
    retry = _remediation_request_identity(db, **kwargs)
    assert retry == base + ":retry:failed-job"
    assert _remediation_request_identity(db, **kwargs) == retry
    previous.state = "SUCCEEDED"
    previous.idempotency_key = retry
    assert _remediation_request_identity(db, **kwargs) == retry
    previous.state = "FAILED"
    previous.reconciliation_required = True
    assert _remediation_request_identity(db, **kwargs) == retry
    assert _remediation_request_identity(db, **(kwargs | {"client_identity": "explicit"})) == "explicit"
