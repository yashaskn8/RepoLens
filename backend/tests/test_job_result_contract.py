import pytest
from fastapi import HTTPException

from app.api.routes.jobs import _materialize_result


def test_materialize_result_unwraps_durable_artifact_envelope():
    payload = {"finding_id": "finding-1", "summary": "grounded result"}

    assert _materialize_result({"result_kind": "RESEARCH", "result": payload}) == payload


@pytest.mark.parametrize("envelope", [None, {}, {"result": None}, {"result": ["invalid"]}])
def test_materialize_result_rejects_invalid_artifact_envelope(envelope):
    with pytest.raises(HTTPException) as caught:
        _materialize_result(envelope)

    assert caught.value.status_code == 500
    assert caught.value.detail["error_code"] == "JOB_RESULT_INVALID"


@pytest.mark.parametrize("wrong", ["artifact_type", "job", "reference", "revision", "subject", "size"])
def test_remediation_result_rejects_wrong_authority(wrong):
    import hashlib
    import io
    import json
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch
    from app.artifacts.schemas import ArtifactType
    from app.models.artifact import ArtifactReferenceModel
    from app.models.execution import WorkItemModel
    from app.models.scan import ScanModel
    from app.remediation.service import RemediationExecutionService, RemediationInvariantError

    url = "https://github.com/example/repo"
    payload = json.dumps({"result_kind": "FIX_PLAN", "result": {
        "finding_id": "other" if wrong == "subject" else "finding"}}).encode()
    record = SimpleNamespace(artifact_type=ArtifactType.COVERAGE if wrong == "artifact_type" else ArtifactType.REMEDIATION_RESULT,
        policy_snapshot_id="policy", revision_id="b" * 40 if wrong == "revision" else "a" * 40,
        repository_id=hashlib.sha256(url.encode()).hexdigest()[:32],
        payload_size_bytes=16 * 1024 * 1024 + 1 if wrong == "size" else len(payload),
        payload_locator="fixture", content_digest=hashlib.sha256(payload).hexdigest())
    work = SimpleNamespace(id="job", state="SUCCEEDED", output_artifact_id="other" if wrong == "job" else "artifact",
        policy_snapshot_id="policy", work_kind="FIX_PLAN", resource_type="FINDING", resource_id="finding")
    db = MagicMock()
    queries = {cls: MagicMock() for cls in (WorkItemModel, ArtifactReferenceModel, ScanModel)}
    db.query.side_effect = lambda cls: queries[cls]
    queries[WorkItemModel].populate_existing.return_value.filter_by.return_value.one_or_none.return_value = work
    queries[ArtifactReferenceModel].outerjoin.return_value.filter.return_value.first.return_value = None if wrong == "reference" else object()
    queries[ScanModel].join.return_value.filter.return_value.one_or_none.return_value = SimpleNamespace(commit_hash="a" * 40, repository_url=url)
    with patch("app.remediation.service.CanonicalArtifactService") as service, patch("app.remediation.service.get_artifact_store") as store:
        service.return_value.registry.get.return_value = record
        store.return_value.get.return_value = io.BytesIO(payload)
        with pytest.raises(RemediationInvariantError):
            RemediationExecutionService.load_result(db, tenant_id="tenant", artifact_id="artifact", work_item_id="job")
        if wrong != "subject":
            store.return_value.get.assert_not_called()
