import hashlib
import json
from dataclasses import replace

import pytest

from app.agent_runtime.deepresolve_authority import AuthorityUnavailable, Record, run
from test_deepresolve_projection import case


def fixture():
    a = case()
    rev = "a" * 40
    records = {}
    def add(ident, kind, value, parents=()):
        data = json.dumps(value).encode()
        records[ident] = Record(ident, "t", "r", rev, kind, hashlib.sha256(data).hexdigest(),
                                len(data), frozenset(parents), data)
    evidence = {"file_path": "client.ts", "start_line": 3, "end_line": 3, "snippet_digest": "digest"}
    add("f", "FINDING", {"finding_id": "finding"}, ["claim"])
    add("claim", "CLAIM", {"finding_id": "finding", "verification_verdict": "CONFIRMED"}, ["e"])
    add("e", "EVIDENCE", evidence, ["revision", "analyzer"])
    add("g", "SYMBOL_INDEX", a["graph"], ["revision", "analyzer"])
    add("c", "CONTRACT", a["contract"], ["revision", "analyzer", "g"])
    args = dict(tenant="t", repository="r", revision=rev, finding_id="finding", graph_id="g",
                contract_id="c", finding_artifact_id="f", claim_id="claim", evidence_ids=("e",), revision_artifact_id="revision", analyzer_id="analyzer",
                locations=a["locations"], evidence_payloads=(evidence,), detector_kind=a["detector_kind"],
                source_tool=a["source_tool"], detector_id=a["detector_id"], load=records.__getitem__)
    return records, args


def test_canonical_route():
    _, args = fixture()
    assert run(**args)["status"] == "RECORDED_STATIC_MISMATCH"


@pytest.mark.parametrize("ident,field,value", [
    ("g", "tenant", "other"), ("c", "revision", "b" * 40),
    ("f", "repository", "other"), ("g", "kind", "EVIDENCE"),
    ("c", "payload", b"{}"), ("g", "size", 0),
    ("claim", "parents", frozenset()), ("c", "parents", frozenset({"revision"})),
    ("e", "artifact_id", "different"), ("e", "parents", frozenset({"revision", "other"})),
])
def test_adversarial_artifact_substitution(ident, field, value):
    records, args = fixture()
    records[ident] = replace(records[ident], **{field: value})
    with pytest.raises(AuthorityUnavailable):
        run(**args)


def test_wrong_evidence_or_finding():
    _, args = fixture()
    with pytest.raises(AuthorityUnavailable):
        run(**{**args, "finding_id": "other"})
    with pytest.raises(AuthorityUnavailable):
        run(**{**args, "evidence_payloads": ({"file_path": "wrong.py"},)})
