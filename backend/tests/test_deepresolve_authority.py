import hashlib
import json
from dataclasses import replace

import pytest

from app.agent_runtime.deepresolve_authority import AuthorityUnavailable, Record, run
from app.agent_runtime.deepresolve_projection import Location


def case():
    graph = {"schema_version": "1.0", "nodes": [
        {"id": "req", "kind": "FRONTEND_REQUEST", "file_path": "client.ts", "start_line": 3, "end_line": 3,
         "metadata": {"http_method": "GET", "url": "/items"}},
        {"id": "route", "kind": "ROUTE", "file_path": "api.py", "start_line": 8, "end_line": 10,
         "metadata": {"http_method": "HEAD", "path": "/items"}}],
        "edges": [{"source": "req", "target": "route", "kind": "MATCHES_ROUTE"}]}
    contract = {"schema_version": "1.0", "contract_match_report": {"matches": [{
        "frontend_file": "client.ts", "frontend_line": 3, "frontend_request_id": "req", "frontend_method": "GET",
        "frontend_url": "/items", "status": "METHOD_MISMATCH", "matched_route_ids": ["route"],
        "matched_backend_methods": ["HEAD"], "matched_backend_paths": ["/items"], "backend_file": "api.py", "backend_line": 8}]}}
    return dict(snapshot="rev", expected_snapshot="rev", graph=graph, contract=contract,
                locations=(Location("client.ts", 3, 3),), detector_kind="contract_matcher", source_tool="route_contract",
                detector_id="route_contract:client.ts:GET:/items", graph_artifact_id="g", contract_artifact_id="c")


def fixture():
    a = case()
    rev = "a" * 40
    records = {}
    repository = "c" * 32
    def add(ident, kind, value, parents=()):
        data = json.dumps(value).encode()
        records[ident] = Record(ident, "t", repository, rev, kind, hashlib.sha256(data).hexdigest(),
                                len(data), frozenset(("PRODUCED_BY" if parent == "analyzer" else "DERIVED_FROM", parent)
                                          for parent in parents), data)
    evidence = {"file_path": "client.ts", "start_line": 3, "end_line": 3, "snippet_digest": "digest"}
    add("revision", "REPOSITORY_REVISION", {"commit_sha": rev, "repository_url_digest": "c" * 64})
    add("analyzer", "ANALYZER_RUN", {"manifest": {}, "scanners": []}, ["revision"])
    add("f", "FINDING", {"finding_id": "finding"}, ["claim"])
    add("claim", "CLAIM", {"finding_id": "finding", "verification_verdict": "CONFIRMED"}, ["e"])
    add("e", "EVIDENCE", evidence, ["revision", "analyzer"])
    add("g", "SYMBOL_INDEX", a["graph"], ["revision", "analyzer"])
    add("c", "CONTRACT", a["contract"], ["revision", "analyzer", "g"])
    args = dict(tenant="t", repository=repository, revision=rev, finding_id="finding", graph_id="g",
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


@pytest.mark.parametrize("ident,field,value", [
    ("revision", "payload", b"{}"),
    ("analyzer", "parents", frozenset()),
    ("revision", "revision", "b" * 40),
    ("analyzer", "tenant", "other"),
    ("revision", "size", True),
])
def test_ancestor_authority(ident, field, value):
    records, args = fixture()
    records[ident] = replace(records[ident], **{field: value})
    with pytest.raises(AuthorityUnavailable):
        run(**args)


def update_payload(records, ident, payload):
    records[ident] = replace(records[ident], payload=payload, size=len(payload),
                             digest=hashlib.sha256(payload).hexdigest())


@pytest.mark.parametrize("payload", [
    b'{"schema_version":"1.0","schema_version":"1.0"}',
    b'{"schema_version":"1.0","nested":{"x":1,"x":2}}',
    b'{"schema_version":"1.0","x":NaN}',
    b'{"schema_version":"1.0","x":Infinity}',
    b'{"schema_version":"1.0","x":-Infinity}',
    b'{"schema_version":"1.0","x":1e999}',
])
def test_ambiguous_json_rejected_even_with_valid_digest(payload):
    records, args = fixture()
    update_payload(records, "g", payload)
    with pytest.raises(AuthorityUnavailable):
        run(**args)


def test_missing_ancestor_and_alias_rejected():
    records, args = fixture()
    del records["revision"]
    with pytest.raises(AuthorityUnavailable):
        run(**args)
    with pytest.raises(AuthorityUnavailable, match="INVALID_ARTIFACT_IDENTITIES"):
        run(**{**args, "graph_id": "c"})


def test_aggregate_budget(monkeypatch):
    records, args = fixture()
    monkeypatch.setattr("app.agent_runtime.deepresolve_authority.MAX_TOTAL_BYTES",
                        sum(r.size for r in records.values()) - 1)
    with pytest.raises(AuthorityUnavailable, match="AGGREGATE_ARTIFACT_BUDGET"):
        run(**args)


def test_ancestor_payload_binding():
    records, args = fixture()
    update_payload(records, "revision", json.dumps({"commit_sha": "b" * 40,
        "repository_url_digest": "c" * 64}).encode())
    with pytest.raises(AuthorityUnavailable, match="INVALID_ANALYSIS_LINEAGE"):
        run(**args)


def test_metadata_size_budget(monkeypatch):
    records, args = fixture()
    monkeypatch.setattr("app.agent_runtime.deepresolve_authority.MAX_METADATA_BYTES", 64)
    with pytest.raises(AuthorityUnavailable, match="ARTIFACT_INTEGRITY_FAILURE"):
        run(**args)


@pytest.mark.parametrize("ident,parent", [("analyzer", "revision"), ("f", "claim"),
    ("claim", "e"), ("e", "analyzer"), ("g", "revision"), ("c", "g")])
def test_typed_lineage_rejects_wrong_relation(ident, parent):
    records, args = fixture()
    row = records[ident]
    records[ident] = replace(row, parents=frozenset(
        ("INVALIDATES" if target == parent else relation, target)
        for relation, target in row.parents))
    with pytest.raises(AuthorityUnavailable):
        run(**args)
