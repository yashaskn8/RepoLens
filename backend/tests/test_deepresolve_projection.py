from copy import deepcopy

from app.agent_runtime.deepresolve_projection import Location, investigate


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


def test_recorded_contract_not_runtime_claim():
    result = investigate(**case())
    assert result["status"] == "RECORDED_STATIC_MISMATCH"
    assert result["cause_evidence"] == ["c:match:0", "g:edge:0"]
    assert result["candidates"][1]["file_path"] == "api.py"
    assert result["candidates"][1]["trail"] == [{"ref": "g:edge:0", "relationship": "MATCHES_ROUTE", "direction": "FORWARD"}]
    assert "STATIC_EVIDENCE_ONLY" in result["limitations"]


def test_snapshot_and_detector_mismatch():
    args = case()
    assert investigate(**{**args, "expected_snapshot": "other"})["status"] == "UNKNOWN"
    assert investigate(**{**args, "detector_id": "other"})["root_cause"] is None


def test_duplicate_contract_and_graph_identity():
    args = case()
    matches = args["contract"]["contract_match_report"]["matches"]
    matches.append(deepcopy(matches[0]))
    assert "AMBIGUOUS_CONTRACT" in investigate(**args)["limitations"]
    args = case()
    args["graph"]["nodes"].append(deepcopy(args["graph"]["nodes"][0]))
    assert "INVALID_GRAPH" in investigate(**args)["limitations"]


def test_graph_conflict_or_missing_edge():
    args = case()
    args["graph"]["nodes"][1]["metadata"]["http_method"] = "POST"
    assert investigate(**args)["root_cause"] is None
    args = case()
    args["graph"]["edges"] = []
    assert investigate(**args)["root_cause"] is None


def test_invalid_path_and_unknown_detector():
    args = case()
    assert investigate(**{**args, "locations": (Location("../client.ts", 3, 3),)})["status"] == "UNKNOWN"
    assert investigate(**{**args, "detector_kind": "static_scanner"})["root_cause"] is None


def test_limits_and_malformed_contract():
    args = case()
    args["graph"]["nodes"] = [None] * 20_001
    assert "GRAPH_UNAVAILABLE_OR_LIMITED" in investigate(**args)["limitations"]
    args = case()
    args["contract"]["contract_match_report"]["matches"][0]["frontend_method"] = []
    assert investigate(**args)["status"] == "UNKNOWN"


def test_reverse_navigation_is_not_causality():
    args = case()
    args["locations"] = (Location("api.py", 8, 8),)
    result = investigate(**args)
    assert result["status"] == "UNKNOWN"
    assert result["candidates"][1]["trail"][0]["direction"] == "REVERSE"


def test_malformed_graph_kind_and_projection():
    args = case()
    args["graph"]["nodes"][0]["kind"] = []
    assert "INVALID_GRAPH" in investigate(**args)["limitations"]
    assert "INVALID_PROJECTION" in investigate(**{**case(), "graph": []})["limitations"]


def test_current_detector_identity_and_both_grounded_locations():
    args = case()
    args["detector_id"] = "contract:req"
    args["locations"] = (Location("api.py", 8, 8), Location("client.ts", 3, 3))
    assert investigate(**args)["status"] == "RECORDED_STATIC_MISMATCH"
    args["locations"] = (Location("api.py", 9, 9), Location("client.ts", 3, 3))
    assert "BACKEND_EVIDENCE_MISMATCH" in investigate(**args)["limitations"]
    args["locations"] = (Location("client.ts", 3, 3),)
    assert investigate(**args)["root_cause"] is None


def test_conflicting_recorded_route_abstains():
    args = case()
    args["graph"]["nodes"].append({"id": "compatible", "kind": "ROUTE", "file_path": "other.py",
        "start_line": 1, "end_line": 2, "metadata": {"http_method": "GET", "path": "/items"}})
    result = investigate(**args)
    assert result["root_cause"] is None
    assert "CONTRADICTORY_ROUTE_EVIDENCE" in result["limitations"]


def test_conflicting_match_edge_abstains():
    args = case()
    args["graph"]["nodes"].append({"id": "other", "kind": "ROUTE", "file_path": "other.py",
        "start_line": 1, "end_line": 2, "metadata": {"http_method": "POST", "path": "/items"}})
    args["graph"]["edges"].append({"source": "req", "target": "other", "kind": "MATCHES_ROUTE"})
    assert investigate(**args)["root_cause"] is None


def test_non_displayable_location_rejected():
    from app.agent_runtime.deepresolve_projection import valid_location
    assert not valid_location("bad\ud800.py", 1, 1)
    assert not valid_location("bad\u202e.py", 1, 1)
    assert not valid_location("bad\x7f.py", 1, 1)
    assert valid_location("src/café.py", 1, 1)


def test_hybrid_navigation_never_confirms_a_disconnected_cause():
    args = case()
    args["graph"]["edges"] = []
    args["graph"]["nodes"].append({"id": "related", "kind": "SYMBOL", "file_path": "items.py",
        "start_line": 1, "end_line": 3, "label": "items"})
    result = investigate(**args)
    assert result["root_cause"] is None
    assert result["status"] == "UNKNOWN"
    route = next(row for row in result["hybrid_candidates"] if row["file_path"] == "api.py")
    assert route["node_ref"] == "g:node:1"
    assert "GRAPH" not in route["channels"]
    assert "EXACT_METADATA" in route["channels"]


def body_case():
    args = case()
    args['detector_id'] = 'contract:req'
    args['locations'] = (Location('client.ts', 3, 3), Location('api.py', 8, 8))
    shape = {'kind': 'object', 'keys': ['name']}
    args['graph']['nodes'][0]['metadata'].update(http_method='POST', body_shape=shape)
    args['graph']['nodes'][1]['metadata'].update(http_method='POST', request_schema='Item',
        request_schema_fields={'name': {'required': True}, 'quantity': {'required': True},
                               'note': {'required': False}})
    args['contract']['contract_match_report']['matches'][0].update(frontend_method='POST',
        matched_backend_methods=['POST'], status='REQUEST_BODY_MISSING_REQUIRED_FIELDS',
        frontend_body_shape=deepcopy(shape), backend_request_schema='Item',
        missing_required_fields=['quantity'], missing_item_fields={})
    return args


def test_recompute_required_field_mismatch():
    result = investigate(**body_case())
    assert result['status'] == 'RECORDED_STATIC_MISMATCH'
    assert 'omits fields' in result['root_cause']
    assert result['cause_evidence'] == ['c:match:0', 'g:edge:0']


def test_body_mismatch_conflicting_report():
    args = body_case()
    args['contract']['contract_match_report']['matches'][0]['missing_required_fields'] = ['note']
    assert investigate(**args)['root_cause'] is None


def test_body_unknown_shape_and_ambiguous_fields():
    args = body_case()
    args['graph']['nodes'][0]['metadata']['body_shape'] = {'kind': 'unknown'}
    assert investigate(**args)['root_cause'] is None
    args = body_case()
    args['graph']['nodes'][1]['metadata']['request_schema_fields']['quantity']['required'] = 'true'
    assert investigate(**args)['root_cause'] is None


def test_body_rule_rejects_alternate_same_path_route():
    args = body_case()
    alternate = deepcopy(args['graph']['nodes'][1])
    alternate['id'] = 'other'
    args['graph']['nodes'].append(alternate)
    assert investigate(**args)['root_cause'] is None


def test_body_rule_requires_paired_evidence_and_matching_edge():
    args = body_case()
    args['locations'] = (Location('client.ts', 3, 3),)
    assert investigate(**args)['root_cause'] is None
    args = body_case()
    args['graph']['edges'] = []
    assert investigate(**args)['root_cause'] is None


def test_array_body_type_is_recomputed():
    args = body_case()
    shape = {'kind': 'array', 'item': {'kind': 'unknown'}}
    args['graph']['nodes'][0]['metadata']['body_shape'] = shape
    args['contract']['contract_match_report']['matches'][0].update(
        status='REQUEST_BODY_TYPE_MISMATCH', frontend_body_shape=deepcopy(shape),
        missing_required_fields=['name', 'quantity'])
    result = investigate(**args)
    assert result['status'] == 'RECORDED_STATIC_MISMATCH'
    assert 'array shape' in result['root_cause']
    args['contract']['contract_match_report']['matches'][0]['status'] = 'REQUEST_BODY_MISSING_REQUIRED_FIELDS'
    assert investigate(**args)['root_cause'] is None


def test_representative_array_item_is_not_runtime_proof():
    args = body_case()
    shape = {'kind': 'object', 'keys': ['name', 'quantity', 'items'], 'properties': {
        'items': {'kind': 'array', 'item': {'kind': 'object', 'keys': ['sku']}}}}
    args['graph']['nodes'][0]['metadata']['body_shape'] = shape
    args['graph']['nodes'][1]['metadata']['request_schema_fields']['items'] = {
        'required': True, 'item_fields': {'sku': {'required': True}, 'count': {'required': True}}}
    report = args['contract']['contract_match_report']['matches'][0]
    report.update(frontend_body_shape=deepcopy(shape), missing_required_fields=[],
                  missing_item_fields={'items': ['count']})
    result = investigate(**args)
    assert 'representative array-item' in result['root_cause']
    assert 'REPRESENTATIVE_ITEM_ONLY' in result['limitations']
    report['missing_item_fields'] = {'items': ['sku']}
    assert investigate(**args)['root_cause'] is None


def test_array_body_no_required_fields_abstains():
    args = body_case()
    shape = {'kind': 'array'}
    args['graph']['nodes'][0]['metadata']['body_shape'] = shape
    args['graph']['nodes'][1]['metadata']['request_schema_fields'] = {'name': {'required': False}}
    args['contract']['contract_match_report']['matches'][0].update(
        status='REQUEST_BODY_TYPE_MISMATCH', frontend_body_shape=deepcopy(shape), missing_required_fields=[])
    assert investigate(**args)['root_cause'] is None


def test_invalid_item_fact_cannot_confirm_top_level_claim():
    args = body_case()
    args['graph']['nodes'][1]['metadata']['request_schema_fields']['name']['item_fields'] = {'x': {}}
    assert investigate(**args)['root_cause'] is None
