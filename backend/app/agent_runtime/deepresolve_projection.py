"""Read-only, bounded investigation of canonical graph/contract projections.

The caller must establish artifact ownership, digest, revision, and lineage.
Graph paths are navigation evidence, not proof of runtime causality.
"""
from dataclasses import dataclass
import re
from typing import Any
from unicodedata import category

from app.agent_runtime.deepresolve_search import Link, search
from app.agent_runtime.deepresolve_hybrid import Document, retrieve

MAX_NODES = 20_000
MAX_EDGES = 50_000
MAX_MATCHES = 10_000
KINDS = {"FILE", "SYMBOL", "ROUTE", "FRONTEND_REQUEST", "DEPENDENCY", "TEST"}
RELATIONS = {"CALLS", "MATCHES_ROUTE", "EXPOSES_ROUTE", "REQUESTS_ROUTE", "CONTAINS", "IMPORTS", "DEPENDS_ON", "TESTS"}
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


@dataclass(frozen=True)
class Location:
    file_path: str
    start_line: int
    end_line: int


def valid_location(path: Any, start: Any, end: Any) -> bool:
    return (isinstance(path, str) and 0 < len(path) <= 1024
            and not any(c in path for c in ("\\", ":", "\x00"))
            and not any(category(c) in {"Cc", "Cf", "Cs"} for c in path)
            and all(part not in ("", ".", "..") for part in path.split("/"))
            and type(start) is int and type(end) is int and 1 <= start <= end)


def investigate(*, snapshot: str, expected_snapshot: str, graph: dict,
                contract: dict, locations: tuple[Location, ...],
                detector_kind: str | None, source_tool: str | None,
                detector_id: str | None, graph_artifact_id: str,
                contract_artifact_id: str) -> dict:
    result = {"status": "UNKNOWN", "cause_code": None, "root_cause": None, "recommendation": None,
              "candidates": [], "hybrid_candidates": [], "limitations": ["STATIC_EVIDENCE_ONLY"], "edges_examined": 0}
    limitations = set(result["limitations"])

    def finish():
        result["limitations"] = sorted(limitations)
        return result

    if not snapshot or snapshot != expected_snapshot:
        limitations.add("SNAPSHOT_MISMATCH")
        return finish()
    if not graph_artifact_id or not contract_artifact_id or not locations or len(locations) > 8:
        limitations.add("EVIDENCE_UNAVAILABLE")
        return finish()
    if any(not valid_location(e.file_path, e.start_line, e.end_line) for e in locations):
        limitations.add("INVALID_LOCATION")
        return finish()
    if not isinstance(graph, dict) or not isinstance(contract, dict):
        limitations.add("INVALID_PROJECTION")
        return finish()
    nodes, edges = graph.get("nodes"), graph.get("edges")
    if (graph.get("schema_version") != "1.0" or not isinstance(nodes, list)
            or not isinstance(edges, list) or len(nodes) > MAX_NODES or len(edges) > MAX_EDGES):
        limitations.add("GRAPH_UNAVAILABLE_OR_LIMITED")
        return finish()
    by_id = {}
    seeds = []
    for n in nodes:
        if not isinstance(n, dict):
            limitations.add("INVALID_GRAPH")
            return finish()
        ident = n.get("id")
        if (not isinstance(ident, str) or not ident or len(ident) > 2048
                or ident in by_id or not isinstance(n.get("kind"), str) or n["kind"] not in KINDS):
            limitations.add("INVALID_GRAPH")
            return finish()
        by_id[ident] = n
        if n["kind"] not in {"FILE", "DEPENDENCY"} and valid_location(n.get("file_path"), n.get("start_line"), n.get("end_line")):
            if any(n["file_path"] == e.file_path and n["start_line"] <= e.end_line
                   and n["end_line"] >= e.start_line for e in locations):
                seeds.append(ident)
    if not seeds:
        limitations.add("NO_SYMBOL_SEED")
        return finish()
    if len(seeds) > 32:
        limitations.add("SEED_BUDGET")
        return finish()
    adjacency = {ident: [] for ident in by_id}
    indexed_edges = {}
    for i, e in enumerate(edges):
        if not isinstance(e, dict):
            limitations.add("INVALID_GRAPH")
            return finish()
        src, dst, kind = e.get("source"), e.get("target"), e.get("kind")
        if (not isinstance(src, str) or not isinstance(dst, str) or not isinstance(kind, str)
                or src not in by_id or dst not in by_id or kind not in RELATIONS):
            limitations.add("INVALID_GRAPH")
            return finish()
        ref = f"{graph_artifact_id}:edge:{i}"
        indexed_edges[ref] = (src, dst, kind)
        adjacency[src].append(Link(dst, kind, ref))
        adjacency[dst].append(Link(src, kind, ref))
    found = search(snapshot=snapshot, expected_snapshot=expected_snapshot,
                   adjacency={k: tuple(v) for k, v in adjacency.items()}, seeds=tuple(seeds))
    limitations.update(found.limitations)
    result["edges_examined"] = found.edges_examined
    replayed = []
    for candidate in found.candidates:
        n = by_id[candidate.node]
        if not valid_location(n.get("file_path"), n.get("start_line"), n.get("end_line")):
            continue
        # Independently replay each returned path against the artifact's edge list.
        current = candidate.seed
        trail = []
        for link in candidate.trail:
            edge = indexed_edges.get(link.evidence_id)
            if edge is None or edge[2] != link.relationship or not (
                (edge[0], edge[1]) == (current, link.target) or (edge[1], edge[0]) == (current, link.target)
            ):
                limitations.add("UNVERIFIED_TRAIL")
                break
            trail.append({"ref": link.evidence_id, "relationship": link.relationship,
                          "direction": "FORWARD" if edge[0] == current else "REVERSE"})
            current = link.target
        else:
            if current == candidate.node:
                replayed.append(candidate.node)
                result["candidates"].append({"file_path": n["file_path"], "start_line": n["start_line"],
                                             "end_line": n["end_line"], "kind": n["kind"], "trail": trail})
    # Retrieval-only channel: use canonical node metadata, not arbitrary source
    # text or detector prose. No hybrid result participates in the cause rule.
    documents = []
    node_refs = {}
    for index, n in enumerate(nodes):
        if not valid_location(n.get("file_path"), n.get("start_line"), n.get("end_line")):
            continue
        metadata = n.get("metadata")
        route = ""
        if isinstance(metadata, dict) and n["kind"] in {"ROUTE", "FRONTEND_REQUEST"}:
            value = metadata.get("path" if n["kind"] == "ROUTE" else "url")
            if isinstance(value, str) and len(value) <= 1024:
                route = value
        label = n.get("label")
        documents.append(Document(n["id"], n["file_path"], label if isinstance(label, str) else "", route))
        node_refs[n["id"]] = f"{graph_artifact_id}:node:{index}"
    for node, channels in retrieve(tuple(documents), tuple(seeds), tuple(replayed)):
        n = by_id[node]
        result["hybrid_candidates"].append({"file_path": n["file_path"], "start_line": n["start_line"],
            "end_line": n["end_line"], "kind": n["kind"], "node_ref": node_refs[node],
            "channels": list(channels)})
    # This narrow rule describes a positive recorded mismatch, never global absence
    # of routes, runtime failure, or the maintainer's intended repair.
    report = contract.get("contract_match_report")
    matches = report.get("matches") if isinstance(report, dict) else None
    if (contract.get("schema_version") != "1.0" or not isinstance(matches, list) or len(matches) > MAX_MATCHES):
        limitations.add("CONTRACT_UNAVAILABLE_OR_LIMITED")
        return finish()
    if detector_kind != "contract_matcher" or source_tool != "route_contract" or len(locations) not in (1, 2):
        limitations.add("NO_QUALIFIED_CAUSE_RULE")
        return finish()
    eligible = []
    for i, m in enumerate(matches):
        if not isinstance(m, dict):
            limitations.add("INVALID_CONTRACT")
            return finish()
        for location in locations:
            if (m.get("frontend_file") == location.file_path and type(m.get("frontend_line")) is int
                    and m["frontend_line"] == location.start_line and location.start_line == location.end_line):
                eligible.append((i, m, location))
    if len(eligible) != 1:
        limitations.add("AMBIGUOUS_CONTRACT")
        return finish()
    i, m, location = eligible[0]
    body_mismatch = m.get("status") in ("REQUEST_BODY_MISSING_REQUIRED_FIELDS", "REQUEST_BODY_TYPE_MISMATCH")
    if m.get("status") != "METHOD_MISMATCH" and not body_mismatch:
        limitations.add("NO_QUALIFIED_CAUSE_RULE")
        return finish()
    method, url = m.get("frontend_method"), m.get("frontend_url")
    if (not isinstance(method, str) or method not in METHODS or not isinstance(url, str)
            or len(url) > 512 or not re.fullmatch(r"/[A-Za-z0-9_/-]*", url)):
        limitations.add("DETECTOR_MISMATCH")
        return finish()
    route_ids, backend_methods = m.get("matched_route_ids"), m.get("matched_backend_methods")
    if (not isinstance(route_ids, list) or len(route_ids) != 1 or not isinstance(route_ids[0], str)
            or not isinstance(backend_methods, list) or len(backend_methods) != 1
            or not isinstance(backend_methods[0], str) or backend_methods[0] not in METHODS
            or (backend_methods[0] == method) != body_mismatch or m.get("matched_backend_paths") != [url]):
        limitations.add("AMBIGUOUS_CONTRACT")
        return finish()
    req_id = m.get("frontend_request_id")
    if not isinstance(req_id, str):
        limitations.add("CONTRACT_GRAPH_MISMATCH")
        return finish()
    canonical_detector = detector_id == f"contract:{req_id}"
    legacy_detector = detector_id == f"route_contract:{location.file_path}:{method}:{url}"
    if not (canonical_detector or (not body_mismatch and legacy_detector and len(locations) == 1)):
        limitations.add("DETECTOR_MISMATCH")
        return finish()
    if canonical_detector and (len(locations) != 2 or not any(
            e != location and e.file_path == m.get("backend_file")
            and e.start_line == e.end_line == m.get("backend_line") for e in locations)):
        limitations.add("BACKEND_EVIDENCE_MISMATCH")
        return finish()
    req, route = by_id.get(req_id), by_id.get(route_ids[0])
    rm = route.get("metadata") if route else None
    fm = req.get("metadata") if req else None
    if (not req or not route or not isinstance(rm, dict) or not isinstance(fm, dict)
            or req["kind"] != "FRONTEND_REQUEST" or route["kind"] != "ROUTE"
            or not valid_location(req.get("file_path"), req.get("start_line"), req.get("end_line"))
            or req.get("file_path") != location.file_path or req.get("start_line") != location.start_line
            or fm.get("http_method") != method or fm.get("url") != url
            or rm.get("http_method") != backend_methods[0] or rm.get("path") != url
            or route.get("file_path") != m.get("backend_file") or type(m.get("backend_line")) is not int
            or route.get("start_line") != m.get("backend_line")
            or not valid_location(route.get("file_path"), route.get("start_line"), route.get("end_line"))):
        limitations.add("CONTRACT_GRAPH_MISMATCH")
        return finish()
    # A positive mismatch must not contradict another recorded match or
    # a recorded same-path route accepting the client's method.
    matching_edges = [(ref, edge) for ref, edge in indexed_edges.items()
                      if edge[0] == req_id and edge[2] == "MATCHES_ROUTE"]
    if (len(matching_edges) != 1
            or matching_edges[0][1] != (req_id, route_ids[0], "MATCHES_ROUTE")):
        limitations.add("CONTRACT_GRAPH_MISMATCH")
        return finish()
    for other in by_id.values():
        other_meta = other.get("metadata")
        if other["kind"] != "ROUTE" or other["id"] == route_ids[0]:
            continue
        if (not isinstance(other_meta, dict) or not isinstance(other_meta.get("http_method"), str)
                or other_meta["http_method"] not in METHODS):
            limitations.add("UNRESOLVED_ROUTE_FACTS")
            return finish()
        if other_meta["http_method"] != method:
            continue
        other_path = other_meta.get("path")
        if not isinstance(other_path, str) or not re.fullmatch(r"/[A-Za-z0-9_/-]*", other_path):
            # No general router matching semantics are proven here. Dynamic
            # or otherwise nonliteral alternatives cannot be excluded.
            limitations.add("UNRESOLVED_ROUTE_FACTS")
            return finish()
        if other_path.rstrip("/") == url.rstrip("/"):
            limitations.add("CONTRADICTORY_ROUTE_EVIDENCE")
            return finish()
    if body_mismatch:
        # Independently recompute a narrow positive mismatch from recorded facts.
        # No free-form detector prose, inferred schema defaults, or dynamic keys.
        shape, fields = fm.get("body_shape"), rm.get("request_schema_fields")
        if (method not in {"POST", "PUT", "PATCH"}
                or not re.fullmatch(r"/[A-Za-z0-9_/-]+", url)
                or not isinstance(shape, dict) or shape.get("kind") not in ("object", "array")
                or shape != m.get("frontend_body_shape")
                or not isinstance(fields, dict) or not 1 <= len(fields) <= 128
                or not isinstance(rm.get("request_schema"), str) or not rm["request_schema"]
                or rm["request_schema"] != m.get("backend_request_schema")):
            limitations.add("BODY_FACTS_UNAVAILABLE")
            return finish()
        def field_name(value):
            return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", value))

        def required_fields(schema):
            if (not isinstance(schema, dict) or len(schema) > 128
                    or any(not field_name(name) or not isinstance(field, dict)
                           or type(field.get("required")) is not bool for name, field in schema.items())):
                return None
            return {name for name, field in schema.items() if field["required"]}

        def object_keys(value):
            keys = value.get("keys")
            if (not isinstance(keys, list) or len(keys) > 128 or not all(map(field_name, keys))
                    or len(set(keys)) != len(keys)):
                return None
            return set(keys)

        required = required_fields(fields)
        if required is None:
            limitations.add("BODY_FACTS_UNAVAILABLE")
            return finish()
        if shape["kind"] == "array":
            expected_status = "REQUEST_BODY_TYPE_MISMATCH"
            missing, missing_items = sorted(required), {}
            cause = "The recorded client body has an array shape, while the recorded backend schema requires object fields."
        else:
            expected_status = "REQUEST_BODY_MISSING_REQUIRED_FIELDS"
            keys = object_keys(shape)
            properties = shape.get("properties", {})
            if keys is None or not isinstance(properties, dict) or not set(properties).issubset(keys):
                limitations.add("BODY_FACTS_UNAVAILABLE")
                return finish()
            missing, missing_items = sorted(required - keys), {}
            for name in sorted(keys.intersection(fields)):
                item_fields = fields[name].get("item_fields")
                if item_fields is None:
                    continue
                item_required = required_fields(item_fields)
                prop = properties.get(name)
                item = prop.get("item") if isinstance(prop, dict) and prop.get("kind") == "array" else None
                if item_required is None:
                    limitations.add("BODY_FACTS_UNAVAILABLE")
                    return finish()
                if not isinstance(item, dict) or item.get("kind") != "object":
                    continue
                item_keys = object_keys(item)
                if item_keys is None:
                    limitations.add("BODY_FACTS_UNAVAILABLE")
                    return finish()
                absent = sorted(item_required - item_keys)
                if absent:
                    missing_items[name] = absent
            cause = ("The recorded client object omits fields marked required by the recorded backend schema."
                     if missing else "A recorded representative array-item object omits fields marked required by the recorded backend schema.")
            if missing_items:
                limitations.add("REPRESENTATIVE_ITEM_ONLY")
        if (not (missing or missing_items) or m.get("status") != expected_status
                or m.get("missing_required_fields") != missing or m.get("missing_item_fields") != missing_items):
            limitations.add("CONTRADICTORY_BODY_EVIDENCE")
            return finish()
        code = ("BODY_SHAPE_MISMATCH" if shape["kind"] == "array" else
                "MISSING_REQUIRED_BODY_FIELDS" if missing else "MISSING_REQUIRED_ITEM_FIELDS")
        result.update(status="RECORDED_STATIC_MISMATCH", cause_code=code,
                      root_cause=cause,
                      recommendation="Review the recorded body and schema together; validate the intended field mapping in trusted integration tests.",
                      cause_evidence=[f"{contract_artifact_id}:match:{i}", matching_edges[0][0]])
        return finish()
    result.update(status="RECORDED_STATIC_MISMATCH", cause_code="HTTP_METHOD_MISMATCH",
                  root_cause=f"The recorded client method {method} differs from the recorded backend method {backend_methods[0]} for the same path.",
                  recommendation="Review the intended request and response contract before changing either endpoint; validate in trusted integration tests.",
                  cause_evidence=[f"{contract_artifact_id}:match:{i}", matching_edges[0][0]])
    return finish()
