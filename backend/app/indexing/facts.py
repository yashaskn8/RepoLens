"""Projection-owned facts and bounded candidate/retrieval queries."""

from collections import defaultdict
from functools import cache
import hashlib
import json
import re

from sqlalchemy import select, tuple_

from app.analysis.store import EvidenceStore
from app.graph.builder import build_repository_graph
from app.indexing.chunker import chunk_file, unique_chunkable_symbols
from app.models.intelligence import IndexFactModel, IndexPostingModel, IndexSignalModel
from app.ingestion.schemas import RepositoryManifest
from app.retrieval.tokens import lexical_tokens

FACT_VERSION = "projection-facts/1"
MAX_FILE_CHUNKS = 128
MAX_FILE_POSTINGS = 2048
MAX_CHUNK_POSTINGS = 128
MAX_FILE_FACTS = 2048
ZERO_REVISION = "0" * 40


def _digest(*values):
    return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _short_digest(*values):
    if all(isinstance(v, (str, int)) for v in values):
        return hashlib.sha256("\x1f".join(str(v) for v in values).encode("utf-8")).hexdigest()[:32]
    return _digest(*values)[:32]


_VOLATILE_BEHAVIOR_KEYS = frozenset({
    "fact_id", "evidence_id", "content_hash", "commit_sha", "start_line", "end_line",
    "start_column", "end_column", "line_number", "column_number", "source_sha256",
    "size_bytes", "lines_count",
})
_SYMBOL_LINE_SUFFIX_RE = re.compile(r":\d+$")


def _behavior_value(value):
    """Drop source-location/provenance churn while preserving semantic facts."""
    if isinstance(value, dict):
        result = {
            key: _behavior_value(item)
            for key, item in sorted(value.items())
            if key not in _VOLATILE_BEHAVIOR_KEYS
        }
        sym = result.get("symbol")
        if isinstance(sym, str) and ":" in sym:
            result["symbol"] = _SYMBOL_LINE_SUFFIX_RE.sub("", sym)
        return result
    if isinstance(value, list):
        return [_behavior_value(item) for item in value]
    return value


def _approx_json_bytes(value) -> int:
    """Fast UTF-8 byte estimate for JSON-serializable payloads without allocating JSON strings."""
    if isinstance(value, str):
        return len(value) + 2
    if isinstance(value, dict):
        total = 2
        for k, v in value.items():
            total += len(k) + 4 + _approx_json_bytes(v)
        return total
    if isinstance(value, list):
        total = 2
        for item in value:
            total += _approx_json_bytes(item) + 1
        return total
    return 6


def _compact_semantic_summary(semantic_payload: dict) -> dict:
    """Strip per-item projection boilerplate while retaining all semantic facts."""
    drop = {"commit_sha", "content_hash", "file_path", "language", "evidence_id", "certainty"}
    summary = {}
    for key, value in semantic_payload.items():
        if isinstance(value, list):
            if not value:
                continue
            compact_items = []
            for item in value:
                if isinstance(item, dict):
                    cleaned = {
                        k: v for k, v in item.items()
                        if k not in drop and v not in (None, "", [], {}, False)
                    }
                    compact_items.append(cleaned)
                else:
                    compact_items.append(item)
            summary[key] = compact_items
        elif value not in (None, "", [], {}, False):
            summary[key] = value
    return summary


def persist_facts(
    index, projection, file, source: bytes, *,
    redactor=None, source_text: str | None = None, needs_redaction: bool | None = None,
) -> dict:
    """Runs once per compatible projection, with bounded amplification."""
    from app.specialist_candidates import build_bug_candidates, build_security_flow_candidates
    from app.indexing.persistent import ProjectionRedactionMemo, redact_projection, decode_indexed_source
    from app.ingestion.git_inventory import InventoryBound
    from app.security.redaction import redact_secrets
    if source_text is None:
        source_text = decode_indexed_source(source)
    if needs_redaction is None:
        needs_redaction = redact_secrets(source_text) != source_text or redact_secrets(file.path) != file.path
    if needs_redaction:
        redactor = redactor or ProjectionRedactionMemo()
        redact = redactor.redact_text
        redact_obj = lambda obj: redact_projection(obj, redactor)
    else:
        redact = lambda value: value
        redact_obj = lambda obj: obj
    stored_bytes = 0
    max_fact_bytes = index.limits.max_projection_bytes * 3
    fact_rows: list[dict] = []
    posting_rows: list[dict] = []
    signal_rows: list[dict] = []
    # Account for per-row column and secondary B-tree index amplification.
    base_meta_bytes = len(projection.id) + len(index.tenant_id) + len(index.repository_id) + len(file.path.encode("utf-8")) + 240

    def _charge(size: int) -> None:
        nonlocal stored_bytes
        stored_bytes += size
        if stored_bytes > max_fact_bytes:
            raise InventoryBound("projection_fact_byte_limit")

    def add_fact(*, fact_id: str, kind: str, lookup: str, target: str, payload: dict, payload_bytes: int | None = None) -> None:
        pbytes = payload_bytes if payload_bytes is not None else _approx_json_bytes(payload)
        _charge(base_meta_bytes + len(fact_id) + len(kind) + len(lookup) + len(target) + pbytes)
        fact_rows.append({
            "projection_id": projection.id, "tenant_id": index.tenant_id,
            "repository_id": index.repository_id, "path": file.path,
            "fact_id": fact_id, "kind": kind, "lookup": lookup, "target": target, "payload": payload,
        })

    def add_posting(*, token: str, chunk_key: str, component: str, frequency: int) -> None:
        _charge(base_meta_bytes + len(token.encode("utf-8")) + len(chunk_key) + len(component) + 12)
        posting_rows.append({
            "projection_id": projection.id, "tenant_id": index.tenant_id,
            "repository_id": index.repository_id, "path": file.path,
            "token": token, "chunk_key": chunk_key, "component": component, "frequency": frequency,
        })

    def add_signal(*, issue_id: str, intent: str, component: str, priority: int, payload: dict) -> None:
        pbytes = len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        _charge(base_meta_bytes + len(issue_id) + len(intent) + len(component) + pbytes + 16)
        signal_rows.append({
            "projection_id": projection.id, "tenant_id": index.tenant_id,
            "repository_id": index.repository_id, "path": file.path,
            "issue_id": issue_id, "intent": intent, "component": component,
            "priority": priority, "payload": payload,
        })

    manifest = RepositoryManifest(repository_url=index.repository_url, commit_hash=ZERO_REVISION, files=[file])
    chunks = chunk_file(file, ZERO_REVISION, source_text,
        max_chunks=MAX_FILE_CHUNKS + 1, max_content_bytes=index.limits.max_projection_bytes)
    truncated = len(chunks) > MAX_FILE_CHUNKS or len(unique_chunkable_symbols(file)) > len(chunks)
    retained_chunks = [chunk for chunk in chunks[:MAX_FILE_CHUNKS] if len(chunk.symbol.encode("utf-8")) <= 512]
    truncated |= len(retained_chunks) < len(chunks)
    chunks = retained_chunks
    if str(file.language or "").lower() in {"python", "javascript", "typescript", "tsx"}:
        from app.semantics import build_semantic_program
        semantic_program = build_semantic_program(manifest, chunks)
        semantic_payload = redact_obj(semantic_program.model_dump(mode="json"))
        compact_semantic = _compact_semantic_summary(semantic_payload)
        semantic_counts = {
            key: len(value)
            for key, value in compact_semantic.items()
            if isinstance(value, list) and value
        }
    else:
        semantic_program = None
        semantic_payload = {}
        compact_semantic = {}
        semantic_counts = {}
    component = projection.payload["component"]["component_id"]
    from app.graph.imports import import_paths
    from app.indexing.schemas import CodeChunk, ChunkSymbolKind, content_hash
    from app.ingestion.schemas import SymbolKind
    lines = source_text.split("\n")
    import_targets = {}
    import_spans = set()
    imports = [symbol for symbol in file.symbols if symbol.kind == SymbolKind.IMPORT]
    for symbol in imports:
        if len(chunks) >= MAX_FILE_CHUNKS:
            truncated = True
            break
        snippet = "\n".join(lines[symbol.start_line - 1:symbol.end_line])
        if not snippet.strip() or len(snippet.encode("utf-8")) > 2048:
            truncated = True
            continue
        name = f"import:{symbol.start_line}"
        targets = import_paths(file.model_copy(update={"symbols": [symbol]}))
        import_targets[name] = sorted(set(import_targets.get(name, ())) | set(targets))
        span = (symbol.start_line, symbol.end_line)
        if span in import_spans:
            continue
        import_spans.add(span)
        identifier = _short_digest("import-span", file.path, symbol.start_line, symbol.end_line)
        chunks.append(CodeChunk(chunk_id=identifier, commit_sha=ZERO_REVISION,
            file_path=file.path, language=file.language, symbol=name, symbol_kind=ChunkSymbolKind.FILE,
            start_line=symbol.start_line, end_line=symbol.end_line, content=snippet, content_hash=content_hash(snippet)))
    # Precompute method line ranges so CLASS chunks do not double-index lines
    # already indexed by enclosed METHOD chunks.
    method_spans = [
        (c.start_line, c.end_line) for c in chunks if c.symbol_kind == ChunkSymbolKind.METHOD
    ]
    evidence_keys = {}
    postings = 0
    postings_pruned = False
    for chunk in chunks:
        key = _short_digest(chunk.symbol, chunk.symbol_kind.value, chunk.start_line, chunk.end_line)[:16]
        evidence_keys[f"chunk:{chunk.chunk_id}"] = key
        payload = chunk.model_dump(mode="json", exclude={"content", "commit_sha", "chunk_id"}, exclude_defaults=True)
        payload.setdefault("file_path", chunk.file_path)
        payload.setdefault("symbol", chunk.symbol)
        payload.setdefault("symbol_kind", chunk.symbol_kind.value)
        payload.setdefault("start_line", chunk.start_line)
        payload.setdefault("end_line", chunk.end_line)
        payload.setdefault("content_hash", chunk.content_hash)
        if chunk.symbol in import_targets:
            payload["import_targets"] = import_targets[chunk.symbol]
            import_symbol = next((item for item in imports if f"import:{item.start_line}" == chunk.symbol), None)
            if import_symbol and isinstance(import_symbol.details.get("source"), str):
                payload["import_specifier"] = import_symbol.details["source"]
        add_fact(fact_id=key, kind="CHUNK", lookup=redact(chunk.symbol.lower()),
                 target="", payload=redact_obj(payload))
        token_source = chunk.content
        if chunk.symbol_kind == ChunkSymbolKind.CLASS and method_spans:
            enclosed = [
                (ms, me) for ms, me in method_spans
                if ms >= chunk.start_line and me <= chunk.end_line
            ]
            if enclosed:
                chunk_lines = chunk.content.split("\n")
                kept = []
                for idx_offset, line_text in enumerate(chunk_lines):
                    ln = chunk.start_line + idx_offset
                    if not any(ms <= ln <= me for ms, me in enclosed):
                        kept.append(line_text)
                token_source = "\n".join(kept)
        raw_tokens = lexical_tokens(redact(chunk.symbol + " " + token_source))
        if len(raw_tokens) > MAX_CHUNK_POSTINGS:
            sym_tokens = set(lexical_tokens(redact(chunk.symbol)))
            ordered_tokens = sorted(
                raw_tokens.items(),
                key=lambda kv: (0 if kv[0] in sym_tokens else 1, -kv[1], -len(kv[0]), kv[0]),
            )[:MAX_CHUNK_POSTINGS]
            postings_pruned = True
        else:
            ordered_tokens = raw_tokens.items()
        for token, frequency in ordered_tokens:
            if postings >= MAX_FILE_POSTINGS:
                postings_pruned = True
                break
            add_posting(token=token, chunk_key=key, component=component, frequency=frequency)
            postings += 1
    graph = build_repository_graph(manifest, EvidenceStore(manifest))
    for target in import_paths(file):
        add_fact(fact_id=_short_digest("import", target), kind="IMPORT_REF",
                 lookup=file.path, target=redact(target),
                 payload=redact_obj({"source_path": file.path, "target_path": target}))
    from app.graph.module_resolution import import_specifiers
    for specifier in import_specifiers(file):
        add_fact(fact_id=_short_digest("import-spec", specifier), kind="IMPORT_SPEC",
                 lookup=file.path, target=redact(specifier),
                 payload=redact_obj({"source_path": file.path, "specifier": specifier}))
    nodes = graph.get_nodes()
    edges = graph.get_edges()
    # Identical endpoint strings in different services are distinct authorities.
    route_ids = {node.id: f"{node.id}:{file.path}:{node.start_line}" for node in nodes if node.kind.value == "ROUTE"}
    nodes = [node.model_copy(update={"id": route_ids.get(node.id, node.id)}) for node in nodes]
    edges = [edge.model_copy(update={"source": route_ids.get(edge.source, edge.source),
        "target": route_ids.get(edge.target, edge.target)}) for edge in edges]
    for node in nodes[:MAX_FILE_FACTS]:
        if len(node.id.encode("utf-8")) > 1024:
            truncated = True
            continue
        add_fact(fact_id=_short_digest("node", node.id), kind="NODE", lookup=redact(node.id),
                 target=node.kind.value,
                 payload=redact_obj(node.model_dump(mode="json", exclude_defaults=True)))
    for edge in edges[:MAX_FILE_FACTS]:
        if max(len(edge.source.encode("utf-8")), len(edge.target.encode("utf-8"))) > 1024:
            truncated = True
            continue
        add_fact(fact_id=_short_digest("edge", edge.source, edge.target, edge.kind.value),
                 kind="EDGE", lookup=redact(edge.source), target=redact(edge.target),
                 payload=redact_obj(edge.model_dump(mode="json", exclude_defaults=True)))
    truncated |= len(nodes) > MAX_FILE_FACTS or len(edges) > MAX_FILE_FACTS
    behavior_nodes = {node.id: {"kind": node.kind.value, "label": node.label,
        "file_path": node.file_path, "metadata": _behavior_value(node.metadata)} for node in nodes[:MAX_FILE_FACTS]}
    behavior_edges = [{"source": behavior_nodes.get(edge.source, edge.source),
        "target": behavior_nodes.get(edge.target, edge.target), "kind": edge.kind.value,
        "metadata": _behavior_value(edge.metadata)} for edge in edges[:MAX_FILE_FACTS]]
    dumped_file = projection.payload.get("file") if isinstance(projection.payload, dict) else None
    raw_symbols = dumped_file.get("symbols") if isinstance(dumped_file, dict) and isinstance(dumped_file.get("symbols"), list) else None
    raw_calls = dumped_file.get("calls") if isinstance(dumped_file, dict) and isinstance(dumped_file.get("calls"), list) else None
    behavior_authority = {
        "analyzer": index.producer,
        "symbols": [_behavior_value(s) for s in raw_symbols] if raw_symbols is not None else [_behavior_value(symbol.model_dump(mode="json", exclude_defaults=True)) for symbol in file.symbols],
        "calls": [_behavior_value(c) for c in raw_calls] if raw_calls is not None else [_behavior_value(call.model_dump(mode="json", exclude_defaults=True)) for call in file.calls],
        "semantic": _behavior_value(compact_semantic),
        "imports": sorted(import_paths(file)),
        "graph_nodes": list(behavior_nodes.values()),
        "graph_edges": behavior_edges,
        "bounds": {"chunks": MAX_FILE_CHUNKS, "postings": MAX_FILE_POSTINGS, "facts": MAX_FILE_FACTS,
            "projection_bytes": index.limits.max_projection_bytes},
        "coverage": "PARTIAL" if truncated else "FILE_LOCAL",
    }
    behavior_sections = {key: _digest(value) for key, value in behavior_authority.items()}
    behavior_digest = _digest(behavior_sections)
    counts = {}
    for intent, candidates in (
        ("bug", build_bug_candidates(chunks, manifest=manifest, limit=64, semantic_program=semantic_program)),
        ("security", build_security_flow_candidates(manifest, chunks, limit=64, semantic_program=semantic_program)),
    ):
        unique = {}
        for candidate in candidates:
            keys = [evidence_keys[ref] for ref in candidate.evidence_refs if ref in evidence_keys]
            if not keys or len(keys) != len(candidate.evidence_refs):
                continue
            issue = _digest(candidate.candidate_kind, file.path, candidate.related_symbol,
                candidate.metadata.get("source_line"), candidate.metadata.get("sink"), candidate.metadata.get("callee"))
            payload = redact_obj(candidate.model_dump(mode="json"))
            payload["metadata"]["issue_fingerprint"] = issue
            payload["metadata"]["projection_id"] = projection.id
            payload["metadata"]["evidence_keys"] = keys
            payload["metadata"]["dependency_certificate"] = {
                "source_sha256": projection.content_hash, "producer_digest": projection.producer_digest,
                "source_behavior_digest": behavior_digest,
                "behavior_scope": "FILE_SEMANTICS_IMPORTS_CONTRACTS_GUARDS_FLOWS",
                "coverage": behavior_authority["coverage"],
                "scope": "FILE_LOCAL", "cross_file_resolution": "UNKNOWN",
            }
            unique[issue] = payload
        for issue, payload in unique.items():
            add_signal(issue_id=issue, intent=intent, component=component,
                       priority=100 if payload["strength"] == "STRONG" else 50, payload=payload)
        counts[intent] = len(unique)
    # Publish only a fully constructed, byte-bounded projection into the index
    # page buffers for homogeneous Core bulk inserts on commit.
    if hasattr(index, "_pending_facts"):
        index._pending_facts.extend(fact_rows)
        index._pending_postings.extend(posting_rows)
        index._pending_signals.extend(signal_rows)
    else:
        index.db.add_all(
            [IndexFactModel(**row) for row in fact_rows]
            + [IndexPostingModel(**row) for row in posting_rows]
            + [IndexSignalModel(**row) for row in signal_rows]
        )
    result = {"status": "PARTIAL" if truncated else "FILE_LOCAL", "postings": postings,
            "postings_pruned": postings_pruned, "stored_fact_bytes": stored_bytes,
            "behavior_digest": behavior_digest, "behavior_scope": behavior_authority["bounds"],
            "behavior_sections": behavior_sections,
            "chunks": len(chunks), "signals": counts, "cross_file_resolution": "UNKNOWN"}
    if semantic_counts:
        result["semantic_counts"] = semantic_counts
    return result


def _current(index, row) -> bool:
    entry = index.file_entry(row.path)
    return bool(entry and entry.projection_id == row.projection_id)


def chunk_id(index, projection_id, key):
    return f"idx:{index.snapshot_id}:{projection_id}:{key}"


def select_candidates(index, intent: str, *, limit: int = 12, examined_limit: int = 192):
    """Bounded deterministic component-diverse queue view, pinned to snapshot."""
    from app.specialist_candidates import AnalysisCandidate
    statement = select(IndexSignalModel.component, IndexSignalModel.path, IndexSignalModel.issue_id).where(
        IndexSignalModel.tenant_id == index.tenant_id,
        IndexSignalModel.repository_id == index.repository_id,
        IndexSignalModel.intent == intent,
    )
    # Select logical signals, not historical projection versions. Repeated
    # commits cannot consume the queue with duplicates of one old candidate.
    rows = index.query_rows(statement.distinct().order_by(IndexSignalModel.component,
        IndexSignalModel.path, IndexSignalModel.issue_id).limit(examined_limit + 1))
    queues = defaultdict(list)
    seen = set()
    for logical in rows[:examined_limit]:
        projection = index.file_projection(logical.path)
        row = index.db.get(IndexSignalModel, (projection.id, logical.issue_id)) if projection else None
        if row is None or row.issue_id in seen or row.intent != intent:
            continue
        seen.add(row.issue_id)
        value = json.loads(json.dumps(row.payload))
        references = ["chunk:" + chunk_id(index, row.projection_id, key)
                      for key in value["metadata"]["evidence_keys"]]
        mapping = dict(zip(value["evidence_refs"], references))
        value["candidate_id"] = "candidate:" + row.issue_id
        value["evidence_refs"] = references
        for key, items in list(value["metadata"].items()):
            if key.endswith("evidence_refs") and isinstance(items, list):
                value["metadata"][key] = [mapping[item] for item in items if item in mapping]
        queues[row.component].append(AnalysisCandidate.model_validate(value))
    for queue in queues.values():
        queue.sort(key=lambda candidate: (candidate.strength.value != "STRONG", candidate.candidate_id))
    selected = []
    for rank in range(limit):
        for component in sorted(queues):
            if rank < len(queues[component]):
                selected.append(queues[component][rank])
                if len(selected) >= limit:
                    break
        if len(selected) >= limit:
            break
    interrupted = bool(index.query_coverage.get("query_budget_exhausted"))
    index.query_coverage = {"signals_examined": min(len(rows), examined_limit), "query_budget_exhausted": interrupted,
        "candidate_selection_partial": interrupted or len(rows) > examined_limit or len(seen) > len(selected),
        "selected": len(selected)}
    return selected


def search_postings(index, query: str, *, limit: int = 64, examined_limit: int = 512):
    tokens = list(lexical_tokens(query))[:12]
    scores = defaultdict(float)

    # Seed exact identifiers before common prose can consume the per-token posting cap.
    symbols = []
    if tokens and examined_limit > 0:
        symbols = index.query_rows(
            select(IndexFactModel.lookup, IndexFactModel.path, IndexFactModel.fact_id)
            .where(
                IndexFactModel.tenant_id == index.tenant_id,
                IndexFactModel.repository_id == index.repository_id,
                IndexFactModel.kind == "CHUNK",
                IndexFactModel.lookup.in_(tokens),
            )
            .distinct()
            .order_by(IndexFactModel.lookup, IndexFactModel.path, IndexFactModel.fact_id)
            .limit(min(32, examined_limit))
        )
    examined = len(symbols)
    token_rows: list[tuple[str, list]] = []
    candidate_paths: list[str] = [symbol.path for symbol in symbols]
    for token in tokens:
        allowance = min(64, examined_limit - examined)
        if allowance <= 0:
            break
        rows = index.query_rows(select(IndexPostingModel.component, IndexPostingModel.path, IndexPostingModel.chunk_key).where(
            IndexPostingModel.tenant_id == index.tenant_id,
            IndexPostingModel.repository_id == index.repository_id,
            IndexPostingModel.token == token,
        ).distinct().order_by(IndexPostingModel.component, IndexPostingModel.path, IndexPostingModel.chunk_key).limit(allowance))
        examined += len(rows)
        token_rows.append((token, rows))
        candidate_paths.extend(logical.path for logical in rows)

    if hasattr(index, "current_projection_ids"):
        proj_ids = index.current_projection_ids(candidate_paths)
    else:
        proj_ids = {}
        for path in set(candidate_paths):
            projection = index.file_projection(path)
            proj_ids[path] = projection.id if projection else None

    if symbols:
        sym_keys = []
        for symbol in symbols:
            pid = proj_ids.get(symbol.path)
            if pid:
                sym_keys.append((pid, symbol.fact_id, symbol.lookup))
        if sym_keys:
            pair_keys = [(pid, fid) for pid, fid, _ in sym_keys]
            fact_key = (IndexFactModel.projection_id, IndexFactModel.fact_id)
            # Query strictly by primary key (projection_id, fact_id) so SQLite/PostgreSQL
            # execute O(log N) PK lookups rather than scanning ix_index_fact_lookup across
            # all CHUNK rows in the repository, then verify tenant/repository/kind on each row.
            verified = {
                (row.projection_id, row.fact_id): row.lookup
                for row in index.query_rows(
                    select(
                        *fact_key,
                        IndexFactModel.lookup,
                        IndexFactModel.tenant_id,
                        IndexFactModel.repository_id,
                        IndexFactModel.kind,
                    ).where(tuple_(*fact_key).in_(pair_keys))
                )
                if (
                    row.tenant_id == index.tenant_id
                    and row.repository_id == index.repository_id
                    and row.kind == "CHUNK"
                )
            }
            for pid, fid, expected_lookup in sym_keys:
                if verified.get((pid, fid)) == expected_lookup:
                    scores[chunk_id(index, pid, fid)] = 2.0

    active_postings = []
    for token, rows in token_rows:
        for logical in rows:
            projection_id = proj_ids.get(logical.path)
            if projection_id:
                active_postings.append((projection_id, token, logical.chunk_key))
    if active_postings:
        posting_key = (IndexPostingModel.projection_id, IndexPostingModel.token, IndexPostingModel.chunk_key)
        # Query strictly by primary key (projection_id, token, chunk_key) so SQLite/PostgreSQL
        # perform exact PK lookups rather than scanning ix_index_posting_seek across high-cardinality
        # tokens, then verify tenant/repository isolation on every returned row.
        frequencies = {
            (row.projection_id, row.token, row.chunk_key): row.frequency
            for row in index.query_rows(
                select(
                    *posting_key,
                    IndexPostingModel.frequency,
                    IndexPostingModel.tenant_id,
                    IndexPostingModel.repository_id,
                ).where(tuple_(*posting_key).in_(active_postings))
            )
            if row.tenant_id == index.tenant_id and row.repository_id == index.repository_id
        }
        # Preserve the original accumulation order so tie-breaking does not depend on database row order.
        for projection_id, token, key in active_postings:
            frequency = frequencies.get((projection_id, token, key))
            if frequency is not None:
                scores[chunk_id(index, projection_id, key)] += frequency / (frequency + 1.2)
    index.query_coverage = {"postings_examined": examined, "exhaustive": False,
                            "query_budget_exhausted": bool(index.query_coverage.get("query_budget_exhausted")),
                            "postings_budget": examined_limit}
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))[:limit]


def select_architecture_candidates(index, graph, *, limit: int = 3):
    """Propose only complete, source-attested cycles inside the bounded view."""
    import networkx as nx
    from app.graph.schemas import EdgeKind
    from app.specialist_candidates import AnalysisCandidate, CandidateStrength
    active = nx.DiGraph()
    for edge in graph.get_edges(EdgeKind.IMPORTS):
        if edge.metadata.get("dependency_certificate", {}).get("snapshot_id") == index.snapshot_id:
            active.add_edge(edge.source[5:], edge.target[5:], evidence=edge.metadata)
    selected = []
    for component in sorted((sorted(group) for group in nx.strongly_connected_components(active) if len(group) > 1)):
        cycle = nx.find_cycle(active.subgraph(component), source=component[0])
        if len(cycle) > 6:
            continue  # Every edge must fit the independently attributable slice.
        references, certificates = [], []
        for source_path, target_path in cycle:
            certificate = active[source_path][target_path]["evidence"]["dependency_certificate"]
            anchors = [fact for fact in index.file_facts(source_path, "CHUNK", limit=MAX_FILE_CHUNKS)
                if (target_path in fact.payload.get("import_targets", []) or
                    fact.payload.get("import_specifier") == certificate.get("specifier"))]
            if not anchors:
                break
            anchor = anchors[0]
            identifier = chunk_id(index, anchor.projection_id, anchor.fact_id)
            if index.load_chunk(identifier) is None:
                break
            references.append("chunk:" + identifier)
            certificates.append(certificate)
        else:
            issue = _digest("DEPENDENCY_CYCLE", sorted(cycle))
            selected.append(AnalysisCandidate(candidate_id="candidate:" + issue,
                candidate_kind="DEPENDENCY_CYCLE", strength=CandidateStrength.MODERATE,
                deterministic_reason=f"Explicit imports form a source-attested cycle of {len(cycle)} edges; runtime impact is unresolved.",
                evidence_refs=list(dict.fromkeys(references)),
                metadata={"issue_fingerprint": issue, "edges": cycle, "dependency_certificates": certificates,
                    "scope": "BOUNDED_ACTIVE_GRAPH", "coverage_complete": False}))
        if len(selected) >= limit:
            break
    return selected
