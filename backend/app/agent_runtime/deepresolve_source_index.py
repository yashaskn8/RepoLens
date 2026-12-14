"""Bounded, scan-pinned source-posting navigation. Never reads or executes source.

The existing index is a source-derived, potentially truncated catalog. Results
are location candidates, not a source-byte attestation or causal proof.
"""
import hashlib
import json
import re
import time
from collections import defaultdict

from sqlalchemy import select, text, tuple_
from sqlalchemy.exc import DBAPIError, PendingRollbackError

from app.agent_runtime.deepresolve_hybrid import terms
from app.agent_runtime.deepresolve_projection import valid_location
from app.models.intelligence import (
    IndexEntryModel,
    IndexFactModel,
    IndexPinModel,
    IndexPostingModel,
    IndexProjectionModel,
    IndexSnapshotModel,
    IndexTreeModel,
)

MAX_TERMS = 8
MAX_ROWS_PER_TERM = 16
MAX_PATHS = 32
MAX_RESULTS = 20
MAX_QUERIES = 192
MAX_SECONDS = 1.0
MAX_VM_STEPS = 200_000


class Unavailable(ValueError):
    pass


def source_index_db_failure(exc: DBAPIError | PendingRollbackError) -> str:
    if isinstance(exc, PendingRollbackError):
        return "SOURCE_INVALID_TRANSACTION"
    sqlstate = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
    sqlite_code = (getattr(exc.orig, "sqlite_errorcode", 0) or 0) & 0xff
    if sqlstate == "57014" or sqlite_code == 9:
        return "SOURCE_INDEX_QUERY_TIMEOUT"
    if sqlstate in {"40001", "40P01", "55P03"} or sqlite_code in {5, 6}:
        return "SOURCE_DATABASE_CONTENTION"
    if sqlstate == "25P02":
        return "SOURCE_INVALID_TRANSACTION"
    return "SOURCE_INDEX_READ_FAILED"


class BoundedRead:
    def __init__(self, db):
        self.db = db
        self.deadline = time.monotonic() + MAX_SECONDS
        self.remaining = MAX_QUERIES
        self.steps = 0

    def rows(self, statement):
        if self.remaining <= 0 or time.monotonic() >= self.deadline:
            raise Unavailable("SOURCE_INDEX_BUDGET")
        self.remaining -= 1
        dialect = self.db.get_bind().dialect.name
        if dialect == "sqlite":
            connection = self.db.connection().connection.driver_connection

            def stop():
                self.steps += 1000
                return int(self.steps >= MAX_VM_STEPS or time.monotonic() >= self.deadline)

            connection.set_progress_handler(stop, 1000)
            try:
                return self.db.execute(statement).all()
            finally:
                connection.set_progress_handler(None, 0)
        if dialect == "postgresql":
            with self.db.begin_nested():
                prior = self.db.scalar(text("SHOW statement_timeout"))
                budget = max(1, int(min(0.25, self.deadline - time.monotonic()) * 1000))
                self.db.execute(text("SELECT set_config('statement_timeout', :budget, true)"),
                                {"budget": f"{budget}ms"})
                rows = self.db.execute(statement).all()
                self.db.execute(text("SELECT set_config('statement_timeout', :prior, true)"), {"prior": prior})
                return rows
        raise Unavailable("SOURCE_INDEX_DIALECT_UNSUPPORTED")


def _result(status, candidates=(), limitation=None):
    limits = ["SOURCE_POSTINGS_BOUNDED", "SOURCE_BYTES_NOT_REREAD", "NAVIGATION_ONLY"]
    if limitation:
        limits.append(limitation)
    return {"source_index_status": status, "source_candidates": list(candidates),
            "source_index_limitations": limits}


def retrieve_source_locations(db, *, tenant, repository_url, revision, scan_id, anchor_texts, dependency_paths=()):
    """Search redacted source-derived terms under the exact scan's active pin.

    The caller must first authorize the scan. A finding investigation must also
    validate its finding artifacts before using this navigation-only lookup.
    The index cannot change the finding's verdict, root cause or patch state.
    """
    if not tenant or not re.fullmatch(r"[0-9a-f]{40}", revision or "") or not scan_id:
        return _result("UNAVAILABLE", limitation="SOURCE_INDEX_SCOPE")
    query = tuple(dict.fromkeys(word for value in anchor_texts[:8] for word in terms(value)))[:MAX_TERMS]
    exact = tuple(dict.fromkeys(value.lower() for value in anchor_texts[:8]
                                if isinstance(value, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{1,127}", value)))
    if not query and not exact and not dependency_paths:
        return _result("UNAVAILABLE", limitation="SOURCE_INDEX_NO_TERMS")
    repository = hashlib.sha256(json.dumps((repository_url,), ensure_ascii=False,
                                            separators=(",", ":")).encode()).hexdigest()
    reader = BoundedRead(db)
    try:
        with db.no_autoflush:
            return _search(reader, tenant, repository, revision, str(scan_id), query, exact, dependency_paths)
    except Unavailable as exc:
        return _result("UNAVAILABLE", limitation=str(exc))
    except (DBAPIError, PendingRollbackError) as exc:
        return _result("UNAVAILABLE", limitation=source_index_db_failure(exc))
    except (TypeError, ValueError, RecursionError):
        return _result("UNAVAILABLE", limitation="SOURCE_INDEX_READ_FAILED")


def _search(reader, tenant, repository, revision, scan_id, query, exact=(), dependency_paths=()):
    snapshots = reader.rows(select(IndexSnapshotModel.id, IndexSnapshotModel.root_tree_id,
        IndexSnapshotModel.policy_digest, IndexSnapshotModel.coverage).join(
            IndexPinModel, IndexPinModel.snapshot_id == IndexSnapshotModel.id).where(
            IndexPinModel.tenant_id == tenant, IndexPinModel.referrer_id == f"scan:{scan_id}",
            IndexSnapshotModel.tenant_id == tenant, IndexSnapshotModel.repository_id == repository,
            IndexSnapshotModel.commit_sha == revision, IndexSnapshotModel.status == "SEALED").limit(2))
    if len(snapshots) != 1:
        raise Unavailable("SOURCE_INDEX_PIN_UNAVAILABLE_OR_AMBIGUOUS")
    snapshot, root, policy, coverage = snapshots[0]
    if not isinstance(coverage, dict) or not isinstance(coverage.get("entry_limits", {}), dict):
        raise Unavailable("SOURCE_INDEX_COVERAGE_INVALID")
    limits = coverage.get("entry_limits", {})
    trees, projections = {}, {}

    def tree(tree_id, path):
        key = (tree_id, path)
        if key not in trees:
            rows = reader.rows(select(IndexTreeModel.id, IndexTreeModel.complete).where(
                IndexTreeModel.id == tree_id, IndexTreeModel.tenant_id == tenant,
                IndexTreeModel.repository_id == repository, IndexTreeModel.path == path).limit(2))
            bound = limits.get(tree_id)
            if (len(rows) != 1 or (bound is not None and (type(bound) is not int or bound < 0))
                    or (bound is None and not rows[0].complete)):
                trees[key] = None
            else:
                trees[key] = bound if bound is not None else -1
        return trees[key]

    def projection(path):
        if path in projections:
            return projections[path]
        result = None
        if valid_location(path, 1, 1) and len(path.encode("utf-8")) <= 512:
            parts = path.split("/")
            if len(parts) <= 16:
                current = root
                for depth, part in enumerate(parts):
                    bound = tree(current, "/".join(parts[:depth]))
                    if bound is None:
                        break
                    prefix = "/".join(parts[:depth + 1])
                    rows = reader.rows(select(IndexEntryModel.ordinal, IndexEntryModel.child_tree_id,
                        IndexEntryModel.projection_id, IndexEntryModel.mode).where(
                        IndexEntryModel.tree_id == current, IndexEntryModel.name == part,
                        IndexEntryModel.path == prefix).limit(2))
                    if len(rows) != 1 or (bound >= 0 and rows[0].ordinal > bound):
                        break
                    entry = rows[0]
                    if depth < len(parts) - 1:
                        if not entry.child_tree_id or entry.projection_id:
                            break
                        current = entry.child_tree_id
                    elif entry.projection_id and not entry.child_tree_id and entry.mode in {"100644", "100755"}:
                        rows = reader.rows(select(IndexProjectionModel.id, IndexProjectionModel.content_hash).where(
                            IndexProjectionModel.id == entry.projection_id,
                            IndexProjectionModel.tenant_id == tenant,
                            IndexProjectionModel.repository_id == repository,
                            IndexProjectionModel.producer_digest == policy).limit(2))
                        if len(rows) == 1 and re.fullmatch(r"[0-9a-f]{64}", rows[0].content_hash or ""):
                            result = rows[0].id
        projections[path] = result
        return result

    if dependency_paths:
        scoped_projections = [current for path in dependency_paths[:4] if (current := projection(path))]
        nodes = reader.rows(select(IndexFactModel.lookup, IndexFactModel.payload).where(
            IndexFactModel.tenant_id == tenant, IndexFactModel.repository_id == repository,
            IndexFactModel.kind == "NODE", IndexFactModel.projection_id.in_(scoped_projections),
        ).order_by(IndexFactModel.lookup, IndexFactModel.fact_id).limit(48))
        names = set(exact)
        targets = {node_id for node_id, payload in nodes if isinstance(payload, dict)
                   and (not names or str(payload.get("label", "")).lower() in names)}
        edges = reader.rows(select(IndexFactModel.path, IndexFactModel.projection_id, IndexFactModel.fact_id,
            IndexFactModel.payload).where(IndexFactModel.tenant_id == tenant, IndexFactModel.repository_id == repository,
            IndexFactModel.kind == "EDGE", IndexFactModel.target.in_(targets),
        ).order_by(IndexFactModel.path, IndexFactModel.fact_id).limit(32))
        candidates = []
        for path, pid, fact_id, payload in edges:
            if projection(path) != pid or not isinstance(payload, dict):
                continue
            relationship = payload.get("kind")
            if relationship not in {"CALLS", "IMPORTS", "DEPENDS_ON"}:
                continue
            candidate = {"file_path": path, "chunk_ref": f"idx:{snapshot}:{pid}:{fact_id}",
                         "channel": "RECORDED_INCOMING_EDGE", "relationship": relationship}
            metadata = payload.get("metadata")
            if isinstance(metadata, dict) and metadata.get("call_site_file") == path:
                line = metadata.get("call_site_line")
                if valid_location(path, line, line):
                    candidate.update(start_line=line, end_line=line)
            candidates.append(candidate)
        return _result("AVAILABLE_PARTIAL", candidates, "INCOMING_EDGES_BOUNDED")

    # Seek whole identifiers before broad token postings can exhaust the budget.
    # Historical facts never authorize a location: resolve each active projection.
    if exact:
        logical_exact = reader.rows(select(IndexFactModel.path, IndexFactModel.fact_id, IndexFactModel.lookup).where(
            IndexFactModel.tenant_id == tenant, IndexFactModel.repository_id == repository,
            IndexFactModel.kind == "CHUNK", IndexFactModel.lookup.in_(exact)).distinct().order_by(
            IndexFactModel.lookup, IndexFactModel.path, IndexFactModel.fact_id).limit(MAX_ROWS_PER_TERM))
        current = {}
        for path, key, lookup in logical_exact:
            if valid_location(path, 1, 1) and isinstance(key, str) and re.fullmatch(r"[0-9a-f]{16}", key):
                pid = projection(path)
                if pid:
                    current[(pid, key)] = (path, lookup)
        if current:
            fact_key = (IndexFactModel.projection_id, IndexFactModel.fact_id)
            rows = reader.rows(select(*fact_key, IndexFactModel.path, IndexFactModel.lookup, IndexFactModel.payload).where(
                tuple_(*fact_key).in_(sorted(current)), IndexFactModel.tenant_id == tenant,
                IndexFactModel.repository_id == repository, IndexFactModel.kind == "CHUNK"))
            candidates = []
            for pid, key, path, lookup, payload in sorted(rows, key=lambda row: (row[3], row[2], row[1])):
                if (current.get((pid, key)) != (path, lookup) or not isinstance(payload, dict)
                        or payload.get("file_path") != path or not isinstance(payload.get("symbol"), str)
                        or payload["symbol"].lower() != lookup
                        or not valid_location(path, payload.get("start_line"), payload.get("end_line"))
                        or not isinstance(payload.get("content_hash"), str)
                        or not re.fullmatch(r"[0-9a-f]{64}", payload["content_hash"])):
                    continue
                candidates.append({"file_path": path, "start_line": payload["start_line"],
                                   "end_line": payload["end_line"], "chunk_ref": f"idx:{snapshot}:{pid}:{key}",
                                   "channel": "SOURCE_EXACT_SYMBOL"})
            if candidates:
                return _result("AVAILABLE_PARTIAL", candidates[:MAX_RESULTS])

    # Read logical paths first so historical versions cannot multiply votes.
    # Exact current-projection membership is established before scoring.
    logical = defaultdict(set)
    for token in query:
        rows = reader.rows(select(IndexPostingModel.path, IndexPostingModel.chunk_key).where(
            IndexPostingModel.tenant_id == tenant, IndexPostingModel.repository_id == repository,
            IndexPostingModel.token == token).distinct().order_by(
            IndexPostingModel.path, IndexPostingModel.chunk_key).limit(MAX_ROWS_PER_TERM))
        for path, key in rows:
            if valid_location(path, 1, 1) and isinstance(key, str) and re.fullmatch(r"[0-9a-f]{16}", key):
                logical[path].add((token, key))
    active = {}
    for path in sorted(logical, key=lambda p: (-len({token for token, _ in logical[p]}), p))[:MAX_PATHS]:
        pid = projection(path)
        if pid:
            for token, key in sorted(logical[path]):
                active[(pid, token, key)] = path
    if not active:
        return _result("AVAILABLE_PARTIAL")
    posting_key = (IndexPostingModel.projection_id, IndexPostingModel.token, IndexPostingModel.chunk_key)
    rows = reader.rows(select(*posting_key, IndexPostingModel.path, IndexPostingModel.frequency).where(
        tuple_(*posting_key).in_(sorted(active)), IndexPostingModel.tenant_id == tenant,
        IndexPostingModel.repository_id == repository))
    scores = defaultdict(float)
    paths = {}
    for pid, token, key, path, frequency in sorted(rows, key=lambda row: tuple(row[:3])):
        if active.get((pid, token, key)) != path or type(frequency) is not int or not 0 < frequency <= 1_000_000:
            continue
        scores[(pid, key)] += frequency / (frequency + 1.2)
        paths[(pid, key)] = path
    if not scores:
        return _result("AVAILABLE_PARTIAL")
    ranked = sorted(scores, key=lambda pair: (-scores[pair], paths[pair], pair))[:MAX_RESULTS]
    fact_key = (IndexFactModel.projection_id, IndexFactModel.fact_id)
    facts = reader.rows(select(*fact_key, IndexFactModel.path, IndexFactModel.payload).where(
        tuple_(*fact_key).in_(ranked), IndexFactModel.tenant_id == tenant,
        IndexFactModel.repository_id == repository, IndexFactModel.kind == "CHUNK"))
    by_key = {(pid, key): (path, payload) for pid, key, path, payload in facts}
    candidates = []
    for pid, key in ranked:
        path, payload = by_key.get((pid, key), (None, None))
        if (path != paths[(pid, key)] or not isinstance(payload, dict) or payload.get("file_path") != path
                or not valid_location(path, payload.get("start_line"), payload.get("end_line"))
                or not isinstance(payload.get("content_hash"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", payload["content_hash"])):
            continue
        candidates.append({"file_path": path, "start_line": payload["start_line"],
                           "end_line": payload["end_line"], "chunk_ref": f"idx:{snapshot}:{pid}:{key}",
                           "channel": "SOURCE_POSTINGS"})
    return _result("AVAILABLE_PARTIAL", candidates)
