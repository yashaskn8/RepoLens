"""Offline production-path regressions for immutable indexing and recovery."""

import subprocess
from dataclasses import replace
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from app.indexing.persistent import IndexLimits, PersistentIndex
from app.ingestion.classification import FileClass, classify_file
from app.models.base import Base
from app.models.intelligence import IndexEntryModel, IndexProjectionModel


def test_git_change_discovery_skips_equal_subtrees_and_worktree_edits(indexed_repository):
    from app.analysis.diff_engine import ChangeDiffEngine
    from app.ingestion.git_inventory import GitInventory
    repo, git, _, _ = indexed_repository
    (repo / "unchanged").mkdir()
    (repo / "unchanged" / "module.py").write_text("def stable():\n    return 1\n")
    git("add", ".")
    git("commit", "-qm", "unchanged subtree")
    base = git("rev-parse", "HEAD")
    untouched = git("rev-parse", "HEAD:unchanged")
    (repo / "a.py").write_text("def load(value):\n    return value + 1\n")
    git("add", "a.py")
    git("commit", "-qm", "tiny change")
    head = git("rev-parse", "HEAD")
    (repo / "a.py").write_text("raise RuntimeError('dirty worktree is not evidence')")
    original = GitInventory.entries
    def guarded(inventory, tree):
        assert tree != untouched
        return original(inventory, tree)
    with patch.object(GitInventory, "entries", guarded):
        result = ChangeDiffEngine().compute_structural_diff(str(repo), str(repo), base, head, "https://github.com/fixture/repo")
    assert result.modified_files == ["a.py"]
    assert result.modified_symbols[0].symbol_name == "load"
    assert result.discovery_coverage["complete"]
    assert result.discovery_coverage["source_bytes"] < 200
    assert not result.added_symbols and not result.deleted_symbols


def test_changed_object_bounds_preserve_unknown_frontier(indexed_repository):
    from app.ingestion.change_objects import changed_objects
    from app.ingestion.git_inventory import GitInventory
    repo, git, _, _ = indexed_repository
    base = git("rev-parse", "HEAD")
    (repo / "a.py").write_text("changed = True\n")
    git("add", "a.py")
    git("commit", "-qm", "changed")
    inventory = GitInventory(str(repo))
    changes, coverage = changed_objects(inventory, inventory, base, git("rev-parse", "HEAD"), max_entries=1)
    assert not changes and not coverage["complete"] and coverage["frontier"]


def test_git_inventory_reuses_bounded_batch_reader_and_recovers_after_oversize(indexed_repository):
    from app.ingestion.git_inventory import GitInventory, InventoryBound
    repo, git, _, _ = indexed_repository
    first = git("rev-parse", "HEAD:a.py")
    second = git("rev-parse", "HEAD:b.py")
    inventory = GitInventory(str(repo))
    with patch.object(inventory, "_open", wraps=inventory._open) as opened:
        assert inventory.read_object(first, kind="blob", max_bytes=4096)
        assert inventory.read_object(second, kind="blob", max_bytes=4096)
        assert len([call for call in opened.call_args_list if call.args[:2] == ("cat-file", "--batch")]) == 1
        with pytest.raises(InventoryBound, match="object_byte_limit"):
            inventory.read_object(first, kind="blob", max_bytes=1)
        assert inventory.read_object(second, kind="blob", max_bytes=4096)
        assert len([call for call in opened.call_args_list if call.args[:2] == ("cat-file", "--batch")]) == 2
    inventory.close()


def test_projection_redaction_memo_reuses_secret_strings_without_changing_output():
    import app.indexing.persistent as persistent
    secret = "api_key='abcdefghi'"
    payload = {secret: [secret, {"duplicate": secret}], "plain": "duplicate"}
    expected = persistent.redact_projection(payload)
    expected_digest = hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest()
    memo = persistent.ProjectionRedactionMemo(max_entries=32, max_retained_bytes=4096,
                                               max_value_bytes=256)
    with patch.object(persistent, "redact_secrets", wraps=persistent.redact_secrets) as canonical:
        actual = persistent.redact_projection(payload, memo)
    secret_calls = [call for call in canonical.call_args_list if call.args == (secret,)]
    assert len(secret_calls) == 1
    assert actual == expected
    assert hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest() == expected_digest


def test_projection_redaction_memo_saturation_oversize_and_scope_fail_safe():
    import app.indexing.persistent as persistent
    first = persistent.ProjectionRedactionMemo(max_entries=1, max_retained_bytes=64,
                                                max_value_bytes=8)
    second = persistent.ProjectionRedactionMemo(max_entries=1, max_retained_bytes=64,
                                                 max_value_bytes=8)
    with patch.object(persistent, "redact_secrets", wraps=persistent.redact_secrets) as canonical:
        assert first.redact_text("repeat") == first.redact_text("repeat")
        assert first.redact_text("other") == first.redact_text("other")
        oversized = "api_key='abcdefghi'"
        assert first.redact_text(oversized) == first.redact_text(oversized)
        assert second.redact_text("repeat") == "repeat"
    assert len([call for call in canonical.call_args_list if call.args == ("repeat",)]) == 2
    assert len([call for call in canonical.call_args_list if call.args == ("other",)]) == 2
    assert len([call for call in canonical.call_args_list if call.args == (oversized,)]) == 2


def test_impact_frontier_replays_pages_and_rejects_other_diff():
    from app.analysis.impact_frontier import advance_frontier, frontier_graph
    from app.graph.repository_graph import RepositoryGraph
    from app.graph.schemas import NodeKind, EdgeKind
    from app.schemas.change_analysis import StructuralDiffResult, SymbolDiffFact
    graph = RepositoryGraph()
    nodes = [f"symbol:f.py:FUNCTION:f{i}:1" for i in range(4)]
    for i, node in enumerate(nodes):
        graph.add_node(node, NodeKind.SYMBOL, f"f{i}", "f.py", 1, 2)
    for source, target in zip(nodes[1:], nodes):
        graph.add_edge(source, target, EdgeKind.CALLS)
    diff = StructuralDiffResult(base_commit_sha="a" * 40, head_commit_sha="b" * 40,
        repository_url="https://github.com/fixture/repo", deleted_symbols=[SymbolDiffFact(
            file_path="f.py", symbol_name="f0", symbol_kind="FUNCTION", change_type="DELETED", base_location={"start_line": 1})])
    first = advance_frontier(graph, diff, batch=1)
    resumed = advance_frontier(graph, diff, first, batch=1)
    assert advance_frontier(graph, diff, first, batch=1) == resumed
    assert len(first["visited"]) == 1 and len(resumed["visited"]) == 2
    assert len(frontier_graph(resumed).get_edges()) == 2
    with pytest.raises(ValueError, match="authority"):
        advance_frontier(graph, diff.model_copy(update={"head_commit_sha": "c" * 40}), first, batch=1)


def test_component_boundary_changes_invalidate_shared_subtrees(indexed_repository):
    repo, git, _, factory = indexed_repository
    (repo / "services" / "api").mkdir(parents=True)
    (repo / "services" / "api" / "run.py").write_text("def run():\n    return 1\n")
    git("add", ".")
    git("commit", "-qm", "service without package")
    before = factory()
    before.build_manifest()
    prior = before.file_projection("services/api/run.py")
    (repo / "services" / "package.json").write_text('{"name":"service"}')
    git("add", ".")
    git("commit", "-qm", "package boundary")
    after = factory()
    after.build_manifest()
    changed = after.file_projection("services/api/run.py")
    assert changed.id != prior.id
    assert changed.payload["component"]["root"] == "services"
    assert changed.payload["component"]["storage_partition"] == prior.payload["component"]["storage_partition"]


def test_component_probe_cache_reuses_exact_positive_and_negative_git_evidence(indexed_repository):
    from app.indexing.components import ComponentResolver
    from app.ingestion.git_inventory import GitInventory
    repo, git, _, _ = indexed_repository
    for directory in (repo / "plain" / "one", repo / "plain" / "two",
                      repo / "package" / "one", repo / "package" / "two"):
        directory.mkdir(parents=True)
    (repo / "package" / "package.json").write_text('{"name":"fixture"}')
    git("add", ".")
    git("commit", "-qm", "component cache fixture")
    commit = git("rev-parse", "HEAD")
    inventory = GitInventory(str(repo))
    resolver = ComponentResolver(inventory, commit)
    with patch.object(inventory, "path_entry", wraps=inventory.path_entry) as lookup:
        cached = [resolver.file_identity(path) for path in (
            "plain/one/a.py", "plain/two/b.py", "package/one/a.py", "package/two/b.py")]
    fresh = ComponentResolver(GitInventory(str(repo)), commit)
    expected = [fresh.file_identity(path) for path in (
        "plain/one/a.py", "plain/two/b.py", "package/one/a.py", "package/two/b.py")]
    assert cached == expected
    assert len([call for call in lookup.call_args_list if call.args[1] == "package.json"]) == 1
    assert len([call for call in lookup.call_args_list if call.args[1] == "package/package.json"]) == 1


def test_behavior_certificate_ignores_comments_but_tracks_semantics(indexed_repository):
    repo, git, _, factory = indexed_repository
    before = factory()
    before.build_manifest()
    original = before.file_projection("a.py")
    first = original.payload["facts_coverage"]["behavior_digest"]
    (repo / "a.py").write_text("# comment only\ndef load(value):\n    return value\n")
    git("add", "a.py")
    git("commit", "-qm", "comment")
    commented = factory()
    commented.build_manifest()
    second_projection = commented.file_projection("a.py")
    assert second_projection.id != original.id
    prior_sections = original.payload["facts_coverage"]["behavior_sections"]
    next_sections = second_projection.payload["facts_coverage"]["behavior_sections"]
    changed_sections = {key for key in prior_sections if prior_sections[key] != next_sections[key]}
    assert not changed_sections, changed_sections
    assert second_projection.payload["facts_coverage"]["behavior_digest"] == first
    (repo / "a.py").write_text("def load(value):\n    return value + 1\n")
    git("add", "a.py")
    git("commit", "-qm", "behavior")
    changed = factory()
    changed.build_manifest()
    third = changed.file_projection("a.py").payload["facts_coverage"]["behavior_digest"]
    assert third != first


def test_typescript_reexport_creates_source_attested_import_edge(indexed_repository):
    from app.graph.persistent import PersistentRepositoryGraph
    from app.graph.schemas import EdgeKind
    repo, git, _, factory = indexed_repository
    (repo / "src").mkdir()
    (repo / "src" / "run.ts").write_text("export function run() { return 1; }\n")
    (repo / "src" / "index.ts").write_text("export { run as start } from './run';\n")
    git("add", ".")
    git("commit", "-qm", "typescript barrel")
    index = factory()
    index.build_manifest()
    edges = PersistentRepositoryGraph(index).get_edges(EdgeKind.IMPORTS)
    edge = next(edge for edge in edges if edge.source == "file:src/index.ts" and edge.target == "file:src/run.ts")
    assert edge.metadata["dependency_certificate"]["resolution"] == "PROVEN"
    assert edge.metadata["dependency_certificate"]["source_behavior_digest"]


def test_typescript_config_extends_and_workspace_exports_resolve_only_proven_targets(indexed_repository):
    from app.graph.persistent import PersistentRepositoryGraph
    from app.graph.schemas import EdgeKind
    repo, git, _, factory = indexed_repository
    (repo / "config").mkdir()
    (repo / "config" / "base.json").write_text(
        '{"compilerOptions":{"baseUrl":"..","paths":{"@local/*":["src/lib/*"]}}}')
    (repo / "tsconfig.json").write_text('{"extends":"./config/base.json"}')
    (repo / "src" / "lib").mkdir(parents=True)
    (repo / "src" / "lib" / "run.ts").write_text("export function run() { return 1; }\n")
    (repo / "packages" / "core" / "src").mkdir(parents=True)
    (repo / "packages" / "core" / "src" / "feature.ts").write_text("export const feature = true;\n")
    (repo / "packages" / "core" / "package.json").write_text(
        '{"name":"@repo/core","exports":{"./feature":"./src/feature.ts"}}')
    (repo / "package.json").write_text('{"private":true,"workspaces":["packages/*"]}')
    (repo / "src" / "main.ts").write_text(
        "import { run } from '@local/run';\nimport { feature } from '@repo/core/feature';\nrun();\n")
    git("add", ".")
    git("commit", "-qm", "static module authorities")
    index = factory()
    index.build_manifest()
    edges = PersistentRepositoryGraph(index)._cross_edges("src/main.ts")
    imports = {edge.target: edge for edge in edges if edge.kind == EdgeKind.IMPORTS}
    assert set(imports) == {"file:src/lib/run.ts", "file:packages/core/src/feature.ts"}
    assert imports["file:src/lib/run.ts"].metadata["dependency_certificate"]["resolution_method"] == "TSCONFIG_PATHS"
    assert imports["file:packages/core/src/feature.ts"].metadata["dependency_certificate"]["resolution_method"] == "PACKAGE_EXPORTS"
    assert all(edge.metadata["dependency_certificate"]["resolution"] == "PROVEN" for edge in imports.values())
    call = next(edge for edge in edges if edge.kind == EdgeKind.CALLS and edge.target.startswith("symbol:src/lib/run.ts:"))
    assert call.metadata["dependency_certificate"]["resolution_method"] == "TSCONFIG_PATHS"


def test_typescript_ambiguous_conditional_export_stays_unresolved(indexed_repository):
    from app.graph.persistent import PersistentRepositoryGraph
    repo, git, _, factory = indexed_repository
    (repo / "packages" / "core").mkdir(parents=True)
    (repo / "packages" / "core" / "esm.ts").write_text("export const value = 1;\n")
    (repo / "packages" / "core" / "cjs.ts").write_text("export const value = 2;\n")
    (repo / "packages" / "core" / "package.json").write_text(
        '{"name":"core","exports":{".":{"import":"./esm.ts","require":"./cjs.ts"}}}')
    (repo / "package.json").write_text('{"workspaces":["packages/*"]}')
    (repo / "consumer.ts").write_text("import { value } from 'core';\n")
    git("add", ".")
    git("commit", "-qm", "ambiguous exports")
    index = factory()
    index.build_manifest()
    graph = PersistentRepositoryGraph(index)
    assert not graph._cross_edges("consumer.ts")
    assert "UNRESOLVED:PACKAGE_EXPORTS:DYNAMIC_OR_CONDITIONAL_MAPPING" in graph.unresolved_frontier["consumer.ts"]


def test_typescript_base_url_package_imports_and_pnpm_workspace_are_source_attested(indexed_repository):
    from app.graph.persistent import PersistentRepositoryGraph
    from app.graph.schemas import EdgeKind
    repo, git, _, factory = indexed_repository
    (repo / "tsconfig.json").write_text('{"compilerOptions":{"baseUrl":"src"}}')
    (repo / "src" / "lib").mkdir(parents=True)
    (repo / "src" / "lib" / "tool.ts").write_text("export const tool = 1;\n")
    (repo / "src" / "consumer.ts").write_text("import { tool } from 'lib/tool';\n")
    (repo / "modules" / "pkg" / "src").mkdir(parents=True)
    (repo / "modules" / "pkg" / "src" / "internal.ts").write_text("export const internal = 1;\n")
    (repo / "modules" / "pkg" / "src" / "index.ts").write_text("import { internal } from '#internal';\n")
    (repo / "modules" / "pkg" / "package.json").write_text(
        '{"name":"pkg","main":"src/index.ts","imports":{"#internal":"./src/internal.ts"}}')
    (repo / "pnpm-workspace.yaml").write_text("packages:\n  - 'modules/*'\n")
    (repo / "workspace-consumer.ts").write_text("import pkg from 'pkg';\n")
    git("add", ".")
    git("commit", "-qm", "base url and pnpm mappings")
    index = factory()
    index.build_manifest()
    graph = PersistentRepositoryGraph(index)
    expected = {
        "src/consumer.ts": ("file:src/lib/tool.ts", "TSCONFIG_BASE_URL"),
        "modules/pkg/src/index.ts": ("file:modules/pkg/src/internal.ts", "PACKAGE_IMPORTS"),
        "workspace-consumer.ts": ("file:modules/pkg/src/index.ts", "WORKSPACE_PACKAGE"),
    }
    for source, (target, method) in expected.items():
        resolved = graph._cross_edges(source)
        edge = next((edge for edge in resolved
                    if edge.kind == EdgeKind.IMPORTS and edge.target == target), None)
        assert edge is not None, (source, target, resolved, graph.unresolved_frontier)
        assert edge.metadata["dependency_certificate"]["resolution"] == "PROVEN"
        assert edge.metadata["dependency_certificate"]["resolution_method"] == method


def test_orphan_pins_release_but_retained_findings_survive(indexed_repository):
    from uuid import uuid4
    from app.models.scan import ScanModel
    from app.models.finding import FindingModel
    from app.models.intelligence import IndexPinModel
    from app.indexing.retention import collect_catalog
    _, _, db, factory = indexed_repository
    index = factory()
    index.build_manifest()
    orphan, retained, empty = [str(uuid4()) for _ in range(3)]
    db.add_all([ScanModel(id=value, owner_user_id="tenant-a", repository_url=index.repository_url, status="COMPLETED") for value in (retained, empty)])
    db.flush()
    db.add(FindingModel(scan_id=retained, title="Retained evidence", description="Canonical", severity="LOW", category="BUG"))
    db.commit()
    for value in (orphan, retained, empty):
        index.pin(value)
    index._acquire_writer()
    try:
        result = collect_catalog(index)
    finally:
        index._release_writer()
    refs = db.scalars(select(IndexPinModel.referrer_id)).all()
    assert refs == ["scan:" + retained]
    assert result["released_pins"] == 2


def test_pin_release_is_owner_scoped_and_idempotent(indexed_repository):
    from app.models.intelligence import IndexPinModel
    _, _, db, factory = indexed_repository
    index = factory()
    index.build_manifest()
    index.pin("work-item", owner_kind="work")
    index.pin("other-item", owner_kind="work")
    assert index.release_pin("work-item", owner_kind="work") == 1
    assert index.release_pin("work-item", owner_kind="work") == 0
    refs = db.scalars(select(IndexPinModel.referrer_id).order_by(IndexPinModel.referrer_id)).all()
    assert refs == ["work:other-item"]


@pytest.fixture
def indexed_repository(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args], cwd=repo).decode().strip()
    git("init", "-q")
    (repo / "a.py").write_text("def load(value):\n    return value\n", encoding="utf-8", newline="\n")
    (repo / "b.py").write_text("async def refresh():\n    time.sleep(1)\n", encoding="utf-8", newline="\n")
    (repo / "vendor").mkdir()
    (repo / "vendor" / "unsafe.py").write_text("raise RuntimeError('never execute')", encoding="utf-8", newline="\n")
    git("add", ".")
    git("commit", "-qm", "fixture")
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        def index(*, tenant="tenant-a", limits=IndexLimits()):
            return PersistentIndex(db, tenant_id=tenant, repository_url="https://github.com/fixture/repo", repo_dir=str(repo), commit_sha=git("rev-parse", "HEAD"), limits=limits)
        yield repo, git, db, index
    engine.dispose()


def test_verifier_attests_sealed_source_outside_manifest_without_trusting_the_worktree(indexed_repository):
    from app.agents import verifier
    from app.analysis.store import EvidenceStore
    from app.ingestion.schemas import FileEntry

    repo, _, _, factory = indexed_repository
    index = factory(limits=replace(IndexLimits(), manifest_files=1))
    try:
        manifest = index.build_manifest()
        assert [file.path for file in manifest.files] == ["a.py"]
        store = EvidenceStore(manifest)
        store.persistent_index = index
        authority = {
            "snapshot_id": index.snapshot_id, "tenant_id": index.tenant_id,
            "repository_id": index.repository_id, "commit_sha": index.commit_sha,
            "producer_digest": index.producer,
        }
        state = {
            "tenant_id": index.tenant_id, "repository_url": index.repository_url,
            "manifest_summary": {"index_authority": authority},
        }
        assert verifier._active_attestation_index(state, store, str(repo), index.commit_sha) is index
        for field in authority:
            other_authority = {**authority, field: "foreign"}
            other_state = {**state, "manifest_summary": {"index_authority": other_authority}}
            assert verifier._active_attestation_index(other_state, store, str(repo), index.commit_sha) is None
        assert verifier._active_attestation_index({**state, "tenant_id": "other"}, store, str(repo), index.commit_sha) is None
        assert verifier._active_attestation_index(state, store, str(repo), "b" * 40) is None

        (repo / "b.py").unlink()
        files = {}

        def attest(path, start=1, end=2, manifest=manifest):
            return verifier._attest_repository_evidence(
                str(repo), path, start, end, index.commit_sha, manifest,
                persistent_index=index, indexed_files=files,
            )

        with patch.object(index.inventory, "read_object", wraps=index.inventory.read_object) as read:
            accepted, reason = attest("b.py")
            assert accepted and not reason and accepted.code_snippet == "async def refresh():\n    time.sleep(1)\n"
            assert attest("b.py", 2, 2)[0].code_snippet == "    time.sleep(1)\n"
            assert attest("b.py", 0, 1)[0] is None
            assert attest("b.py", 1, 3)[0] is None
            assert read.call_count == 1
        assert attest("vendor/unsafe.py")[0] is None
        assert attest("../b.py")[0] is None
        assert attest(".git/config")[0] is None
        with patch.object(verifier, "MAX_INDEXED_ATTESTATION_FILES", len(files)):
            assert "budget exhausted" in attest("unlisted.py")[1]

        files.clear()
        raw = b"async def refresh():\n    time.sleep(9)\n"
        with patch.object(index.inventory, "read_object", return_value=raw):
            assert attest("b.py")[0] is None
        files.clear()
        excluded = manifest.model_copy(update={"files": [
            FileEntry(path="b.py", skipped_reason="excluded_by_manifest"),
        ]})
        with patch.object(index, "file_projection", side_effect=AssertionError("explicit skip must win")):
            assert attest("b.py", manifest=excluded)[0] is None
    finally:
        index.close()


@pytest.mark.asyncio
async def test_persistent_retrieval_prioritizes_a_query_identifier_over_prose(indexed_repository):
    from app.graph.persistent import PersistentRepositoryGraph
    from app.retrieval.schemas import RetrievalQuery
    from app.retrieval.service import RetrievalService

    repo, git, _, factory = indexed_repository
    decoys = "\n".join(
        f"def archived_{i}():\n    '''{('retry_delay count ' * 16).strip()}'''\n    return 0\n"
        for i in range(24)
    )
    (repo / "archive.py").write_text(decoys, encoding="utf-8")
    (repo / "policy.py").write_text("def retry_delay(count):\n    return count * 2\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "retrieval fixture")
    index = factory()
    try:
        index.build_manifest()
        service = RetrievalService(
            chunks=[], persistent_index=index, repository_graph=PersistentRepositoryGraph(index),
        )
        hits = await service.retrieve(RetrievalQuery(query="retry_delay count", top_k=10, use_reranker=False))
        direct = await service.retrieve(RetrievalQuery(query="archive.py", top_k=1, use_reranker=False))
    finally:
        index.close()

    assert hits[0].chunk.file_path == "policy.py"
    assert hits[0].chunk.symbol == "retry_delay"
    assert direct[0].chunk.file_path == "archive.py"


def test_persistent_mixed_query_does_not_expand_a_common_identifier(indexed_repository):
    from app.retrieval.service import RetrievalService

    repo, git, _, factory = indexed_repository
    for i in range(10):
        (repo / f"module_{i}.py").write_text("def decode_item(value):\n    return value\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "common symbol fixture")
    index = factory()
    try:
        index.build_manifest()
        service = RetrievalService(chunks=[], persistent_index=index)
        assert service._search_exact("decode_item value") == []
        assert len(service._search_exact("decode_item")) == 10
    finally:
        index.close()


def test_lexical_postings_hydrate_active_keys_in_one_batch(indexed_repository):
    from sqlalchemy import event
    from app.indexing.facts import search_postings

    repo, git, db, factory = indexed_repository
    for i in range(10):
        (repo / f"job_{i}.py").write_text("def schedule(job):\n    return attempt(job)\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "postings scope fixture")
    index = factory()
    engine = db.get_bind()
    statements = []

    def count_postings(_conn, _cursor, statement, *_args):
        if "FROM index_postings" in statement:
            statements.append(statement)

    try:
        index.build_manifest()
        event.listen(engine, "before_cursor_execute", count_postings)
        hits = search_postings(index, "schedule attempt")
    finally:
        if event.contains(engine, "before_cursor_execute", count_postings):
            event.remove(engine, "before_cursor_execute", count_postings)
        index.close()

    assert len(hits) == 10
    assert len(statements) == 3


def test_warm_projection_reuse_does_not_parse_or_read_source(indexed_repository):
    _, _, db, factory = indexed_repository
    index = factory()
    first = index.build_manifest()
    assert len(first.files) == 2
    for entry in first.files:
        projection = index.file_projection(entry.path)
        assert entry.content_sha256 == projection.payload["source_sha256"]
        assert entry.content_sha256 == projection.content_hash
    assert index.stats["excluded_subtrees"] == {"vendored_directory": 1}
    assert index.stats["inventory_complete"]
    count = db.scalar(select(func.count()).select_from(IndexProjectionModel))
    warm = factory()
    with patch("app.indexing.persistent.parse_file_with_calls", side_effect=AssertionError("warm parse")), patch.object(warm.inventory, "read_object", side_effect=AssertionError("warm blob read")):
        warm_manifest = warm.build_manifest()
        assert len(warm_manifest.files) == 2
        assert {entry.path: entry.content_sha256 for entry in warm_manifest.files} == {
            entry.path: entry.content_sha256 for entry in first.files
        }
    assert warm.stats["parsed_files"] == 0
    assert warm.stats["reused_files"] == 2
    assert db.scalar(select(func.count()).select_from(IndexProjectionModel)) == count


def test_cold_walk_avoids_impossible_entry_and_projection_reuse_probes(indexed_repository):
    _, _, db, factory = indexed_repository
    index = factory()
    with patch.object(db, "get", wraps=db.get) as get:
        assert len(index.build_manifest().files) == 2
    entry_probes = [call.args[1][1] for call in get.call_args_list
                    if call.args and call.args[0] is IndexEntryModel]
    projection_probes = [call for call in get.call_args_list
                         if call.args and call.args[0] is IndexProjectionModel]
    assert entry_probes == ["vendor"]
    # The only projection gets materialize the two manifest files; cold
    # extraction does not issue two additional impossible reuse probes.
    assert len(projection_probes) == 2


def test_partial_projection_stays_partial_when_reused_in_changed_tree(indexed_repository):
    repo, git, _, factory = indexed_repository
    (repo / "a.py").write_text("def one():\n    return 1\ndef two():\n    return 2\n", encoding="utf-8")
    git("add", "a.py")
    git("commit", "-qm", "multiple symbols")
    first = factory()
    with patch("app.indexing.facts.MAX_FILE_CHUNKS", 1):
        first.build_manifest()
    assert first.stats["partial_files"] == 1
    (repo / "b.py").write_text("def changed():\n    return 3\n", encoding="utf-8")
    git("add", "b.py")
    git("commit", "-qm", "new root tree")
    changed = factory()
    manifest = changed.build_manifest()
    assert changed.stats["reused_files"] == 1
    assert changed.stats["partial_files"] == 1
    assert changed.stats["extraction_partial"]
    assert not manifest.analysis_scope.truncated


def test_storage_backpressure_also_stops_excluded_inventory_growth(indexed_repository):
    repo, git, db, factory = indexed_repository
    (repo / "000.bin").write_bytes(b"\x00untrusted binary")
    git("add", "000.bin")
    git("commit", "-qm", "excluded metadata")
    index = factory(limits=replace(IndexLimits(), max_database_bytes=1))
    with patch.object(index.inventory, "read_object", side_effect=AssertionError("unnecessary blob read")):
        manifest = index.build_manifest()
    assert manifest.analysis_scope.truncated
    assert index.stats["stop_reason"] == "index_database_byte_budget"
    assert db.scalar(select(func.count()).select_from(IndexEntryModel)) == 0


@pytest.mark.asyncio
async def test_verifier_cannot_disable_independent_retrieval(indexed_repository):
    from unittest.mock import AsyncMock
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    _, _, _, factory = indexed_repository
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    runtime = await ScanIntelligenceRuntime.build(store)
    with patch.object(runtime.retrieval_service, "retrieve", new=AsyncMock(return_value=[])) as retrieve:
        bundle = await runtime.context_engine.build_context_bundle(
            scan_id="scan", query="refresh", analysis_intent="verification", anchor_only=True)
    retrieve.assert_awaited_once()
    assert bundle.provenance["retrieval_mode"] == "HYBRID"


@pytest.mark.asyncio
@pytest.mark.parametrize("mismatch", [None, "missing", "snapshot_id", "tenant_id", "producer_digest"])
@pytest.mark.parametrize("pending", [False, True])
async def test_checkpoint_requires_same_evidence_authority(indexed_repository, mismatch, pending):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from app.agents.graph import _graph_execution_contract, run_analysis_workflow
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    repo, _, _, factory = indexed_repository
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    runtime = await ScanIntelligenceRuntime.build(store)
    authority = {"snapshot_id": index.snapshot_id, "producer_digest": index.producer,
        "tenant_id": index.tenant_id, "repository_id": index.repository_id, "commit_sha": index.commit_sha}
    if mismatch == "missing":
        authority = None
    elif mismatch:
        authority[mismatch] = "other-generation"
    state = {
        "scan_id": "scan",
        "tenant_id": index.tenant_id,
        "repository_url": store.manifest.repository_url,
        "commit_hash": store.manifest.commit_hash,
        "graph_execution_contract": _graph_execution_contract(),
        "status": "COMPLETED",
        "manifest_summary": {"index_authority": authority},
        "verified_findings": [{"id": "old-evidence"}],
    }
    app = SimpleNamespace(aget_state=AsyncMock(return_value=SimpleNamespace(values=state, next=("bug",) if pending else ())),
        ainvoke=AsyncMock(return_value=state))
    with patch("app.agents.graph.build_analysis_graph", return_value=app):
            result = await run_analysis_workflow(store, "scan", str(repo), checkpointer=object(),
                context_engine=runtime.context_engine, repository_graph=runtime.repository_graph,
                tenant_id=index.tenant_id)
    if mismatch:
        assert result["status"] == "FAILED"
        assert "generation is incompatible" in result["errors"][0]
        assert not result.get("verified_findings")
        app.ainvoke.assert_not_awaited()
    else:
        assert result["status"] == "COMPLETED"
        assert app.ainvoke.await_count == int(pending)


@pytest.mark.asyncio
async def test_fresh_workflow_checkpoints_current_index_authority(indexed_repository):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from app.agents.graph import run_analysis_workflow
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    repo, _, _, factory = indexed_repository
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    runtime = await ScanIntelligenceRuntime.build(store)
    app = SimpleNamespace(ainvoke=AsyncMock(side_effect=lambda payload, **kwargs: payload))
    with (
        patch("app.agents.graph.build_analysis_graph", return_value=app),
        patch("app.agents.graph.build_bug_candidates") as build_bug,
        patch("app.agents.graph.build_security_flow_candidates") as build_security,
        patch("app.agents.graph.build_architecture_candidates") as build_architecture,
    ):
        result = await run_analysis_workflow(store, "scan", str(repo),
            context_engine=runtime.context_engine, repository_graph=runtime.repository_graph)
    build_bug.assert_not_called()
    build_security.assert_not_called()
    build_architecture.assert_not_called()
    assert [item["candidate_kind"] for item in result["deterministic_correctness_candidates"]] == [
        "ASYNC_BLOCKING_CALL"
    ]
    assert result["manifest_summary"]["index_authority"]["snapshot_id"] == index.snapshot_id
    assert result["manifest_summary"]["index_authority"]["tenant_id"] == index.tenant_id
    assert not result["manifest_summary"]["graph_coverage"]["complete"]
    assert "candidate_selection_coverage" in result["manifest_summary"]


@pytest.mark.asyncio
async def test_fresh_workflow_accepts_complete_graph_with_persistent_index(indexed_repository):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from app.agents.graph import run_analysis_workflow
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    from app.graph.repository_graph import RepositoryGraph
    repo, _, _, factory = indexed_repository
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    runtime = await ScanIntelligenceRuntime.build(store, prefer_complete_graph=True)
    assert type(runtime.repository_graph) is RepositoryGraph
    exact_graph_complete = runtime.repository_graph.to_domain_data().complete
    app = SimpleNamespace(ainvoke=AsyncMock(side_effect=lambda payload, **kwargs: payload))
    with patch("app.agents.graph.build_analysis_graph", return_value=app):
        result = await run_analysis_workflow(
            store,
            "scan",
            str(repo),
            context_engine=runtime.context_engine,
            repository_graph=runtime.repository_graph,
        )
    assert result["manifest_summary"]["graph_coverage"]["complete"] == exact_graph_complete
    assert result["manifest_summary"]["graph_coverage"]["unresolved_frontier"] == {}
    assert not result["manifest_summary"]["graph_coverage"]["query_truncated"]


def test_partial_discovery_resumes_without_losing_completed_projection(indexed_repository):
    _, _, db, factory = indexed_repository
    partial = factory(limits=replace(IndexLimits(), max_files=1))
    manifest = partial.build_manifest()
    assert manifest.analysis_scope.truncated
    assert not partial.stats["inventory_complete"]
    before = db.scalar(select(func.count()).select_from(IndexProjectionModel))
    resumed = factory()
    resumed.build_manifest()
    assert resumed.stats["inventory_complete"]
    assert resumed.stats["parsed_files"] == 1
    assert db.scalar(select(func.count()).select_from(IndexProjectionModel)) == before + 1


def test_new_commit_reuses_unchanged_bytes_but_rebinds_evidence(indexed_repository):
    repo, git, _, factory = indexed_repository
    first = factory()
    first.build_manifest()
    old_commit = first.commit_sha
    (repo / "b.py").write_text("async def refresh():\n    await asyncio.sleep(1)\n", encoding="utf-8")
    git("add", "b.py")
    git("commit", "-qm", "change")
    second = factory()
    second.build_manifest()
    assert second.stats["parsed_files"] == 1
    assert second.stats["reused_files"] == 1
    chunks = second.load_chunks("a.py")
    assert chunks and chunks[0].commit_sha == second.commit_sha != old_commit
    assert second.file_entry("../a.py") is None


def test_tenant_scope_and_excluded_source_cannot_be_bypassed(indexed_repository):
    _, _, db, factory = indexed_repository
    first = factory()
    first.build_manifest()
    assert first.load_chunks("vendor/unsafe.py") == []
    second = factory(tenant="tenant-b")
    second.build_manifest()
    assert second.snapshot_id != first.snapshot_id
    assert second.stats["parsed_files"] == 2
    assert db.scalar(select(func.count()).select_from(IndexEntryModel)) == 6


def test_classification_keeps_hidden_configuration_and_rejects_external_links():
    assert classify_file(".github/workflows/ci.yml", language="yaml").eligible
    assert classify_file("deploy/init-db.sh", language="shell").eligible
    assert classify_file("frontend/nginx.conf", language=None).eligible
    assert classify_file("Makefile", language=None).eligible
    assert classify_file("services/app/alembic/script.py.mako", language=None).eligible
    assert classify_file("README", language=None).classification == FileClass.DOC
    assert classify_file("requirements.lock", language=None).classification == FileClass.LOCKFILE
    assert classify_file("node_modules/a/index.js", language="javascript").classification == FileClass.VENDORED
    assert not classify_file("linked.py", language="python", mode="120000").eligible


def test_partial_snapshot_is_immutable_after_resume_and_reopen(indexed_repository):
    _, _, _, factory = indexed_repository
    partial = factory(limits=replace(IndexLimits(), max_files=1))
    partial.build_manifest()
    partial.pin("scan-partial")
    old_id = partial.snapshot_id
    assert partial.file_entry("b.py") is None
    resumed = factory()
    resumed.build_manifest()
    assert resumed.snapshot_id != old_id and resumed.file_entry("b.py")
    assert partial.file_entry("b.py") is None
    reopened = factory()
    reopened.open_snapshot(old_id)
    assert reopened.file_entry("a.py") and reopened.file_entry("b.py") is None
    from app.ingestion.git_inventory import InventoryBound
    with pytest.raises(InventoryBound, match="snapshot_not_in_scope"):
        factory(tenant="other").open_snapshot(old_id)


@pytest.mark.asyncio
async def test_persistent_runtime_retrieves_cross_file_calls_without_embeddings(indexed_repository):
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    from app.retrieval.schemas import RetrievalQuery, RetrievalChannel
    from app.graph.schemas import EdgeKind
    from unittest.mock import AsyncMock
    repo, git, _, factory = indexed_repository
    (repo / "b.py").write_text("from a import load\ndef refresh(value):\n    return load(value)\n", encoding="utf-8")
    git("add", "b.py")
    git("commit", "-qm", "explicit import")
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    embeddings = AsyncMock()
    runtime = await ScanIntelligenceRuntime.build(store, embedding_provider=embeddings)
    assert runtime.chunks == [] and len(runtime.retrieval_service.chunks_by_id) == 0
    results = await runtime.retrieval_service.retrieve(RetrievalQuery(query="refresh", use_reranker=False, analysis_intent="bug"))
    assert {item.chunk.file_path for item in results} == {"a.py", "b.py"}
    assert any(RetrievalChannel.GRAPH in item.source_channels and item.chunk.file_path == "a.py" for item in results)
    embeddings.embed.assert_not_called()
    edges = runtime.repository_graph.get_outgoing_edges("symbol:b.py:FUNCTION:refresh:2")
    edge = next(edge for edge in edges if edge.kind == EdgeKind.CALLS)
    assert edge.metadata["dependency_certificate"]["snapshot_id"] == index.snapshot_id
    old_target = edge.metadata["dependency_certificate"]["target_sha256"]
    (repo / "a.py").write_text("def load(value):\n    return value + 1\n", encoding="utf-8")
    git("add", "a.py")
    git("commit", "-qm", "callee behavior change")
    changed = factory()
    changed.build_manifest()
    from app.graph.persistent import PersistentRepositoryGraph
    new_edge = next(edge for edge in PersistentRepositoryGraph(changed).get_outgoing_edges("symbol:b.py:FUNCTION:refresh:2") if edge.kind == EdgeKind.CALLS)
    assert changed.stats["parsed_files"] == 1
    assert new_edge.metadata["dependency_certificate"]["target_sha256"] != old_target


@pytest.mark.asyncio
async def test_graph_retrieval_reuses_neighbor_chunks_only_within_each_query(indexed_repository):
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    from app.retrieval.schemas import RetrievalChannel, RetrievalQuery

    repo, git, _, factory = indexed_repository
    (repo / "b.py").write_text(
        "from a import load\n\ndef first(value):\n    return load(value)\n"
        "\ndef second(value):\n    return load(value + 1)\n",
        encoding="utf-8",
    )
    git("add", "b.py")
    git("commit", "-qm", "shared neighbor")
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    runtime = await ScanIntelligenceRuntime.build(store, disable_external_embeddings=True)
    query = RetrievalQuery(query="b.py", use_reranker=False, analysis_intent="bug")

    for _ in range(2):
        graph = runtime.repository_graph
        with (
            patch.object(index, "file_facts", wraps=index.file_facts) as facts,
            patch.object(graph, "get_node", wraps=graph.get_node) as get_node,
        ):
            hits = await runtime.retrieval_service.retrieve(query)
        assert any(hit.chunk.file_path == "a.py" and RetrievalChannel.GRAPH in hit.source_channels for hit in hits)
        target_reads = [call for call in facts.call_args_list if call.args == ("a.py", "CHUNK")]
        assert len(target_reads) == 1
        neighbor_reads = [call for call in get_node.call_args_list if call.args == ("symbol:a.py:FUNCTION:load:1",)]
        assert len(neighbor_reads) == 1


@pytest.mark.asyncio
async def test_persistent_retrieval_reuses_snapshot_metadata_without_changing_evidence(indexed_repository):
    from contextlib import nullcontext
    from sqlalchemy import event
    from app.graph.persistent import PersistentRepositoryGraph
    from app.retrieval.schemas import RetrievalQuery
    from app.retrieval.service import RetrievalService

    repo, git, _, factory = indexed_repository
    (repo / "b.py").write_text(
        "from a import load\n\ndef first(value):\n    return load(value)\n"
        "\ndef second(value):\n    return load(value)\n", encoding="utf-8",
    )
    git("add", "b.py")
    git("commit", "-qm", "shared graph source")
    index = factory()
    index.build_manifest()
    query = RetrievalQuery(query="b.py", use_reranker=False, analysis_intent="bug")
    statements = {"index_entries": [], "index_projections": []}

    def record(_conn, _cursor, statement, _params, _context, _many):
        for table, reads in statements.items():
            if f"FROM {table}" in statement:
                reads.append(statement)

    engine = index.db.get_bind()
    retained = RetrievalService(chunks=[], persistent_index=index, repository_graph=PersistentRepositoryGraph(index))
    control = RetrievalService(chunks=[], persistent_index=index, repository_graph=PersistentRepositoryGraph(index))
    event.listen(engine, "before_cursor_execute", record)
    try:
        with patch("app.retrieval.lazy_chunks.retain_snapshot_metadata", return_value=nullcontext()):
            before = await control.retrieve(query)
        before_count = {table: len(reads) for table, reads in statements.items()}
        for reads in statements.values():
            reads.clear()
        after = await retained.retrieve(query)
    finally:
        event.remove(engine, "before_cursor_execute", record)
    assert [row.model_dump() for row in after] == [row.model_dump() for row in before]
    assert all(0 < len(reads) < before_count[table] for table, reads in statements.items())

    # Failures must also detach the temporary SQLAlchemy event listener.
    with (patch("app.retrieval.lazy_chunks.event.remove", wraps=event.remove) as removed,
          patch.object(retained, "_search_exact", side_effect=RuntimeError("test read interrupted"))):
        with pytest.raises(RuntimeError, match="test read interrupted"):
            await retained.retrieve(query)
    removed.assert_called_once()
    assert not event.contains(*removed.call_args.args)


@pytest.mark.asyncio
async def test_complete_graph_supports_persistent_chunk_retrieval(indexed_repository):
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    from app.graph.repository_graph import RepositoryGraph
    from app.retrieval.schemas import RetrievalQuery
    _, _, _, factory = indexed_repository
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    runtime = await ScanIntelligenceRuntime.build(store, prefer_complete_graph=True)

    assert type(runtime.repository_graph) is RepositoryGraph
    results = await runtime.retrieval_service.retrieve(
        RetrievalQuery(query="refresh", use_reranker=False, analysis_intent="bug")
    )

    assert any(item.chunk.file_path == "b.py" for item in results)


@pytest.mark.asyncio
async def test_candidate_batch_is_deduplicated_anchored_and_byte_bounded(indexed_repository):
    import json
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    from app.context.slices import build_specialist_context
    from app.indexing.facts import select_candidates
    _, _, _, factory = indexed_repository
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    candidates = select_candidates(index, "bug")
    assert len(candidates) == 1
    runtime = await ScanIntelligenceRuntime.build(store)
    with patch.object(runtime.retrieval_service, "retrieve", side_effect=AssertionError("unnecessary specialist search")), \
         patch.object(runtime.repository_graph, "get_edges", side_effect=AssertionError("unnecessary graph scan")), \
         patch.object(runtime.repository_graph, "evaluate_route_contracts", side_effect=AssertionError("unnecessary contract scan")):
        pack = await build_specialist_context(context_engine=runtime.context_engine, scan_id="scan",
            commit_sha=index.commit_sha, analysis_intent="bug", candidates=candidates * 5, token_budget=2048)
    payload = json.loads(pack.text)
    assert len(payload["hypotheses"]) == 1 and len(pack.slices) == 1
    assert set(candidates[0].evidence_refs).issubset(pack.evidence_index)
    assert pack.packed_bytes <= 2048 * 4
    assert not any("vendor" in str(fact) for fact in pack.evidence_index.values())


@pytest.mark.asyncio
async def test_missing_evidence_role_uses_only_targeted_file_retrieval(indexed_repository):
    from unittest.mock import AsyncMock
    from app.analysis.store import EvidenceStore
    from app.context.runtime import ScanIntelligenceRuntime
    from app.context.slices import build_specialist_context
    from app.indexing.facts import chunk_id, select_candidates
    from app.retrieval.schemas import RetrievalResult, RetrievalChannel
    repo, git, _, factory = indexed_repository
    (repo / "b.py").write_text(
        "async def refresh(value):\n    time.sleep(1)\n\ndef validate(value):\n    return bool(value)\n")
    git("add", "b.py")
    git("commit", "-qm", "targeted guard context")
    index = factory()
    store = EvidenceStore(index.build_manifest())
    store.persistent_index = index
    candidate = select_candidates(index, "bug")[0].model_copy(deep=True)
    candidate.metadata.update(file_path="b.py", required_evidence_roles=["primary", "guard"])
    primary = set(candidate.evidence_refs)
    extra = next(chunk for fact in index.file_facts("b.py", "CHUNK", limit=16)
        if (chunk := index.load_chunk(chunk_id(index, fact.projection_id, fact.fact_id))) is not None
        and "chunk:" + chunk.chunk_id not in primary)
    result = RetrievalResult(chunk_id=extra.chunk_id, score=0.8,
        source_channels=[RetrievalChannel.LEXICAL], chunk=extra, provenance={"selection": "targeted_role"})
    runtime = await ScanIntelligenceRuntime.build(store)
    retrieve = AsyncMock(return_value=[result])
    with patch.object(runtime.retrieval_service, "retrieve", new=retrieve), \
         patch.object(runtime.repository_graph, "get_edges", side_effect=AssertionError("broad graph scan")), \
         patch.object(runtime.repository_graph, "evaluate_route_contracts", side_effect=AssertionError("broad contract scan")):
        pack = await build_specialist_context(context_engine=runtime.context_engine, scan_id="scan",
            commit_sha=index.commit_sha, analysis_intent="bug", candidates=[candidate], token_budget=2048)
    query = retrieve.await_args.args[0]
    assert query.file_path_filter == "b.py" and query.top_k == 2
    assert pack.slices[0].guard_evidence_refs == ["chunk:" + extra.chunk_id]
    assert pack.slices[0].candidate_metadata["evidence_role_coverage"]["guard"] == "TARGETED_SOURCE"


def test_byte_budget_allows_small_files_without_reserving_maximum_file_size(indexed_repository):
    _, _, _, factory = indexed_repository
    index = factory(limits=replace(IndexLimits(), max_source_bytes=128))
    index.build_manifest()
    assert index.stats["inventory_complete"]
    assert 0 < index.stats["source_bytes_read"] <= 128


def test_active_manifest_is_byte_bounded_without_losing_reusable_inventory(indexed_repository):
    _, _, _, factory = indexed_repository
    bounded = factory(limits=replace(IndexLimits(), manifest_bytes=1))
    manifest = bounded.build_manifest()
    assert not manifest.files and manifest.analysis_scope.truncated
    assert bounded.stats["inventory_complete"] and bounded.stats["indexed_files"] == 2
    warm = factory()
    assert len(warm.build_manifest().files) == 2
    assert not warm.stats["manifest_truncated"] and warm.stats["parsed_files"] == 0


def test_historical_versions_do_not_starve_current_candidate_and_postings(indexed_repository):
    from app.indexing.facts import select_candidates, search_postings
    from app.models.intelligence import IndexSignalModel, IndexPostingModel
    _, _, db, factory = indexed_repository
    index = factory()
    index.build_manifest()
    entry = index.file_entry("b.py")
    projection = index.file_projection("b.py")
    signal = db.execute(select(IndexSignalModel).where(IndexSignalModel.projection_id == projection.id)).scalars().first()
    posting = db.execute(select(IndexPostingModel).where(IndexPostingModel.projection_id == projection.id,
        IndexPostingModel.token == "refresh")).scalars().first()
    for number in range(8):
        stale = f"{number:064x}"
        db.add(IndexProjectionModel(id=stale, tenant_id=index.tenant_id, repository_id=index.repository_id,
            content_hash=projection.content_hash, producer_digest=index.producer, payload=projection.payload, payload_bytes=projection.payload_bytes))
        db.flush()
        db.add(IndexSignalModel(projection_id=stale, issue_id=signal.issue_id, tenant_id=index.tenant_id,
            repository_id=index.repository_id, intent=signal.intent, component=signal.component,
            path=signal.path, priority=signal.priority, payload=signal.payload))
        db.add(IndexPostingModel(projection_id=stale, token=posting.token, chunk_key=posting.chunk_key,
            tenant_id=index.tenant_id, repository_id=index.repository_id, component=posting.component,
            path=posting.path, frequency=posting.frequency))
    db.commit()
    assert len(select_candidates(index, "bug", examined_limit=2)) == 1
    results = search_postings(index, "refresh", examined_limit=2)
    assert len(results) == 1 and entry.projection_id in results[0][0]


def test_catalog_writer_is_exclusive_and_stale_writer_cannot_publish(indexed_repository):
    from app.ingestion.git_inventory import InventoryBound
    from app.models.intelligence import IndexWriterModel
    from sqlalchemy import update
    _, _, db, factory = indexed_repository
    first, contender = factory(), factory()
    first._acquire_writer()
    with pytest.raises(InventoryBound, match="index_writer_busy"):
        contender._acquire_writer()
    db.execute(update(IndexWriterModel).where(IndexWriterModel.id == first.writer_id).values(expires_at=0))
    db.commit()
    contender._acquire_writer()
    with pytest.raises(InventoryBound, match="index_writer_lease_lost"):
        first._commit(force=True)
    first._release_writer()
    assert db.get(IndexWriterModel, first.writer_id).token == contender.writer_token
    contender._release_writer()


def test_sqlite_owned_retry_fences_interrupted_catalog_writer(indexed_repository):
    from app.models.intelligence import IndexWriterModel

    _, _, db, factory = indexed_repository
    interrupted, resumed = factory(), factory()
    interrupted._acquire_writer()

    with patch(
        "app.execution.context.current_claim",
        return_value=SimpleNamespace(tenant_id=resumed.tenant_id),
    ):
        resumed._acquire_writer()

    writer = db.get(IndexWriterModel, resumed.writer_id)
    assert writer.token == resumed.writer_token
    resumed._release_writer()


def test_catalog_writer_contention_is_retryable_infrastructure_failure():
    from app.governance.taxonomy import FailureCode, safe_failure
    from app.ingestion.git_inventory import InventoryBound

    failure = safe_failure(InventoryBound("index_writer_busy"))

    assert failure.code == FailureCode.WORKER_LOST
    assert failure.retryable is True


def test_checkpoint_survives_interrupted_projection(indexed_repository):
    _, _, db, factory = indexed_repository
    interrupted = factory(limits=replace(IndexLimits(), page_size=1))
    project = interrupted._project
    def crash(entry, path):
        if path == "b.py":
            raise RuntimeError("simulated process interruption")
        return project(entry, path)
    with patch.object(interrupted, "_project", side_effect=crash), pytest.raises(RuntimeError):
        interrupted.build_manifest()
    db.rollback()
    resumed = factory()
    resumed.build_manifest()
    assert resumed.stats["inventory_complete"] and resumed.stats["parsed_files"] == 1


def test_disk_backpressure_stops_without_fabricating_clean_scope(indexed_repository):
    from collections import namedtuple
    _, _, _, factory = indexed_repository
    index = factory()
    usage = namedtuple("usage", "total used free")(100, 99, 1)
    with patch("app.indexing.persistent.shutil.disk_usage", return_value=usage):
        manifest = index.build_manifest()
    assert manifest.analysis_scope.truncated and not index.stats["inventory_complete"]
    assert index.stats["stop_reason"] == "index_disk_backpressure"
    resumed = factory()
    resumed.build_manifest()
    assert resumed.stats["inventory_complete"]


def test_raw_secret_literals_are_not_persisted_in_facts_or_postings(indexed_repository):
    import json
    from app.models.intelligence import IndexFactModel, IndexPostingModel
    repo, git, db, factory = indexed_repository
    secret = "gsk_" + "x" * 32
    (repo / "a.py").write_text(f"def load(password='{secret}'):\n    return connect(password='{secret}')\n", encoding="utf-8")
    git("add", "a.py")
    git("commit", "-qm", "redaction fixture")
    index = factory()
    index.build_manifest()
    projection = index.file_projection("a.py")
    assert secret not in json.dumps(projection.payload)
    facts = db.execute(select(IndexFactModel).where(IndexFactModel.projection_id == projection.id)).scalars().all()
    assert all(secret not in json.dumps(fact.payload) for fact in facts)
    tokens = db.execute(select(IndexPostingModel.token).where(IndexPostingModel.projection_id == projection.id)).scalars().all()
    assert secret not in tokens and "x" * 32 not in tokens


def test_known_async_calls_returned_or_scheduled_are_not_unawaited_defects(indexed_repository):
    from app.indexing.facts import select_candidates
    repo, git, _, factory = indexed_repository
    (repo / "a.py").write_text(
        "async def fetch():\n    return 1\n"
        "def forwarded():\n    return fetch()\n"
        "def scheduled():\n    asyncio.create_task(fetch())\n"
        "def discarded():\n    fetch()\n"
        "def parameter_shadow(fetch):\n    fetch()\n"
        "async def decode():\n    return 1\n"
        "def decode():\n    return 2\n"
        "def replacement():\n    decode()\n",
        encoding="utf-8",
    )
    git("add", "a.py")
    git("commit", "-qm", "coroutine ownership")
    index = factory()
    index.build_manifest()
    candidates = [item for item in select_candidates(index, "bug") if item.candidate_kind == "UNAWAITED_ASYNC_CALL"]
    assert len(candidates) == 1
    assert "discarded" in candidates[0].related_symbol
    assert len(candidates[0].evidence_refs) == 2


def test_import_package_module_ambiguity_remains_unknown(indexed_repository):
    from app.graph.persistent import PersistentRepositoryGraph
    from app.graph.schemas import EdgeKind
    repo, git, _, factory = indexed_repository
    (repo / "a").mkdir()
    (repo / "a" / "__init__.py").write_text("def load(value):\n    return 0\n", encoding="utf-8")
    (repo / "b.py").write_text("from a import load\ndef refresh(value):\n    return load(value)\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "ambiguous import")
    index = factory()
    index.build_manifest()
    graph = PersistentRepositoryGraph(index)
    assert not any(edge.kind == EdgeKind.CALLS for edge in graph.get_outgoing_edges("symbol:b.py:FUNCTION:refresh:2"))
    assert graph.query_truncated


def test_persistent_architecture_cycle_requires_explicit_import_anchors(indexed_repository):
    from app.indexing.facts import select_architecture_candidates
    from app.graph.persistent import PersistentRepositoryGraph
    repo, git, _, factory = indexed_repository
    (repo / "a.py").write_text("from b import value\ndef a(value):\n    return value\n", encoding="utf-8")
    (repo / "b.py").write_text("from a import a\ndef value(value):\n    return a(value)\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "cycle")
    index = factory()
    index.build_manifest()
    graph = PersistentRepositoryGraph(index)
    candidates = select_architecture_candidates(index, graph)
    assert candidates and candidates[0].candidate_kind == "DEPENDENCY_CYCLE"
    assert all(ref.startswith("chunk:idx:") for ref in candidates[0].evidence_refs)
    assert candidates[0].metadata["coverage_complete"] is False


def test_same_line_imports_share_one_source_anchor(indexed_repository):
    repo, git, _, factory = indexed_repository
    (repo / "a.py").write_text("import b; import os\ndef load():\n    return 1\n", encoding="utf-8")
    git("add", "a.py")
    git("commit", "-qm", "same line imports")
    index = factory()
    index.build_manifest()
    spans = [fact for fact in index.file_facts("a.py", "CHUNK") if fact.payload.get("import_targets")]
    assert len(spans) == 1
    assert {"b.py", "os.py"}.issubset(spans[0].payload["import_targets"])


def test_database_pressure_preserves_resume_and_warm_reuse(indexed_repository):
    _, _, _, factory = indexed_repository
    blocked = factory(limits=replace(IndexLimits(), max_database_bytes=1))
    manifest = blocked.build_manifest()
    assert manifest.analysis_scope.truncated
    assert blocked.stats["stop_reason"] == "index_database_byte_budget"
    assert blocked.stats["parsed_files"] == 0
    factory().build_manifest()
    warm = factory(limits=replace(IndexLimits(), max_database_bytes=1))
    assert len(warm.build_manifest().files) == 2
    assert warm.stats["parsed_files"] == 0


def test_retention_reclaims_only_unpinned_unreachable_projections(indexed_repository):
    from app.indexing.retention import collect_catalog
    from app.models.intelligence import IndexSnapshotModel, IndexTreeModel
    from sqlalchemy import update
    repo, git, db, factory = indexed_repository
    pinned = factory()
    pinned.build_manifest()
    pinned.pin("retained-report")
    pinned_a = pinned.file_projection("a.py").id
    for number in (1, 2):
        (repo / "a.py").write_text(f"def load(value):\n    return value + {number}\n", encoding="utf-8")
        git("add", "a.py")
        git("commit", "-qm", "change")
        current = factory()
        current.build_manifest()
        if number == 1:
            expired_snapshot, expired_projection = current.snapshot_id, current.file_projection("a.py").id
    other = factory(tenant="other")
    other.build_manifest()
    other_projection = other.file_projection("a.py").id
    db.execute(update(IndexSnapshotModel).values(accessed_at=1))
    db.commit()
    shared_b = current.file_projection("b.py").id
    current.limits = replace(current.limits, gc_rows=5)
    # Small maintenance pages prove deletion can resume in the middle of facts.
    for _ in range(60):
        current._acquire_writer()
        try:
            report = collect_catalog(current)
            assert report["deleted_rows"] <= 5
        finally:
            current._release_writer()
        if db.get(IndexProjectionModel, expired_projection) is None:
            break
    assert db.get(IndexSnapshotModel, pinned.snapshot_id) is not None
    assert db.get(IndexProjectionModel, pinned_a) is not None
    assert db.get(IndexProjectionModel, shared_b) is not None
    assert db.get(IndexProjectionModel, other_projection) is not None
    assert db.get(IndexSnapshotModel, expired_snapshot) is None
    assert db.get(IndexProjectionModel, expired_projection) is None
    assert current.file_projection("a.py") is not None
    assert db.scalar(select(func.count()).select_from(IndexTreeModel)) > 0


def test_retention_requires_fence_and_refreshes_accessed_generation(indexed_repository):
    import time
    from app.indexing.retention import collect_catalog
    from app.ingestion.git_inventory import InventoryBound
    from app.models.intelligence import IndexSnapshotModel
    _, _, db, factory = indexed_repository
    index = factory()
    index.build_manifest()
    with pytest.raises(InventoryBound, match="catalog_gc_requires_writer"):
        collect_catalog(index)
    snapshot = index.snapshot()
    snapshot.accessed_at = 1
    db.commit()
    reopened = factory()
    reopened.open_snapshot(snapshot.id)
    assert db.get(IndexSnapshotModel, snapshot.id).accessed_at > time.time() - 10


def test_catalog_retention_migration_round_trip(tmp_path):
    from alembic import command
    from sqlalchemy import inspect
    from tests.test_alembic_migrations import _get_alembic_config
    url = "sqlite:///" + (tmp_path / "retention.db").as_posix()
    config = _get_alembic_config(url)
    command.upgrade(config, "head")
    engine = create_engine(url)
    try:
        assert "accessed_at" in {item["name"] for item in inspect(engine).get_columns("index_snapshots")}
        command.downgrade(config, "14c381b62a10")
        assert "accessed_at" not in {item["name"] for item in inspect(engine).get_columns("index_snapshots")}
        command.upgrade(config, "head")
        assert "gc_state" in {item["name"] for item in inspect(engine).get_columns("index_writers")}
    finally:
        engine.dispose()


def test_query_work_budget_interrupts_sql_and_preserves_next_query(indexed_repository):
    from sqlalchemy import text
    _, _, _, factory = indexed_repository
    index = factory(limits=replace(IndexLimits(), query_vm_steps=1000))
    index.build_manifest()
    rows = index.query_rows(text("WITH RECURSIVE series(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM series WHERE n<1000000) SELECT sum(n) FROM series"))
    assert rows == [] and index.query_coverage["query_budget_exhausted"]
    assert index.query_rows(text("SELECT 1"))[0][0] == 1
    assert index.stats["query_budget_exhaustions"] == 1


def test_projection_amplification_rolls_back_incomplete_facts(indexed_repository):
    from app.models.intelligence import IndexFactModel
    _, _, db, factory = indexed_repository
    index = factory(limits=replace(IndexLimits(), max_projection_bytes=1024))
    manifest = index.build_manifest()
    assert index.stats["excluded_by_reason"].get("projection_fact_byte_limit", 0) > 0
    assert db.scalar(select(func.count()).select_from(IndexFactModel)) == 0
    assert db.scalar(select(func.count()).select_from(IndexProjectionModel)) == 0
    assert index.stats["extraction_partial"]
    assert not manifest.analysis_scope.truncated

def test_immutable_index_rejects_undecodable_blob_without_dropping_source_bytes():
    from app.ingestion.git_inventory import InventoryBound
    from app.indexing.persistent import decode_indexed_source

    with pytest.raises(InventoryBound, match="projection_source_encoding_invalid"):
        decode_indexed_source(b"safe = True" + bytes([10, 255]))
    assert decode_indexed_source(b"safe = True" + bytes([10])) == "safe = True" + chr(10)


def test_projection_facts_reject_invalid_utf8_instead_of_indexing_changed_text():
    from app.ingestion.git_inventory import InventoryBound
    from app.ingestion.schemas import FileEntry
    from app.indexing.facts import persist_facts

    indexed = SimpleNamespace(repository_url="https://github.com/example/repo")
    projection = SimpleNamespace(id="projection", payload={"component": {"component_id": "x"}})
    entry = FileEntry(path="src/main.py", language="python", size_bytes=1, lines_count=1)
    with pytest.raises(InventoryBound, match="projection_source_encoding_invalid"):
        persist_facts(indexed, projection, entry, bytes([255]))


def test_omitted_index_evidence_requires_sealed_authority_and_unchanged_bytes(indexed_repository):
    from app.agents.verifier import _attest_repository_evidence
    from app.services.finding_grounding import canonicalize_repository_evidences

    repo, _, _, factory = indexed_repository
    index = factory(limits=replace(IndexLimits(), manifest_bytes=1))
    manifest = index.build_manifest()
    assert not manifest.files
    path = "a.py"
    commit = index.commit_sha

    def attest(tenant):
        return _attest_repository_evidence(
            str(repo), path, 1, 2, commit, manifest,
            persistent_index=index, tenant_id=tenant,
        )[0]

    def publish(tenant):
        return canonicalize_repository_evidences(
            repo_dir=str(repo), commit_sha=commit, manifest=manifest,
            evidences=[{"file_path": path, "start_line": 1, "end_line": 2}],
            persistent_index=index, tenant_id=tenant,
        )

    assert attest("tenant-a") is not None
    assert len(publish("tenant-a")) == 1
    assert attest("tenant-b") is None
    assert not publish("tenant-b")
    (repo / path).write_bytes(b"def load(value):\n    return False\n")
    assert attest("tenant-a") is None
    assert not publish("tenant-a")


def test_omitted_python_correctness_retains_digest_bound_method_proofs(indexed_repository):
    from app.analysis.indexed_correctness import analyze_omitted_python

    repo, git, _, factory = indexed_repository
    (repo / "worker.py").write_bytes(
        b"import time\nclass Worker:\n    async def poll(self):\n        time.sleep(1)\n"
    )
    git("add", "worker.py")
    git("commit", "-qm", "add worker")
    index = factory(limits=replace(IndexLimits(), manifest_bytes=1))
    manifest = index.build_manifest()
    assert not manifest.files
    findings = analyze_omitted_python(index, manifest)
    assert any(
        f.rule_id == "ASYNC_BLOCKING_CALL" and f.evidence.file_path == "worker.py"
        for f in findings
    )
    assert index.stats["omitted_python_correctness"]["analyzed"] == 3
    (repo / "worker.py").write_bytes(b"pass\n")
    findings = analyze_omitted_python(index, manifest)
    assert not any(f.evidence.file_path == "worker.py" for f in findings)
    assert index.stats["omitted_python_correctness"]["unavailable"] == 1
    assert not index.stats["omitted_python_correctness"]["complete"]


def test_sqlite_catalog_commits_at_elapsed_boundary_without_waiting_for_full_page():
    from unittest.mock import MagicMock
    from app.indexing.persistent import PersistentIndex

    index = object.__new__(PersistentIndex)
    index.db = MagicMock()
    index.limits = IndexLimits(page_size=64, sqlite_commit_interval_seconds=0.5)
    index.pending_entries = 1
    index._pending_postings = []
    index._pending_facts = []
    index._sqlite_catalog = True
    index._last_catalog_commit = 0.0
    index._fence_writer = MagicMock()
    index._flush_pending_batches = MagicMock()
    with patch("app.indexing.persistent.time.monotonic", return_value=1.0):
        index._commit()
    index.db.commit.assert_called_once()
    index._fence_writer.assert_called_once()
    assert index.pending_entries == 0
    assert index._last_catalog_commit == 1.0
