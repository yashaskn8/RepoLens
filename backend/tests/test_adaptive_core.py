"""Bounded advisory learning tests with synthetic reviewed source fixtures."""
import hashlib
from dataclasses import replace

import pytest

from app.adaptive.core import (Example, LocalKnowledge, RuleUnion, assess,
                               digest, extract_facts, synthesize)


def facts(repo, body, serial):
    source = (f"# fixture {serial}\n" + body).encode()
    return extract_facts(source, repository=digest(repo), revision="a"*40,
                         path_digest=digest("module.py"),
                         expected_digest=hashlib.sha256(source).hexdigest())


def corpus(partition, suffix):
    cases = [
        ("def f() -> int:\n    return None\n", "positive"),
        ("async def f() -> int:\n    return None\n", "positive"),
        ("def f() -> int:\n    return 2\n", "negative"),
        ("def f() -> None:\n    return None\n", "negative"),
        ("def f():\n    return None\n", "ambiguous"),
    ]
    return [Example(facts(f"{suffix}-{i%2}", body, f"{suffix}-{i}")[0], label,
                    digest([suffix, i]), partition)
            for i, (body, label) in enumerate(cases)]


def test_end_to_end_advisory_learning_and_replay(tmp_path):
    dev = corpus("development", "dev")
    val = corpus("validation", "val")
    target = facts("new", "async def f() -> int:\n    return None\n", "unseen")
    db = LocalKnowledge(tmp_path / "knowledge.db", digest("owner"))
    assert db.evaluate(target) == {"version": None, "advisories": []}
    for e in dev:
        db.record(e)
    proposal = db.propose()
    assert proposal
    with pytest.raises(ValueError, match="qualification missing"):
        db.activate(proposal, digest("fake"), digest("approval"))
    db.seal_validation(proposal, db.corpus_digest(val))
    for e in val:
        db.record(e)
    report = db.validate(proposal)
    assert report["passed"]
    assert report["disabled_metrics"] == {"tp": 0, "fn": 2, "fp": 0, "tn": 2, "ambiguous_matches": 0}
    assert report["metrics"] == {"tp": 2, "fn": 0, "fp": 0, "tn": 2, "ambiguous_matches": 0}
    version = db.activate(proposal, report["qualification_digest"], digest("approval"))
    assert db.evaluate(target)["advisories"][0]["status"] == "ADVISORY_ONLY"
    assert db.evaluate(target, version) == db.evaluate(target)
    rolled = db.rollback(version, digest("rollback"))
    assert rolled != version
    assert db.evaluate(target, version)["version"] == version
    db.close()
    db = LocalKnowledge(tmp_path / "knowledge.db", digest("owner"))
    assert db.evaluate(target)["version"] == rolled
    db.close()


def test_scope_separation_and_duplicate_feedback(tmp_path):
    a = LocalKnowledge(tmp_path / "db", digest("a"))
    b = LocalKnowledge(tmp_path / "db", digest("b"))
    example = corpus("development", "dev")[0]
    a.record(example)
    a.record(example)
    assert len(a.examples("development")) == 1
    assert b.examples("development") == []
    with pytest.raises(ValueError, match="contradictory"):
        a.record(replace(example, label="negative"))
    with pytest.raises(ValueError, match="unknown version"):
        b.evaluate([], version=1)
    a.close()
    b.close()


def test_synthesis_no_candidate_for_conflicting_features():
    dev = corpus("development", "dev")
    dev[2] = replace(dev[2], fact=replace(dev[0].fact, source_digest=digest("different")))
    assert synthesize(dev) is None


def test_validation_overlap_rejected(tmp_path):
    db = LocalKnowledge(tmp_path / "db", digest("a"))
    dev = corpus("development", "dev")
    for e in dev:
        db.record(e)
    proposal = db.propose()
    val = corpus("validation", "val")
    val[0] = replace(val[0], fact=replace(val[0].fact, repository=dev[0].fact.repository))
    db.seal_validation(proposal, db.corpus_digest(val))
    for e in val:
        db.record(e)
    with pytest.raises(ValueError, match="overlaps"):
        db.validate(proposal)
    db.close()


def test_validation_counterexample_blocks_activation(tmp_path):
    db = LocalKnowledge(tmp_path / "db", digest("a"))
    for e in corpus("development", "dev"):
        db.record(e)
    proposal = db.propose()
    val = corpus("validation", "val")
    val[2] = replace(val[2], fact=replace(val[2].fact, returned="none"))
    db.seal_validation(proposal, db.corpus_digest(val))
    for e in val:
        db.record(e)
    report = db.validate(proposal)
    assert not report["passed"]
    with pytest.raises(ValueError, match="not passed"):
        db.activate(proposal, report["qualification_digest"], digest("approve"))
    db.close()


def test_digest_and_budget_guards():
    with pytest.raises(ValueError, match="digest mismatch"):
        extract_facts(b"def f(): return 1", repository=digest("r"),
                      revision="a"*40, path_digest=digest("f"), expected_digest=digest("wrong"))
    with pytest.raises(ValueError, match="budget"):
        extract_facts(b"x"*131073, repository=digest("r"),
                      revision="a"*40, path_digest=digest("f"), expected_digest=digest("wrong"))


def test_only_structural_facts_no_literal_or_names():
    result = facts("repo", "def private_name() -> str:\n    return 'private value'\n", "one")
    assert result[0].annotation == "str"
    assert result[0].returned == "str"
    assert "private" not in repr(result)


def test_validation_commitment_freezes_candidate_and_corpus(tmp_path):
    dev = corpus("development", "dev")
    val = corpus("validation", "val")
    db = LocalKnowledge(tmp_path / "db", digest("owner"))
    for e in dev:
        db.record(e)
    old = db.propose()
    extra = corpus("development", "extra")[0]
    db.record(extra)
    proposal = db.propose()
    assert old != proposal
    with pytest.raises(ValueError, match="seal required"):
        db.record(val[0])
    with pytest.raises(ValueError, match="development corpus changed"):
        db.seal_validation(old, db.corpus_digest(val))
    db.seal_validation(proposal, db.corpus_digest(val))
    db.seal_validation(proposal, db.corpus_digest(list(reversed(val))))
    assert db.propose() == proposal
    with pytest.raises(ValueError, match="already frozen"):
        db.seal_validation(proposal, digest("replacement"))
    with pytest.raises(ValueError, match="development frozen"):
        db.record(corpus("development", "late")[0])
    db.record(dev[0])  # idempotent retry
    for e in val[:-1]:
        db.record(e)
    with pytest.raises(ValueError, match="does not match seal"):
        db.validate(proposal)
    db.record(val[-1])
    result = db.validate(proposal)
    assert result["passed"]
    assert db.validate(proposal) == result
    db.record(val[0])  # idempotent retry after qualification
    with pytest.raises(ValueError, match="already qualified"):
        db.record(corpus("validation", "late")[0])
    db.close()


def test_legacy_disclosure_cannot_be_resealed(tmp_path):
    db = LocalKnowledge(tmp_path / "db", digest("owner"))
    for e in corpus("development", "dev"):
        db.record(e)
    proposal = db.propose()
    val = corpus("validation", "val")
    # Simulate data persisted by the previous schema, not a public API bypass.
    from dataclasses import asdict
    from app.adaptive.core import canonical
    with db.db:
        for e in val:
            db.db.execute("INSERT INTO observations VALUES (?,?,?,?)",
                          (db.scope, e.fact.identity, e.partition, canonical(asdict(e))))
    with pytest.raises(ValueError, match="already disclosed"):
        db.seal_validation(proposal, db.corpus_digest(val))
    with pytest.raises(ValueError, match="no matching validation seal"):
        db.validate(proposal)
    with pytest.raises(ValueError, match="development frozen"):
        db.record(corpus("development", "late")[0])
    db.close()


def test_validation_seal_persists_and_is_scope_local(tmp_path):
    path = tmp_path / "db"
    val = corpus("validation", "val")
    a = LocalKnowledge(path, digest("a"))
    b = LocalKnowledge(path, digest("b"))
    for db in (a, b):
        for e in corpus("development", "dev"):
            db.record(e)
    proposal = a.propose()
    assert b.propose() == proposal
    a.seal_validation(proposal, a.corpus_digest(val))
    a.close()
    a = LocalKnowledge(path, digest("a"))
    with pytest.raises(ValueError, match="seal required"):
        b.record(val[0])
    for e in val:
        a.record(e)
    assert a.validate(proposal)["passed"]
    a.close()
    b.close()


def union_corpus(partition, suffix):
    cases = [
        ("def f() -> int:\n    return None\n", "positive"),
        ("async def f() -> int:\n    return None\n", "positive"),
        ("def f() -> str:\n    return None\n", "positive"),
        ("async def f() -> str:\n    return None\n", "positive"),
        ("def f() -> int:\n    return 1\n", "negative"),
        ("def f() -> str:\n    return 'x'\n", "negative"),
        ("def f() -> bool:\n    return None\n", "negative"),
        ("async def f() -> bool:\n    return None\n", "negative"),
        ("def f():\n    return None\n", "ambiguous"),
        ("async def f():\n    return None\n", "ambiguous"),
    ]
    return [Example(facts(f"{suffix}-{i%2}", body, f"{suffix}-{i}")[0],
                    label, digest([suffix, i]), partition)
            for i, (body, label) in enumerate(cases)]


def test_two_clause_synthesis_deterministic_and_matches_truth_table():
    import itertools
    from app.adaptive.core import FEATURES
    dev = union_corpus("development", "dev-union")
    rule = synthesize(dev)
    assert isinstance(rule, RuleUnion)
    assert rule.identity == synthesize(list(reversed(dev))).identity
    assert len(rule.clauses) == 2
    # Exhaustive oracle over all 72 feature vectors; independent of synthesis.
    for annotation, returned, function in itertools.product(
            sorted(FEATURES["annotation"]), sorted(FEATURES["returned"]),
            sorted(FEATURES["function"])):
        fact = replace(dev[0].fact, annotation=annotation, returned=returned,
                       function=function)
        assert rule.matches(fact) == (annotation in {"int", "str"} and returned == "none")
    assert assess(rule, dev) == {"tp": 4, "fn": 0, "fp": 0, "tn": 4,
                                 "ambiguous_matches": 0, "unsupported_clauses": 0}


def test_two_clause_support_and_conflicts_fail_closed():
    dev = union_corpus("development", "dev-union")
    # One branch has only one positive, so two-clause synthesis must abstain.
    assert synthesize(dev[:3] + dev[4:]) is None
    same_repo = replace(dev[3], fact=replace(dev[3].fact, repository=dev[2].fact.repository))
    assert synthesize(dev[:3] + [same_repo] + dev[4:]) is None
    conflict = replace(dev[4], fact=replace(dev[0].fact, source_digest=digest("conflict")))
    assert synthesize(dev[:4] + [conflict] + dev[5:]) is None
    with pytest.raises(ValueError, match="redundant"):
        RuleUnion(((("annotation", "int"),), (("annotation", "int"), ("returned", "none"))))


def test_two_clause_qualification_and_version_replay(tmp_path):
    dev = union_corpus("development", "dev-union")
    val = union_corpus("validation", "val-union")
    path = tmp_path / "db"
    db = LocalKnowledge(path, digest("owner"))
    for e in dev:
        db.record(e)
    proposal = db.propose()
    db.seal_validation(proposal, db.corpus_digest(val))
    for e in val:
        db.record(e)
    report = db.validate(proposal)
    assert report["passed"]
    assert report["metrics"]["tp"] == 4
    assert report["disabled_metrics"]["fn"] == 4
    version = db.activate(proposal, report["qualification_digest"], digest("approval"))
    expected = db.evaluate([e.fact for e in val])
    assert len(expected["advisories"]) == 4
    db.close()
    db = LocalKnowledge(path, digest("owner"))
    assert db.evaluate([e.fact for e in val], version) == expected
    db.close()


def test_two_clause_unrepresented_validation_branch_rejects_activation(tmp_path):
    dev = union_corpus("development", "dev-union")
    val = union_corpus("validation", "val-union")
    val = val[:2] + val[4:]  # one learned branch has no validation positives
    db = LocalKnowledge(tmp_path / "db", digest("owner"))
    for e in dev:
        db.record(e)
    proposal = db.propose()
    db.seal_validation(proposal, db.corpus_digest(val))
    for e in val:
        db.record(e)
    report = db.validate(proposal)
    assert report["metrics"]["fn"] == report["metrics"]["fp"] == 0
    assert report["metrics"]["unsupported_clauses"] == 1
    assert not report["passed"]
    with pytest.raises(ValueError, match="not passed"):
        db.activate(proposal, report["qualification_digest"], digest("approval"))
    db.close()


def _qualify_and_activate(db, validation):
    proposal = db.propose()
    assert proposal
    db.seal_validation(proposal, db.corpus_digest(validation))
    for e in validation:
        db.record(e)
    report = db.validate(proposal)
    assert report["passed"]
    return db.activate(proposal, report["qualification_digest"], digest("approval"))


def test_registry_refinement_across_experiments_and_disabled_rollback(tmp_path):
    path = tmp_path / "registry.db"
    owner = digest("operator")
    first, second = digest("first"), digest("second")
    old = LocalKnowledge(path, owner, first)
    for e in corpus("development", "base"):
        old.record(e)
    old_validation = corpus("validation", "old-val")
    v1 = _qualify_and_activate(old, old_validation)
    target = facts("target", "def f() -> str:\n    return None\n", "target")
    assert old.evaluate(target)["advisories"] == []
    new = LocalKnowledge(path, owner, second)
    assert new.inherit_development(first) == 5
    assert new.examples("validation") == []
    # Reviewed development feedback broadens the representable defect family.
    for e in union_corpus("development", "new-dev"):
        new.record(e)
    v2 = _qualify_and_activate(new, union_corpus("validation", "new-val"))
    assert v2 > v1 and len(old.evaluate(target)["advisories"]) == 1
    assert new.evaluate(target, v1)["advisories"] == []
    v3 = new.disable(digest("disable"))
    assert new.evaluate(target) == {"version": v3, "advisories": []}
    assert len(new.evaluate(target, v2)["advisories"]) == 1
    v4 = new.rollback(v2, digest("rollback"))
    assert v4 > v3 and len(new.evaluate(target)["advisories"]) == 1
    v5 = new.rollback(v3, digest("rollback-disabled"))
    assert new.evaluate(target) == {"version": v5, "advisories": []}
    old.close()
    new.close()
    reopened = LocalKnowledge(path, owner, second)
    assert reopened.evaluate(target)["version"] == v5
    assert len(reopened.evaluate(target, v2)["advisories"]) == 1
    reopened.close()


def test_registry_rejects_reused_holdout_and_cross_owner_versions(tmp_path):
    path = tmp_path / "registry.db"
    owner = digest("owner")
    a = LocalKnowledge(path, owner, digest("a"))
    b = LocalKnowledge(path, owner, digest("b"))
    foreign = LocalKnowledge(path, digest("foreign"), digest("foreign-experiment"))
    for e in corpus("development", "base"):
        a.record(e)
    val = corpus("validation", "val")
    version = _qualify_and_activate(a, val)
    assert b.inherit_development(digest("a")) == 5
    with pytest.raises(ValueError, match="overlaps"):
        b.record(replace(val[0], partition="development"))
    assert len(b.examples("development")) == 5
    p = b.propose()
    with pytest.raises(ValueError, match="already committed"):
        b.seal_validation(p, b.corpus_digest(val))
    changed = [replace(e, review_digest=digest(["changed", i])) for i, e in enumerate(val)]
    b.seal_validation(p, b.corpus_digest(changed))
    with pytest.raises(ValueError, match="overlaps"):
        b.record(changed[0])
    assert b.examples("validation") == []
    with pytest.raises(ValueError, match="unknown version"):
        foreign.evaluate([], version)
    with pytest.raises(ValueError, match="unknown version"):
        foreign.rollback(version, digest("approval"))
    with pytest.raises(ValueError, match="distinct registered experiment"):
        foreign.inherit_development(digest("foreign-experiment"))
    with pytest.raises(ValueError, match="unknown previous"):
        foreign.inherit_development(digest("a"))
    assert foreign.evaluate([]) == {"version": None, "advisories": []}
    for db in (a, b, foreign):
        db.close()


def test_registry_proposal_corruption_fails_closed(tmp_path):
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("experiment"))
    for e in corpus("development", "base"):
        db.record(e)
    version = _qualify_and_activate(db, corpus("validation", "val"))
    with db.db:
        db.db.execute("UPDATE rules SET development_digest=? WHERE scope=?",
                      (digest("wrong"), db.scope))
    with pytest.raises(ValueError, match="identity mismatch"):
        db.evaluate([], version)
    with pytest.raises(ValueError, match="identity mismatch"):
        db.rollback(version, digest("approval"))
    db.close()


def _git_fixture(tmp_path, contents):
    import subprocess
    from app.ingestion.schemas import AnalysisScope, FileEntry, RepositoryManifest
    root = tmp_path / "repo"
    root.mkdir()
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root).decode().strip()
    git("init", "-q")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "user.name", "Fixture")
    entries = []
    for name, source in contents.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = source.encode()
        path.write_bytes(raw)
        entries.append(FileEntry(path=name, language="python", size_bytes=len(raw),
                                 content_sha256=hashlib.sha256(raw).hexdigest()))
    git("add", ".")
    git("-c", "core.hooksPath=" + __import__("os").devnull, "commit", "-qm", "fixture")
    revision = git("rev-parse", "HEAD")
    return root, RepositoryManifest(repository_url="https://github.com/fixture/repo",
        commit_hash=revision, files=entries, analysis_scope=AnalysisScope())


def test_manifest_advisory_immutable_snapshot_and_ablation(tmp_path):
    from app.adaptive.repository import analyze_manifest
    root, manifest = _git_fixture(tmp_path, {
        "a.py": "def f() -> int:\n    return None\n",
        "pkg/b.py": "def f() -> int:\n    return 1\n",
        "c.py": "def f():\n    return None\n",
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("experiment"))
    disabled = db.disable(digest("disabled"))
    before = analyze_manifest(db, str(root), manifest)
    assert before["version"] == disabled and before["advisories"] == []
    assert before["coverage"]["complete"] and len(before["facts"]) == 3
    for e in corpus("development", "base"):
        db.record(e)
    active = _qualify_and_activate(db, corpus("validation", "val"))
    after = analyze_manifest(db, str(root), manifest)
    assert after["version"] == active and len(after["advisories"]) == 1
    assert after["facts"] == before["facts"]
    # Dirty worktree bytes cannot change immutable historical evaluation.
    (root / "a.py").write_text("def f() -> int: return 7", encoding="utf-8")
    assert analyze_manifest(db, str(root), manifest, version=active) == after
    assert analyze_manifest(db, str(root), manifest, version=disabled) == before
    assert db.corpus_digest(db.examples("validation")) == db.corpus_digest(corpus("validation", "val"))
    db.close()


def test_manifest_rejects_unattested_or_partial_sources(tmp_path):
    from app.adaptive.repository import analyze_manifest
    from app.ingestion.schemas import FileEntry
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f(): return 1\n"})
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("experiment"))
    manifest.files[0].content_sha256 = digest("wrong")
    manifest.files.append(FileEntry(path="../outside.py", language="python",
                        size_bytes=1, content_sha256=digest("outside")))
    result = analyze_manifest(db, str(root), manifest)
    assert result["facts"] == [] and result["advisories"] == []
    assert result["coverage"]["unavailable"] == 2 and not result["coverage"]["complete"]
    manifest.files.append(manifest.files[0])
    with pytest.raises(ValueError, match="duplicate manifest"):
        analyze_manifest(db, str(root), manifest)
    db.close()


def test_manifest_budget_reports_partial_and_pins_version(tmp_path, monkeypatch):
    from app.adaptive import repository
    root, manifest = _git_fixture(tmp_path, {
        "a.py": "def f(): return 1\n", "b.py": "def f(): return 2\n",
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("experiment"))
    monkeypatch.setattr(repository, "MAX_FILES", 1)
    result = repository.analyze_manifest(db, str(root), manifest)
    assert result["coverage"]["stop_reason"] == "file_limit"
    assert not result["coverage"]["complete"] and len(result["facts"]) == 1
    assert result["version"] is None
    db.close()


def _review_keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def _review_args(db, report, fact, label, partition, signer):
    from app.adaptive.core import Fact, canonical
    from app.adaptive.experience import review_statement
    args = {"report": report["report_digest"], "fact": Fact(**fact).identity,
            "label": label, "partition": partition, "evidence": digest(["review", fact])}
    statement = review_statement(owner=db.owner, scope=db.scope, **args)
    return {**args, "signature": signer.sign(canonical(statement).encode("ascii")).hex()}


def test_signed_capture_review_and_inheritance(tmp_path):
    from app.adaptive.core import Fact
    path = tmp_path / "db"
    owner = digest("owner")
    db = LocalKnowledge(path, owner, digest("first"))
    dev, val = _review_keys()
    db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(),
                       val.public_key().public_bytes_raw().hex())
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\n"})
    captured = db.capture_manifest(str(root), manifest)
    assert db.capture_manifest(str(root), manifest) == captured
    assert db.examples("development") == []
    fact = Fact(**captured["facts"][0])
    with pytest.raises(ValueError, match="signed review required"):
        db.record(Example(fact, "positive", digest("unsigned"), "development"))
    args = _review_args(db, captured, captured["facts"][0], "positive", "development", dev)
    wrong = _review_args(db, captured, captured["facts"][0], "positive", "development", val)
    with pytest.raises(ValueError, match="signature"):
        db.record_review(**wrong)
    with pytest.raises(ValueError, match="signature"):
        db.record_review(**{**args, "label": "negative"})
    receipt = db.record_review(**args)
    assert db.record_review(**args) == receipt
    assert db.examples("development") == [Example(fact, "positive", receipt, "development")]
    new = LocalKnowledge(path, owner, digest("next"))
    assert new.inherit_development(digest("first")) == 1
    assert new.examples("development") == db.examples("development")
    with pytest.raises(ValueError, match="signature"):
        new.record_review(**args)
    foreign = LocalKnowledge(path, digest("foreign"), digest("first"))
    foreign.enroll_reviewers(dev.public_key().public_bytes_raw().hex(),
                            val.public_key().public_bytes_raw().hex())
    foreign_args = _review_args(foreign, captured, captured["facts"][0], "positive", "development", dev)
    with pytest.raises(ValueError, match="captured report unavailable"):
        foreign.record_review(**foreign_args)
    with pytest.raises(ValueError, match="already frozen"):
        db.enroll_reviewers(val.public_key().public_bytes_raw().hex(),
                           dev.public_key().public_bytes_raw().hex())
    db.close()
    new.close()
    foreign.close()
    reopened = LocalKnowledge(path, owner, digest("next"))
    assert reopened.examples("development")[0].review_digest == receipt
    with reopened.db:
        reopened.db.execute("UPDATE captured_reports SET payload='{}' WHERE owner=?", (owner,))
    with pytest.raises((ValueError, KeyError), match="report_digest|identity mismatch"):
        reopened.examples("development")
    reopened.close()


def test_registry_rejects_cross_experiment_contradiction(tmp_path):
    a = LocalKnowledge(tmp_path / "db", digest("owner"), digest("a"))
    b = LocalKnowledge(tmp_path / "db", digest("owner"), digest("b"))
    example = corpus("development", "base")[0]
    a.record(example)
    with pytest.raises(ValueError, match="contradictory cross-experiment"):
        b.record(replace(example, label="negative"))
    assert b.examples("development") == []
    a.close()
    b.close()


def test_signed_validation_role_and_full_capture_lifecycle(tmp_path, monkeypatch):
    from app.adaptive.core import Fact, canonical
    from app.adaptive.experience import review_statement
    from app.adaptive.scan_bridge import analyze_scan_advisories, scan_owner_scope
    owner_user_id = "fixture-owner"
    registry_directory = tmp_path / "registries"
    registry_directory.mkdir()
    owner = scan_owner_scope(owner_user_id)
    registry_path = registry_directory / (owner + ".sqlite3")
    db = LocalKnowledge(registry_path, owner, digest("experiment"))
    dev, val = _review_keys()
    db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(),
                       val.public_key().public_bytes_raw().hex())
    validation = []
    for partition, signer in (("development", dev), ("validation", val)):
        for repo_id in range(2):
            directory = tmp_path / f"{partition}-{repo_id}"
            directory.mkdir()
            # Distinct source bytes and repository identities for each fixture.
            suffix = f"# {partition}-{repo_id}\n"
            root, manifest = _git_fixture(directory, {
                "positive.py": suffix + "def f() -> int: return None\n",
                "negative.py": suffix + "def f() -> int: return 1\n",
                "ambiguous.py": suffix + "def f(): return None\n",
            })
            manifest.repository_url = f"https://github.com/fixture/{partition}-{repo_id}"
            report = db.capture_manifest(str(root), manifest)
            for item in report["facts"]:
                fact = Fact(**item)
                label = ("ambiguous" if fact.annotation == "unknown" else
                         "positive" if fact.returned == "none" else "negative")
                args = _review_args(db, report, item, label, partition, signer)
                if partition == "development":
                    db.record_review(**args)
                else:
                    statement = review_statement(owner=db.owner, scope=db.scope,
                                                 **{k: v for k, v in args.items() if k != "signature"})
                    receipt = digest({"statement": statement, "signature": args["signature"]})
                    validation.append((args, Example(fact, label, receipt, partition)))
    assert db.examples("validation") == []
    with pytest.raises(ValueError, match="seal required"):
        db.record_review(**validation[0][0])
    proposal = db.propose()
    assert proposal
    db.seal_validation(proposal, db.corpus_digest([e for _, e in validation]))
    first = validation[0][0]
    body = review_statement(owner=db.owner, scope=db.scope,
                            **{k: v for k, v in first.items() if k != "signature"})
    with pytest.raises(ValueError, match="signature"):
        db.record_review(**{**first, "signature": dev.sign(canonical(body).encode("ascii")).hex()})
    for args, _ in validation:
        db.record_review(**args)
    result = db.validate(proposal)
    assert result["passed"] and result["metrics"]["tp"] == 2
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.adaptive.experience import approval_statement
    approver = Ed25519PrivateKey.generate()
    key = approver.public_key().public_bytes_raw().hex()
    with pytest.raises(ValueError, match="distinct approver"):
        db.enroll_approver(dev.public_key().public_bytes_raw().hex())
    db.enroll_approver(key)
    db.enroll_approver(key)
    with pytest.raises(ValueError, match="already frozen"):
        db.enroll_approver(Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex())
    with pytest.raises(ValueError, match="signed approval required"):
        db.activate(proposal, result["qualification_digest"], digest("operator approval"))
    with pytest.raises(ValueError, match="signed approval required"):
        db.disable(digest("operator approval"))

    def signed(action, expected_version, *, proposal=None, qualification=None,
               target_version=None, signer=approver):
        args = {"action": action, "expected_version": expected_version, "proposal": proposal,
                "qualification": qualification, "target_version": target_version,
                "evidence": digest("operator approval")}
        statement = approval_statement(owner=db.owner, scope=db.scope, **args)
        return {**args, "signature": signer.sign(canonical(statement).encode("ascii")).hex()}

    from app.adaptive.cycle import advance_learning_cycle
    from app.adaptive.core import VOCABULARY
    ready = advance_learning_cycle(db, None, owner_user_id=owner_user_id, vocabulary=VOCABULARY)
    assert ready["status"] == "awaiting_signed_approval"
    assert ready["qualification"] == result
    assert db.evaluate([])["version"] is None
    args = signed("activate", None, proposal=proposal, qualification=result["qualification_digest"])
    wrong = signed("activate", None, proposal=proposal, qualification=result["qualification_digest"], signer=val)
    with pytest.raises(ValueError, match="signature"):
        db.apply_approval(**wrong)
    with pytest.raises(ValueError, match="signature"):
        db.apply_approval(**{**args, "evidence": digest("changed")})
    version = db.apply_approval(**args)
    target = [e.fact for _, e in validation]
    active = db.evaluate(target, version)
    assert active["advisories"]
    completed_cycle = advance_learning_cycle(db, None, owner_user_id=owner_user_id, vocabulary=VOCABULARY)
    assert completed_cycle["status"] == "active" and completed_cycle["version"] == version
    from app.adaptive.core import MAX_EXAMPLES
    assert completed_cycle["development_capacity_remaining"] == MAX_EXAMPLES - completed_cycle["development_count"]
    assert completed_cycle["validation_capacity_remaining"] == MAX_EXAMPLES - completed_cycle["validation_count"]
    with monkeypatch.context() as patch:
        def unavailable_authority(_version):
            raise ValueError("authority verification unavailable")
        patch.setattr(db, "verify_scan_version", unavailable_authority)
        with pytest.raises(ValueError, match="authority verification unavailable"):
            advance_learning_cycle(db, None, owner_user_id=owner_user_id, vocabulary=VOCABULARY)
    # A distinct custodian freezes a never-disclosed corpus against this
    # exact signed version. These are synthetic mechanics tests, not an
    # independent external accuracy result.
    from app.adaptive.holdout import enroll_custodian, holdout_statement, commit_holdout, evaluate_holdout, read_holdout
    custodian = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="separate"):
        enroll_custodian(db, key)
    enroll_custodian(db, custodian.public_key().public_bytes_raw().hex())
    holdout = corpus("validation", "final-fixture")
    # Include a controlled missed positive to ensure failure is measured
    # instead of being removed or hidden by the evaluation.
    holdout[0] = replace(holdout[0], fact=replace(holdout[0].fact, annotation="str"))
    engine_revision = "b" * 40
    commitment_args = {"version": version, "proposal": proposal,
        "corpus": db.corpus_digest(holdout), "engine_revision": engine_revision,
        "custody_evidence": digest("synthetic-custody")}
    statement = holdout_statement(owner=db.owner, **commitment_args)
    signature = custodian.sign(canonical(statement).encode("ascii")).hex()
    commitment = commit_holdout(db, **commitment_args, signature=signature)
    assert commit_holdout(db, **commitment_args, signature=signature) == commitment
    with pytest.raises(ValueError, match="revision mismatch"):
        evaluate_holdout(db, commitment, holdout, engine_revision="c"*40)
    with pytest.raises(ValueError, match="corpus mismatch"):
        evaluate_holdout(db, commitment, holdout[:-1] + [replace(holdout[-1],
            review_digest=digest("different evidence"))], engine_revision=engine_revision)
    audit = evaluate_holdout(db, commitment, holdout, engine_revision=engine_revision)
    assert audit["classification"] == "ADVISORY_EVALUATION_ONLY"
    assert audit["enabled"]["fn"] >= 1 and audit["disabled"]["tp"] == 0
    assert audit["independence"] == "external_custody_not_verified"
    assert read_holdout(db, commitment) == audit
    with pytest.raises(ValueError, match="already evaluated"):
        evaluate_holdout(db, commitment, holdout, engine_revision=engine_revision)
    assert db.evaluate(target, version) == active
    held = LocalKnowledge(registry_path, owner, digest("post-final-experiment"))
    with pytest.raises(ValueError, match="overlaps"):
        with held.db:
            held.db.execute("BEGIN IMMEDIATE")
            held._reserve_evidence(replace(holdout[0], partition="development"))
    held.close()
    scan_args = {"directory": str(registry_directory), "owner_user_id": owner_user_id,
                 "workspace": str(root), "manifest": manifest}
    scan = analyze_scan_advisories(**scan_args)
    assert scan["status"] == "completed" and scan["report"]["version"] == version
    assert scan["report"]["advisories"]
    from app.adaptive.checkpoint import authority_checkpoint
    from app.adaptive.core import canonical
    checkpoint_dir = tmp_path / "checkpoints"
    checkpoint_dir.mkdir()
    checkpoint_file = checkpoint_dir / (owner + ".json")
    anchored_args = {**scan_args, "checkpoint_directory": str(checkpoint_dir),
                     "require_external_checkpoint": True}
    assert analyze_scan_advisories(**scan_args, require_external_checkpoint=True)["reason"] == "authority_checkpoint_required"
    assert analyze_scan_advisories(**anchored_args)["reason"] == "authority_checkpoint_invalid"
    def publish_checkpoint():
        with db.db:
            db.db.execute("BEGIN")
            checkpoint_file.write_text(canonical(authority_checkpoint(db)), encoding="ascii")
    publish_checkpoint()
    assert analyze_scan_advisories(**anchored_args) == scan
    assert analyze_scan_advisories(**{**anchored_args, "checkpoint_directory": str(registry_directory)})["reason"] == "authority_checkpoint_invalid"
    checkpoint_file.write_text("{}", encoding="ascii")
    assert analyze_scan_advisories(**anchored_args)["reason"] == "authority_checkpoint_invalid"
    publish_checkpoint()
    assert analyze_scan_advisories(**{**scan_args, "owner_user_id": "other-owner"})["status"] == "unavailable"
    assert analyze_scan_advisories(**{**scan_args, "directory": ""})["status"] == "disabled"
    # Use a distinct, never-held-out repository for application experience.
    from app.adaptive.scan_experience import import_completed_scan, import_completed_batch
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    from uuid import uuid4
    import json
    fresh_dir = tmp_path / "production-fixture"
    fresh_dir.mkdir()
    fresh_root, fresh_manifest = _git_fixture(fresh_dir, {
        "review.py": "# production fixture\n" + "def f() -> int: return None\n",
    })
    fresh_manifest.repository_url = "https://github.com/fixture/production"
    fresh_scan = analyze_scan_advisories(**{**scan_args, "workspace": str(fresh_root),
                                          "manifest": fresh_manifest})
    assert fresh_scan["status"] == "completed"
    scan_id = str(uuid4())
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE scans (id TEXT PRIMARY KEY, owner_user_id TEXT, "
                          "status TEXT, repository_url TEXT, commit_hash TEXT, model_metadata JSON)"))
        conn.execute(text("INSERT INTO scans VALUES (:id,:owner,:status,:url,:sha,:meta)"),
                     {"id": scan_id, "owner": owner_user_id, "status": "COMPLETED",
                      "url": fresh_manifest.repository_url, "sha": fresh_manifest.commit_hash,
                      "meta": json.dumps({"adaptive_analysis": fresh_scan})})
        conn.execute(text("INSERT INTO scans VALUES (:id,:owner,:status,:url,:sha,:meta)"),
                     {"id": str(uuid4()), "owner": "other-owner", "status": "COMPLETED",
                      "url": fresh_manifest.repository_url, "sha": fresh_manifest.commit_hash,
                      "meta": json.dumps({"adaptive_analysis": fresh_scan})})
        conn.execute(text("INSERT INTO scans VALUES (:id,:owner,:status,:url,:sha,:meta)"),
                     {"id": str(uuid4()), "owner": owner_user_id, "status": "RUNNING",
                      "url": fresh_manifest.repository_url, "sha": fresh_manifest.commit_hash,
                      "meta": json.dumps({"adaptive_analysis": fresh_scan})})
    next_db = LocalKnowledge(registry_path, owner, digest("next-experiment"))
    with Session(engine) as session:
        step = advance_learning_cycle(next_db, session, owner_user_id=owner_user_id,
                                      vocabulary=VOCABULARY, limit=1)
        assert step["status"] == "awaiting_development_reviews"
        batch = step["acquisition"]
        assert batch["selected"] == batch["imported"] == 1 and batch["blocked"] == 0
        assert not batch["more_candidates"] and batch["results"][0]["scan_id"] == scan_id
        assert import_completed_batch(next_db, session, owner_user_id=owner_user_id)["selected"] == 0
        with pytest.raises(ValueError, match="vocabulary already pinned"):
            advance_learning_cycle(next_db, session, owner_user_id=owner_user_id,
                                   vocabulary="typescript-return/1")
        with pytest.raises(ValueError, match="batch limit"):
            import_completed_batch(next_db, session, owner_user_id=owner_user_id, limit=17)
        imported = import_completed_scan(next_db, session, owner_user_id=owner_user_id, scan_id=scan_id)
        assert imported["fact_count"] == 1 and imported["review_required"]
        assert import_completed_scan(next_db, session, owner_user_id=owner_user_id, scan_id=scan_id) == imported
        assert next_db.examples("development") == []
        with pytest.raises(ValueError, match="registry owner mismatch"):
            import_completed_scan(next_db, session, owner_user_id="other-owner", scan_id=scan_id)
        with pytest.raises(ValueError, match="completed owned scan unavailable"):
            import_completed_scan(next_db, session, owner_user_id=owner_user_id, scan_id=str(uuid4()))
        session.execute(text("UPDATE scans SET status='RUNNING'"))
        session.commit()
        with pytest.raises(ValueError, match="completed owned scan unavailable"):
            import_completed_scan(next_db, session, owner_user_id=owner_user_id, scan_id=scan_id)
    fresh_report = fresh_scan["report"]
    # A learned mismatch may suggest a narrow annotation adjustment only
    # after the validation role explicitly attests intended contract type.
    from app.adaptive.remediation import remediation_statement, propose_annotation_repair
    repair_fact = Fact(**fresh_report["facts"][0])
    source = (fresh_root / "review.py").read_bytes()
    repair_args = {"version": version, "proposal": proposal, "intended_type": "none",
                   "evidence": digest("reviewed contract")}
    statement = remediation_statement(owner=db.owner, fact=repair_fact.identity, **repair_args)
    raw = canonical(statement).encode("ascii")
    with pytest.raises(ValueError, match="signature"):
        propose_annotation_repair(db, source, repair_fact, **repair_args, signature=dev.sign(raw).hex())
    repair_args["signature"] = val.sign(raw).hex()
    repair = propose_annotation_repair(db, source, repair_fact, **repair_args)
    assert repair["classification"] == "REPAIR_HYPOTHESIS_ONLY"
    assert repair["requires_confirmed_finding"] and repair["requires_maintainer_approval"]
    assert "+def f() -> None: return None" in repair["diff"]
    assert (fresh_root / "review.py").read_bytes() == source
    with pytest.raises(ValueError, match="changed repair evidence"):
        propose_annotation_repair(db, source + b"\\n", repair_fact, **repair_args)
    feedback = _review_args(next_db, fresh_report, fresh_report["facts"][0], "positive", "development", dev)
    next_db.record_review(**feedback)
    assert len(next_db.examples("development")) == 1
    assert next_db.examples("validation") == []
    invalid = _review_args(next_db, fresh_report, fresh_report["facts"][0], "positive", "validation", val)
    with pytest.raises(ValueError, match="development only"):
        next_db.record_review(**invalid)
    next_db.close()
    engine.dispose()
    with pytest.raises(ValueError, match="already consumed"):
        db.apply_approval(**args)
    with pytest.raises(ValueError, match="stale approval"):
        db.apply_approval(**signed("disable", None))
    with pytest.raises(ValueError, match="signed approval required"):
        db.rollback(version, digest("unsigned"))
    disabled = db.apply_approval(**signed("disable", version))
    assert db.evaluate(target) == {"version": disabled, "advisories": []}
    assert db.evaluate(target, version) == active
    assert analyze_scan_advisories(**scan_args)["report"]["advisories"] == []
    assert analyze_scan_advisories(**anchored_args)["reason"] == "authority_checkpoint_invalid"
    publish_checkpoint()
    assert analyze_scan_advisories(**anchored_args)["report"]["advisories"] == []
    collection = analyze_scan_advisories(**anchored_args, collection_vocabulary="module-return/1")
    assert collection["status"] == "completed"
    assert collection["report"]["version"] == disabled
    assert collection["report"]["vocabulary"] == "module-return/1"
    assert collection["report"]["proposal"] is None
    assert collection["report"]["advisories"] == []
    assert collection["report"]["facts"]
    assert analyze_scan_advisories(**anchored_args, collection_vocabulary="invalid")["reason"] == "invalid_collection_vocabulary"
    assert analyze_scan_advisories(**anchored_args, previous=scan) == scan
    assert analyze_scan_advisories(**scan_args, previous=scan) == scan
    restored = db.apply_approval(**signed("rollback", disabled, target_version=version))
    assert db.evaluate(target)["advisories"] == active["advisories"]
    assert db.evaluate(target)["version"] == restored
    assert analyze_scan_advisories(**scan_args)["report"]["version"] == restored
    assert analyze_scan_advisories(**scan_args, collection_vocabulary="typescript-return/1") == analyze_scan_advisories(**scan_args)
    # A rollback needs intact authorization for its original target.
    with db.db:
        original_receipt = db.db.execute("SELECT payload FROM approval_receipts WHERE version=?", (version,)).fetchone()[0]
        db.db.execute("UPDATE approval_receipts SET payload='{}' WHERE version=?", (version,))
    assert analyze_scan_advisories(**scan_args)["status"] == "unavailable"
    with pytest.raises(ValueError, match="signed approval receipt invalid"):
        db.apply_approval(**signed("rollback", restored, target_version=version))
    with db.db:
        db.db.execute("UPDATE approval_receipts SET payload=? WHERE version=?", (original_receipt, version))
    assert analyze_scan_advisories(**scan_args)["report"]["version"] == restored
    # New scans require the complete signed qualification evidence.
    with db.db:
        receipt_rows = db.db.execute("SELECT * FROM review_receipts WHERE owner=?", (db.owner,)).fetchall()
        db.db.execute("DELETE FROM review_receipts WHERE owner=?", (db.owner,))
    assert analyze_scan_advisories(**scan_args)["status"] == "unavailable"
    with db.db:
        db.db.executemany("INSERT INTO review_receipts VALUES (?,?,?,?)", receipt_rows)
    assert analyze_scan_advisories(**scan_args)["report"]["version"] == restored
    with db.db:
        db.db.execute("UPDATE approval_receipts SET payload='{}' WHERE version=?", (restored,))
    assert analyze_scan_advisories(**scan_args)["status"] == "unavailable"
    assert analyze_scan_advisories(**scan_args, previous=scan) == scan
    # A valid signature cannot authorize a qualification whose evidence changed.
    with db.db:
        db.db.execute("DELETE FROM review_receipts WHERE owner=?", (db.owner,))
    with pytest.raises(ValueError, match="signed review receipt missing"):
        db.apply_approval(**signed("rollback", restored, target_version=version))
    assert db.evaluate(target)["version"] == restored
    # Emergency owner freeze is available even if the normal version history is damaged.
    from app.adaptive.experience import revocation_statement
    statement = revocation_statement(owner=db.owner, expected_version=restored, evidence=digest("incident"))
    raw = canonical(statement).encode("ascii")
    signatures = {"development": dev.sign(raw).hex(), "validation": val.sign(raw).hex()}
    receipt = db.revoke_policy(expected_version=restored, evidence=statement["evidence"], signatures=signatures)
    assert db.revoke_policy(expected_version=restored, evidence=statement["evidence"], signatures=signatures) == receipt
    assert db.is_revoked() and db.evaluate(target)["advisories"] == []
    assert analyze_scan_advisories(**scan_args)["reason"] == "policy_revoked"
    with pytest.raises(ValueError, match="owner policy revoked"):
        db.apply_approval(**signed("rollback", restored, target_version=version))
    db.close()


def _flow_facts(source, repo="flow", serial="one", diagnostics=None, vocabulary=None):
    from app.adaptive.core import FLOW_VOCABULARY
    raw = (f"# {serial}\n" + source).encode()
    return extract_facts(raw, repository=digest(repo), revision="a"*40,
                         path_digest=digest("module.py"), expected_digest=hashlib.sha256(raw).hexdigest(),
                         vocabulary=vocabulary or FLOW_VOCABULARY, diagnostics=diagnostics)


@pytest.mark.parametrize("body,expected", [
    ("def f() -> int:\n    x = None\n    y = x\n    return y\n", ["none"]),
    ("def f(flag) -> int:\n    if flag:\n        x = None\n    else:\n        x = None\n    return x\n", ["none"]),
    ("def f(flag) -> int:\n    if flag:\n        x = None\n    else:\n        x = 1\n    return x\n", ["unknown"]),
    ("def f(flag) -> int:\n    if flag:\n        x = None\n    return x\n", ["unknown"]),
    ("def f(flag) -> int:\n    if flag:\n        return None\n    return 1\n", ["none", "int"]),
    ("def f() -> int:\n    if False:\n        return None\n    return 1\n", ["int"]),
    ("def f() -> int:\n    return\n    return 1\n", ["none"]),
    ("def f() -> int:\n    x = None\n    x = 1\n    return x\n", ["int"]),
    ("def f() -> int:\n    x = None\n    x = unknown()\n    return x\n", []),
    ("def f() -> int:\n    return None\n    yield 1\n", []),
    ("def f(flag) -> int:\n    if flag:\n        return None\n    else:\n        return 1\n    return 'unreachable'\n", ["none", "int"]),
])
def test_flow_return_abstraction(body, expected):
    assert [fact.returned for fact in _flow_facts(body)] == expected


@pytest.mark.parametrize("flow_vocabulary", ["flow-return/1", "flow-return/2"])
def test_flow_vocabulary_lifecycle_and_historical_replay(tmp_path, flow_vocabulary):
    from app.adaptive.core import Rule, qualify
    FLOW_VOCABULARY = flow_vocabulary
    from app.adaptive.repository import analyze_manifest
    cases = [
        ("def f() -> int:\n    x = None\n    return x\n", "positive"),
        ("def f(flag) -> int:\n    if flag:\n        x = None\n    else:\n        x = None\n    return x\n", "positive"),
        ("def f() -> int:\n    x = 2\n    return x\n", "negative"),
        ("def f() -> None:\n    x = None\n    return x\n", "negative"),
        ("def f(flag) -> int:\n    if flag:\n        x = None\n    return x\n", "ambiguous"),
    ]
    def reviewed(partition):
        return [Example(_flow_facts(body, f"{partition}-{i%2}", f"{partition}-{i}", vocabulary=flow_vocabulary)[0],
                        label, digest([partition, i]), partition) for i, (body, label) in enumerate(cases)]
    dev, val = reviewed("development"), reviewed("validation")
    rule = synthesize(dev)
    assert rule.vocabulary == FLOW_VOCABULARY
    assert not rule.matches(val[-1].fact)
    assert not Rule((("annotation", "int"),), FLOW_VOCABULARY).matches(val[-1].fact)
    with pytest.raises(ValueError, match="mixed fact vocabularies"):
        synthesize(dev[:-1] + [corpus("development", "legacy")[4]])
    with pytest.raises(ValueError, match="qualification vocabulary mismatch"):
        qualify(rule, dev, corpus("validation", "legacy"))
    root, manifest = _git_fixture(tmp_path, {
        "flow.py": cases[1][0], "uncertain.py": cases[4][0],
        "unsupported.py": "def f():\n    while True: pass\n",
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("legacy"))
    for e in corpus("development", "legacy-dev"):
        db.record(e)
    old = _qualify_and_activate(db, corpus("validation", "legacy-val"))
    old_report = analyze_manifest(db, str(root), manifest, version=old)
    new = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("flow"))
    disabled = new.disable(digest("disabled"))
    disabled_report = analyze_manifest(new, str(root), manifest, version=disabled, vocabulary=FLOW_VOCABULARY)
    for e in dev:
        new.record(e)
    active = _qualify_and_activate(new, val)
    report = analyze_manifest(new, str(root), manifest)
    assert report["version"] == active and report["vocabulary"] == FLOW_VOCABULARY
    assert report["coverage"]["unsupported_functions"] == 1
    assert report["coverage"]["unknown_facts"] == 1
    assert len(report["advisories"]) == 1 and disabled_report["advisories"] == []
    assert report["facts"] == disabled_report["facts"]
    assert analyze_manifest(new, str(root), manifest, version=old) == old_report
    with pytest.raises(ValueError, match="active rule vocabulary mismatch"):
        analyze_manifest(new, str(root), manifest, version=old, vocabulary=FLOW_VOCABULARY)
    db.close()
    new.close()


def test_registry_reserves_disable_slot(tmp_path, monkeypatch):
    import app.adaptive.core as core
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("experiment"))
    for e in corpus("development", "dev"):
        db.record(e)
    initial = _qualify_and_activate(db, corpus("validation", "val"))
    monkeypatch.setattr(core, "MAX_ACTIVATIONS", 3)
    second = db.rollback(initial, digest("second"))
    with pytest.raises(ValueError, match="reserved for disable"):
        db.rollback(initial, digest("third"))
    disabled = db.disable(digest("emergency disable"))
    assert disabled > second
    assert db.evaluate([]) == {"version": disabled, "advisories": []}
    with pytest.raises(ValueError, match="activation budget"):
        db.rollback(initial, digest("re-enable"))
    with pytest.raises(ValueError, match="activation budget"):
        db.disable(digest("unnecessary disable"))
    db.close()


def test_legacy_full_registry_can_disable_once(tmp_path, monkeypatch):
    import app.adaptive.core as core
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("experiment"))
    for e in corpus("development", "dev"):
        db.record(e)
    initial = _qualify_and_activate(db, corpus("validation", "val"))
    second = db.rollback(initial, digest("second"))
    monkeypatch.setattr(core, "MAX_ACTIVATIONS", 2)
    disabled = db.disable(digest("emergency disable"))
    assert disabled > second
    with pytest.raises(ValueError, match="activation budget"):
        db.disable(digest("another"))
    db.close()


def test_report_validation_rejects_inconsistent_evidence(tmp_path):
    from copy import deepcopy
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\n"})
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("experiment"))
    for e in corpus("development", "dev"):
        db.record(e)
    version = _qualify_and_activate(db, corpus("validation", "val"))
    report = analyze_manifest(db, str(root), manifest, version=version)
    assert len(validate_report(report)) == 1 and report["advisories"]

    def changed(update):
        altered = deepcopy(report)
        update(altered)
        altered["report_digest"] = digest({k: v for k, v in altered.items() if k != "report_digest"})
        return altered

    for mutate in (
        lambda r: r["advisories"][0].update(line=999),
        lambda r: r["advisories"].append(r["advisories"][0]),
        lambda r: r["facts"].append(r["facts"][0]),
        lambda r: r.update(version=True),
        lambda r: r["coverage"].update(complete=True, unavailable=1),
        lambda r: r.update(classification="CONFIRMED"),
        lambda r: r["facts"][0].update(repository=digest("other")),
    ):
        with pytest.raises(ValueError):
            validate_report(changed(mutate))
    db.close()


def test_hardened_annotation_vocabulary_preserves_legacy_facts():
    from app.adaptive.core import FLOW_VOCABULARY, HARDENED_FLOW_VOCABULARY, Rule
    source = b'def a() -> "int": return None\ndef b() -> 7: return None\ndef c() -> int: return None\ndef d() -> None: return None\n'
    args = dict(repository=digest("r"), revision="a"*40, path_digest=digest("f"),
                expected_digest=hashlib.sha256(source).hexdigest())
    old = extract_facts(source, vocabulary=FLOW_VOCABULARY, **args)
    hardened = extract_facts(source, vocabulary=HARDENED_FLOW_VOCABULARY, **args)
    assert [f.annotation for f in old] == ["str", "int", "int", "none"]
    assert [f.annotation for f in hardened] == ["unknown", "unknown", "int", "none"]
    rule = Rule((("returned", "none"),), HARDENED_FLOW_VOCABULARY)
    assert [rule.matches(f) for f in hardened] == [False, False, True, True]
    assert not any(rule.matches(f) for f in old)


def test_module_semantics_pinned_dependencies_and_partial_input(tmp_path):
    from app.adaptive.core import MODULE_VOCABULARY
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {
        "leaf.py": "def value(): return None\n",
        "helper.py": "from leaf import value\ndef helper():\n    result = value()\n    return result\n",
        "caller.py": "from helper import helper as get\ndef caller() -> int:\n    return get()\n",
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("module"))
    report = analyze_manifest(db, str(root), manifest, vocabulary=MODULE_VOCABULARY)
    fact = next(f for f in validate_report(report) if f.path_digest == digest("caller.py"))
    assert fact.returned == "none" and fact.annotation == "int"
    assert {p for p, _ in fact.dependencies} == {digest("leaf.py"), digest("helper.py")}
    assert len(fact.source_digests) == 3
    (root / "leaf.py").write_text("def value(): return 8\n", encoding="utf-8")
    assert analyze_manifest(db, str(root), manifest, vocabulary=MODULE_VOCABULARY) == report
    manifest.files[0].content_sha256 = digest("incorrect")
    partial = analyze_manifest(db, str(root), manifest, vocabulary=MODULE_VOCABULARY)
    assert partial["facts"] == [] and not partial["coverage"]["complete"]
    db.close()


@pytest.mark.parametrize("contents", [
    {"helper.py": "def f(): return None\n", "caller.py": "from helper import f\ndef run(f) -> int: return f()\n"},
    {"helper.py": "def f(): return None\n", "caller.py": "from helper import f\ndef run() -> int:\n    if False:\n        f = 1\n    return f()\n"},
    {"helper.py": "def f(): return None\n", "helper/__init__.py": "def f(): return 1\n", "caller.py": "from helper import f\ndef run() -> int: return f()\n"},
    {"helper.py": "def f(): return None\ndef f(): return 1\n", "caller.py": "from helper import f\ndef run() -> int: return f()\n"},
    {"helper.py": "async def f(): return None\n", "caller.py": "from helper import f\ndef run() -> int: return f()\n"},
    {"helper.py": "def f(): return f()\n", "caller.py": "from helper import f\ndef run() -> int: return f()\n"},
    {"helper.py": "def f(flag=True): return None\n", "caller.py": "from helper import f\ndef run() -> int: return f()\n"},
    {"helper.py": "def f(): return None\n", "caller.py": "from helper import f\ndef run() -> int: return f(1)\n"},
    {"helper.py": "def f(): return None\n", "caller.py": "from helper import f\ndef run() -> int:\n    if unknown:\n        return 1\n    return f()\n"},
])
def test_module_semantics_uncertain_calls_abstain(tmp_path, contents):
    from app.adaptive.core import MODULE_VOCABULARY
    from app.adaptive.repository import analyze_manifest
    root, manifest = _git_fixture(tmp_path, contents)
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("module"))
    report = analyze_manifest(db, str(root), manifest, vocabulary=MODULE_VOCABULARY)
    assert not any(f["path_digest"] == digest("caller.py") for f in report["facts"])
    assert report["coverage"]["unsupported_functions"] >= 1
    db.close()


def test_module_dependency_contamination_and_legacy_identity():
    from app.adaptive.core import MODULE_VOCABULARY, fact_payload, qualify
    legacy = corpus("development", "old")[0].fact
    assert "dependencies" not in fact_payload(legacy)
    assert legacy.identity == digest(fact_payload(legacy))
    dev = [replace(e, fact=replace(e.fact, vocabulary=MODULE_VOCABULARY))
           for e in corpus("development", "dev")]
    val = [replace(e, fact=replace(e.fact, vocabulary=MODULE_VOCABULARY))
           for e in corpus("validation", "val")]
    val[0] = replace(val[0], fact=replace(val[0].fact,
        dependencies=((digest("support.py"), dev[0].fact.source_digest),)))
    with pytest.raises(ValueError, match="validation overlaps development"):
        qualify(synthesize(dev), dev, val)


@pytest.mark.parametrize("vocabulary, source, expected", [
    ("typescript-return/1", 'function f(): number { const x = "hello"; return x; }', ("number", "string")),
    ("javascript-return/1", '/** @returns {number} */\nfunction f() { const x = "hello"; return x; }', ("number", "string")),
    ("typescript-return/1", 'function f(): boolean { let x = "hello"; x = true; return x; }', ("boolean", "boolean")),
    ("javascript-return/1", '/** @returns {undefined} */\nfunction f() { return; }', ("undefined", "undefined")),
    ("typescript-return/1", 'function f(): void {}', ("void", "undefined")),
    ("typescript-return/1", 'function f(): number { return 12n; }', ("number", "unknown")),
    ("typescript-return/1", 'function f(): number { if (false) { return "x"; } return 3; }', ("number", "number")),
    ("typescript-return/1", 'function f(): number { return undefined; }', ("number", "unknown")),
])
def test_ecma_semantic_facts(vocabulary, source, expected):
    raw = source.encode()
    result = extract_facts(raw, repository=digest("ecma"), revision="a"*40,
                         path_digest=digest("f"), expected_digest=hashlib.sha256(raw).hexdigest(),
                         vocabulary=vocabulary)
    assert [(f.annotation, f.returned) for f in result] == [expected]


@pytest.mark.parametrize("source", [
    'async function f(): number { return 1; }',
    'function f(x: number): number { return x; }',
    'function f(): number { return unknown(); }',
    'function f(): number { let x = 1; { let x = "x"; } return x; }',
    'function f(): number { const x = 1; x = 2; return x; }',
])
def test_ecma_unsupported_semantics_abstain(source):
    raw = source.encode()
    diagnostics = {}
    assert extract_facts(raw, repository=digest("ecma"), revision="a"*40,
                         path_digest=digest("f"), expected_digest=hashlib.sha256(raw).hexdigest(),
                         vocabulary="typescript-return/1", diagnostics=diagnostics) == ()
    assert diagnostics["unsupported_functions"] == 1


def test_ecma_manifest_and_learning_ablation(tmp_path):
    from app.adaptive.core import TS_VOCABULARY
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {
        "service.ts": 'function f(): number { const result = "value"; return result; }',
        "other.py": "def f() -> int: return None\n",
    })
    cases = [("number", "string", "positive"), ("number", "string", "positive"),
             ("number", "number", "negative"), ("string", "string", "negative"),
             ("unknown", "string", "ambiguous")]
    def reviewed(partition):
        output = []
        from app.adaptive.core import Fact
        for i, (annotation, returned, label) in enumerate(cases):
            fact = Fact(digest([partition, i%2]), "a"*40, digest([partition, i]),
                        digest("f.ts"), 1, annotation, returned, "sync", TS_VOCABULARY)
            output.append(Example(fact, label, digest(["review", partition, i]), partition))
        return output
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("ts"))
    disabled = db.disable(digest("disabled"))
    before = analyze_manifest(db, str(root), manifest, version=disabled, vocabulary=TS_VOCABULARY)
    assert len(validate_report(before)) == 1 and before["coverage"]["typescript_files"] == 1
    for example in reviewed("development"):
        db.record(example)
    active = _qualify_and_activate(db, reviewed("validation"))
    after = analyze_manifest(db, str(root), manifest, version=active)
    assert before["facts"] == after["facts"] and len(after["advisories"]) == 1
    assert before["advisories"] == [] and len(validate_report(after)) == 1
    db.close()


def test_legacy_and_managed_namespaces_are_disjoint(tmp_path):
    owner, experiment = digest("owner"), digest("experiment")
    path = tmp_path / "registry.db"
    managed = LocalKnowledge(path, owner, experiment)
    for example in corpus("development", "managed"):
        managed.record(example)
    with pytest.raises(ValueError, match="managed namespace required"):
        LocalKnowledge(path, managed.scope)
    managed.close()

    other = digest("other")
    reserved = digest(["experiment/1", owner, other])
    legacy = LocalKnowledge(path, reserved)
    legacy.close()
    with pytest.raises(ValueError, match="legacy namespace cannot be adopted"):
        LocalKnowledge(path, owner, other)


def test_revocation_requires_distinct_authorized_signatures(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.adaptive.core import canonical
    from app.adaptive.experience import revocation_statement
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("experiment"))
    dev, val = _review_keys()
    approver = Ed25519PrivateKey.generate()
    db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(), val.public_key().public_bytes_raw().hex())
    db.enroll_approver(approver.public_key().public_bytes_raw().hex())
    statement = revocation_statement(owner=db.owner, expected_version=None, evidence=digest("reason"))
    raw = canonical(statement).encode("ascii")
    sig = dev.sign(raw).hex()
    with pytest.raises(ValueError, match="two distinct"):
        db.revoke_policy(expected_version=None, evidence=statement["evidence"], signatures={"development": sig})
    with pytest.raises(ValueError, match="signature"):
        db.revoke_policy(expected_version=None, evidence=statement["evidence"],
                         signatures={"development": sig, "validation": sig})
    assert not db.is_revoked()
    receipt = db.revoke_policy(expected_version=None, evidence=statement["evidence"],
        signatures={"development": sig, "approval": approver.sign(raw).hex()})
    assert receipt and db.is_revoked()
    db.close()


def _portfolio_corpus(partition, suffix, annotation_types):
    from app.adaptive.core import Fact, HARDENED_FLOW_VOCABULARY
    import itertools
    examples = []
    for i, (annotation, returned, function) in enumerate(itertools.product(
            ("int", "str", "float", "bool", "none", "unknown"),
            ("none", "int"), ("sync", "async"))):
        label = ("ambiguous" if annotation == "unknown" else
                 "positive" if annotation in annotation_types and returned == "none" else "negative")
        fact = Fact(digest([suffix, function]), "a"*40, digest([suffix, i]), digest("portfolio.py"),
                    1, annotation, returned, function, HARDENED_FLOW_VOCABULARY)
        examples.append(Example(fact, label, digest(["review", suffix, i]), partition))
    return examples


@pytest.mark.parametrize("annotation_types", [("int", "str", "bool"), ("int", "str", "bool", "float")])
def test_rule_portfolio_qualified_learning_and_replay(tmp_path, annotation_types):
    from app.adaptive.core import RuleSet
    dev = _portfolio_corpus("development", "portfolio-dev", annotation_types)
    val = _portfolio_corpus("validation", "portfolio-val", annotation_types)
    rule = synthesize(dev)
    assert isinstance(rule, RuleSet) and len(rule.clauses) == len(annotation_types)
    assert rule.identity == synthesize(list(reversed(dev))).identity
    assert assess(rule, val)["unsupported_clauses"] == 0
    assert assess(rule, val)["tp"] == 2 * len(annotation_types)
    path = tmp_path / "db"
    db = LocalKnowledge(path, digest("owner"), digest("portfolio"))
    for example in dev:
        db.record(example)
    disabled = db.disable(digest("off"))
    active = _qualify_and_activate(db, val)
    target = [example.fact for example in val]
    assert db.evaluate(target, disabled)["advisories"] == []
    expected = db.evaluate(target, active)
    assert len(expected["advisories"]) == 2 * len(annotation_types)
    db.close()
    db = LocalKnowledge(path, digest("owner"), digest("portfolio"))
    assert db.evaluate(target, active) == expected
    db.close()


def test_rule_portfolio_unrepresented_validation_component_rejected(tmp_path):
    from app.adaptive.core import RuleSet
    types = ("int", "str", "bool")
    dev = _portfolio_corpus("development", "dev", types)
    val = [example for example in _portfolio_corpus("validation", "val", types)
           if not (example.label == "positive" and example.fact.annotation == "bool")]
    assert isinstance(synthesize(dev), RuleSet)
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("portfolio"))
    for example in dev:
        db.record(example)
    proposal = db.propose()
    db.seal_validation(proposal, db.corpus_digest(val))
    for example in val:
        db.record(example)
    result = db.validate(proposal)
    assert result["metrics"]["unsupported_clauses"] == 1
    assert not result["passed"]
    with pytest.raises(ValueError, match="not passed"):
        db.activate(proposal, result["qualification_digest"], digest("approval"))
    db.close()


def test_rule_portfolio_search_budget_abstains(monkeypatch):
    import app.adaptive.core as core
    dev = _portfolio_corpus("development", "dev", ("int", "str", "bool"))
    monkeypatch.setattr(core, "MAX_PORTFOLIO_STATES", 0)
    assert synthesize(dev) is None


def test_module_snapshot_parsed_once_per_admitted_file(tmp_path, monkeypatch):
    import ast
    from collections import Counter
    from app.adaptive.core import MODULE_VOCABULARY
    from app.adaptive.repository import analyze_manifest
    contents = {"helper.py": "def value(): return None\n",
                "caller.py": "from helper import value\ndef f() -> int: return value()\n"}
    root, manifest = _git_fixture(tmp_path, contents)
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("module"))
    original = ast.parse
    parsed = Counter()

    def counted(source, *args, **kwargs):
        if isinstance(source, str) and source in contents.values():
            parsed[source] += 1
        return original(source, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counted)
    report = analyze_manifest(db, str(root), manifest, vocabulary=MODULE_VOCABULARY)
    assert report["coverage"]["complete"] and report["coverage"]["analyzed"] == 2
    assert parsed == Counter({source: 1 for source in contents.values()})
    assert len(report["facts"]) == 2
    db.close()


def test_signed_key_rotation_and_historical_receipts(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.adaptive.core import canonical
    from app.adaptive.experience import approval_statement, review_statement
    from app.adaptive.keyring import rotation_statement
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("experiment"))
    dev, val = _review_keys()
    approver = Ed25519PrivateKey.generate()
    def public(key):
        return key.public_key().public_bytes_raw().hex()
    db.enroll_reviewers(public(dev), public(val))
    db.enroll_approver(public(approver))
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\\ndef g() -> str: return None\\n".replace("\\n", "\n")})
    report = db.capture_manifest(str(root), manifest)
    first = _review_args(db, report, report["facts"][0], "positive", "development", dev)
    old_receipt = db.record_review(**first)
    def approval(signer, version, epoch=None):
        args = {"action": "disable", "expected_version": version, "proposal": None,
                "qualification": None, "target_version": None, "evidence": digest("off")}
        if epoch is not None:
            args["epoch"] = epoch
        statement = approval_statement(owner=db.owner, scope=db.scope, **args)
        return {**args, "signature": signer.sign(canonical(statement).encode("ascii")).hex()}
    old_version = db.apply_approval(**approval(approver, None))
    replacement = Ed25519PrivateKey.generate()
    statement = rotation_statement(owner=db.owner, expected_epoch=0, role="approval",
                                   replacement=public(replacement), evidence=digest("rotation"))
    raw = canonical(statement).encode("ascii")
    args = {k: v for k, v in statement.items() if k not in {"type", "owner"}}
    sigs = {"development": dev.sign(raw).hex(), "validation": val.sign(raw).hex(),
            "replacement": replacement.sign(raw).hex()}
    with pytest.raises(ValueError, match="unaffected roles"):
        db.rotate_key(**args, signatures={"development": sigs["development"]})
    assert db.rotate_key(**args, signatures=sigs)["epoch"] == 1
    assert db.key_status()["roles"]["approval"] == public(replacement)
    assert db.verify_scan_version(old_version) == old_version
    with pytest.raises(ValueError, match="stale key epoch"):
        db.apply_approval(**approval(approver, old_version))
    with pytest.raises(ValueError, match="signature"):
        db.apply_approval(**approval(approver, old_version, 1))
    new_version = db.apply_approval(**approval(replacement, old_version, 1))
    assert db.verify_scan_version(new_version) == new_version
    with pytest.raises(ValueError, match="stale rotation epoch"):
        db.rotate_key(**args, signatures=sigs)
    next_dev = Ed25519PrivateKey.generate()
    statement = rotation_statement(owner=db.owner, expected_epoch=1, role="development",
                                   replacement=public(next_dev), evidence=digest("second rotation"))
    raw = canonical(statement).encode("ascii")
    args = {k: v for k, v in statement.items() if k not in {"type", "owner"}}
    db.rotate_key(**args, signatures={"validation": val.sign(raw).hex(),
        "approval": replacement.sign(raw).hex(), "replacement": next_dev.sign(raw).hex()})
    assert db.examples("development")[0].review_digest == old_receipt
    review = _review_args(db, report, report["facts"][1], "positive", "development", dev)
    with pytest.raises(ValueError, match="stale key epoch"):
        db.record_review(**review)
    review.pop("signature")
    review["epoch"] = 2
    statement = review_statement(owner=db.owner, scope=db.scope, **review)
    review["signature"] = next_dev.sign(canonical(statement).encode("ascii")).hex()
    db.record_review(**review)
    assert len(db.examples("development")) == 2
    with db.db:
        db.db.execute("UPDATE policy_rotations SET payload='{}' WHERE epoch=1")
    with pytest.raises((ValueError, KeyError)):
        db.verify_scan_version(new_version)
    db.close()


def test_capture_review_assigns_all_source_evidence(tmp_path):
    from app.adaptive.core import Fact
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("review"))
    dev, val = _review_keys()
    db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(),
                       val.public_key().public_bytes_raw().hex())
    root, manifest = _git_fixture(tmp_path, {
        "a.py": "def first() -> int: return None\n",
        "b.py": "def second() -> int: return 1\n",
    })
    report = db.capture_manifest(str(root), manifest)
    first, second = [Fact(**item) for item in report["facts"]]
    db.record_review(**_review_args(db, report, report["facts"][0], "positive", "development", dev))
    rows = db.db.execute("SELECT value FROM registry_evidence WHERE owner=? AND kind='source' AND partition='development'",
                         (db.owner,)).fetchall()
    assert {row[0] for row in rows} == {first.source_digest, second.source_digest}
    assert len(db.examples("development")) == 1
    assert db.db.execute("SELECT partition FROM capture_partitions").fetchone() == ("development",)
    db.close()


def test_report_reconciles_fact_sources_and_coverage(tmp_path):
    from copy import deepcopy
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\ndef g() -> int: return 1\n"})
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("report"))
    report = analyze_manifest(db, str(root), manifest)
    assert len(validate_report(report)) == 2
    for mutate in (
        lambda r: r["facts"][1].update(source_digest=digest("inconsistent")),
        lambda r: r["coverage"].update(analyzed=0, complete=False),
        lambda r: r["coverage"].update(source_bytes=0),
        lambda r: r["facts"][0].update(dependencies=[]),
    ):
        candidate = deepcopy(report)
        mutate(candidate)
        candidate["report_digest"] = digest({k: v for k, v in candidate.items() if k != "report_digest"})
        with pytest.raises(ValueError):
            validate_report(candidate)
    db.close()


def test_argument_sensitive_module_summary_preserves_legacy_profile(tmp_path):
    from app.adaptive.core import ARGUMENT_MODULE_VOCABULARY, MODULE_VOCABULARY
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {
        "helper.py": "def choose(flag, value):\n    if flag:\n        return value\n    return None\n",
        "caller.py": 'from helper import choose\ndef first() -> int:\n    flag = True\n    return choose(flag, "text")\ndef second() -> int:\n    return choose(False, 4)\n',
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("module"))
    old = analyze_manifest(db, str(root), manifest, vocabulary=MODULE_VOCABULARY)
    assert not any(f.path_digest == digest("caller.py") for f in validate_report(old))
    report = analyze_manifest(db, str(root), manifest, vocabulary=ARGUMENT_MODULE_VOCABULARY)
    observed = [f for f in validate_report(report) if f.path_digest == digest("caller.py")]
    assert [f.returned for f in observed] == ["str", "none"]
    assert all(f.vocabulary == ARGUMENT_MODULE_VOCABULARY and len(f.dependencies) == 1 for f in observed)
    assert observed[0].dependencies[0][0] == digest("helper.py")
    assert report["coverage"]["complete"]
    db.close()


@pytest.mark.parametrize("body", [
    "def f() -> int:\n    return choose(True)\n",
    "def f(flag) -> int:\n    return choose(flag, 1)\n",
    "def f() -> int:\n    return choose(flag=True, value=1)\n",
    "def f() -> int:\n    return choose(missing, 1)\n",
    "def f() -> int:\n    choose = 1\n    return choose(True, 1)\n",
])
def test_argument_sensitive_module_abstains_on_unresolved_calls(tmp_path, body):
    from app.adaptive.core import ARGUMENT_MODULE_VOCABULARY
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {
        "helper.py": "def choose(flag, value):\n    if flag:\n        return value\n    return None\n",
        "caller.py": "from helper import choose\n" + body,
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("module"))
    report = analyze_manifest(db, str(root), manifest, vocabulary=ARGUMENT_MODULE_VOCABULARY)
    assert not any(f.path_digest == digest("caller.py") for f in validate_report(report))
    assert report["coverage"]["unsupported_functions"] >= 1
    db.close()


def test_argument_sensitive_module_known_branch():
    from app.adaptive.core import ARGUMENT_MODULE_VOCABULARY
    raw = b'def f() -> int:\n    flag = False\n    if flag:\n        return "unreachable"\n    return 3\n'
    result = extract_facts(raw, repository=digest("module"), revision="a"*40,
        path_digest=digest("f.py"), expected_digest=hashlib.sha256(raw).hexdigest(),
        vocabulary=ARGUMENT_MODULE_VOCABULARY)
    assert [f.returned for f in result] == ["int"]


def test_signed_multilingual_portfolio(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.adaptive.core import Fact, canonical, VOCABULARY, TS_VOCABULARY
    from app.adaptive.experience import approval_statement, review_statement
    from app.adaptive.portfolio import analyze_portfolio, portfolio_statement, validate_portfolio
    from app.adaptive.presentation import adaptive_scan_view
    from app.adaptive.scan_bridge import scan_owner_scope, analyze_scan_advisories
    from app.adaptive.checkpoint import authority_checkpoint
    owner_id = "portfolio-owner"
    owner = scan_owner_scope(owner_id)
    registries = tmp_path / "registries"
    registries.mkdir()
    path = registries / (owner + ".sqlite3")
    dev, val = _review_keys()
    approver = Ed25519PrivateKey.generate()
    versions = []
    disabled_version = None
    for vocabulary, extension in ((VOCABULARY, "py"), (TS_VOCABULARY, "ts")):
        db = LocalKnowledge(path, owner, digest(vocabulary))
        db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(),
                           val.public_key().public_bytes_raw().hex())
        db.enroll_approver(approver.public_key().public_bytes_raw().hex())
        validation = []
        for partition, signer in (("development", dev), ("validation", val)):
            for i in range(2):
                folder = tmp_path / f"{extension}-{partition}-{i}"
                folder.mkdir()
                suffix = f"{extension}-{partition}-{i}"
                bodies = (["def f() -> int: return None", "def f() -> int: return 1", "def f(): return None"]
                          if extension == "py" else
                          ['function f(): number { return "x"; }', 'function f(): number { return 1; }', 'function f() { return "x"; }'])
                comment = "#" if extension == "py" else "//"
                root, manifest = _git_fixture(folder, {
                    f"{name}.{extension}": f"{comment} {suffix}\n{body}\n"
                    for name, body in zip(("positive", "negative", "ambiguous"), bodies)})
                manifest.repository_url = "https://github.com/fixture/" + suffix
                report = db.capture_manifest(str(root), manifest, vocabulary=vocabulary, version=disabled_version)
                for item in report["facts"]:
                    fact = Fact(**item)
                    label = ("ambiguous" if fact.annotation == "unknown" else
                             "negative" if fact.returned in {"int", "number"} else "positive")
                    args = _review_args(db, report, item, label, partition, signer)
                    if partition == "development":
                        db.record_review(**args)
                    else:
                        statement = review_statement(owner=owner, scope=db.scope,
                            **{k: v for k, v in args.items() if k != "signature"})
                        validation.append((args, Example(fact, label, digest({"statement": statement,
                            "signature": args["signature"]}), partition)))
        proposal = db.propose()
        db.seal_validation(proposal, db.corpus_digest([e for _, e in validation]))
        for args, _ in validation:
            db.record_review(**args)
        qualification = db.validate(proposal)
        assert qualification["passed"]
        def approve(action, expected, proposal=None, qualification=None):
            args = {"action": action, "expected_version": expected, "proposal": proposal,
                    "qualification": qualification, "target_version": None, "evidence": digest("approve")}
            statement = approval_statement(owner=owner, scope=db.scope, **args)
            return db.apply_approval(**args, signature=approver.sign(canonical(statement).encode("ascii")).hex())
        versions.append(approve("activate", disabled_version, proposal, qualification["qualification_digest"]))
        if len(versions) == 1:
            disabled_version = approve("disable", versions[-1])
            db.close()
    folder = tmp_path / "target"
    folder.mkdir()
    root, manifest = _git_fixture(folder, {
        "a.py": "def f() -> int: return None\n",
        "b.ts": 'function f(): number { return "x"; }\n',
    })
    args = {"head": versions[-1], "versions": versions, "epoch": None, "evidence": digest("portfolio")}
    statement = portfolio_statement(owner=owner, **args)
    attestation = {**args, "signature": approver.sign(canonical(statement).encode("ascii")).hex()}
    with db.db:
        db.db.execute("BEGIN")
        result = analyze_portfolio(db, str(root), manifest, attestation=attestation)
        assert len(result["reports"]) == 2
        assert all(len(report["advisories"]) == 1 for report in result["reports"])
        assert validate_portfolio(result, primary=result["reports"][0]) == result["reports"]
        with pytest.raises(ValueError, match="signature"):
            analyze_portfolio(db, str(root), manifest, attestation={**attestation, "evidence": digest("changed")})
    from app.adaptive.remediation import remediation_statement, propose_annotation_repair
    fact = Fact(**result["reports"][0]["facts"][0])
    source = (root / "b.ts").read_bytes()
    repair_args = {"version": versions[-1], "proposal": result["reports"][0]["proposal"],
                   "intended_type": "string", "evidence": digest("ts contract review")}
    repair_statement = remediation_statement(owner=owner, fact=fact.identity,
        action="align-ecma-return-contract", **repair_args)
    raw = canonical(repair_statement).encode("ascii")
    with pytest.raises(ValueError, match="signature"):
        propose_annotation_repair(db, source, fact, **repair_args, signature=dev.sign(raw).hex())
    repair = propose_annotation_repair(db, source, fact, **repair_args, signature=val.sign(raw).hex())
    assert repair["classification"] == "REPAIR_HYPOTHESIS_ONLY"
    assert repair["requires_confirmed_finding"] and repair["requires_maintainer_approval"]
    assert '+function f(): string { return "x"; }' in repair["diff"]
    assert (root / "b.ts").read_bytes() == source
    from app.adaptive.remediation import propose_manifest_repair
    signed_repair = {**repair_args, "signature": val.sign(raw).hex()}
    handoff = propose_manifest_repair(db, str(root), manifest, fact, **signed_repair)
    assert handoff["target_path"] == "b.ts" and handoff["hypothesis"] == repair
    assert handoff["requires_approved_fix_plan"] and handoff["requires_independent_patch_verification"]
    (root / "b.ts").write_bytes(b"function f(): number { return 12; }\n")
    assert propose_manifest_repair(db, str(root), manifest, fact, **signed_repair) == handoff
    assert (root / "b.ts").read_bytes() != source
    (root / "b.ts").write_bytes(source)
    mismatched = manifest.model_copy(deep=True)
    mismatched.commit_hash = "b" * 40
    with pytest.raises(ValueError, match="snapshot mismatch"):
        propose_manifest_repair(db, str(root), mismatched, fact, **signed_repair)
    mismatched = manifest.model_copy(deep=True)
    next(entry for entry in mismatched.files if entry.path == "b.ts").content_sha256 = digest("changed")
    with pytest.raises(ValueError, match="source not admitted"):
        propose_manifest_repair(db, str(root), mismatched, fact, **signed_repair)
    checkpoints = tmp_path / "checkpoints"
    checkpoints.mkdir()
    with db.db:
        db.db.execute("BEGIN")
        checkpoint = authority_checkpoint(db)
    (checkpoints / (owner + ".json")).write_text(canonical(checkpoint), encoding="ascii")
    (checkpoints / (owner + ".portfolio.json")).write_text(canonical(attestation), encoding="ascii")
    scan_args = {"directory": str(registries), "checkpoint_directory": str(checkpoints),
                 "owner_user_id": owner_id, "workspace": str(root), "manifest": manifest,
                 "multilingual_portfolio": True}
    envelope = analyze_scan_advisories(**scan_args)
    assert envelope["status"] == "completed" and envelope["portfolio"] == result
    assert analyze_scan_advisories(**scan_args, use_semantic_cache=True) == envelope
    assert analyze_scan_advisories(**scan_args, use_semantic_cache=True) == envelope
    view = adaptive_scan_view(envelope, owner_user_id=owner_id, repository_url=manifest.repository_url,
                              revision=manifest.commit_hash, completed=True)
    assert len(view["additional_profiles"]) == 1 and view["classification"] == "ADVISORY_ONLY"
    assert analyze_scan_advisories(**scan_args, previous=envelope) == envelope
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import Session
    from app.adaptive.scan_experience import import_completed_batch
    from uuid import uuid4
    engine = create_engine("sqlite://")
    scan_id = str(uuid4())
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE scans (id TEXT PRIMARY KEY, owner_user_id TEXT, status TEXT, repository_url TEXT, commit_hash TEXT, model_metadata JSON)"))
        conn.execute(text("INSERT INTO scans VALUES (:id,:owner,'COMPLETED',:url,:rev,:metadata)"),
                     {"id": scan_id, "owner": owner_id, "url": manifest.repository_url,
                      "rev": manifest.commit_hash, "metadata": canonical({"adaptive_analysis": envelope})})
    for profile in (VOCABULARY, TS_VOCABULARY):
        learner = LocalKnowledge(path, owner, digest(["next", profile]))
        try:
            with Session(engine) as session:
                batch = import_completed_batch(learner, session, owner_user_id=owner_id, vocabulary=profile)
                assert batch["imported"] == 1 and batch["blocked"] == 0
                component = next(r for r in result["reports"] if r.get("vocabulary", VOCABULARY) == profile)
                assert batch["results"][0]["report_digest"] == component["report_digest"]
                assert import_completed_batch(learner, session, owner_user_id=owner_id, vocabulary=profile)["selected"] == 0
                assert learner.examples("development") == []
        finally:
            learner.close()
    engine.dispose()

    # A separately committed snapshot holdout exercises the actual extractor,
    # including positive cases it cannot represent, without tuning the rule.
    from app.adaptive.holdout import enroll_custodian, holdout_statement, commit_holdout, evaluate_holdout, read_holdout
    from app.adaptive.snapshot_holdout import manifest_commitment
    custodian = Ed25519PrivateKey.generate()
    enroll_custodian(db, custodian.public_key().public_bytes_raw().hex())
    snapshots, cases = [], []
    for i in range(2):
        folder = tmp_path / f"final-snapshot-{i}"
        folder.mkdir()
        contents = {
            "positive.ts": f'// final {i}\nfunction f(): number {{ return "x"; }}\n',
            "missing.ts": f'// final {i}\nfunction f(): number {{ while (true) {{ return "x"; }} }}\n',
            "negative.ts": f'// final {i}\nfunction f(): number {{ return 1; }}\n',
            "ambiguous.ts": f'// final {i}\nfunction f() {{ return "x"; }}\n',
            "unreviewed.ts": f'// unreviewed final {i}\nfunction f(): number {{ return "x"; }}\n',
        }
        final_root, final_manifest = _git_fixture(folder, contents)
        final_manifest.repository_url = f"https://github.com/fixture/final-snapshot-{i}"
        snapshots.append((str(final_root), final_manifest))
        for filename, label, annotation, returned in (
                ("positive.ts", "positive", "number", "string"),
                ("missing.ts", "positive", "number", "string"),
                ("negative.ts", "negative", "number", "number"),
                ("ambiguous.ts", "ambiguous", "unknown", "string")):
            expected = Fact(digest(final_manifest.repository_url), final_manifest.commit_hash,
                            hashlib.sha256(contents[filename].encode()).hexdigest(), digest(filename),
                            2, annotation, returned, "sync", TS_VOCABULARY)
            cases.append(Example(expected, label, digest(["final review", i, filename]), "validation"))
    frozen = {"version": versions[-1], "proposal": result["reports"][0]["proposal"],
              "corpus": db.corpus_digest(cases), "engine_revision": "b"*40,
              "custody_evidence": digest("fixture custodian"),
              "snapshot_digest": manifest_commitment([m for _, m in snapshots])}
    statement = holdout_statement(owner=owner, **frozen)
    commitment = commit_holdout(db, **frozen, signature=custodian.sign(canonical(statement).encode("ascii")).hex())
    with pytest.raises(ValueError, match="evaluation mode mismatch"):
        evaluate_holdout(db, commitment, cases, engine_revision="b"*40)
    with pytest.raises(ValueError, match="snapshot commitment mismatch"):
        evaluate_holdout(db, commitment, cases, engine_revision="b"*40, snapshots=snapshots[:1])
    audit = evaluate_holdout(db, commitment, cases, engine_revision="b"*40, snapshots=snapshots)
    assert audit["enabled"]["tp"] == 2 and audit["enabled"]["fn"] == 2
    assert audit["enabled"]["fp"] == 0 and audit["enabled"]["tn"] == 2
    assert audit["missing_expected_observations"]["positive"] == 2
    assert audit["unreviewed_advisories"] == 2
    assert audit["disabled"]["fn"] == 4 and audit["metric_scope"] == "reviewed_cases_only"
    assert read_holdout(db, commitment) == audit
    assert db.db.execute("SELECT partition FROM registry_evidence WHERE owner=? AND kind='source' AND value=?",
        (owner, snapshots[0][1].files[-1].content_sha256)).fetchone() == ("validation",)
    with pytest.raises(ValueError, match="already evaluated"):
        evaluate_holdout(db, commitment, cases, engine_revision="b"*40, snapshots=snapshots)
    approve("disable", versions[-1])
    with db.db:
        db.db.execute("BEGIN")
        with pytest.raises(ValueError, match="current active head"):
            analyze_portfolio(db, str(root), manifest, attestation=attestation)
    db.close()


@pytest.mark.parametrize("extension,vocabulary,helper,caller", [
    ("js", "javascript-module-return/1", "export function identity(value) { return value; }",
     '/** @returns {number} */\nexport function run() { return identity("text"); }'),
    ("ts", "typescript-module-return/1", "export function identity(value: string): string { return value; }",
     'export function run(): number { return identity("text"); }'),
])
def test_ecma_module_call_summary(tmp_path, extension, vocabulary, helper, caller):
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {
        f"helper.{extension}": helper,
        f"caller.{extension}": f'import {{ identity }} from "./helper.{extension}";\n' + caller,
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("ecma-modules"))
    report = analyze_manifest(db, str(root), manifest, vocabulary=vocabulary)
    facts = validate_report(report)
    fact = next(f for f in facts if f.path_digest == digest(f"caller.{extension}"))
    assert (fact.annotation, fact.returned) == ("number", "string")
    assert fact.dependencies == ((digest(f"helper.{extension}"), hashlib.sha256(helper.encode()).hexdigest()),)
    assert report["coverage"]["complete"]
    (root / f"helper.{extension}").write_text("export function identity() { return 2; }", encoding="utf-8")
    assert analyze_manifest(db, str(root), manifest, vocabulary=vocabulary) == report
    db.close()


@pytest.mark.parametrize("caller", [
    'import { identity } from "./missing.ts"; function run(): number { return identity("x"); }',
    'import { identity } from "./helper"; function run(): number { return identity("x"); }',
    'import { identity } from "./helper.ts"; function run(): number { return identity(); }',
    'import { identity } from "./helper.ts"; function run(): number { return identity("x"); let identity = 1; }',
    'import { identity } from "./helper.ts"; function run(): number { return identity?.("x"); }',
    'function run(): number { return run(); }',
])
def test_ecma_module_uncertainty_abstains(tmp_path, caller):
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.reports import validate_report
    root, manifest = _git_fixture(tmp_path, {
        "helper.ts": "export function identity(value: string): string { return value; }",
        "caller.ts": caller,
    })
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("ecma-modules"))
    report = analyze_manifest(db, str(root), manifest, vocabulary="typescript-module-return/1")
    assert not any(f.path_digest == digest("caller.ts") for f in validate_report(report))
    assert report["coverage"]["unsupported_functions"] >= 1
    db.close()


@pytest.mark.parametrize("vocabulary", ["literal-return/1", "module-return/2"])
def test_semantic_cache_exact_equivalence_and_owner_isolation(tmp_path, vocabulary):
    from app.adaptive.repository import analyze_manifest, measure_manifest_reuse
    from app.adaptive.semantic_cache import SemanticCache
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\n",
                                           "b.py": "def g() -> int: return 1\n"})
    db = LocalKnowledge(tmp_path / "registry.db", digest("owner"), digest("cache"))
    cache = SemanticCache()
    stats = {}
    cold = analyze_manifest(db, str(root), manifest, vocabulary=vocabulary,
                            semantic_cache=cache, cache_stats=stats)
    expected = 2 if vocabulary == "literal-return/1" else 1
    assert stats == {"hits": 0, "misses": expected}
    stats = {}
    warm = analyze_manifest(db, str(root), manifest, vocabulary=vocabulary,
                            semantic_cache=cache, cache_stats=stats)
    assert warm == cold and stats == {"hits": expected, "misses": 0}
    other = LocalKnowledge(tmp_path / "other.db", digest("other-owner"), digest("cache"))
    stats = {}
    assert analyze_manifest(other, str(root), manifest, vocabulary=vocabulary,
                            semantic_cache=cache, cache_stats=stats) == cold
    assert stats == {"hits": 0, "misses": expected}
    measurement = measure_manifest_reuse(db, str(root), manifest, vocabulary=vocabulary)
    assert measurement["equivalent_reports"]
    assert measurement["cold"]["misses"] == measurement["warm"]["hits"] == expected
    assert measurement["cold"]["coverage_complete"] and measurement["warm"]["coverage_complete"]
    # Cache reuse never bypasses immutable source admission.
    manifest.files[0].content_sha256 = digest("incorrect")
    invalid = analyze_manifest(db, str(root), manifest, vocabulary=vocabulary, semantic_cache=cache)
    assert not invalid["coverage"]["complete"]
    db.close()
    other.close()


def test_semantic_cache_incremental_revision_rebind(tmp_path):
    import subprocess
    from app.adaptive.repository import analyze_manifest
    from app.adaptive.semantic_cache import SemanticCache
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\n",
                                           "b.py": "def g() -> int: return 1\n"})
    db = LocalKnowledge(tmp_path / "db", digest("owner"), digest("cache"))
    cache = SemanticCache()
    original = analyze_manifest(db, str(root), manifest, semantic_cache=cache)
    raw = b"def g() -> int: return 2\n"
    (root / "b.py").write_bytes(raw)
    subprocess.check_call(["git", "add", "b.py"], cwd=root)
    subprocess.check_call(["git", "-c", "core.hooksPath=" + __import__("os").devnull, "commit", "-qm", "update"], cwd=root)
    manifest.commit_hash = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root).decode().strip()
    for entry in manifest.files:
        if entry.path == "b.py":
            entry.content_sha256 = hashlib.sha256(raw).hexdigest()
            entry.size_bytes = len(raw)
    stats = {}
    updated = analyze_manifest(db, str(root), manifest, semantic_cache=cache, cache_stats=stats)
    assert stats == {"hits": 1, "misses": 1}
    assert updated != original and updated == analyze_manifest(db, str(root), manifest)
    assert all(f["revision"] == manifest.commit_hash for f in updated["facts"])
    db.close()


@pytest.mark.parametrize("vocabulary,raw,expected", [
    ("javascript-return/1", b'/** @returns {number} */\nfunction f() { return "x"; }\n',
     b'/** @returns {string} */\nfunction f() { return "x"; }\n'),
    ("typescript-return/1", b'export function f(): number { return "x"; }\n',
     b'export function f(): string { return "x"; }\n'),
])
def test_ecma_repair_changes_only_contract_token(vocabulary, raw, expected):
    from app.adaptive.ecma_repair import build_ecma_contract_candidate
    facts = extract_facts(raw, repository=digest("repair"), revision="a"*40,
        path_digest=digest("source"), expected_digest=hashlib.sha256(raw).hexdigest(), vocabulary=vocabulary)
    assert len(facts) == 1
    changed, diff = build_ecma_contract_candidate(raw, facts[0], "string")
    assert changed == expected and diff.startswith("--- a/source.")
    with pytest.raises(ValueError, match="changed repair evidence"):
        build_ecma_contract_candidate(raw + b"\n", facts[0], "string")


def test_ecma_repair_abstains_on_multiple_statements():
    from app.adaptive.ecma_repair import build_ecma_contract_candidate
    raw = b'function f(): number { const x = "x"; return x; }\n'
    facts = extract_facts(raw, repository=digest("repair"), revision="a"*40,
        path_digest=digest("source"), expected_digest=hashlib.sha256(raw).hexdigest(), vocabulary="typescript-return/1")
    assert facts[0].returned == "string"
    with pytest.raises(ValueError, match="direct literal return"):
        build_ecma_contract_candidate(raw, facts[0], "string")


def test_verified_repair_feedback_is_dual_signed_development_only(tmp_path):
    from app.adaptive.core import Fact, canonical
    from app.adaptive.feedback import outcome_statement, feedback_statement
    from app.adaptive.experience import verify_statement
    path = tmp_path / "feedback.db"
    owner = digest("feedback-owner")
    experiment = digest("feedback-first")
    db = LocalKnowledge(path, owner, experiment)
    dev, val = _review_keys()
    validation_key = val.public_key().public_bytes_raw().hex()
    db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(), validation_key)
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\n"})
    report = db.capture_manifest(str(root), manifest)
    fact = Fact(**report["facts"][0])
    outcome = outcome_statement(owner=owner, scope=db.scope, report=report["report_digest"],
        fact=fact.identity, original_source=fact.source_digest,
        candidate_source=digest("candidate-source"), handoff=digest("repair-handoff"),
        verification_evidence=digest("external-verification-evidence"))
    signature = val.sign(canonical(outcome).encode("ascii")).hex()
    evidence = verify_statement(validation_key, outcome, signature)
    args = {"report": report["report_digest"], "fact": fact.identity, "label": "positive",
            "partition": "development", "evidence": evidence}
    statement = feedback_statement(owner=owner, scope=db.scope, **args)
    args["signature"] = dev.sign(canonical(statement).encode("ascii")).hex()
    args["outcome"] = {"statement": outcome, "signature": signature}
    with pytest.raises(ValueError, match="development only"):
        db.record_review(**{**args, "partition": "validation"})
    with pytest.raises(ValueError, match="signature"):
        db.record_review(**{**args, "outcome": {**args["outcome"],
            "signature": dev.sign(canonical(outcome).encode("ascii")).hex()}})
    with pytest.raises(ValueError, match="identity mismatch"):
        db.record_review(**{**args, "outcome": {**args["outcome"],
            "statement": {**outcome, "original_source": digest("unrelated-source")}}})
    assert db.examples("development") == []
    receipt = db.record_review(**args)
    assert db.record_review(**args) == receipt
    assert db.examples("development") == [Example(fact, "positive", receipt, "development")]
    assert db.examples("validation") == []
    db.close()
    successor = LocalKnowledge(path, owner, digest("feedback-next"))
    assert successor.inherit_development(experiment) == 1
    assert successor.examples("development")[0].review_digest == receipt
    with successor.db:
        import json
        payload = successor.db.execute("SELECT payload FROM review_receipts WHERE id=?", (receipt,)).fetchone()[0]
        data = json.loads(payload)
        del data["outcome"]
        successor.db.execute("UPDATE review_receipts SET payload=? WHERE id=?", (canonical(data), receipt))
    with pytest.raises(ValueError, match="invalid repair outcome envelope"):
        successor.examples("development")
    successor.close()


def test_comparative_benchmark_real_git_sample(tmp_path):
    from app.cli.adaptive_benchmark import compare_sample
    root, manifest = _git_fixture(tmp_path, {"a.py": "def f() -> int: return None\n",
                                           "b.py": "def g() -> int: return 1\n"})
    measured = compare_sample(str(root), manifest.commit_hash, manifest.repository_url,
                              ["a.py", "b.py"], pairs=2)
    assert measured["equivalent_reports"] and not measured["learning_enabled"]
    assert measured["coverage"]["analyzed"] == 2 and not measured["coverage"]["complete"]
    assert all(row["uncached"]["misses"] == row["warm"]["hits"] == 2 for row in measured["pairs"])
    with pytest.raises(ValueError, match="not an immutable regular file"):
        compare_sample(str(root), manifest.commit_hash, manifest.repository_url, ["missing.py"])


@pytest.mark.parametrize("source", [
    "int = str\ndef f(x: int = None): pass\n",
    "def int(): pass\ndef f(x: int = None): pass\n",
    "def f(x: int = None, y=1): pass\n",
    "def f(x: int = object()): pass\n",
    "@decorator\ndef f(x: int = None): pass\n",
    "def f(x: 'int' = None): pass\n",
    "def f(x: int = None): pass\ndef f(x: int = 1): pass\n",
])
def test_default_argument_profile_abstains_on_unsupported_context(source):
    from app.adaptive.core import DEFAULT_ARGUMENT_VOCABULARY
    raw = source.encode()
    diagnostics = {}
    assert extract_facts(raw, repository=digest("default"), revision="a"*40,
        path_digest=digest("default.py"), expected_digest=hashlib.sha256(raw).hexdigest(),
        vocabulary=DEFAULT_ARGUMENT_VOCABULARY, diagnostics=diagnostics) == ()
    assert diagnostics["unsupported_functions"] >= 1


def test_default_argument_signed_repair_lifecycle(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.adaptive.core import Fact, canonical, DEFAULT_ARGUMENT_VOCABULARY, Rule
    from app.adaptive.experience import approval_statement, review_statement
    from app.adaptive.remediation import remediation_statement, propose_manifest_repair
    from app.adaptive.default_argument import build_default_candidate
    from app.adaptive.reports import validate_report
    owner = digest("default-owner")
    db = LocalKnowledge(tmp_path / "default.db", owner, digest("default-experiment"))
    dev, val = _review_keys()
    approver = Ed25519PrivateKey.generate()
    db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(), val.public_key().public_bytes_raw().hex())
    db.enroll_approver(approver.public_key().public_bytes_raw().hex())
    pending = []
    for partition, signer in (("development", dev), ("validation", val)):
        for i in range(2):
            suffix = f"{partition}-{i}"
            folder = tmp_path / suffix
            folder.mkdir()
            root, manifest = _git_fixture(folder, {
                "positive.py": f"# {suffix}\ndef f(x: int = None): return x\n",
                "negative.py": f"# {suffix}\ndef f(x: int = 1): return x\n",
                "ambiguous.py": f"# {suffix}\ndef f(x=None): return x\n"})
            manifest.repository_url = "https://github.com/fixture/default-" + suffix
            report = db.capture_manifest(str(root), manifest, vocabulary=DEFAULT_ARGUMENT_VOCABULARY)
            assert len(validate_report(report)) == 3
            for payload in report["facts"]:
                fact = Fact(**payload)
                label = "ambiguous" if fact.annotation == "unknown" else "negative" if fact.returned == "int" else "positive"
                args = _review_args(db, report, payload, label, partition, signer)
                if partition == "development":
                    db.record_review(**args)
                else:
                    statement = review_statement(owner=owner, scope=db.scope,
                        **{k: v for k, v in args.items() if k != "signature"})
                    pending.append((args, Example(fact, label, digest({"statement": statement,
                        "signature": args["signature"]}), partition)))
    proposal = db.propose()
    db.seal_validation(proposal, db.corpus_digest([e for _, e in pending]))
    for args, _ in pending:
        db.record_review(**args)
    qualification = db.validate(proposal)
    assert qualification["passed"]
    args = {"action": "activate", "expected_version": None, "proposal": proposal,
            "qualification": qualification["qualification_digest"], "target_version": None,
            "evidence": digest("default approval")}
    statement = approval_statement(owner=owner, scope=db.scope, **args)
    version = db.apply_approval(**args, signature=approver.sign(canonical(statement).encode("ascii")).hex())
    folder = tmp_path / "target-default"
    folder.mkdir()
    source = b"def f(x: int = None): return x\n"
    root, manifest = _git_fixture(folder, {"target.py": source.decode()})
    from app.adaptive.repository import analyze_manifest
    report = analyze_manifest(db, str(root), manifest, version=version)
    fact = validate_report(report)[0]
    assert report["advisories"][0]["fact"] == fact.identity
    assert not Rule((("returned", "none"),)).matches(fact)
    args = {"version": version, "proposal": proposal, "intended_type": "none",
            "evidence": digest("reviewed default contract")}
    statement = remediation_statement(owner=owner, fact=fact.identity,
        action="align-default-argument-annotation", **args)
    raw = canonical(statement).encode("ascii")
    with pytest.raises(ValueError, match="signature"):
        propose_manifest_repair(db, str(root), manifest, fact, **args, signature=dev.sign(raw).hex())
    candidate = build_default_candidate(source, fact, "none")
    assert candidate == b"def f(x: None = None): return x\n"
    with pytest.raises(ValueError, match="changed"):
        build_default_candidate(source + b"\n", fact, "none")
    handoff = propose_manifest_repair(db, str(root), manifest, fact, **args, signature=val.sign(raw).hex())
    assert handoff["requires_independent_patch_verification"] and handoff["requires_approved_fix_plan"]
    assert handoff["hypothesis"]["candidate_source_digest"] == hashlib.sha256(candidate).hexdigest()
    assert (root / "target.py").read_bytes() == source
    db.close()


def test_paired_improvement_rejects_noop_regression_and_single_repository():
    from app.adaptive.core import Rule
    from app.adaptive.improvement import compare_rules
    validation = corpus("validation", "paired")
    incumbent = Rule((("function", "sync"), ("returned", "none")))
    candidate = synthesize(corpus("development", "paired-dev"))
    report = compare_rules(incumbent, candidate, validation)
    assert report["accepted"] and report["corrected_cases"] >= 2
    assert report["regressed_cases"] == 0
    assert report["f1_gain"] >= .05
    assert not compare_rules(candidate, candidate, validation)["accepted"]
    assert not compare_rules(candidate, incumbent, validation)["accepted"]
    same_repo = [replace(e, fact=replace(e.fact, repository=digest("one")))
                 if i != 2 else e for i, e in enumerate(validation)]
    assert not compare_rules(incumbent, candidate, same_repo)["accepted"]


@pytest.mark.parametrize("incompatible_prior_label,inherit_prior", [
    (False, True), (False, False), (True, False),
])
def test_signed_successor_requires_measured_gain_and_preserves_incumbent(
        tmp_path, incompatible_prior_label, inherit_prior):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.adaptive.core import Fact, canonical
    from app.adaptive.experience import approval_statement, review_statement
    from app.adaptive.improvement import compare_qualified
    owner = digest("improvement-owner")
    dev, val = _review_keys()
    approver = Ed25519PrivateKey.generate()
    path = tmp_path / "improvement.db"

    def qualify_profile(name, narrow, baseline, *, incompatible_prior_label=False,
                        inherit_from=None):
        db = LocalKnowledge(path, owner, digest(name))
        db.enroll_reviewers(dev.public_key().public_bytes_raw().hex(), val.public_key().public_bytes_raw().hex())
        db.enroll_approver(approver.public_key().public_bytes_raw().hex())
        if inherit_from is not None:
            assert db.inherit_development(digest(inherit_from)) > 0
        pending = []
        for partition, signer in (("development", dev), ("validation", val)):
            for i in range(2):
                suffix = f"{name}-{partition}-{i}"
                folder = tmp_path / suffix
                folder.mkdir()
                bodies = {"positive.py": "def f() -> int: return None",
                          "negative.py": "def f() -> int: return 1",
                          "negative2.py": "def f() -> None: return None",
                          "ambiguous.py": "def f(): return None"}
                if narrow:
                    bodies["negative3.py"] = ("def f() -> str: return None"
                        if incompatible_prior_label else "def f() -> str: return 1")
                else:
                    bodies["positive2.py"] = "def f() -> str: return None"
                    bodies["negative3.py"] = "def f() -> str: return 1"
                root, manifest = _git_fixture(folder, {k: f"# {suffix}\n{v}\n"
                    for k, v in bodies.items()})
                manifest.repository_url = "https://github.com/fixture/" + suffix
                # Use direct literal extraction; active rule has identical vocabulary.
                report = db.capture_manifest(str(root), manifest, version=baseline)
                for item in report["facts"]:
                    f = Fact(**item)
                    label = ("ambiguous" if f.annotation == "unknown" else
                             "positive" if f.annotation in ({"int"} if narrow else {"int", "str"})
                             and f.returned == "none" else "negative")
                    args = _review_args(db, report, item, label, partition, signer)
                    if partition == "development":
                        db.record_review(**args)
                    else:
                        statement = review_statement(owner=owner, scope=db.scope,
                            **{k: v for k, v in args.items() if k != "signature"})
                        pending.append((args, Example(f, label, digest({"statement": statement,
                            "signature": args["signature"]}), partition)))
        proposal = db.propose()
        db.seal_validation(proposal, db.corpus_digest([e for _, e in pending]))
        for args, _ in pending:
            db.record_review(**args)
        q = db.validate(proposal)
        assert q["passed"]
        return db, proposal, q["qualification_digest"]

    def approve(db, action, baseline, proposal, qualification, evidence):
        args = {"action": action, "expected_version": baseline, "proposal": proposal,
                "qualification": qualification, "target_version": None, "evidence": evidence}
        statement = approval_statement(owner=owner, scope=db.scope, **args)
        return db.apply_approval(**args, signature=approver.sign(canonical(statement).encode("ascii")).hex())

    first, proposal, qualification = qualify_profile("first", True, None,
        incompatible_prior_label=incompatible_prior_label)
    baseline = approve(first, "activate", None, proposal, qualification, digest("initial"))
    first.close()
    second, proposal, qualification = qualify_profile("second", False, baseline,
        inherit_from="first" if inherit_prior else None)
    with second.db:
        second.db.execute("BEGIN")
        comparison = compare_qualified(second, scope=second.scope, proposal=proposal,
            qualification=qualification, baseline_version=baseline)
        legacy = compare_qualified(second, scope=second.scope, proposal=proposal,
            qualification=qualification, baseline_version=baseline, retain_development=False)
        prior_policy = compare_qualified(second, scope=second.scope, proposal=proposal,
            qualification=qualification, baseline_version=baseline, require_inheritance=False)
    assert legacy["accepted"] and comparison["corrected_cases"] == 2
    assert comparison["policy"] == "paired-reviewed-improvement/3"
    assert prior_policy["accepted"] == (not incompatible_prior_label)
    with pytest.raises(ValueError, match="significant improvement"):
        approve(second, "advance", baseline, proposal, qualification, prior_policy["comparison_digest"])
    assert second._registry_version(None)[0] == baseline
    assert comparison["inheritance"]["missing_examples"] == (
        0 if inherit_prior else comparison["inheritance"]["prior_examples"])
    with pytest.raises(ValueError, match="significant improvement"):
        approve(second, "advance", baseline, proposal, qualification, legacy["comparison_digest"])
    assert second._registry_version(None)[0] == baseline
    if incompatible_prior_label:
        assert not comparison["accepted"]
        assert comparison["retention"]["regressed_cases"] == 2
        with pytest.raises(ValueError, match="significant improvement"):
            approve(second, "advance", baseline, proposal, qualification, comparison["comparison_digest"])
        assert second._registry_version(None)[0] == baseline
        assert second.verify_scan_version(baseline) == baseline
        second.close()
        return
    assert comparison["retention"]["regressed_cases"] == 0
    if not inherit_prior:
        assert not comparison["accepted"]
        with pytest.raises(ValueError, match="significant improvement"):
            approve(second, "advance", baseline, proposal, qualification, comparison["comparison_digest"])
        assert second._registry_version(None)[0] == baseline
        second.close()
        return
    assert comparison["accepted"]
    with pytest.raises(ValueError, match="significant improvement"):
        approve(second, "advance", baseline, proposal, qualification, digest("wrong-comparison"))
    assert second._registry_version(None)[0] == baseline
    version = approve(second, "advance", baseline, proposal, qualification, comparison["comparison_digest"])
    assert not second.db.in_transaction
    assert second.verify_scan_version(version) == version
    assert not second.db.in_transaction
    with second.db:
        second.db.execute("BEGIN")
        assert second.verify_scan_version(version) == version
        assert second.db.in_transaction
    with pytest.raises(ValueError):
        second.verify_scan_version(version + 1000)
    assert not second.db.in_transaction
    second.close()
    reader = LocalKnowledge(path, owner, digest("reader"), read_only=True)
    assert reader.verify_scan_version(version) == version
    assert not reader.db.in_transaction
    reader.close()
    third, proposal, qualification = qualify_profile("third", False, version, inherit_from="second")
    with third.db:
        third.db.execute("BEGIN")
        comparison = compare_qualified(third, scope=third.scope, proposal=proposal,
            qualification=qualification, baseline_version=version)
    assert not comparison["accepted"] and comparison["f1_gain"] == 0
    assert comparison["inheritance"]["missing_examples"] == 0
    assert comparison["inheritance"]["prior_examples"] > 12
    with pytest.raises(ValueError, match="significant improvement"):
        approve(third, "advance", version, proposal, qualification, comparison["comparison_digest"])
    assert third._registry_version(None)[0] == version
    assert third.verify_scan_version(version) == version
    third.close()

def test_retention_rejects_regression_on_prior_development_despite_new_gain():
    from app.adaptive.core import Rule
    from app.adaptive.improvement import compare_rules, retention_metrics
    # Independent synthetic cohorts: the new candidate corrects two reviewed
    # cases, but loses a previously supported behavior on the development set.
    old = Rule((("function", "sync"), ("returned", "none")))
    new = synthesize(corpus("development", "retention-new-dev"))
    validation = corpus("validation", "retention-new-val")
    assert compare_rules(old, new, validation)["accepted"]
    prior = corpus("development", "retention-old-dev")
    # Explicitly reviewed prior positive with a different declared primitive.
    prior[0] = replace(prior[0], fact=replace(prior[0].fact, annotation="str"))
    assert old.matches(prior[0].fact) and not new.matches(prior[0].fact)
    result = retention_metrics(old, new, prior)
    assert result["regressed_cases"] >= 1
    assert result["reviewed_cases"] == len(prior)


def test_learning_cycle_reports_full_development_capacity_without_import(monkeypatch):
    from app.adaptive import cycle
    from app.adaptive.core import VOCABULARY
    from types import SimpleNamespace
    from app.adaptive.scan_bridge import scan_owner_scope
    from uuid import uuid4
    owner = str(uuid4())
    evidence = corpus("development", "capacity-fixture")
    monkeypatch.setattr(cycle, "MAX_EXAMPLES", len(evidence))
    monkeypatch.setattr(cycle, "_read_state", lambda *_: (evidence, [], None, None, None))
    def no_import(*args, **kwargs):
        pytest.fail("full development corpus must not import more scans")
    monkeypatch.setattr(cycle, "import_completed_batch", no_import)
    knowledge = SimpleNamespace(owner=scan_owner_scope(owner), experiment=digest("capacity"),
                                propose=lambda: None)
    result = cycle.advance_learning_cycle(knowledge, None, owner_user_id=owner, vocabulary=VOCABULARY)
    assert result["status"] == "development_capacity_exhausted"
    assert result["development_capacity_remaining"] == 0
    knowledge.propose = lambda: digest("qualified-proposal")
    result = cycle.advance_learning_cycle(knowledge, None, owner_user_id=owner, vocabulary=VOCABULARY)
    assert result["status"] == "awaiting_validation_seal"
    assert result["proposal"] == digest("qualified-proposal")
