"""Two consecutive signed adaptive learning cycles on controlled fixtures.

These are synthetic lifecycle mechanics, not independent accuracy evidence.
Every reviewer and approver key is generated in memory for this test.
"""
import hashlib
import os
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.adaptive.core import (
    Example,
    Fact,
    LocalKnowledge,
    VOCABULARY,
    canonical,
    digest,
    extract_facts,
)
from app.adaptive.cycle import advance_learning_cycle
from app.adaptive.experience import approval_statement, review_statement
from app.ingestion.schemas import AnalysisScope, FileEntry, RepositoryManifest

OWNER_USER_ID = "synthetic-lifecycle-owner"
POSITIVE_INT = "def f() -> int:\n    return None\n"
NEGATIVE_INT = "def f() -> int:\n    return 1\n"
POSITIVE_STR = "def f() -> str:\n    return None\n"
NEGATIVE_STR = "def f() -> str:\n    return 'x'\n"
AMBIGUOUS = "def f():\n    return None\n"


def _fixture(base, name, entries):
    root = base / name
    root.mkdir(parents=True, exist_ok=False)
    prefix = f"# lifecycle fixture {name}\n"
    file_entries = []
    for filename, body in entries.items():
        raw = (prefix + body).encode("utf-8")
        (root / filename).write_bytes(raw)
        file_entries.append(
            FileEntry(path=filename, language="python", size_bytes=len(raw),
                      content_sha256=hashlib.sha256(raw).hexdigest())
        )
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1")
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args], env=env,
                                       text=True, timeout=60).strip()
    git("init", "-q")
    git("config", "user.email", "synthetic@example.invalid")
    git("config", "user.name", "Synthetic Lifecycle Fixture")
    git("config", "core.autocrlf", "false")
    git("add", ".")
    git("commit", "-qm", "synthetic lifecycle fixture")
    revision = git("rev-parse", "HEAD")
    manifest = RepositoryManifest(
        repository_url=f"https://example.invalid/synthetic/{name}",
        commit_hash=revision,
        commit_sha=revision,
        files=file_entries,
        total_files=len(file_entries),
        total_size_bytes=sum(entry.size_bytes for entry in file_entries),
        analysis_scope=AnalysisScope(),
    )
    return root, manifest


def _label(fact):
    if fact["annotation"] == "unknown":
        return "ambiguous"
    return "positive" if fact["returned"] == "none" else "negative"


def _review_args(db, report, fact, label, partition, signer):
    identity = Fact(**fact).identity
    payload = {
        "report": report["report_digest"],
        "fact": identity,
        "label": label,
        "partition": partition,
        "evidence": digest(["lifecycle-review", report["report_digest"], identity]),
    }
    statement = review_statement(owner=db.owner, scope=db.scope, **payload)
    return {
        **payload,
        "signature": signer.sign(canonical(statement).encode("ascii")).hex(),
    }


def _receipt(db, args):
    payload = {key: value for key, value in args.items() if key != "signature"}
    statement = review_statement(owner=db.owner, scope=db.scope, **payload)
    return digest({"statement": statement, "signature": args["signature"]})


def _capture(base, name, entries, db, partition, signer, *, record):
    root, manifest = _fixture(base, name, entries)
    report = db.capture_manifest(str(root), manifest)
    args_list = []
    examples = []
    for fact in report["facts"]:
        label = _label(fact)
        args = _review_args(db, report, fact, label, partition, signer)
        args_list.append(args)
        if record:
            db.record_review(**args)
        else:
            examples.append(Example(Fact(**fact), label, _receipt(db, args), partition))
    return report, args_list, examples


def _approval(db, signer, action, expected_version, proposal, qualification, evidence):
    statement = approval_statement(
        owner=db.owner,
        scope=db.scope,
        action=action,
        expected_version=expected_version,
        proposal=proposal,
        qualification=qualification,
        target_version=None,
        evidence=evidence,
    )
    return db.apply_approval(
        action=action,
        expected_version=expected_version,
        proposal=proposal,
        qualification=qualification,
        target_version=None,
        evidence=evidence,
        signature=signer.sign(canonical(statement).encode("ascii")).hex(),
    )


def _prepare_cycle(db, base, development_key, validation_key, prefix):
    for index in range(2):
        _capture(
            base,
            f"{prefix}-dev-{index}",
            {
                "positive.py": POSITIVE_INT,
                "negative.py": NEGATIVE_INT,
                "ambiguous.py": AMBIGUOUS,
            },
            db,
            "development",
            development_key,
            record=True,
        )
    proposal = db.propose()
    assert proposal
    validation_args = []
    validation_examples = []
    for index in range(2):
        _, args_list, examples = _capture(
            base,
            f"{prefix}-val-{index}",
            {
                "positive.py": POSITIVE_INT,
                "negative.py": NEGATIVE_INT,
                "ambiguous.py": AMBIGUOUS,
            },
            db,
            "validation",
            validation_key,
            record=False,
        )
        validation_args.extend(args_list)
        validation_examples.extend(examples)
    db.seal_validation(proposal, db.corpus_digest(validation_examples))
    for args in validation_args:
        db.record_review(**args)
    report = db.validate(proposal)
    assert report["passed"]
    return proposal, report


def _prepare_union_successor(db, base, development_key, validation_key, predecessor):
    assert db.inherit_development(predecessor) == 6
    for index in range(2):
        _capture(
            base,
            f"union-dev-{index}",
            {
                "positive.py": POSITIVE_STR,
                "negative.py": NEGATIVE_STR,
                "ambiguous.py": AMBIGUOUS,
            },
            db,
            "development",
            development_key,
            record=True,
        )
    proposal = db.propose()
    assert proposal
    validation_args = []
    validation_examples = []
    for index in range(2):
        _, args_list, examples = _capture(
            base,
            f"union-val-{index}",
            {
                "positive_str.py": POSITIVE_STR,
                "positive_int.py": POSITIVE_INT,
                "negative_str.py": NEGATIVE_STR,
                "negative_int.py": NEGATIVE_INT,
                "ambiguous.py": AMBIGUOUS,
            },
            db,
            "validation",
            validation_key,
            record=False,
        )
        validation_args.extend(args_list)
        validation_examples.extend(examples)
    db.seal_validation(proposal, db.corpus_digest(validation_examples))
    for args in validation_args:
        db.record_review(**args)
    report = db.validate(proposal)
    assert report["passed"]
    return proposal, report


def test_two_signed_cycles_inherit_advance_and_preserve_incumbent(tmp_path, monkeypatch):
    from app.adaptive.scan_bridge import scan_owner_scope

    path = tmp_path / "registry.sqlite3"
    owner = scan_owner_scope(OWNER_USER_ID)
    development_key = Ed25519PrivateKey.generate()
    validation_key = Ed25519PrivateKey.generate()
    approver = Ed25519PrivateKey.generate()

    def public(key):
        return key.public_key().public_bytes_raw().hex()

    first = LocalKnowledge(path, owner, digest("lifecycle-experiment-1"))
    first.enroll_reviewers(public(development_key), public(validation_key))
    first.enroll_approver(public(approver))
    proposal_one, qualification_one = _prepare_cycle(
        first, tmp_path, development_key, validation_key, "cycle1"
    )
    state = advance_learning_cycle(
        first, None, owner_user_id=OWNER_USER_ID, vocabulary=VOCABULARY
    )
    assert state["status"] == "awaiting_signed_approval"
    version_one = _approval(
        first,
        approver,
        "activate",
        None,
        proposal_one,
        qualification_one["qualification_digest"],
        digest("synthetic activate cycle one"),
    )
    assert first.evaluate([])["version"] == version_one
    assert advance_learning_cycle(
        first, None, owner_user_id=OWNER_USER_ID, vocabulary=VOCABULARY
    )["status"] == "active"

    second = LocalKnowledge(path, owner, digest("lifecycle-experiment-2"))
    proposal_two, qualification_two = _prepare_union_successor(
        second, tmp_path, development_key, validation_key,
        digest("lifecycle-experiment-1"),
    )
    second_state = advance_learning_cycle(
        second, None, owner_user_id=OWNER_USER_ID, vocabulary=VOCABULARY
    )
    assert second_state["status"] == "awaiting_signed_advance"
    comparison = second_state["comparison"]
    assert comparison["accepted"] is True
    assert comparison["corrected_cases"] >= 2
    assert comparison["corrected_repositories"] >= 2
    assert comparison["regressed_cases"] == 0
    assert comparison["retention"]["regressed_cases"] == 0
    assert comparison["inheritance"]["missing_examples"] == 0
    assert comparison["inheritance"]["inherited_examples"] == 6

    version_two = _approval(
        second,
        approver,
        "advance",
        version_one,
        proposal_two,
        qualification_two["qualification_digest"],
        comparison["comparison_digest"],
    )
    assert version_two > version_one
    assert second.evaluate([])["version"] == version_two
    retained_target = Fact(
        **{
            "repository": digest("retained-target"),
            "revision": "a" * 40,
            "path_digest": digest("retained-target.py"),
            "source_digest": digest("retained-target-source"),
            "line": 1,
            "vocabulary": VOCABULARY,
            "annotation": "str",
            "returned": "none",
            "function": "sync",
            "dependencies": [],
        }
    )
    assert second.evaluate([retained_target])["advisories"]

    third = LocalKnowledge(path, owner, digest("lifecycle-experiment-3"))
    assert third.inherit_development(digest("lifecycle-experiment-2")) == 12
    proposal_three = third.propose()
    assert proposal_three
    validation_args = []
    validation_examples = []
    for index in range(2):
        _, args_list, examples = _capture(
            tmp_path,
            f"incumbent-val-{index}",
            {
                "positive_str.py": POSITIVE_STR,
                "positive_int.py": POSITIVE_INT,
                "negative_str.py": NEGATIVE_STR,
                "negative_int.py": NEGATIVE_INT,
                "ambiguous.py": AMBIGUOUS,
            },
            third,
            "validation",
            validation_key,
            record=False,
        )
        validation_args.extend(args_list)
        validation_examples.extend(examples)
    third.seal_validation(proposal_three, third.corpus_digest(validation_examples))
    for args in validation_args:
        third.record_review(**args)
    assert third.validate(proposal_three)["passed"]
    incumbent_state = advance_learning_cycle(
        third, None, owner_user_id=OWNER_USER_ID, vocabulary=VOCABULARY
    )
    assert incumbent_state["status"] == "no_significant_improvement"
    assert incumbent_state["comparison"]["accepted"] is False
    with pytest.raises(ValueError, match="significant improvement not established"):
        _approval(
            third,
            approver,
            "advance",
            version_two,
            proposal_three,
            third.validate(proposal_three)["qualification_digest"],
            digest("forged improvement evidence"),
        )
    assert second.evaluate([])["version"] == version_two
    assert second.evaluate([retained_target])["advisories"]

    first.close()
    second.close()
    third.close()

    # Bounded capacity fails closed and never silently truncates observations.
    import app.adaptive.core as core

    capacity = LocalKnowledge(tmp_path / "capacity.sqlite3", digest("capacity-owner"))
    monkeypatch.setattr(core, "MAX_EXAMPLES", 2)
    def fact(serial):
        source = f"# capacity {serial}\ndef f() -> int:\n    return None\n".encode()
        return extract_facts(
            source,
            repository=digest(f"capacity-repo-{serial}"),
            revision="a" * 40,
            path_digest=digest("capacity.py"),
            expected_digest=hashlib.sha256(source).hexdigest(),
        )[0]
    capacity.record(Example(fact(0), "positive", digest("capacity-0"), "development"))
    capacity.record(Example(fact(1), "positive", digest("capacity-1"), "development"))
    with pytest.raises(ValueError, match="example budget exceeded"):
        capacity.record(Example(fact(2), "positive", digest("capacity-2"), "development"))
    assert len(capacity.examples("development")) == 2
    capacity.close()
