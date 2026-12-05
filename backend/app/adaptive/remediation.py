"""Source-bound, reviewer-authorized repair hypotheses, never executable patches.

The established PatchService still requires an independently confirmed finding.
A learned return mismatch does not by itself establish the intended contract.
This narrow candidate may only adjust a directly observed literal-return
annotation when the validator independently attests the intended type.
"""
import ast
import difflib
import hashlib

from app.adaptive.core import (VOCABULARY, FLOW_VOCABULARY, HARDENED_FLOW_VOCABULARY,
                               MAX_SOURCE, JS_VOCABULARY, TS_VOCABULARY, DEFAULT_ARGUMENT_VOCABULARY,
                               _check_hex, _literal, digest, extract_facts)
from app.adaptive.experience import verify_statement
from app.adaptive.keyring import load_history, key_for

_TYPES = {"int": "int", "float": "float", "str": "str", "bool": "bool", "none": "None"}
_ALLOWED = {VOCABULARY, FLOW_VOCABULARY, HARDENED_FLOW_VOCABULARY}


def remediation_statement(*, owner, version, proposal, fact, intended_type, evidence, epoch=None,
                          action="align-literal-return-annotation"):
    for identity in (owner, proposal, fact, evidence):
        _check_hex(identity)
    if type(version) is not int or not 1 <= version < 2**63:
        raise ValueError("invalid remediation version")
    if action not in {"align-literal-return-annotation", "align-ecma-return-contract",
                      "align-default-argument-annotation"}:
        raise ValueError("unsupported repair action")
    types = _TYPES if action != "align-ecma-return-contract" else {
        "number", "string", "boolean", "null", "undefined"}
    if intended_type not in types:
        raise ValueError("unsupported intended type")
    if epoch is not None and (type(epoch) is not int or not 1 <= epoch <= 32):
        raise ValueError("invalid key epoch")
    return {"type": "repolens-adaptive-repair-review/1", "owner": owner,
            "version": version, "proposal": proposal, "fact": fact,
            "intended_type": intended_type, "action": action,
            "evidence": evidence, "epoch": epoch}


def _authorize(knowledge, fact, *, version, proposal, intended_type, evidence, signature, epoch, action):
    if knowledge.experiment is None:
        raise ValueError("managed experiment required")
    statement = remediation_statement(owner=knowledge.owner, version=version, proposal=proposal,
        fact=fact.identity, intended_type=intended_type, evidence=evidence, epoch=epoch, action=action)
    # This API is intended for a fresh read-only operator session.
    if knowledge.db.in_transaction:
        raise ValueError("repair requires an independent read snapshot")
    knowledge.db.execute("BEGIN")
    try:
        knowledge.verify_scan_version(version)
        if knowledge._registry_version(None)[0] != version:
            raise ValueError("repair requires current approved knowledge")
        key = key_for(load_history(knowledge), "validation", epoch, current=True)
        review = verify_statement(key, statement, signature)
        evaluation = knowledge.evaluate([fact], version)
        if evaluation.get("proposal") != proposal or not evaluation["advisories"]:
            raise ValueError("repair requires qualified matching advisory")
    finally:
        knowledge.db.rollback()

    return review


def propose_annotation_repair(knowledge, source, fact, *, version, proposal, intended_type,
                              evidence, signature, epoch=None):
    """Construct a bounded diff after a signed contract review and source recheck.

    The result is NOT a PatchProposal, cannot be applied by this module, and
    remains subject to independent confirmation, approved planning, and the
    existing patch verification gates.
    """
    if fact.vocabulary == DEFAULT_ARGUMENT_VOCABULARY:
        from app.adaptive.default_argument import propose_default_repair
        return propose_default_repair(knowledge, source, fact, version=version, proposal=proposal,
            intended_type=intended_type, evidence=evidence, signature=signature, epoch=epoch)
    if fact.vocabulary in {JS_VOCABULARY, TS_VOCABULARY}:
        from app.adaptive.ecma_repair import propose_ecma_repair
        return propose_ecma_repair(knowledge, source, fact, version=version, proposal=proposal,
            intended_type=intended_type, evidence=evidence, signature=signature, epoch=epoch)
    if (not isinstance(source, bytes) or len(source) > MAX_SOURCE
            or fact.vocabulary not in _ALLOWED or fact.dependencies
            or fact.annotation not in _TYPES or fact.returned not in _TYPES
            or fact.annotation == fact.returned or intended_type != fact.returned
            or hashlib.sha256(source).hexdigest() != fact.source_digest):
        raise ValueError("unsupported or changed repair evidence")
    review = _authorize(knowledge, fact, version=version, proposal=proposal,
                        intended_type=intended_type, evidence=evidence, signature=signature,
                        epoch=epoch, action="align-literal-return-annotation")

    observed = extract_facts(source, repository=fact.repository, revision=fact.revision,
        path_digest=fact.path_digest, expected_digest=fact.source_digest, vocabulary=fact.vocabulary)
    if fact not in observed:
        raise ValueError("repair fact not reproducible")
    text = source.decode("utf-8")
    if "\r" in text or "\x00" in text or not text.endswith("\n"):
        raise ValueError("unsupported source encoding or line endings")
    tree = ast.parse(text)
    candidates = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.decorator_list or getattr(node, "type_params", ()):
            continue
        args = node.args
        if args.posonlyargs or args.args or args.kwonlyargs or args.vararg or args.kwarg:
            continue
        if len(node.body) != 1 or not isinstance(node.body[0], ast.Return):
            continue
        returned = node.body[0]
        if returned.lineno != fact.line or not isinstance(returned.value, ast.Constant):
            continue
        declared = (node.returns.id if isinstance(node.returns, ast.Name) else
                    "none" if isinstance(node.returns, ast.Constant) and node.returns.value is None else "unknown")
        if declared == fact.annotation and _literal(returned.value) == fact.returned:
            candidates.append(node)
    if len(candidates) != 1:
        raise ValueError("repair requires one direct literal return")
    node = candidates[0]
    # Restrict module initialization to simple function definitions and docstrings.
    # Unknown aliases or dynamic binding changes require maintainer investigation.
    names = []
    for item in tree.body:
        if isinstance(item, ast.FunctionDef) and not item.decorator_list and not getattr(item, "type_params", ()):
            names.append(item.name)
        elif isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant) and isinstance(item.value.value, str):
            continue
        else:
            raise ValueError("unsupported module initialization")
    if len(names) != len(set(names)) or set(names) & set(_TYPES):
        raise ValueError("ambiguous module binding")
    annotation = node.returns
    if annotation.lineno != annotation.end_lineno:
        raise ValueError("unsupported annotation span")
    lines = source.splitlines(keepends=True)
    index = annotation.lineno - 1
    original = lines[index]
    start, end = annotation.col_offset, annotation.end_col_offset
    if original[start:end] != _TYPES[fact.annotation].encode("ascii"):
        raise ValueError("annotation token mismatch")
    replacement = _TYPES[intended_type].encode("ascii")
    lines[index] = original[:start] + replacement + original[end:]
    changed = b"".join(lines)
    if len(changed) > MAX_SOURCE:
        raise ValueError("repair source budget exceeded")
    parsed = ast.parse(changed.decode("utf-8"))
    node.returns = ast.parse(_TYPES[intended_type], mode="eval").body
    if ast.dump(tree, include_attributes=False) != ast.dump(parsed, include_attributes=False):
        raise ValueError("repair changed unrelated syntax")
    diff = "".join(difflib.unified_diff(text.splitlines(keepends=True),
        changed.decode("utf-8").splitlines(keepends=True), fromfile="a/source.py",
        tofile="b/source.py", n=0))
    if not diff or len(diff.encode("utf-8")) > 4096:
        raise ValueError("repair diff budget exceeded")
    report = {"classification": "REPAIR_HYPOTHESIS_ONLY",
        "verification": "STRUCTURAL_CHECK_ONLY", "requires_confirmed_finding": True,
        "requires_maintainer_approval": True, "version": version, "proposal": proposal,
        "fact": fact.identity, "review": review, "source_digest": fact.source_digest,
        "candidate_source_digest": hashlib.sha256(changed).hexdigest(),
        "path_digest": fact.path_digest, "diff": diff,
        "limitation": "Changing a return annotation can alter the public contract; caller compatibility and intent require independent verification."}
    return {**report, "report_digest": digest(report)}


def propose_manifest_repair(knowledge, repo_dir, manifest, fact, **attestation):
    """Bind a reviewed hypothesis to an admitted immutable Git blob.

    This is an operator-local evidence handoff, not a canonical PatchProposal.
    The caller supplies an authorized repository manifest. No worktree content
    is read, and no file is created or modified by this function.
    """
    import re
    import subprocess
    from app.adaptive.core import REVISION, source_suffixes
    from app.adaptive.repository import MAX_MANIFEST_FILES
    from app.ingestion.git_inventory import GitInventory, InventoryBound

    revision = manifest.commit_sha or manifest.commit_hash
    if (not isinstance(revision, str) or not REVISION.fullmatch(revision)
            or manifest.commit_hash != revision or revision != fact.revision
            or digest(manifest.repository_url) != fact.repository
            or len(manifest.files) > MAX_MANIFEST_FILES):
        raise ValueError("repair manifest snapshot mismatch")
    entries = [entry for entry in manifest.files if digest(entry.path) == fact.path_digest]
    if len(entries) != 1:
        raise ValueError("repair source absent or ambiguous in manifest")
    entry = entries[0]
    path = entry.path
    if (not re.fullmatch(r"[A-Za-z0-9_./-]+", path) or
            any(part in {"", ".", ".."} for part in path.split("/"))
            or not path.endswith(source_suffixes(fact.vocabulary))
            or sum(other.path.casefold() == path.casefold() for other in manifest.files) != 1
            or entry.is_binary or entry.skipped_reason is not None
            or entry.content_sha256 != fact.source_digest
            or not 0 <= entry.size_bytes <= MAX_SOURCE):
        raise ValueError("repair source not admitted")
    inventory = GitInventory(repo_dir, timeout=2.0)
    try:
        tree = inventory.root_tree(revision)
        item = inventory.path_entry(tree, path)
        if item is None or item.kind != "blob" or item.mode not in {"100644", "100755"}:
            raise ValueError("repair source is not a regular immutable blob")
        raw = inventory.read_object(item.object_id, kind="blob", max_bytes=entry.size_bytes)
    except (InventoryBound, OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("repair snapshot unavailable") from exc
    finally:
        inventory.close()
    if len(raw) != entry.size_bytes or hashlib.sha256(raw).hexdigest() != fact.source_digest:
        raise ValueError("repair source identity mismatch")
    hypothesis = propose_annotation_repair(knowledge, raw, fact, **attestation)
    payload = {"classification": "REPAIR_EVIDENCE_HANDOFF_ONLY",
        "repository": fact.repository, "revision": revision, "target_path": path,
        "path_digest": fact.path_digest, "original_source_digest": fact.source_digest,
        "hypothesis": hypothesis,
        "requires_confirmed_finding": True, "requires_approved_fix_plan": True,
        "requires_independent_patch_verification": True}
    return {**payload, "handoff_digest": digest(payload)}
