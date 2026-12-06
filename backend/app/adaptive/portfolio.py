"""Explicitly approved composition of independently qualified profiles.

Historical versions are selected only by a current, head-bound approval.
No finding confirmation, knowledge mutation or target execution occurs.
"""
import json
import time
from pathlib import Path

from app.ingestion.manifest import _is_link_or_reparse_point
from app.adaptive.core import _check_hex, digest, file_counter, VOCABULARY
from app.adaptive.experience import verify_statement
from app.adaptive.keyring import load_history, key_for
from app.adaptive.repository import analyze_manifest, DEADLINE_SECONDS
from app.adaptive.reports import validate_report

MAX_PROFILES = 3


def portfolio_statement(*, owner, head, versions, epoch, evidence):
    _check_hex(owner)
    _check_hex(evidence)
    if type(head) is not int or not 1 <= head < 2**63:
        raise ValueError("invalid portfolio head")
    if (not isinstance(versions, list) or not 1 <= len(versions) <= MAX_PROFILES
            or any(type(v) is not int or not 1 <= v <= head for v in versions)
            or versions != sorted(set(versions)) or head not in versions):
        raise ValueError("invalid portfolio versions")
    if epoch is not None and (type(epoch) is not int or not 1 <= epoch <= 32):
        raise ValueError("invalid portfolio epoch")
    return {"type": "repolens-adaptive-portfolio/1", "owner": owner, "head": head,
            "versions": versions, "epoch": epoch, "evidence": evidence}


def analyze_portfolio(knowledge, workspace, manifest, *, attestation, semantic_cache=None, cache_stats=None):
    if knowledge.experiment is None or not knowledge.db.in_transaction:
        raise ValueError("managed read snapshot required")
    knowledge._require_unrevoked()
    if not isinstance(attestation, dict) or set(attestation) != {
            "head", "versions", "epoch", "evidence", "signature"}:
        raise ValueError("invalid portfolio attestation")
    statement = portfolio_statement(owner=knowledge.owner,
        **{k: v for k, v in attestation.items() if k != "signature"})
    current = knowledge._registry_version(None)
    if current is None or current[0] != statement["head"] or current[2] is None:
        raise ValueError("portfolio requires current active head")
    key = key_for(load_history(knowledge), "approval", statement["epoch"], current=True)
    identity = verify_statement(key, statement, attestation["signature"])
    families = set()
    for version in statement["versions"]:
        knowledge.verify_scan_version(version)
        vocabulary = knowledge.version_vocabulary(version)
        if vocabulary is None or file_counter(vocabulary) in families:
            raise ValueError("portfolio requires distinct active language profiles")
        families.add(file_counter(vocabulary))
    deadline = time.monotonic() + DEADLINE_SECONDS
    reports = []
    order = [statement["head"], *(v for v in statement["versions"] if v != statement["head"])]
    for version in order:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("portfolio time budget exceeded")
        report = analyze_manifest(knowledge, workspace, manifest, version=version,
                                  deadline_seconds=remaining, semantic_cache=semantic_cache,
                                  cache_stats=cache_stats)
        validate_report(report)
        reports.append(report)
    payload = {"policy": "manifest-portfolio/1", "classification": "ADVISORY_ONLY",
               "head": statement["head"], "authorization": identity, "reports": reports}
    result = {**payload, "portfolio_digest": digest(payload)}
    validate_portfolio(result, primary=reports[0])
    return result


def validate_portfolio(portfolio, *, primary):
    """Structural consistency of persisted reports, not writer authentication."""
    if not isinstance(portfolio, dict) or set(portfolio) != {
            "policy", "classification", "head", "authorization", "reports", "portfolio_digest"}:
        raise ValueError("invalid portfolio report fields")
    payload = {k: v for k, v in portfolio.items() if k != "portfolio_digest"}
    if (portfolio["policy"] != "manifest-portfolio/1" or portfolio["classification"] != "ADVISORY_ONLY"
            or digest(payload) != portfolio["portfolio_digest"]):
        raise ValueError("portfolio identity mismatch")
    _check_hex(portfolio["authorization"])
    reports = portfolio["reports"]
    if (not isinstance(reports, list) or not 1 <= len(reports) <= MAX_PROFILES
            or reports[0] != primary or type(portfolio["head"]) is not int
            or portfolio["head"] != primary["version"]):
        raise ValueError("portfolio head mismatch")
    versions = set()
    families = set()
    for report in reports:
        validate_report(report, repository=primary["repository"], revision=primary["revision"])
        family = file_counter(report.get("vocabulary", VOCABULARY))
        if (report["proposal"] is None or report["version"] in versions
                or report["version"] > portfolio["head"] or family in families):
            raise ValueError("invalid portfolio component")
        versions.add(report["version"])
        families.add(family)
    return reports


def read_attestation(directory, owner):
    """Read the separately provisioned approval from the checkpoint mount."""
    _check_hex(owner)
    root = Path(directory)
    if not root.is_absolute() or _is_link_or_reparse_point(str(root)):
        raise ValueError("invalid portfolio directory")
    root = root.resolve(strict=True)
    path = root / (owner + ".portfolio.json")
    if (_is_link_or_reparse_point(str(path)) or not path.is_file()
            or path.resolve(strict=True).parent != root):
        raise ValueError("portfolio not provisioned")
    with path.open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("portfolio attestation budget")
    return json.loads(raw)
