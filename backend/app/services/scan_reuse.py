"""Durable exact-analysis reuse at the scan boundary.

Only completed scans with the same tenant, repository identity, immutable
commit, and authority fingerprint are eligible.  Findings are copied into the
new user-visible scan with explicit provenance; no LLM workflow is rerun.
"""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Iterable
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.finding import EvidenceModel, FindingModel
from app.models.scan import ScanModel
from app.analysis.reuse import ReuseDecision, revalidate_finding
from app.services.finding_grounding import is_canonical_confirmed_finding


def _same_scan_scope(source: ScanModel, target: ScanModel) -> bool:
    """Never let a direct reuse call trust an externally supplied tenant flag."""
    return bool(
        source.owner_user_id
        and source.owner_user_id == target.owner_user_id
        and source.repository_url
        and source.repository_url == target.repository_url
        and source.id != target.id
        and source.status == "COMPLETED"
        and re.fullmatch(r"[0-9a-fA-F]{40}", str(source.commit_hash or ""))
        and re.fullmatch(r"[0-9a-fA-F]{40}", str(target.commit_hash or ""))
    )


def _recorded_authority(scan: ScanModel, key: str) -> str | None:
    metadata = scan.model_metadata if isinstance(scan.model_metadata, dict) else {}
    value = metadata.get(key)
    return value if isinstance(value, str) and value else None


def complete_scanner_observation(results: Any) -> str | None:
    """Stable identity for complete scanner observations, not just finding counts."""
    import hashlib
    import json

    if not isinstance(results, dict) or not results:
        return None
    observations = []
    for name, result in sorted(results.items()):
        if (getattr(result.status, "value", result.status) != "COMPLETED"
                or result.tool != name or result.error_message):
            return None
        findings = []
        for finding in result.findings:
            value = finding.model_dump(mode="json", exclude={"id": True, "evidence": {"id"}})
            findings.append(json.dumps(value, sort_keys=True, separators=(",", ":")))
        observations.append((name, sorted(findings)))
    encoded = json.dumps(observations, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def exact_reuse_eligible(source: ScanModel, target: ScanModel) -> bool:
    """Missing completion or observation evidence is a cache miss."""
    source_meta = source.model_metadata if isinstance(source.model_metadata, dict) else {}
    target_meta = target.model_metadata if isinstance(target.model_metadata, dict) else {}
    observed = source_meta.get("complete_scanner_observation")
    # A completed workflow may still contain unresolved or excluded claims.
    # Reuse must not turn incomplete verification into an apparently clean scan.
    unresolved = source_meta.get("unresolved_verification")
    summary = source_meta.get("verification_summary")
    if unresolved is not None and (not isinstance(unresolved, dict) or unresolved.get("count") != 0 or unresolved.get("observations") or unresolved.get("truncated")):
        return False
    if summary is not None and (not isinstance(summary, dict) or summary.get("excluded_noncanonical_findings") != 0):
        return False
    return bool(
        source_meta.get("workflow_completion_status") == "COMPLETED"
        and source_meta.get("graph_complete") is True
        and target_meta.get("graph_complete") is True
        and isinstance(observed, str)
        and observed
        and observed == target_meta.get("complete_scanner_observation")
    )


def _exact_finding_inventory_complete(source: ScanModel) -> bool:
    metadata = source.model_metadata if isinstance(source.model_metadata, dict) else {}
    summary = metadata.get("verification_summary")
    if not isinstance(summary, dict):
        return False
    count = summary.get("canonical_confirmed_findings")
    if type(count) is not int or count < 0:
        return False
    findings = list(source.findings or [])
    canonical = sum(is_canonical_confirmed_finding(item, expected_commit_sha=source.commit_hash or "__missing_commit__") for item in findings)
    return canonical == count


def find_exact_reusable_scan(
    db: Session,
    *,
    tenant_id: str,
    repository_url: str,
    commit_sha: str,
    authority_fingerprint: str | None,
    exclude_scan_id: str | None = None,
    target_scan: ScanModel | None = None,
) -> ScanModel | None:
    if not authority_fingerprint or target_scan is None:
        return None
    query = (
        db.query(ScanModel)
        .filter(
            ScanModel.owner_user_id == tenant_id,
            ScanModel.repository_url == repository_url,
            ScanModel.commit_hash == commit_sha,
            ScanModel.status == "COMPLETED",
        )
        .order_by(ScanModel.completed_at.desc(), ScanModel.id.desc())
    )
    for scan in query.limit(100).all():
        if exclude_scan_id and str(scan.id) == str(exclude_scan_id):
            continue
        metadata = scan.model_metadata if isinstance(scan.model_metadata, dict) else {}
        if (
            metadata.get("analysis_authority_fingerprint") == authority_fingerprint
            and exact_reuse_eligible(scan, target_scan)
            and _exact_finding_inventory_complete(scan)
        ):
            return scan
    return None


def copy_exact_verified_findings(
    db: Session,
    *,
    source_scan: ScanModel,
    target_scan: ScanModel,
    authority_fingerprint: str,
) -> int:
    """Copy only canonical verified findings while preserving immutable origin."""
    if (
        not _same_scan_scope(source_scan, target_scan)
        or source_scan.commit_hash != target_scan.commit_hash
        or not authority_fingerprint
        or _recorded_authority(source_scan, "analysis_authority_fingerprint") != authority_fingerprint
        or _recorded_authority(target_scan, "analysis_authority_fingerprint") != authority_fingerprint
        or not exact_reuse_eligible(source_scan, target_scan)
        or not _exact_finding_inventory_complete(source_scan)
    ):
        raise ValueError("Exact scan reuse requires matching recorded ownership, repository, commit and authority")
    copied = 0
    for finding in list(source_scan.findings or []):
        if not is_canonical_confirmed_finding(
            finding,
            expected_commit_sha=source_scan.commit_hash or "__missing_commit__",
        ):
            continue
        metadata = deepcopy(finding.model_metadata) if isinstance(finding.model_metadata, dict) else {}
        provenance = dict(metadata.get("provenance") or {})
        provenance.update({
            "reuse_type": "exact",
            "origin_scan_id": source_scan.id,
            "previous_commit_sha": source_scan.commit_hash,
            "new_commit_sha": target_scan.commit_hash,
            "reuse_reason": "same tenant, repository, immutable commit, and analysis authorities",
            "authority_fingerprint": authority_fingerprint,
        })
        metadata["provenance"] = provenance
        clone = FindingModel(
            id=str(uuid4()),
            scan_id=target_scan.id,
            title=finding.title,
            description=finding.description,
            severity=finding.severity,
            status=finding.status,
            rule_id=finding.rule_id,
            category=finding.category,
            mitigation_guidance=finding.mitigation_guidance,
            verification_verdict=finding.verification_verdict,
            verification_reason=finding.verification_reason,
            source_tool=finding.source_tool,
            detector_id=finding.detector_id,
            detector_kind=finding.detector_kind,
            model_metadata=metadata,
        )
        for evidence in list(finding.evidences or []):
            clone.evidences.append(
                EvidenceModel(
                    id=str(uuid4()),
                    finding_id=clone.id,
                    file_path=evidence.file_path,
                    start_line=evidence.start_line,
                    end_line=evidence.end_line,
                    code_snippet=evidence.code_snippet,
                    context_notes=evidence.context_notes,
                )
            )
        db.add(clone)
        copied += 1
    return copied


def find_incremental_reusable_scan(
    db: Session,
    *,
    tenant_id: str,
    repository_url: str,
    compatibility_fingerprint: str | None,
    exclude_scan_id: str | None = None,
) -> ScanModel | None:
    """Return the newest completed prior commit with compatible authorities.

    This lookup is bounded to the tenant/repository and never treats a
    semantically similar commit as exact reuse.  The caller must still run
    ``revalidate_finding`` for every finding before copying anything.
    """
    if not compatibility_fingerprint:
        return None
    query = (
        db.query(ScanModel)
        .filter(
            ScanModel.owner_user_id == tenant_id,
            ScanModel.repository_url == repository_url,
            ScanModel.status == "COMPLETED",
        )
        .order_by(ScanModel.completed_at.desc(), ScanModel.id.desc())
    )
    for scan in query.all():
        if exclude_scan_id and str(scan.id) == str(exclude_scan_id):
            continue
        metadata = scan.model_metadata if isinstance(scan.model_metadata, dict) else {}
        if metadata.get("analysis_compatibility_fingerprint") == compatibility_fingerprint:
            return scan
    return None


def _clone_incremental_finding(
    db: Session,
    *,
    source_finding: FindingModel,
    target_scan: ScanModel,
    decision: ReuseDecision,
) -> None:
    metadata = deepcopy(source_finding.model_metadata) if isinstance(source_finding.model_metadata, dict) else {}
    provenance = metadata.get("provenance") if isinstance(metadata.get("provenance"), dict) else {}
    provenance = dict(provenance)
    provenance.update(dict(decision.provenance or {}))
    metadata["provenance"] = provenance
    clone_id = str(uuid4())
    clone = FindingModel(
        id=clone_id,
        scan_id=target_scan.id,
        title=source_finding.title,
        description=source_finding.description,
        severity=source_finding.severity,
        status=source_finding.status,
        rule_id=source_finding.rule_id,
        category=source_finding.category,
        mitigation_guidance=source_finding.mitigation_guidance,
        verification_verdict=source_finding.verification_verdict,
        verification_reason=source_finding.verification_reason,
        source_tool=source_finding.source_tool,
        detector_id=source_finding.detector_id,
        detector_kind=source_finding.detector_kind,
        model_metadata=metadata,
    )
    for evidence in decision.evidence:
        clone.evidences.append(
            EvidenceModel(
                id=str(uuid4()),
                finding_id=clone_id,
                file_path=evidence.file_path,
                start_line=evidence.start_line,
                end_line=evidence.end_line,
                code_snippet=evidence.code_snippet,
                context_notes=evidence.context_notes,
            )
        )
    db.add(clone)


def copy_incremental_verified_findings(
    db: Session,
    *,
    source_scan: ScanModel,
    target_scan: ScanModel,
    repo_dir: str,
    changed_files: Iterable[str] = (),
    changed_symbols: Iterable[str] = (),
    changed_dependencies: Iterable[str] = (),
    previous_authority_fingerprint: str | None,
    current_authority_fingerprint: str | None,
    tenant_matches: bool = True,
    scope_complete: bool = False,
) -> dict[str, Any]:
    """Copy only findings proven safe for a new commit.

    The returned counters are deterministic reporting facts.  A finding that
    fails any authority, dependency, symbol, or source-byte check is skipped
    and must be analyzed normally by the target workflow.
    """
    # A dormant integration must not be activated using default empty change
    # sets. The caller must attest complete change discovery and matching
    # recorded compatibility identities before any source bytes are read.
    if (
        not scope_complete
        or not tenant_matches
        or not _same_scan_scope(source_scan, target_scan)
        or source_scan.commit_hash == target_scan.commit_hash
        or not previous_authority_fingerprint
        or previous_authority_fingerprint != current_authority_fingerprint
        or _recorded_authority(source_scan, "analysis_compatibility_fingerprint") != previous_authority_fingerprint
        or _recorded_authority(target_scan, "analysis_compatibility_fingerprint") != current_authority_fingerprint
    ):
        raise ValueError("Incremental reuse requires matching recorded scope and complete change discovery")

    # Iterators must not be consumed by the first finding and silently become
    # empty for every subsequent finding.
    changed_files = tuple(changed_files)
    changed_symbols = tuple(changed_symbols)
    changed_dependencies = tuple(changed_dependencies)
    copied = 0
    rejected = 0
    decisions: list[dict[str, Any]] = []
    for finding in list(source_scan.findings or []):
        decision = revalidate_finding(
            finding,
            repo_dir=repo_dir,
            commit_sha=str(target_scan.commit_hash or ""),
            previous_commit_sha=str(source_scan.commit_hash or ""),
            changed_files=changed_files,
            changed_symbols=changed_symbols,
            changed_dependencies=changed_dependencies,
            previous_authority_fingerprint=previous_authority_fingerprint,
            current_authority_fingerprint=current_authority_fingerprint,
            tenant_matches=tenant_matches,
        )
        decisions.append({
            "finding_id": str(finding.id),
            "reusable": decision.reusable,
            "reason": decision.reason,
        })
        if not decision.reusable:
            rejected += 1
            continue
        _clone_incremental_finding(db, source_finding=finding, target_scan=target_scan, decision=decision)
        copied += 1
    return {"copied": copied, "rejected": rejected, "decisions": decisions}


__all__ = [
    "copy_exact_verified_findings",
    "copy_incremental_verified_findings",
    "find_exact_reusable_scan",
    "find_incremental_reusable_scan",
]
