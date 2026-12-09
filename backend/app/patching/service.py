"""PatchService coordinating evidence retrieval and safe patch generation."""

import hashlib
import hmac
import os
from typing import Dict, List, Optional

from app.context.engine import ContextEngine
from app.core.config import get_settings
from app.ingestion.schemas import RepositoryManifest
from app.patching.agent import PatchGeneratorAgent
from app.patching.schemas import PatchProposal
from app.patching.model_free import build_model_free_patch
from app.planning.schemas import FixPlan
from app.schemas.enums import VerificationVerdict
from app.schemas.finding import Finding


class PatchService:
    """Canonical service managing safe, evidence-constrained patch proposal generation.
    
    Guarantees:
    - Strictly reads repository files without mutating them.
    - Captures proposed diffs in memory without applying to disk.
    """

    def __init__(self, agent: Optional[PatchGeneratorAgent] = None):
        self.agent = agent or PatchGeneratorAgent()

    def _read_target_files(self, repo_dir: str, file_paths: List[str]) -> Dict[str, str]:
        """Safely read target file contents from the read-only cloned repository."""
        from app.core.path_confinement import PathTraversalError, resolve_safe_path

        contents: Dict[str, str] = {}
        for rel_path in file_paths:
            try:
                full_path_obj = resolve_safe_path(repo_dir, rel_path)
                full_path = str(full_path_obj)
            except PathTraversalError:
                continue

            clean_rel = rel_path.replace("\\", "/").lstrip("/")
            if os.path.exists(full_path) and os.path.isfile(full_path):
                try:
                    max_bytes = get_settings().MAX_FILE_SIZE_BYTES
                    # Binary reads preserve CRLF, and strict UTF-8 prevents the
                    # model from proposing a patch against silently lost bytes.
                    with open(full_path, "rb") as f:
                        data = f.read(max_bytes + 1)
                    if len(data) > max_bytes:
                        continue
                    contents[clean_rel] = data.decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue

        return contents

    async def generate_patch_proposal(
        self,
        finding: Finding,
        fix_plan: FixPlan,
        context_engine: ContextEngine,
        repo_dir: str,
        manifest: Optional[RepositoryManifest] = None,
        *, revision_command: str | None = None,
    ) -> PatchProposal:
        """Generate a validated PatchProposal for an approved FixPlan."""
        if finding.verification_verdict != VerificationVerdict.CONFIRMED:
            verdict_str = finding.verification_verdict.value if finding.verification_verdict else "NONE"
            raise ValueError(
                f"Patch generation rejected: finding '{finding.id}' is not eligible for remediation. "
                f"Only findings with verification_verdict == 'CONFIRMED' can produce a patch (current verdict: '{verdict_str}')."
            )

        if fix_plan.finding_id != finding.id:
            raise ValueError("Patch generation rejected: fix plan belongs to a different finding.")
        if fix_plan.validation_report is not None and not fix_plan.validation_report.is_valid:
            raise ValueError("Patch generation rejected: fix plan failed deterministic validation.")

        # 1. Read source files targeted by FixPlan safely
        source_files = self._read_target_files(repo_dir, fix_plan.files_expected_to_change)
        normalized_targets = {path.replace("\\", "/") for path in fix_plan.files_expected_to_change}
        if set(source_files) != normalized_targets:
            # A missing or unreadable source file cannot be silently filled by AI.
            raise ValueError("Patch generation rejected: approved source files are unavailable.")

        if manifest is not None:
            # The manifest is the immutable byte-level snapshot authority. A
            # readable file may have changed after ingestion, and its path
            # alone does not prove that it is the original approved source.
            admitted = {
                entry.path.replace("\\", "/"): entry for entry in manifest.files
            }
            for path, source in source_files.items():
                entry = admitted.get(path)
                if (
                    entry is None
                    or entry.is_binary
                    or entry.skipped_reason is not None
                    or not entry.content_sha256
                ):
                    raise ValueError(
                        "Patch generation rejected: source is not attested by the repository manifest."
                    )
                source_bytes = source.encode("utf-8")
                if (
                    len(source_bytes) != entry.size_bytes
                    or not hmac.compare_digest(
                        hashlib.sha256(source_bytes).hexdigest(),
                        entry.content_sha256,
                    )
                ):
                    raise ValueError(
                        "Patch generation rejected: source differs from the approved repository snapshot."
                    )

        if get_settings().AI_EXECUTION_MODE == "DETERMINISTIC":
            return build_model_free_patch(finding, fix_plan, source_files, manifest, revision_command=revision_command)

        # 2. Retrieve targeted ContextBundle
        query = f"Patch remediation for {finding.title} in {', '.join(fix_plan.files_expected_to_change)}"
        context_bundle = await context_engine.build_context_bundle(
            scan_id=str(finding.scan_id),
            query=query,
            analysis_intent="patch_generation",
            context_budget=3000,
            max_chunks=4,
        )

        # 3. Generate and validate patch proposal
        return await self.agent.generate_patch(
            finding=finding,
            fix_plan=fix_plan,
            context_bundle=context_bundle,
            source_files=source_files,
            manifest=manifest,
        )
