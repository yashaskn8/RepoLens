"""Release-workflow invariants that must remain true in required CI.

These tests deliberately validate repository-owned CI policy rather than external
GitHub settings. Branch protection, signatures, and secret-backed live runs
remain separate governance/live-evidence responsibilities.
"""

from pathlib import Path
import re

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOWS = _REPO_ROOT / ".github" / "workflows"
_SHA_REF = re.compile(r"^[0-9a-f]{40}$")
_USES = re.compile(r"\buses:\s*([^@\s]+)@([^\s#]+)")


def test_third_party_github_actions_are_immutably_pinned():
    offenders: list[str] = []
    for path in sorted(_WORKFLOWS.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        for action, ref in _USES.findall(text):
            if action.startswith("./"):
                continue
            if not _SHA_REF.fullmatch(ref):
                offenders.append(f"{path.relative_to(_REPO_ROOT)}: {action}@{ref}")
    assert offenders == [], "Mutable GitHub Action refs: " + ", ".join(offenders)


def test_model_free_qualification_has_one_validated_event_bound_revision():
    workflow = (_WORKFLOWS / "model-free-correctness-qualification.yml").read_text(encoding="utf-8")
    assert "candidate_sha:" in workflow.partition("permissions:")[0]
    assert not re.search(r"(?m)^\s+(?:CANDIDATE_SHA|candidate_sha): [a-f0-9]{40}\s*$", workflow)
    verify = workflow.split("  validate-revision:", 1)[1].split("  isolated-security-regression:", 1)[0]
    assert '[[ "$candidate" =~ ^[0-9a-f]{40}$ ]]' in verify
    assert 'test "$candidate" = "$GITHUB_SHA"' in verify
    assert 'refs/tags/qualification-${candidate:0:12}' in verify
    validated = "${{ needs.validate-revision.outputs.candidate_sha }}"
    assert f"CANDIDATE_SHA: {validated}" in workflow
    assert f"candidate_sha: {validated}" in workflow
    assert 'test "$(git rev-parse HEAD)" = "$CANDIDATE_SHA"' in workflow


def test_required_ci_executes_real_repository_controlled_infrastructure_gates():
    ci = (_WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    required_tokens = (
        "pgvector/pgvector:0.8.6-pg16@sha256:ccc6e83d6e35e931dc7c5def2022729d5a6c370318d099181995567ff1fb4d6b",
        "redis:7.2.16-alpine@sha256:29e8589c3f9ba699b5f7aa4b3c7733c58852a3626439e619aa0ee78de08c6ca0",
        "REPOLENS_POSTGRES_TEST_URL:",
        "TEST_POSTGRES_URL:",
        "PGVECTOR_TEST_URL:",
        'REPOLENS_POSTGRES_TEST_ALLOW_SCHEMA_RESET: "1"',
        'ENABLE_PGVECTOR: "true"',
        "REDIS_URL:",
        "uv sync --locked --extra dev --extra observability",
        "uv sync --locked --extra dev --extra observability --extra production",
        "tests/test_postgres_integration.py",
        "tests/test_pgvector_index.py",
        "tests/test_checkpoint_recovery.py",
        "tests/test_redis_service.py",
        "-m integration -q",
    )
    missing = [token for token in required_tokens if token not in ci]
    assert missing == [], "Required CI infrastructure gate drifted: " + ", ".join(missing)


def test_integration_service_environment_is_scoped_to_the_integration_step():
    ci = (_WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    before_steps = ci.split("    steps:", 1)[0]
    integration_keys = (
        "REPOLENS_POSTGRES_TEST_URL:",
        "TEST_POSTGRES_URL:",
        "PGVECTOR_TEST_URL:",
        "REPOLENS_POSTGRES_TEST_ALLOW_SCHEMA_RESET:",
        "ENABLE_PGVECTOR:",
        "REDIS_URL:",
    )
    leaked = [token for token in integration_keys if token in before_steps]
    assert leaked == [], "Integration-only environment leaked into baseline suite: " + ", ".join(leaked)

    marker = "- name: Run required PostgreSQL, pgvector and Redis integration gate"
    assert marker in ci
    gate = ci.split(marker, 1)[1]
    missing = [token for token in integration_keys if token not in gate]
    assert missing == [], "Integration gate is missing scoped environment: " + ", ".join(missing)


def test_readme_does_not_publish_a_stale_backend_test_count():
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert re.search(r"Current backend suite[\s*]*:\s*[\d,]+ tests collected", readme) is None


def test_release_documentation_does_not_claim_unverified_production_readiness():
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    architecture = (_REPO_ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    threat_model = (_REPO_ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")
    evidence_pack = (_REPO_ROOT / "docs" / "phase9" / "RELEASE_EVIDENCE_PACK.md").read_text(encoding="utf-8")

    assert "no published GitHub Release object" in readme
    assert "manual production-validation workflow has not been executed" in readme
    assert "not a current release-readiness claim" in architecture
    assert "not a current release-readiness claim" in threat_model
    assert "NOT CURRENT ATTESTATION" in evidence_pack
    assert "not a current certification" in evidence_pack


def _assert_locked_python_workflow(text: str) -> None:
    """Require pinned uv only when a workflow installs/runs Python dependencies."""
    assert "pip install -e" not in text
    if "uv sync" in text or "uv run" in text:
        assert "astral-sh/setup-uv@bec219d24cd3e171d82865faccec33120bb574f4" in text
    if "uv sync" in text:
        assert "uv sync --locked" in text


def test_ci_uses_locked_python_resolution_and_rejects_floating_installs():
    backend = _REPO_ROOT / "backend"
    pyproject = (backend / "pyproject.toml").read_text(encoding="utf-8")
    assert 'required-version = "==0.12.10"' in pyproject
    assert (backend / "uv.lock").is_file()
    for path in sorted(_WORKFLOWS.glob("*.yml")):
        _assert_locked_python_workflow(path.read_text(encoding="utf-8"))


def test_locked_python_policy_exempts_issue_only_workflows_but_rejects_floating_uv():
    _assert_locked_python_workflow("run: gh issue create --title review")
    with pytest.raises(AssertionError):
        _assert_locked_python_workflow("run: uv sync")
    with pytest.raises(AssertionError):
        _assert_locked_python_workflow(
            "uses: astral-sh/setup-uv@bec219d24cd3e171d82865faccec33120bb574f4\\n"
            "run: uv sync"
        )


def test_arm64_frontend_base_uses_digest_pinned_patched_debian_release():
    workflow = (_WORKFLOWS / "k3s-staging.yml").read_text(encoding="utf-8")
    assert re.search(r"node='node:22[.][0-9]+[.][0-9]+-trixie-slim@sha256:[0-9a-f]{64}'", workflow)
    assert 'docker pull "$node"' in workflow
    assert 'NODE_BASE="$node"' in workflow
    assert "node:22-bookworm-slim" not in workflow


def test_frontend_separates_digest_pinned_build_and_minimal_runtime():
    workflow = (_WORKFLOWS / "k3s-staging.yml").read_text(encoding="utf-8")
    assert re.search(r"runtime='gcr[.]io/distroless/nodejs22-debian13@sha256:[0-9a-f]{64}'", workflow)
    assert 'NODE_RUNTIME_BASE="$runtime"' in workflow
    containerfile = (_REPO_ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"os_base='gcr[.]io/distroless/base-nossl-debian13@sha256:[0-9a-f]{64}'", workflow)
    assert 'NODE_OS_BASE="$os_base"' in workflow
    assert '"$runtime" > k3s-evidence/frontend-base-signature.json' in workflow
    assert '"$os_base" > k3s-evidence/frontend-os-signature.json' in workflow
    runtime = containerfile.split("FROM ${NODE_OS_BASE}", 1)[1]
    assert 'USER 10001:10001' in runtime
    assert 'ENTRYPOINT ["/nodejs/bin/node"]' in runtime
    assert "apt-get" not in runtime
    assert "COPY --from=node-runtime /nodejs/bin/node /nodejs/bin/node" in runtime
    assert "/var/lib/dpkg/status.d/libgcc-s1*" in runtime
    assert "/var/lib/dpkg/status.d/libstdc++6*" in runtime


def test_arm64_backend_uses_a_verified_shared_python_base():
    workflow = (_WORKFLOWS / "k3s-staging.yml").read_text(encoding="utf-8")
    assert re.search(r"py='cgr[.]dev/chainguard/wolfi-base@sha256:[0-9a-f]{64}'", workflow)
    assert '"$py" > k3s-evidence/backend-base-signature.json' in workflow
    containerfile = (_REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM ${PYTHON_BASE} AS python-base" in containerfile
    assert "FROM python-base AS build" in containerfile
    assert "FROM python-base AS runtime" in containerfile
    assert "uv sync --python /usr/bin/python3.12 --locked" in containerfile
    runtime = containerfile.split("FROM python-base AS runtime", 1)[1]
    assert "py3.12-pip" not in runtime
    assert "USER 10001:10001" in runtime


def test_service_images_are_digest_pinned():
    ci = (_WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    image_lines = [line.strip() for line in ci.splitlines() if line.strip().startswith("image:")]
    assert len(image_lines) == 2
    assert all("@sha256:" in line for line in image_lines)
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", line) for line in image_lines)


def test_windows_path_security_lane_runs_the_platform_sensitive_test():
    ci = (_WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    lane = ci.split("  windows-path-security:", 1)[1]
    assert "runs-on: windows-latest" in lane
    assert "test_manifest_skips_symlink_file_without_reading_external_target" in lane
    assert "test_corpus_loader_rejects_linked_case_file" in lane
    assert "test_post_registration_symlink_swap_fails_closed" in lane
    assert "test_directory_junction_escape_fails_closed" in lane


def test_secret_backed_manual_jobs_are_main_only_and_secrets_are_step_scoped():
    workflow = (_WORKFLOWS / "production-validation.yml").read_text(encoding="utf-8")
    secret_jobs = (
        "postgres", "live-providers", "agent-live-evals", "agent-system-comparison",
        "redis", "deployment-smoke",
    )
    for index, job_name in enumerate(secret_jobs):
        marker = f"  {job_name}:\n"
        assert marker in workflow
        start = workflow.index(marker) + len(marker)
        end = min(
            (pos for pos in (workflow.find("\n  " + next_name + ":", start) for next_name in secret_jobs) if pos != -1),
            default=len(workflow),
        )
        # The next job may not be in secret_jobs, so bound this section at the next
        # top-level job declaration instead.
        next_job = re.search(r"\n  [a-z0-9-]+:\n", workflow[start:])
        if next_job:
            end = start + next_job.start()
        section = workflow[start:end]
        assert "if: ${{ github.ref == 'refs/heads/main'" in section, job_name
        assert not re.search(r"(?m)^    env:\s*$", section), (
            f"Job-level secret environment remains in {job_name}"
        )



def test_manual_postgres_dependency_probe_has_complete_non_live_production_profile():
    """Manual integration preflight must not fail for omitted artifact mode."""
    workflow = (_WORKFLOWS / "production-validation.yml").read_text(encoding="utf-8")
    marker = "- name: Verify production imports with a syntactically valid, non-live profile"
    assert marker in workflow
    section = workflow.split(marker, 1)[1].split("- name: Run PostgreSQL and pgvector integration", 1)[0]
    assert 'ENVIRONMENT: production' in section
    assert 'AUTH_COOKIE_SECURE: "true"' in section
    assert 'ARTIFACT_DEPLOYMENT_MODE: single_persistent_local' in section
    assert 'ARTIFACT_STORAGE_BACKEND: local' in section
    assert 'CORS_ORIGINS: https://app.example.com' in section
    assert 'TRUSTED_HOSTS: app.example.com' in section
    assert 'python -m app.cli.production_preflight' in section
