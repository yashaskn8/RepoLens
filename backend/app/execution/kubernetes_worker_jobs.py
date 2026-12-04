"""Render real staging acquisition/scanner Jobs with per-run private claims.

The operator, not the API, selects the immutable image, provisioned volumes
and proxy service IP. No arbitrary commands, claim names or tenant paths.
These definitions do not certify storage, network or runtime enforcement.
"""
from __future__ import annotations

import argparse
from ipaddress import IPv4Address
import json
from uuid import UUID

from app.execution.kubernetes_isolation import _uuid, probe_job
from app.execution.worker_contracts import DIGEST
from app.execution.snapshot_handoff import identity
from app.ingestion.clone import validate_github_url, validate_git_branch_name

def _claim(prefix, value):
    return prefix + UUID(_uuid(value)).hex


def private_proxy_ip(value: str) -> str:
    address = IPv4Address(value)
    if (not address.is_private or address.is_loopback or address.is_link_local
            or address.is_unspecified or str(address) != value):
        raise ValueError("An operator-provisioned private IPv4 proxy service IP is required")
    return str(address)


def worker_job(*, profile, run_id, image, tenant, job, repository,
               commit=None, branch=None, scanner=None, digest=None, proxy_ip=None,
               binary_sha256=None, config_sha256=None, database_sha256=None, retain_snapshot=True,
               require_live_controls=False):
    manifest = probe_job(profile, run_id, image)
    _uuid(tenant)
    _uuid(job)
    repository = validate_github_url(repository)
    if commit is not None:
        identity(tenant, job, repository, commit)
    if profile == "acquisition":
        if (any(value is not None for value in (scanner, digest, binary_sha256, config_sha256, database_sha256))
                or proxy_ip is None):
            raise ValueError("Invalid acquisition request")
        proxy_ip = private_proxy_ip(proxy_ip)
        if branch is not None:
            branch = validate_git_branch_name(branch)
    else:
        if (branch is not None or proxy_ip is not None or commit is None or not retain_snapshot
                or scanner not in {"semgrep", "trivy", "osv"}
                or not all(isinstance(value, str) and DIGEST.fullmatch(value)
                           for value in (digest, binary_sha256, config_sha256))):
            raise ValueError("Invalid scanner request")
        if scanner in {"trivy", "osv"}:
            if not isinstance(database_sha256, str) or not DIGEST.fullmatch(database_sha256):
                raise ValueError("Approved scanner database digest is required")
        elif database_sha256 is not None:
            raise ValueError("Database digest does not apply to this scanner")
    labels = {"app.kubernetes.io/name": "repolens-isolation-worker",
              "repolens.io/workload": profile}
    manifest["metadata"]["labels"].update(labels)
    spec = manifest["spec"]
    spec.update(activeDeadlineSeconds=420, ttlSecondsAfterFinished=1800)
    spec["template"]["metadata"]["labels"].update(labels)
    pod = spec["template"]["spec"]
    worker = pod["containers"][0]
    worker["name"] = profile
    worker["workingDir"] = "/scratch"
    entrypoint = ["python3", "-I", "-B", "-m", "app.execution.staging_workers"]
    binding = ["--tenant", tenant, "--job", job, "--repository", repository]
    if commit is not None:
        binding += ["--commit", commit]
    cmd = [*entrypoint, "acquire" if profile == "acquisition" else "scan", *binding]
    worker["env"] = [
        {"name": "ENVIRONMENT", "value": "development"},
        {"name": "DATABASE_URL", "value": "sqlite:////scratch/worker.db"},
        {"name": "TMPDIR", "value": "/scratch"},
        {"name": "HOME", "value": "/scratch"},
        {"name": "GITHUB_DELIVERY_ENABLED", "value": "false"},
        {"name": "GITHUB_PR_REVIEW_WRITE_ENABLED", "value": "false"},
        {"name": "GITHUB_APP_ENABLED", "value": "false"},
    ]
    worker["resources"] = {
        "requests": {"cpu": "250m", "memory": "256Mi", "ephemeral-storage": "32Mi"},
        "limits": {"cpu": "1", "memory": "1Gi", "ephemeral-storage": "128Mi"},
    }
    # Storage is pre-provisioned by an administrator. No hostPath, emptyDir,
    # dynamic shared volume, or unverified fallback for actual worker data.
    pod["volumes"] = [
        {"name": "scratch", "persistentVolumeClaim": {
            "claimName": _claim("rl-work-", run_id)}},
        {"name": "snapshot", "persistentVolumeClaim": {
            "claimName": _claim("rl-snapshot-", job if retain_snapshot else run_id),
            "readOnly": profile == "scanner"}},
    ]
    worker["volumeMounts"] = [
        {"name": "scratch", "mountPath": "/scratch"},
        {"name": "snapshot", "mountPath": "/snapshot", "readOnly": profile == "scanner"},
    ]
    if profile == "acquisition":
        if branch is not None:
            cmd += ["--branch", branch]
        cmd += ["--output", "/snapshot/source.zip"]
        worker["env"] += [
            {"name": "REPOLENS_STAGING_PUBLIC_GIT", "value": "1"},
            {"name": "REPOLENS_STAGING_GIT_PROXY", "value": proxy_ip},
        ]
    else:
        binding += ["--run-id", run_id]
        pod["initContainers"] = [{
            **worker,
            "name": "prepare-source",
            "command": [*entrypoint, "prepare-scan", *binding,
                        "--bundle", "/snapshot/source.zip", "--digest", digest],
            "workingDir": "/scan-input",
            "env": [{"name": "ENVIRONMENT", "value": "development"}],
            "volumeMounts": [
                {"name": "snapshot", "mountPath": "/snapshot", "readOnly": True},
                {"name": "input", "mountPath": "/scan-input"},
            ],
        }]
        cmd += ["--run-id", run_id, "--digest", digest, "--scanner", scanner, "--binary-sha256", binary_sha256,
                "--config-sha256", config_sha256]
        if database_sha256 is not None:
            cmd += ["--database-sha256", database_sha256]
        cmd += ["--output", "/result/result.json"]
        pod["volumes"].append({"name": "input", "persistentVolumeClaim": {
            "claimName": _claim("rl-input-", run_id)}})
        pod["volumes"].append({"name": "result", "persistentVolumeClaim": {
            "claimName": _claim("rl-result-", run_id)}})
        worker["volumeMounts"][1:] = [
            {"name": "input", "mountPath": "/scan-input", "readOnly": True},
            {"name": "result", "mountPath": "/result"},
        ]
    worker["command"] = cmd
    if require_live_controls:
        gate = {"name": "REPOLENS_WORKER_REQUIRE_HOST_GRANT", "value": "1"}
        worker["env"].append(gate)
        if profile == "scanner":
            prepare = pod["initContainers"][0]
            prepare["env"].append(gate)
            prepare["volumeMounts"].append({"name": "scratch", "mountPath": "/scratch", "readOnly": True})
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=("acquisition", "scanner"))
    for name in ("run-id", "image", "tenant", "job", "repository"):
        parser.add_argument("--" + name, required=True)
    for name in ("commit", "branch", "scanner", "digest", "proxy-ip", "binary-sha256", "config-sha256", "database-sha256"):
        parser.add_argument("--" + name)
    args = parser.parse_args()
    try:
        print(json.dumps(worker_job(**vars(args)), indent=2))
    except (ValueError, RuntimeError):
        parser.error("Invalid staging worker contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
