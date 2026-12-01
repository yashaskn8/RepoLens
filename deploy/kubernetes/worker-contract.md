# Staging worker implementation and handoff

The repository now contains executable acquisition and offline scanner
entrypoints, separate from the public API. **Not production-qualified.**
Run only as an operator inside an independently isolated disposable
environment; the existing probe Job generator does not yet schedule them.

- Acquisition: reuse canonical public GitHub clone or exact-SHA rehydration.
  Export tracked Git blob bytes into a bounded, deterministic ZIP_STORED
  artifact. No Git directory, symlinks, submodule checkout, or untracked files.
- The trusted controller records the returned SHA-256 alongside the exact
  tenant/job/repository/commit binding, and supplies it independently to the
  scanner. The artifact is not an authorization credential. Use a private
  operator-provisioned volume, write once, then mount read-only in the
  scanner. Never allow workers to share application/database secrets.
- Scanner: verifies the artifact digest and every blob before using canonical
  adapters for Semgrep with trusted local rules or Trivy vulnerability-only
  scanning with preloaded offline data. Scanner results remain private.
  OSV-Scanner v2 offline support is still outstanding.
- Both workers use the existing local implementation settings intentionally;
  they are not callable by the production API and do not enable its gates.

The entrypoint is `python -m app.execution.staging_workers --help`.
Provide only approved public repository fixtures, UUID tenant and job
identities, private output paths, and (for consumption) the independently
recorded artifact digest and commit. The scanner image must supply the
fixed binary paths, trusted configuration files under /opt/repolens/rules,
and, for Trivy, a prepopulated per-worker /scratch/trivy-cache. Tool versions,
rules/database digests and image provenance need independent qualification.
No automatic downloads are performed by the offline commands.

The handoff is source-only: it does not reconstruct Git object storage or
replace the canonical indexed snapshot authority for analysis, PR comparison
or remediation. Omitted links/submodules are explicitly partial. A completed
scanner does not prove whole-repository coverage. The artifact format is
not a substitute for kernel-enforced quotas, signed controller attestation,
immutable object-store publication, lease fencing, or cleanup reconciliation.

Before networked acquisition, independently provision and test a dedicated
egress proxy and kernel quota/PID enforcement. Keep scanners default-deny.
Do not enable the production gates until all acquisition and rehydration
paths are migrated and real staging acceptance evidence exists.

Focused tests: from backend, run
`python -m pytest tests/test_snapshot_handoff.py tests/test_kubernetes_isolation.py -q`.
These use real local Git fixtures and mocked Kubernetes control-plane calls;
they do not certify a real cluster, external scanner binaries or networking.
