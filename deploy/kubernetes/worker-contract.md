# Staging worker implementation and handoff

The repository now contains executable acquisition and offline scanner
entrypoints, separate from the public API. **Not production-qualified.**
Run only as an operator inside an independently isolated disposable
environment. The separate real-worker Job generator and broker submission method now connect these entrypoints to Kubernetes Jobs.

- Acquisition: reuse canonical public GitHub clone or exact-SHA rehydration.
  Export tracked Git blob bytes into a bounded, deterministic ZIP_STORED
  artifact. No Git directory, symlinks, submodule checkout, or untracked files.
- The trusted controller records the returned SHA-256 alongside the exact
  tenant/job/repository/commit binding, and supplies it independently to the
  scanner. The artifact is not an authorization credential. Use a private
  operator-provisioned volume, write once, then mount read-only in the
  scanner. Never allow workers to share application/database secrets.
- Scanner: a restricted init container verifies the archive digest, job binding
  and every blob. It writes the extracted files and a completion record into
  the per-run input claim. The scanner container mounts that claim read-only
  and checks the mount and binding before it launches a scanner. It has separate
  writable scratch and results claims. Canonical adapters support Semgrep with
  trusted local rules or Trivy vulnerability-only
  scanning with preloaded offline data, or OSV-Scanner v2 with offline DB,
  dependency resolution and Go call analysis disabled. Scanner results remain private.
- Both workers use the existing local implementation settings intentionally;
  they are not callable by the production API and do not enable its gates.

The entrypoint is `python -m app.execution.staging_workers --help`.
Provide only approved public repository fixtures, UUID tenant and job
identities, private output paths, and (for consumption) the independently
recorded artifact digest and commit. The scanner image must supply the fixed
binary paths, trusted configuration under `/opt/repolens/rules`, and populated
read-only databases under `/opt/repolens/scanner-data/trivy` or
`/opt/repolens/scanner-data/osv` as appropriate. Trivy and OSV verify the
aggregate SHA-256 of the approved input files before spawning a scanner. The
digest is computed from a compact, sorted JSON mapping of relative POSIX paths
to per-file SHA-256 digests. The worker image must not contain build toolchains.
Tool versions, rules/database digests and image provenance need independent
qualification.
No automatic downloads are performed by the offline commands.

The handoff is source-only: it does not reconstruct Git object storage or
replace the canonical indexed snapshot authority for analysis, PR comparison
or remediation. Omitted links/submodules are explicitly partial. A completed
scanner does not prove whole-repository coverage. The artifact format is
not a substitute for kernel-enforced quotas, signed controller attestation,
immutable object-store publication, lease fencing, or cleanup reconciliation.

The API worker path uses the version 2 handoff. It carries the exact Git
commit and trees plus the source records. The application reconstructs only
verified Git objects without importing configuration, hooks, remotes or
alternates. The scanner receives the regular source view without Git
metadata. The application registers the verified archive under the scan's
canonical repository revision and keeps the coverage of omitted entries.

`WORKER_EXECUTION_EXCHANGE` and `WORKER_EXECUTION_AUTHORITY_KEY` configure
the isolated execution path for a leased scan. The API writes bounded
requests into the operator-provisioned exchange. The separate provisioner
owns the delivery directory and must issue the signed admission receipt,
bind the output digest to the actual Kubernetes Job UID, and attest cleanup
after the broker's UID-fenced deletion. Neither the API nor the worker holds
the signing key. Operators must keep the delivery directory and signing key
outside both accounts' write access. The staging exercise uses separate
Unix identities and the existing broker service account.

The private K3s workflow accepts `verify_api_worker_scan` on an exact
qualification tag. It uses disposable tmpfs-backed claims with per-run byte
and inode limits, the existing Squid policy, and the Semgrep, Trivy, and
OSV offline profiles. It
records success only after the authenticated API has reported completion,
the isolated snapshot and scanner artifacts exist in the canonical store,
the exact revision is indexed, and the worker Jobs, Pods and claims are
removed. This exercise belongs to the disposable staging deployment.

Before networked acquisition, independently provision and test a dedicated
egress proxy and kernel quota/PID enforcement. Keep scanners default-deny.
Do not enable the production gates until all acquisition and rehydration
paths are migrated and real staging acceptance evidence exists.

Focused tests: from backend, run
`python -m pytest tests/test_snapshot_handoff.py tests/test_kubernetes_isolation.py -q`.
These use real local Git fixtures and mocked Kubernetes control-plane calls;
they do not certify a real cluster, external scanner binaries or networking.

## Kubernetes real-worker scheduling

Use `python -m app.execution.kubernetes_worker_jobs --help` to render the
fixed actual-worker Job. The trusted in-cluster broker can also call
`submit_worker`; its existing UID-bound status and cancellation functions
apply. No arbitrary command or volume names are accepted.

The signed admission path takes an immutable commit and exact tenant, job
and run identities. The separate provisioner signs the digest of the entire
rendered Job, the deployment's enforcement identity and the approved offline
database identity. The broker verifies the Ed25519 signature against a pinned
public key and consumes the run in a durable broker-owned ledger before the
Kubernetes request. Keep the signing key, provisioning map and ledger out of
the API and worker accounts. An ambiguous submission is never retried with
the same receipt. `worker_admission_socket` implements a bounded local packet
transport that verifies Linux peer UIDs in both directions.

The capabilities response reports configured profiles. Production readiness
requires an application execution path and independently trusted enforcement
and result delivery. The profile list alone cannot satisfy the readiness
and release-preflight gates. The production application also rejects local
Git acquisition and rehydration before it allocates a workspace.

If a caller loses the response after the broker records a Job, it can recover
the UID using the exact original request. The lookup uses the existing replay
ledger, checks the complete request digest and does not submit another Job.
An interruption before a UID was recorded remains ambiguous and requires
operator reconciliation and confirmation of claim cleanup.

Scanner preparation and result files carry the admission run UUID in addition
to the tenant, job, repository, commit and source digest. Result consumption
requires a separately verified result digest, the admitted asset digests,
and the original source coverage. The disposable Trivy exercise reads the
real worker's private output through this validator. The exercise verifies
the format and binding with its controlled fixture. Production still needs
a trusted delivery path that binds the bytes to the admitted Job UID and
registers them with the canonical artifact authority.

The host can launch an admission listener with
`python -m app.execution.worker_admission_service`. The process requires a
dedicated non-root Linux identity and a root-owned policy at
`/etc/repolens/isolation/worker-admission.json`. The policy selects the trusted
Ed25519 public key, caller UID, pinned profiles and Kubernetes TLS origin. The
broker uses separately mounted Kubernetes CA and service-account credentials.
Give the broker sole write access to the socket directory and a private state
directory for its replay database. The socket is group-accessible and checks
the application UID independently. Provision the signer outside the broker and
the API. Qualify the live controls, approved scanner artifacts and canonical
production callers before admitting production work.

An administrator must create the per-run scratch, extracted input and result
claims and the per-job snapshot claim using the exact derived names in the
rendered Job. The input claim must start empty and is required for scanners.
The claim template and kubelet configuration fragment are not applied by
Kustomize. The CSI driver must independently enforce filesystem byte and
inode bounds; `ReadWriteOncePod` only controls attachment exclusivity.
The kubelet PID configuration must be merged into the dedicated node pool
and actual cgroup enforcement verified.

The optional egress overlay contains a destination-restricted Squid
CONNECT policy and NetworkPolicies. Its placeholder image is intentionally
unusable until the operator substitutes a verified digest. A trusted
administrator must validate Squid configuration, DNS, CNI behavior,
Service IP routing and independent host firewall restrictions in staging.
Only acquisition Jobs receive the proxy service IP; scanner Jobs remain
default-deny. The Git helper restricts HTTPS transport and disables
redirects without relaxing production gates.

The CONNECT ACL is not a TLS application-layer attestation: it does not
certify all possible TLS destinations on shared public addresses. Kubernetes
NetworkPolicy also has implementation-specific node/host and Service
translation behavior. Do not enable production based on these manifests.
The `verify_acquisition_proxy` qualification option substitutes a pinned
ARM64 Squid artifact on a disposable GitHub runner, runs canonical clone
and exact-commit rehydration for the public RepoLens repository, and checks
controlled negative connections from acquisition and scanner Jobs. Persistent
host firewall and storage, real scanner admission, signed host attestation
and production deployment require separate qualification.
