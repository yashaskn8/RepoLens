# RepoLens private ARM64 K3s deployment

**Scope: private production-configured staging, not public production scanning.**
The acquisition and scanner isolation gates are still blocked. The backend
must remain unready (HTTP 503) and have no ready Service endpoints. No public
ingress or LoadBalancer is defined. Do not publish or route traffic to this
unqualified application or replace the readiness probe with liveness.

## Automated real Kubernetes exercise

The ARM64 K3s private deployment Actions workflow builds the locked Python
backend and Next.js frontend in a standard public-repository ARM64 runner,
records base-image digests, verifies an upstream K3s release checksum, starts
native K3s, imports both application images into its containerd, deploys
PostgreSQL with a local-path persistent claim, and performs a separate
Alembic and PostgreSQL LangGraph checkpoint migration. It deploys the actual
application with production configuration, two frontend replicas, one backend
replica (the current single-host artifact authority), probes, limits,
restricted Pod Security, no API tokens, and default-deny network policies.

The private verification script checks liveness, the expected failed
production readiness, zero ready backend endpoints, private services, a
20-request frontend latency sample, and recovery after deleting one
frontend Pod. Separate verification checks use the same database endpoint for
allowed/denied network controls and restore a disposable PostgreSQL backup,
checking migration revision and public table inventory. Evidence belongs to the exact Actions run, not this README.
The cluster is deleted with the runner; it is NOT a permanent cloud host.

The worker-boundary exercise checks separate kernel-enforced tmpfs byte and
inode limits inside a private mount namespace. A synthetic restricted pod
then tests a writable init mount, a read-only scanner mount, separate writable
scratch, absence of an API token and denied network access to the disposable
database. The same destination is checked from an authorized pod before and
after the denial. The hosted job uses synthetic data and checks the scanner
probe's actual containerd runtime against a checksum-pinned gVisor release.
It checks scanner admission with one matched and one mismatched digest against
the same read-only fixture and a mocked offline adapter. Separate gVisor Jobs
apply the shipped acquisition egress selector to disposable in-cluster HTTP
receivers. The controls verify reachability before and after the worker Jobs,
and distinguish the authorized proxy selector and port from another Pod and
port. A Job fills a dedicated memory-backed scratch mount to its byte limit
and verifies that another write fails with ENOSPC. The same Job checks
deadline termination and removal of its Job and Pod. A subsequent Job checks
that its own scratch mount is empty and writable.
Matched gVisor and default-runtime Pods write and verify each page of
bounded workloads below, near and above the declared memory ceiling.
The qualification requires the above-ceiling Pod to be reported OOMKilled
and the kernel to report a memory-controller kill in its exact cgroup. It
records host current and peak memory, shared memory and swap usage for the
sandbox and workload. The disposable runner disables host swap before K3s
starts and checks that swap stays off. An earlier ARM64 run measured 10.1 MiB
of swap charged to a runsc Pod during a 48 MiB readback with a 64 MiB Pod
limit. The three near-ceiling trials per runtime hold the same 64 MiB
ceiling and sample the exact Pod's initial host charge before writing.
Each trial reserves 8 MiB for subsequent runtime allocations, writes at
least 16 MiB, and requires measured readback usage within 12 MiB of the
ceiling. The fixed 16/64, 96/192 and 96/64 MiB controls also run for each
runtime. Only the above-limit control can pass with a kernel-attributed
OOM kill.
Staging scanner jobs require operator-pinned SHA-256 digests for the selected
executable and configuration and verify their read-only files before
execution. The hosted fixture exercises the admission checks with a mock
scanner. Image evidence includes the exact frontend package and file
inventory for independent review of the MiniZip finding.
The frontend build uses Node 22 on Bookworm for dependency installation. The
runtime combines the signed Distroless Node executable and required GCC runtime
libraries with the signed Distroless Debian 13 base without system OpenSSL.
It retains the Debian metadata for copied packages. The hosted build verifies
both input signatures with Cosign, then checks Node TLS and a real Sharp PNG
conversion in the exact read-only ARM64 image. The scanner signs the exact
image IDs and scan/SBOM digests with a disposable runner key. This signature
provides a reproducible qualification record and carries no release authority.
Persistent runsc nodes, quota-enforcing CSI, approved acquisition egress and
independently bound production receipts each require qualification.

An operator can enable `profile_worker_runtime` on a qualification-only
dispatch to run paired default-runtime and gVisor synthetic workloads with
the same application image and resource bounds. The artifact records each
startup time, operation duration, process CPU time and reported peak RSS.
The paired run uses the isolated worker namespace and removes each probe Pod.
An independent `verify_worker_compute` dispatch checks 200 mCPU throttling
and a 256-task host cgroup ceiling in matched runc and gVisor Pods. For
runc the worker itself reaches the host ceiling. For gVisor the runner
places a bounded native fixture in the actual idle workload's cgroup
and requires exact kernel saturation, EAGAIN, complete reaping and
recovery with zero memory kills. The fixture changes no cgroup limits.
Large guest process counts previously exhausted memory before reaching
the shared host PID controller, so guest saturation is exercised separately.
The optional `verify_guest_pid_limit` exercise verifies below-limit operation,
guest rejection, cleanup and subsequent worker health under a smaller hard
process limit. It preserves the separate 256-PID host check.
The optional `verify_offline_trivy` dispatch reuses the pinned Trivy release
and downloaded vulnerability database to build a separate qualification-only
scanner image. An unprivileged init container exports and verifies a local
synthetic Git snapshot. An offline gVisor container then scans the read-only
source and reports its executable, rules, database and snapshot digests.

A manual workflow input can publish tested ARM64 staging images to GHCR
after successful checks. Confirm package visibility and applicable quotas
before using that option. The frontend image is built for
https://repolens.invalid, intentionally not a live public hostname.
Record image digests, not mutable tags. No local Docker or Kubernetes
installation is needed.

## Persistent Oracle Cloud target (not provisioned here)

The Terraform directory at ../oci targets one VM.Standard.A1.Flex instance
with 2 OCPUs, 12 GB RAM and 50 GB boot storage, and a dedicated VCN. Only the
administrator's SSH IPv4 /32 is allowed inbound. No public application,
control-plane port, load balancer, paid shape, or additional volume is
created by the template. It is not a cost guarantee. Review free-tier
eligibility, existing allocations, region/capacity, IPv4/storage charges,
and the complete Terraform plan through an authorized account before apply.
Do not upgrade to a paid tenancy for this project without separate approval.

Use a supported ARM Linux image, an existing authorized OCI configuration,
and a public SSH key. Never send private keys, API credentials, kubeconfigs,
or cloud tokens in chat or commit them. Terraform state stays private.
No automatic Terraform apply or credentials workflow is installed.

After the operator creates and verifies the VM, the reviewed
host/install.sh provisions the pinned K3s binary on a fresh dedicated
ARM64 node, with encrypted Kubernetes Secrets, private administration, and
a configured PID ceiling. It refuses an existing cluster or active host
swap, and the kubelet also rejects swap. The OCI firewall
does not permit external Kubernetes access. Independently verify the
host firewall and cloud security policy. Verify actual cgroup PID limits;
configuration alone is not proof.

## Persistent private deployment and Flux

Use the exact tested image digests and a private admin context on the
host. First create the namespace and cluster-admin admission policy, a random DB secret with keys
password and url for the dedicated database owner (repolens-db), and a
separate independently generated hex credential and URL for repolens_runtime
(repolens-runtime-db). The migration Job provisions that restricted runtime
role after application and checkpoint migrations. The application consumes
only the runtime URL, not the owner secret. Apply config, network and database
resources. Wait for PostgreSQL. Render the migration Job with the verified backend image
digest and pull policy IfNotPresent. Run it to completion before applying
the application. For any new schema revision, repeat an explicitly
approved migration and rehearse recovery before promotion. Do not store
the Secret in Git or use the disposable Actions database credentials.

The Flux GitRepository and Kustomization templates in flux/ are suspended
and contain deliberately invalid image digests. Install Flux from a
reviewed release, pin the Git source to the intended tested commit,
substitute both verified GHCR image digests and confirm registry pull
access before resuming reconciliation. Bootstrap the database and migration
first; Flux does not run migrations automatically. Install the scoped RBAC
from flux/rbac.yaml and initially apply the workload base in workloads/ as an
administrator. Flux can only patch the existing named application workloads
and services; it has no secret, admission or namespace policy authority.
Use a private kubeconfig,
read-only Git source and operator-approved promotion. Flux health checks
cover PostgreSQL and frontend only; they cannot grant release eligibility.
The backend uses one replica because the current local artifact authority
does not support a shared multi-host store. This is not HA.

The optional frontend HPA is outside the default kustomization; apply only
after metrics-server, CPU/memory headroom and scaling behavior are verified.
Backend horizontal scaling, HTTPS public ingress, Prometheus/Grafana,
off-host database/volume backups, restore verification, signed provenance and real acquisition/scanner
worker integration remain separate release requirements. Local-path
storage is NOT a hard per-job disk or inode quota. No runtime class,
proxy or storage claim for hostile repository work is automatically
enabled in this private application deployment.

## Evidence and truthful claims

- GitHub Actions success: "Deployed and tested RepoLens on an ephemeral
  ARM64 K3s cluster in CI; verified private workload recovery and blocked
  production readiness."
- Persistent OCI staging evidence: additionally claim OCI-hosted K3s only
  after the VM and cluster are actually provisioned and tested.
- Public production: not eligible until all acquisition and scanner
  boundaries, live integration, backup/restore and production acceptance
  gates pass. Do not claim production traffic or infrastructure HA.

See ../../docs/PRODUCTION_RELEASE_CHECKLIST.md and
../kubernetes/worker-contract.md for the unresolved isolation requirements.

References: https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm
and https://docs.k3s.io/installation/configuration and
https://fluxcd.io/flux/installation/bootstrap/github/

## Hardening verification

The private namespace quota prohibits NodePort, LoadBalancer and Ingress
creation and bounds workload resource allocations. A fail-closed CEL
admission policy additionally rejects externalIPs and publishNotReadyAddresses.
It is cluster-admin owned; the application and restricted Flux identity do
not manage it. The disposable CI workflow tests both denials and a positive
ClusterIP dry-run. The frontend PodDisruptionBudget protects against
voluntary disruptions only; this single-node topology is not HA.

The ARM64 CI lane also downloads a digest-pinned Trivy release, scans both
exact built application images with one recorded vulnerability database and
creates CycloneDX SBOMs. The artifact includes the database update time,
observation time and SHA-256. Each report and SBOM must match the built
image ID. Optional image
publication requires a completed scan with zero HIGH/CRITICAL findings.
Private staging results are not production certification; scanner coverage,
database freshness, remediation and signed provenance still need review.

Runtime role verification checks non-superuser attributes, no database/schema
CREATE privileges, read access to migration history, and denial of mutation of
migration history. The migration Job is trusted and retains owner authority.
Flux has no direct Secret API grants; a workload writer can still indirectly
request namespace Secrets through pod specifications, so Flux source and
controller trust remain important. This is a single-tenant deployment profile,
not a multitenant database isolation certification.

### Checkpoint bootstrap regression

The CI integration lane exercises the checkpoint operator entrypoint with
validated production settings and real PostgreSQL. The ARM64 lane separately
checks imports, backend selection and serializer initialization in the exact
read-only runtime image, before starting K3s. The migration job still must
complete actual PostgreSQL checkpoint schema initialization and runtime-role
provisioning. Exit categories are bounded and never echo raw driver errors.
Passing these checks does not waive the acquisition or scanner release gates.
