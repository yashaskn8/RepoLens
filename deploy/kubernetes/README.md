# Kubernetes isolation staging foundation

**Release status: BLOCKED.** This is a staging-only control-plane and worker
isolation foundation, not a production acquisition or scanner implementation.
No public API or production gate is connected to the probe broker.

## Cluster foundation

Use a disposable Linux Kubernetes cluster with a NetworkPolicy-enforcing CNI,
a node pool with the gVisor/runsc container runtime handler, and an independent
cluster administrator. No Docker installation on a developer laptop is required.
The administrator must provision the runtime, label the dedicated staging nodes
`repolens.io/isolation=staging`, inspect the namespace/role ownership, and verify
that the cluster honors the restricted Pod Security standard. Do not apply to
a shared production namespace. The manifests assume Kubernetes >= 1.30.

From a trusted operator context, render and inspect:
```sh
kubectl kustomize deploy/kubernetes/staging
kubectl apply --dry-run=server -k deploy/kubernetes/staging
```
Only an authorized administrator of the disposable staging cluster may apply:
```sh
kubectl apply -k deploy/kubernetes/staging
```

The worker namespace has no permitted ingress or egress, including DNS.
The worker service account has no granted API permissions and no token mount.
The separate broker identity can create, get and delete Jobs only in that
namespace; it is a trusted control-plane identity and must never be exposed
to tenant input. Kubernetes job-creation privileges themselves are sensitive.
The manifests intentionally do not include an API deployment, a proxy, secrets,
scanner binaries or repository artifacts.

## Exercise the real job submission path

Build or obtain an independently approved Python 3 image with a non-root
compatible filesystem, verify its digest and provenance, and supply its exact
immutable reference. The staging probe runs a fixed operator-owned Python
program; it does not download or execute repository content.

Render a manifest offline from the backend with:
```sh
python -m app.execution.kubernetes_isolation render --profile scanner --image "$TRUSTED_PROBE_IMAGE"
```
Set the image variable locally to the approved digest reference. The same
command supports the acquisition profile. Both profiles are currently offline
and deliberately do not acquire repositories or scan source. A trusted
administrator may validate rendered output against the cluster and launch
the synthetic probe. A missing runtime or admission failure must remain a
failure, not fall back to the default runtime.

The broker module also supports submit/status/cancel using the in-cluster
service account token and CA. Run it only from a separately built, trusted
control workload with the broker service account. Submit requires an explicit
UUIDv4 run ID; status and cancel require the returned Kubernetes job UID.
No job receives control-plane credentials. Unknown submission outcomes are
not automatically retried. Cancellation requests foreground deletion using
a UID precondition; independently verify pod and runtime cleanup afterward.

## Acceptance and outstanding work

The probe checks non-root execution, read-only root filesystem, absence of
a service account token, and writable private scratch. Its completion and
reported filesystem counters do **not** prove inode or process quotas,
network enforcement, tenant isolation or production readiness.

Kubernetes local ephemeral-storage limits are normally enforced through
kubelet accounting/eviction, not a hard filesystem quota. Memory-backed
emptyDir is a bounded scratch design for these tiny staging probes, not
an independently verified Git workspace. See
https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/
and https://kubernetes.io/docs/concepts/storage/volumes/.

Before production integration, finish and independently validate all of:

1. Per-workload hard byte and inode quotas, PID limits, memory/CPU limits and
   process cleanup enforced by the chosen node/runtime/storage configuration.
2. A separately administered GitHub-only egress proxy with default-deny
   worker policy, tested against reachable authorized canaries; scanner
   execution stays offline.
3. Digest-pinned acquisition and offline scanner worker implementations,
   immutable snapshot handoff with tenant/job/revision binding, result
   verification, lease-fenced lifecycle and cleanup reconciliation.
4. Route every clone, snapshot rehydration, comparison/fallback and external
   scanner through the verified boundary; no production subprocess fallback.
5. Real isolated staging deployment, failure/recovery campaigns, load
   measurements, security review and end-to-end smoke evidence at a pinned
   commit. Verify denial and positive controls independently.

No cluster was provisioned or tested by the addition of these files. The
existing production readiness and acquisition/scanner gates remain closed.
Refer to [the existing secure sandbox specification](../../docs/SECURE_PRODUCTION_SANDBOX.md)
and [production release checklist](../../docs/PRODUCTION_RELEASE_CHECKLIST.md).
