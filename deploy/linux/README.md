# Standalone Linux worker feasibility

Repository analysis consumes the worker admission, recovery, status, and
cancellation contract over the existing peer-authenticated Unix socket.
Canonical Git handoff, provenance checks, indexing, and scanner ingestion
use the same contract for standalone and distributed deployment. Kubernetes
remains an optional worker backend.

The smallest standalone candidate is a separate host-managed broker using
fixed systemd transient services on a cgroup v2 Linux host. The API account
must have neither system-manager credentials nor access to the signer. The
administrator must qualify the actual mounts, firewall, and binary set before
signing a per-job receipt.

| Boundary | Minimum standalone requirement |
| --- | --- |
| Admission | A different broker UID on a protected socket, independent signed admission, and a durable replay ledger |
| Compute | Dedicated systemd unit and cgroup per job with CPU quota, hard memory limit, swap limit, task cap, deadline, and whole-cgroup termination |
| Filesystem | Administrator-provisioned byte- and inode-limited scratch, read-only digest-bound source, no host credentials or other tenant data, and separately bounded result space |
| Acquisition network | A different network namespace per job with no default route, and a host-enforced allowlist for the independently approved GitHub HTTPS proxy |
| Scanner network | No network routes or Internet sockets, independently pinned offline binaries, rules and vulnerability databases |
| Delivery and cleanup | A privileged provisioner binds the immutable output to the admitted worker identity, fences the scan lease, removes execution state and mounts, and attests cleanup |

The opt-in `native_isolation_feasibility` input in the existing application
CI runs a disposable ARM64 Linux probe which does not start Kubernetes or
Docker. It tests cgroup CPU throttling, PID refusal and OOM, tmpfs byte and
inode exhaustion, read-only source, inaccessible other-tenant data,
scanner socket denial, acquisition allow/deny against two local canaries,
and deadline cleanup. Its result describes those primitives on that runner.
It does not qualify a native admission service, a real GitHub-only proxy,
an end-to-end native scanner, or production readiness. The standalone
backend remains unavailable for production until it has its own independent
qualification.

[systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html) ·
[Linux tmpfs](https://www.kernel.org/doc/html/latest/filesystems/tmpfs.html) ·
[Linux network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html)
