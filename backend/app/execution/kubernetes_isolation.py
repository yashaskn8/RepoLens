"""Restricted Kubernetes staging job broker.

This broker launches only fixed, data-free isolation probes. It is deliberately
not an acquisition or scanner backend and cannot open the production gates.
Cluster credentials belong to a trusted operator/control workload, never to
repository workers or the public API.
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from uuid import UUID, uuid4

import httpx

NAMESPACE = "repolens-workers"
API_PATH = f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs"
SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")
PROFILES = frozenset({"acquisition", "scanner"})
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\Z")
# Fixed operator-owned program. No repository contents or tenant strings enter it.
PROBE = """
import json, os, tempfile
from pathlib import Path
token = Path('/var/run/secrets/kubernetes.io/serviceaccount/token')
root = os.statvfs('/')
scratch = os.statvfs('/scratch')
assert os.geteuid() != 0
assert root.f_flag & os.ST_RDONLY
assert not token.exists()
assert not (scratch.f_flag & os.ST_RDONLY)
with tempfile.TemporaryDirectory(dir='/scratch') as directory:
    p = Path(directory) / 'probe'
    p.write_bytes(b'probe')
    assert p.read_bytes() == b'probe'
print(json.dumps({'probe': 'LOCAL_PROPERTIES_OK',
                  'scratch_total_bytes': scratch.f_blocks * scratch.f_frsize,
                  'scratch_total_inodes': scratch.f_files,
                  'production_certification': False}))
"""


class IsolationBrokerError(RuntimeError):
    """Sanitized failure; never echo control-plane responses or credentials."""


def _uuid(value: str) -> str:
    try:
        parsed = UUID(value)
    except (TypeError, ValueError, AttributeError):
        raise ValueError("Expected canonical UUIDv4") from None
    if parsed.version != 4 or str(parsed) != value:
        raise ValueError("Expected canonical UUIDv4")
    return value


def _profile(value: str) -> str:
    if value not in PROFILES:
        raise ValueError("Unknown staging isolation profile")
    return value


def job_name(profile: str, run_id: str) -> str:
    return f"rl-{_profile(profile)}-{UUID(_uuid(run_id)).hex}"


def probe_job(profile: str, run_id: str, image: str) -> dict:
    """Build a job using only a trusted digest-pinned Python worker image."""
    name = job_name(profile, run_id)
    if not isinstance(image, str) or not _IMAGE.fullmatch(image):
        raise ValueError("Trusted worker image must be pinned by SHA-256 digest")
    labels = {
        "app.kubernetes.io/name": "repolens-isolation-probe",
        "repolens.io/profile": profile,
        "repolens.io/run": run_id,
    }
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "namespace": NAMESPACE, "labels": labels},
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": 90,
            "ttlSecondsAfterFinished": 600,
            "parallelism": 1,
            "completions": 1,
            "template": {
                "metadata": {"labels": dict(labels)},
                "spec": {
                    "restartPolicy": "Never",
                    "serviceAccountName": "repolens-worker",
                    "automountServiceAccountToken": False,
                    "enableServiceLinks": False,
                    "runtimeClassName": "repolens-sandbox",
                    "nodeSelector": {"repolens.io/isolation": "staging"},
                    "terminationGracePeriodSeconds": 5,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 10001,
                        "runAsGroup": 10001,
                        "fsGroup": 10001,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [{
                        "name": "probe",
                        "image": image,
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["python3", "-I", "-B", "-c", PROBE],
                        "env": [{"name": "TMPDIR", "value": "/scratch"}],
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": {
                            "requests": {"cpu": "100m", "memory": "128Mi",
                                         "ephemeral-storage": "32Mi"},
                            "limits": {"cpu": "500m", "memory": "256Mi",
                                       "ephemeral-storage": "128Mi"},
                        },
                        "volumeMounts": [{"name": "scratch", "mountPath": "/scratch"}],
                    }],
                    "volumes": [{"name": "scratch",
                                 "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}}],
                },
            },
        },
    }


@dataclass(frozen=True)
class ProbeIdentity:
    profile: str
    run_id: str
    uid: str

    def __post_init__(self) -> None:
        job_name(self.profile, self.run_id)
        try:
            if not self.uid or str(UUID(self.uid)) != self.uid:
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Invalid Kubernetes job UID") from None


class KubernetesProbeBroker:
    """Bounded control-plane client for fixed staging jobs; not an HTTP service."""

    def __init__(self, client: httpx.Client, read_token: Callable[[], str]) -> None:
        self._client = client
        self._read_token = read_token

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        try:
            token = self._read_token().strip()
            if not token or any(c.isspace() for c in token):
                raise ValueError
            response = self._client.request(
                method, path, json=body, headers={"Authorization": f"Bearer {token}"}
            )
            response.raise_for_status()
            result = response.json()
            if not isinstance(result, dict):
                raise ValueError
            return result
        except (httpx.HTTPError, OSError, ValueError):
            raise IsolationBrokerError("Kubernetes probe request failed") from None

    @staticmethod
    def _identity(result: dict, profile: str, run_id: str) -> ProbeIdentity:
        try:
            meta = result["metadata"]
            labels = meta["labels"]
            if (meta["namespace"] != NAMESPACE or meta["name"] != job_name(profile, run_id)
                    or labels["repolens.io/profile"] != profile
                    or labels["repolens.io/run"] != run_id):
                raise ValueError
            return ProbeIdentity(profile, run_id, meta["uid"])
        except (KeyError, TypeError, ValueError):
            raise IsolationBrokerError("Unexpected Kubernetes job identity") from None

    def submit(self, profile: str, run_id: str, image: str) -> ProbeIdentity:
        # A conflict/unknown response is not retried. Inspect the known run name
        # through the trusted operator before any retry or new submission.
        return self._identity(
            self._request("POST", API_PATH, probe_job(profile, run_id, image)),
            profile, run_id,
        )

    def submit_worker(self, **request) -> ProbeIdentity:
        """Submit a fixed actual-worker manifest from the trusted staging control plane."""
        from app.execution.kubernetes_worker_jobs import worker_job
        manifest = worker_job(**request)
        return self._submit_worker_manifest(manifest, request["profile"], request["run_id"])

    def _submit_worker_manifest(self, manifest: dict, profile: str, run_id: str) -> ProbeIdentity:
        return self._identity(self._request("POST", API_PATH, manifest), profile, run_id)

    def status(self, identity: ProbeIdentity) -> dict:
        result = self._request("GET", f"{API_PATH}/{job_name(identity.profile, identity.run_id)}")
        if self._identity(result, identity.profile, identity.run_id) != identity:
            raise IsolationBrokerError("Kubernetes job UID changed")
        status = result.get("status", {})
        if not isinstance(status, dict):
            raise IsolationBrokerError("Malformed Kubernetes job status")
        conditions = status.get("conditions", [])
        if not isinstance(conditions, list):
            raise IsolationBrokerError("Malformed Kubernetes job conditions")
        terminal = {c.get("type") for c in conditions
                    if isinstance(c, dict) and c.get("status") == "True"}
        state = ("FAILED" if "Failed" in terminal else
                 "COMPLETED" if "Complete" in terminal else "PENDING_OR_RUNNING")
        return {"state": state, "production_certification": False}

    def cancel(self, identity: ProbeIdentity) -> None:
        # UID precondition prevents deletion of a different job with the same name.
        self._request("DELETE", f"{API_PATH}/{job_name(identity.profile, identity.run_id)}", {
            "apiVersion": "v1", "kind": "DeleteOptions",
            "propagationPolicy": "Foreground", "preconditions": {"uid": identity.uid},
        })


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("render", "submit", "status", "cancel"))
    parser.add_argument("--profile", required=True, choices=sorted(PROFILES))
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--image")
    parser.add_argument("--uid")
    args = parser.parse_args()
    if args.action != "render" and not args.run_id:
        parser.error("--run-id is required for live control-plane requests")
    run_id = args.run_id or str(uuid4())
    try:
        if args.action in {"render", "submit"}:
            if not args.image:
                parser.error("--image is required")
            manifest = probe_job(args.profile, run_id, args.image)
            if args.action == "render":
                print(json.dumps(manifest, indent=2))
                return 0
        else:
            if not args.uid:
                parser.error("--uid is required")
            identity = ProbeIdentity(args.profile, run_id, args.uid)
        tls = ssl.create_default_context(cafile=str(SA_DIR / "ca.crt"))
        with httpx.Client(base_url="https://kubernetes.default.svc", verify=tls,
                          trust_env=False, follow_redirects=False,
                          timeout=httpx.Timeout(15.0)) as client:
            broker = KubernetesProbeBroker(client, lambda: (SA_DIR / "token").read_text())
            if args.action == "submit":
                created = broker.submit(args.profile, run_id, args.image)
                print(json.dumps(created.__dict__))
            elif args.action == "status":
                print(json.dumps(broker.status(identity)))
            else:
                broker.cancel(identity)
                print(json.dumps({"deletion_requested": True, "cleanup_verified": False}))
    except (IsolationBrokerError, OSError, ValueError):
        print("Staging isolation operation failed; no production permission granted.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
