"""Authorized API-to-worker smoke on a disposable GitHub ARM64 node."""

import json
import os
from base64 import b64decode
from hashlib import sha256
from pathlib import Path
from runpy import run_path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx

from app.execution.isolated_scan import _bounded_file, delivery_payload
from app.execution.kubernetes_isolation import NAMESPACE, job_name
from app.execution.snapshot_handoff import MAX_BUNDLE_BYTES, MAX_MANIFEST_BYTES
from app.execution.worker_admission import WorkerRequest, receipt_payload
from app.execution.worker_results import MAX_SCANNER_RESULT_BYTES

API_UID = 59182
BROKER_UID = 59181
URL = "https://github.com/yashaskn8/RepoLens.git"
SCOPE = "disposable hosted private execution"
SCANNERS = ("semgrep", "trivy", "osv")
SQUID = "docker.io/ubuntu/squid@sha256:eecf35336788c1ab143566bca99ac58f213e9f17906a9a684346d7b323b6696c"


def run(*command, data=None, timeout=30):
    return subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True, timeout=timeout).stdout


def root_command(*command, data=None, timeout=30):
    return run("sudo", *command, data=data, timeout=timeout)


def write(path, payload):
    pending = path.with_suffix(".pending")
    pending.write_bytes(payload)
    pending.chmod(0o444)
    pending.rename(path)


def signed(path, key, payload):
    write(path, json.dumps({"payload": payload.hex(), "signature": key.sign(payload).hex()}).encode())


def wait_for(action, timeout, message):
    stop = monotonic() + timeout
    while monotonic() < stop:
        value = action()
        if value:
            return value
        sleep(0.5)
    raise RuntimeError(message)


def adopt(path, uid, gid, mode):
    root_command("chown", f"{uid}:{gid}", str(path))
    root_command("chmod", mode, str(path))


def network_policy_digest(kubectl):
    policies = {}
    for namespace in (NAMESPACE, "repolens-egress"):
        data = json.loads(kubectl("-n", namespace, "get", "networkpolicies", "-o", "json"))
        policies[namespace] = {row["metadata"]["name"]: row["spec"] for row in data["items"]}
    assert set(policies[NAMESPACE]) == {"deny-all-worker-traffic", "acquisition-to-github-proxy-only"}
    assert set(policies["repolens-egress"]) == {"deny-all-egress-namespace", "github-proxy-boundary"}
    return sha256(json.dumps(policies, sort_keys=True).encode()).hexdigest()


class Provisioner:
    def __init__(self, directory, kubectl, options, key):
        self.directory, self.kubectl, self.options, self.key = directory, kubectl, options, key
        self.active = {}
        self.locate_cgroups = run_path(str(Path(__file__).with_name("verify-worker-egress.py")))["memory_cgroups"]

    def volume(self, name, size_mib, inodes):
        mount = self.directory / name
        mount.mkdir()
        root_command("mount", "-t", "tmpfs",
                     "-o", f"size={size_mib}m,nr_inodes={inodes},uid=10001,gid=10001,mode=0770,nodev,nosuid,noexec",
                     "tmpfs", str(mount))
        self.active[name] = mount
        quota = os.statvfs(mount)
        assert quota.f_blocks * quota.f_frsize == size_mib * 1024**2 and quota.f_files == inodes
        nodes = json.loads(self.kubectl("get", "nodes", "-o", "json"))["items"]
        node, = [n["metadata"]["name"] for n in nodes if n["metadata"]["labels"].get("repolens.io/isolation") == "staging"]
        pv = {
            "apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": name},
            "spec": {"capacity": {"storage": f"{size_mib}Mi"}, "accessModes": ["ReadWriteOnce"],
                     "persistentVolumeReclaimPolicy": "Retain", "storageClassName": "",
                     "claimRef": {"namespace": NAMESPACE, "name": name},
                     "local": {"path": str(mount)},
                     "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                         {"key": "kubernetes.io/hostname", "operator": "In", "values": [node]},
                     ]}]}}},
        }
        pvc = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": name, "namespace": NAMESPACE},
               "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "", "volumeName": name,
                        "resources": {"requests": {"storage": f"{size_mib}Mi"}}}}
        self.kubectl("create", "-f", "-", body={"apiVersion": "v1", "kind": "List", "items": [pv, pvc]})
        self.kubectl("-n", NAMESPACE, "wait", "--for=jsonpath={.status.phase}=Bound", "pvc/" + name, "--timeout=30s")
        return mount

    def release(self, name):
        mount = self.active[name]
        self.kubectl("-n", NAMESPACE, "delete", "pvc", name, "--ignore-not-found", "--wait=true", "--timeout=30s")
        self.kubectl("delete", "pv", name, "--ignore-not-found", "--wait=true", "--timeout=30s")
        root_command("umount", str(mount))
        assert not os.path.ismount(mount)
        mount.rmdir()
        del self.active[name]

    def verify_cleanup(self, request, uid, job, names, inbound):
        wait_for(lambda: not self.kubectl("-n", NAMESPACE, "get", "job/" + job,
                                         "--ignore-not-found", "-o", "name").strip(), 45,
                 "Broker did not delete the owned Job")
        assert not json.loads(self.kubectl("-n", NAMESPACE, "get", "pods", "-l", "job-name=" + job, "-o", "json"))["items"]
        for name in names:
            self.release(name)
        signed(inbound / "cleanup.json", self.key, delivery_payload(request, uid, "cleanup", verified=True))

    def grant_execution(self, job, profile, policy_digest, scratch):
        def waiting_worker():
            pods = json.loads(self.kubectl("-n", NAMESPACE, "get", "pods", "-l", "job-name=" + job, "-o", "json"))["items"]
            if len(pods) != 1:
                return None
            pod = pods[0]
            statuses = pod["status"].get("initContainerStatuses" if profile == "scanner" else "containerStatuses", [])
            if len(statuses) == 1 and statuses[0].get("state", {}).get("running"):
                return {**pod, "status": {**pod["status"], "containerStatuses": statuses}}
            return None

        pod = wait_for(waiting_worker, 45, "Worker never reached the host control boundary")
        spec = pod["spec"]
        assert spec["runtimeClassName"] == "repolens-sandbox" and not spec["automountServiceAccountToken"]
        assert spec["securityContext"]["runAsUser"] == 10001 and not spec.get("hostNetwork", False)
        assert all(container["securityContext"]["readOnlyRootFilesystem"]
                   and not container["securityContext"]["allowPrivilegeEscalation"]
                   for container in [*spec["containers"], *spec.get("initContainers", [])])
        runtime, groups = self.locate_cgroups(pod["metadata"]["name"], pod)
        assert runtime == "io.containerd.runsc.v1"
        group = groups["pod"]
        quota, period = (group / "cpu.max").read_text().split()
        controls = {
            "cpu_quota": int(quota), "cpu_period": int(period),
            "memory_limit": int((group / "memory.max").read_text()),
            "host_pid_limit": int((group / "pids.max").read_text()),
        }
        assert controls["cpu_quota"] == controls["cpu_period"] and controls["cpu_period"] > 0
        assert controls["memory_limit"] == 1024**3 and controls["host_pid_limit"] == 256
        assert len(Path("/proc/swaps").read_text().splitlines()) == 1
        assert network_policy_digest(self.kubectl) == policy_digest
        controls["network_policy_sha256"] = policy_digest
        pending = scratch / ".repolens-host-grant.pending"
        root_command("install", "-m", "0444", "/dev/null", str(pending))
        root_command("mv", "-T", str(pending), str(scratch / ".repolens-host-grant"))
        return controls

    def phase(self, request, *, last, expect_failure=False):
        from uuid import UUID

        profile = (request.profile, request.scanner)
        assert profile in self.options and request.repository == URL
        run_hex, attempt_hex = UUID(request.run_id).hex, UUID(request.job).hex
        source_name = "rl-snapshot-" + (attempt_hex if request.retain_snapshot else run_hex)
        scratch_name = "rl-work-" + run_hex
        job = job_name(request.profile, request.run_id)
        scratch = self.volume(scratch_name, 192, 8192)
        names = [scratch_name]
        if request.profile == "acquisition":
            worker_path = self.volume(source_name, 80, 1024)
            filename, limit = "source.zip", MAX_BUNDLE_BYTES
        else:
            input_name, result_name = "rl-input-" + run_hex, "rl-result-" + run_hex
            self.volume(input_name, 80, 8192)
            worker_path = self.volume(result_name, 40, 1024)
            names.extend([input_name, result_name])
            filename, limit = "result.json", MAX_SCANNER_RESULT_BYTES
        inbound = self.directory / "exchange" / "delivery" / request.run_id
        inbound.mkdir(mode=0o755)
        # Separate signer account, actual per-run bounded mounts, fixed worker
        # profile and existing independently exercised node controls.
        item = self.options[profile]
        now = int(time())
        signed(inbound / "admission.json", self.key,
               receipt_payload(request, item["options"], item["controls"], now, now + 55))
        live_controls = self.grant_execution(job, request.profile, item["controls"], scratch)

        def completed():
            raw = self.kubectl("-n", NAMESPACE, "get", "job/" + job, "--ignore-not-found", "-o", "json")
            if not raw.strip():
                return None
            doc = json.loads(raw)
            conditions = {entry["type"] for entry in doc.get("status", {}).get("conditions", [])
                          if entry["status"] == "True"}
            return doc if {"Failed", "Complete"} & conditions else None

        completed_job = wait_for(completed, 270, "Worker did not finish")
        uid = completed_job["metadata"]["uid"]
        pod, = json.loads(self.kubectl("-n", NAMESPACE, "get", "pods", "-l", "job-name=" + job, "-o", "json"))["items"]
        assert any(ref["uid"] == uid for ref in pod["metadata"]["ownerReferences"])
        assert pod["spec"]["runtimeClassName"] == "repolens-sandbox"
        status, = pod["status"]["containerStatuses"]
        assert status["imageID"] == item["config_image_id"]
        exit_code = status["state"]["terminated"]["exitCode"]
        if expect_failure:
            assert exit_code != 0
            root_command("test", "!", "-e", str(worker_path / filename))
            signed(inbound / "result.json", self.key, delivery_payload(request, uid, "result", failed=True))
            self.verify_cleanup(request, uid, job, [*names, source_name], inbound)
            return {"job_uid": uid, "exit_code": exit_code, "cleanup_verified": True,
                    "host_controls": live_controls}
        assert exit_code == 0, f"Private worker failed for profile {request.profile}"
        raw = root_command(sys.executable, "-c",
                           "import os,stat,sys; f=os.fdopen(os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb'); "
                           "assert stat.S_ISREG(os.fstat(f.fileno()).st_mode); sys.stdout.buffer.write(f.read(int(sys.argv[2])+1))",
                           str(worker_path / filename), str(limit))
        assert 0 < len(raw) <= limit
        write(inbound / "artifact", raw)
        manifest = {"sha256": sha256(raw).hexdigest()}
        if request.profile == "acquisition":
            from io import BytesIO
            from zipfile import ZIP_STORED, ZipFile
            with ZipFile(BytesIO(raw)) as archive:
                info = archive.getinfo("manifest.json")
                assert info.compress_type == ZIP_STORED and info.file_size <= MAX_MANIFEST_BYTES
                binding = json.loads(archive.read(info))["identity"]
            assert all(binding[field] == getattr(request, field) for field in ("tenant", "job", "repository"))
            manifest["commit"] = binding["commit"]
        else:
            manifest["scanner_artifacts"] = {key: value for key, value in item["options"].items()
                                             if key.endswith("_sha256")}
        signed(inbound / "result.json", self.key, delivery_payload(request, uid, "result", **manifest))
        if last or not request.retain_snapshot:
            names.append(source_name)
        self.verify_cleanup(request, uid, job, names, inbound)
        return {"profile": request.profile, "scanner": request.scanner, "image_id": status["imageID"],
                "run_id": request.run_id, "uid": uid, "sha256": manifest["sha256"], "cleanup_verified": True,
                "host_controls": live_controls}


def pinned_local_image(name):
    output = root_command("k3s", "ctr", "images", "ls", "name==" + name).decode().splitlines()
    _, record = output
    digest = record.split()[2]
    assert digest.startswith("sha256:")
    pinned = name.rsplit(":", 1)[0] + "@" + digest
    root_command("k3s", "ctr", "images", "tag", name, pinned)
    return pinned


def main(out, runtime):
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert os.uname().machine == "aarch64"
    kubectl = run_path(str(Path(__file__).with_name("verify-worker-egress.py")))["kubectl"]
    definition = Path("deploy/kubernetes/egress/proxy.yaml").read_text()
    placeholder = "invalid.invalid/repolens/squid@sha256:" + "0" * 64
    kubectl("delete", "namespace", "repolens-egress", "--ignore-not-found", "--wait=true", "--timeout=90s")
    root_command("k3s", "kubectl", "apply", "-f", "-", data=definition.replace(placeholder, SQUID).encode())
    kubectl("apply", "-f", "deploy/kubernetes/egress/policies.yaml")
    kubectl("-n", "repolens-egress", "rollout", "status", "deployment/github-egress", "--timeout=85s")
    proxy = kubectl("-n", "repolens-egress", "get", "service", "github-egress", "-o", "jsonpath={.spec.clusterIP}").strip()
    controls = network_policy_digest(kubectl)
    key = Ed25519PrivateKey.generate()
    options = {}
    images = {worker: pinned_local_image("docker.io/library/repolens-" + worker + ":local")
              for worker in ("acquisition", "trivy-worker")}
    profiles = [("acquisition", None, "acquisition"),
                *(("scanner", scanner, "trivy-worker") for scanner in SCANNERS)]
    for profile, scanner, worker in profiles:
        build_id = (out / (worker + "-image.txt")).read_text().split()[0]
        settings = {"image": images[worker], "require_live_controls": True}
        if scanner:
            settings.update(json.loads((out / (scanner + "-worker-assets.json")).read_bytes()))
        else:
            settings["proxy_ip"] = proxy
        options[(profile, scanner)] = {
            "options": settings, "config_image_id": build_id,
            "controls": controls,
        }

    with TemporaryDirectory(prefix="rl-stage-", dir="/tmp") as name:
        work = Path(name)
        work.chmod(0o755)
        for path in ("socket", "ledger", "exchange", "exchange/requests", "exchange/delivery", "credentials", "app"):
            (work / path).mkdir()
        adopt(work / "socket", BROKER_UID, API_UID, "2750")
        adopt(work / "ledger", BROKER_UID, BROKER_UID, "0700")
        adopt(work / "exchange/requests", API_UID, API_UID, "0755")
        adopt(work / "app", API_UID, API_UID, "0700")
        config = json.loads(root_command("k3s", "kubectl", "config", "view", "--raw", "--minify", "-o", "json"))
        cluster, = config["clusters"]
        token = kubectl("-n", "repolens-control", "create", "token", "repolens-probe-broker", "--duration=20m").strip()
        (work / "credentials/token").write_text(token)
        (work / "credentials/ca.crt").write_bytes(b64decode(cluster["cluster"]["certificate-authority-data"]))
        adopt(work / "credentials/token", BROKER_UID, BROKER_UID, "0400")
        public_key = key.public_key().public_bytes_raw().hex()
        socket = work / "socket/broker.sock"
        policy = {
            "caller_uid": API_UID, "authority_key": public_key, "kubernetes_origin": cluster["cluster"]["server"],
            "credentials_directory": str(work / "credentials"), "socket_path": str(socket),
            "replay_db": str(work / "ledger/state.db"),
            "profiles": [{"profile": profile, "scanner": scanner, "controls_sha256": item["controls"], **item["options"]}
                         for (profile, scanner), item in options.items()],
        }
        policy_path = work / "broker.json"
        policy_path.write_text(json.dumps(policy))
        adopt(policy_path, 0, 0, "0444")
        try:
            boot(work, kubectl, options, key, public_key, socket, policy_path, out, runtime)
        finally:
            root_command("chown", "-hR", f"{os.getuid()}:{os.getgid()}", str(work))


def boot(work, kubectl, options, key, public_key, socket, policy_path, out, runtime):
    env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
           "ENVIRONMENT": "development", "DATABASE_URL": f"sqlite:///{work}/app/db.sqlite",
           "ARTIFACT_ROOT_DIR": str(work / "app/artifacts"), "CHECKPOINT_DATABASE_URL": "",
           "CHECKPOINT_DB_FILE": str(work / "app/checkpoint.db"), "AUTH_COOKIE_SECURE": "false",
           "GITHUB_DELIVERY_ENABLED": "false", "GITHUB_APP_ENABLED": "false", "GITHUB_PR_REVIEW_WRITE_ENABLED": "false",
           "LOCAL_LLM_ENABLED": "false", "LOCAL_EMBEDDING_ENABLED": "false", "GITHUB_TOKEN": "",
           "SEMGREP_ENABLED": "true", "OSV_SCANNER_ENABLED": "true", "TRIVY_ENABLED": "true",
           "WORKER_ADMISSION_SOCKET_PATH": str(socket), "WORKER_ADMISSION_BROKER_UID": str(BROKER_UID),
           "WORKER_EXECUTION_EXCHANGE": str(work / "exchange"), "WORKER_EXECUTION_AUTHORITY_KEY": public_key}

    def launch(uid, *args):
        directory = work / ("app" if uid == API_UID else "ledger")
        return subprocess.Popen(["sudo", "setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
                                 "--no-new-privs", "env", "-i", *(k + "=" + v for k, v in env.items()),
                                 sys.executable, "-c",
                                 "import os,sys; os.chdir(sys.argv[1]); os.execv(sys.executable,[sys.executable,*sys.argv[2:]])",
                                 str(directory), *args], cwd=work)

    migration = launch(
        API_UID, "-c",
        "import sys; from alembic import command; from alembic.config import Config; "
        "config = Config(sys.argv[1]); config.set_main_option('script_location', sys.argv[2]); command.upgrade(config, 'head')",
        str(runtime / "alembic.ini"), str(runtime / "alembic"),
    )
    assert migration.wait(timeout=60) == 0
    broker = launch(BROKER_UID, "-m", "app.execution.worker_admission_service", "--policy", str(policy_path))
    api = launch(API_UID, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18480")
    controller = Provisioner(work, kubectl, options, key)
    owned_jobs = []
    try:
        with httpx.Client(base_url="http://127.0.0.1:18480", timeout=5, trust_env=False) as client:
            def ready():
                try:
                    return client.get("/health/ready").status_code == 200
                except httpx.TransportError:
                    return False
            wait_for(ready, 40, "Disposable API never became ready")
            assert client.get("/health/live").json() == {"status": "alive"}
            auth = {"email": "worker-qualification@example.com", "password": "Disposable worker trial 43!"}
            assert client.post("/api/v1/auth/register", json=auth).status_code == 201
            assert client.post("/api/v1/auth/login", json=auth).status_code == 200
            headers = {"X-CSRF-Token": client.cookies["repolens_csrf"], "Idempotency-Key": "private-worker-smoke"}
            response = client.post("/api/v1/scans", json={"repository_url": URL}, headers=headers)
            assert response.status_code == 202
            scan_id = response.json()["id"]
            seen, evidence = set(), []
            for scanner in (None, *SCANNERS):
                def new_request():
                    files = [file for file in (work / "exchange/requests").glob("*.json") if file not in seen]
                    return files[0] if len(files) == 1 else None
                file = wait_for(new_request, 180, "The scan never requested its next worker")
                seen.add(file)
                request = WorkerRequest.model_validate_json(_bounded_file(file, 8192))
                assert (request.profile, request.scanner) == ("acquisition" if scanner is None else "scanner", scanner)
                owned_jobs.append(job_name(request.profile, request.run_id))
                evidence.append(controller.phase(request, last=(scanner == SCANNERS[-1])))

            def completed():
                result = client.get("/api/v1/scans/" + scan_id).json()
                if result["status"] == "FAILED":
                    raise RuntimeError("The canonical scan failed after worker handoff")
                return result if result["status"] == "COMPLETED" else None
            result = wait_for(completed, 200, "The canonical scan did not complete")
            assert result["commit_hash"] and not controller.active
            metadata = result["model_metadata"]
            snapshot_id = metadata["source_snapshot_artifact_id"]
            tools = {"semgrep", "trivy", "osv-scanner"}
            scanner_artifacts = {tool: metadata["scanner_artifact_ids"][tool] for tool in tools}
            coverage = {record["tool"]: record for record in metadata["scanner_coverage"]}
            assert all(coverage[tool]["status"] == "COMPLETED" for tool in tools)
            assert coverage["semgrep"]["findings_count"] > 0
            for job in evidence[1:]:
                tool = "osv-scanner" if job["scanner"] == "osv" else job["scanner"]
                provenance = coverage[tool]["isolated_execution"]
                assert provenance["job_uid"] == job["uid"] and provenance["run_id"] == job["run_id"]
                assert provenance["source_sha256"] == evidence[0]["sha256"]
                assert provenance["result_sha256"] == job["sha256"] and provenance["cleanup_verified"] is True
            # Verify the actual canonical SQL rows and persisted snapshot, in
            # addition to the API response and the provisioner's file evidence.
            verification = root_command(
                sys.executable, "-c",
                "import sqlite3,sys; db=sqlite3.connect(f'file:{sys.argv[1]}?mode=ro',uri=True); "
                "a=db.execute('select content_digest,revision_id,media_type from artifacts where artifact_id=?',"
                "(sys.argv[2],)).fetchone(); s=[db.execute('select revision_id,artifact_type from artifacts "
                "where artifact_id=?',(aid,)).fetchone() for aid in sys.argv[5:]]; "
                "i=db.execute('select count(*) from index_snapshots where commit_sha=? and status=?',"
                "(sys.argv[3],'SEALED')).fetchone()[0]; "
                "assert a==(sys.argv[4],sys.argv[3],'application/zip') and s==[(sys.argv[3],'SCANNER')]*3 and i>0; print(i)",
                str(work / "app/db.sqlite"), snapshot_id, result["commit_hash"], evidence[0]["sha256"],
                *scanner_artifacts.values(),
            )
            from uuid import uuid4

            missing_branch = "repolens-qualification-missing-" + uuid4().hex
            response = client.post(
                "/api/v1/scans", json={"repository_url": URL, "branch": missing_branch},
                headers={**headers, "Idempotency-Key": "private-worker-failure-smoke"},
            )
            assert response.status_code == 202
            failed_scan = response.json()["id"]
            failure_file = wait_for(new_request, 180, "The failing scan never requested its worker")
            failure_request = WorkerRequest.model_validate_json(_bounded_file(failure_file, 8192))
            assert failure_request.profile == "acquisition" and failure_request.branch == missing_branch
            owned_jobs.append(job_name(failure_request.profile, failure_request.run_id))
            failure = controller.phase(failure_request, last=True, expect_failure=True)
            wait_for(lambda: client.get("/api/v1/scans/" + failed_scan).json()["status"] == "FAILED",
                     45, "A failed worker did not fail the canonical scan")
            assert not controller.active
            state = {"scope": SCOPE, "production_certification": False, "scan_state": result["status"],
                     "scan_id": scan_id, "commit": result["commit_hash"], "jobs": evidence,
                     "source_artifact": snapshot_id, "scanner_artifacts": scanner_artifacts,
                     "scanner_finding_counts": {tool: coverage[tool]["findings_count"] for tool in tools},
                     "sealed_snapshot_count": int(verification), "controlled_failure": failure}
            (out / "api-worker-scan.json").write_text(json.dumps(state, indent=2))
    finally:
        for process in (api, broker):
            if process.poll() is None:
                root_command("kill", "-TERM", str(process.pid))
                process.wait(timeout=15)
        for job in owned_jobs:
            kubectl("-n", NAMESPACE, "delete", "job", job, "--ignore-not-found", "--wait=true", "--timeout=30s")
        for name in tuple(controller.active):
            controller.release(name)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
