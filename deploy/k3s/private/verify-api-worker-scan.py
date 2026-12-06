"""Authorized API-to-worker smoke on a disposable GitHub ARM64 node."""

import json
import os
from base64 import b64decode
from hashlib import sha256
from pathlib import Path
from runpy import run_path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep, time
from urllib.parse import urlsplit, urlunsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
import psycopg

from broker_socket import broker_socket_identity
from worker_image import verify_manifest, verify_runtime_image

from app.execution.isolated_scan import _READINESS_DOMAIN, delivery_payload
from app.execution.kubernetes_isolation import NAMESPACE, job_name, probe_job
from app.execution.snapshot_handoff import MAX_BUNDLE_BYTES, MAX_MANIFEST_BYTES
from app.execution.worker_admission import WorkerRequest, receipt_payload
from app.execution.worker_contracts import _canonical
from app.execution.worker_results import MAX_SCANNER_RESULT_BYTES

API_UID = 59182
BROKER_UID = 59181
URL = "https://github.com/yashaskn8/RepoLens.git"
SCOPE = "disposable hosted private production-mode execution with PostgreSQL"
SCANNERS = ("semgrep", "trivy", "osv")
SQUID = "docker.io/ubuntu/squid@sha256:eecf35336788c1ab143566bca99ac58f213e9f17906a9a684346d7b323b6696c"


def run(*command, data=None, timeout=30):
    return subprocess.run(command, input=data, stdout=subprocess.PIPE, check=True, timeout=timeout).stdout


def root_command(*command, data=None, timeout=30):
    return run("sudo", *command, data=data, timeout=timeout)


def read_worker_request(path):
    # The API atomically publishes owner-only request files.
    payload = root_command(
        "setpriv", f"--reuid={API_UID}", f"--regid={API_UID}", "--clear-groups", "--no-new-privs",
        sys.executable, "-I", "-B", "-c",
        "import sys; from pathlib import Path; from app.execution.isolated_scan import _bounded_file; "
        "sys.stdout.buffer.write(_bounded_file(Path(sys.argv[1]), 8192))",
        str(path), timeout=8,
    )
    return WorkerRequest.model_validate_json(payload)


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

    def grant_execution(self, job, profile, policy_digest, scratch, *, before_grant=None):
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
        if before_grant is not None:
            before_grant()
        pending = scratch / ".repolens-host-grant.pending"
        root_command("install", "-m", "0444", "/dev/null", str(pending))
        root_command("mv", "-T", str(pending), str(scratch / ".repolens-host-grant"))
        return controls

    def controls_canary(self):
        from uuid import uuid4

        run_id = str(uuid4())
        volume_name = "rl-work-" + uuid4().hex
        scratch = self.volume(volume_name, 2, 64)
        profile = self.options[("acquisition", None)]
        manifest = probe_job("acquisition", run_id, profile["options"]["image"])
        pod = manifest["spec"]["template"]["spec"]
        worker = pod["containers"][0]
        worker["resources"]["limits"].update(cpu="1", memory="1Gi")
        worker["command"] = [
            "python3", "-I", "-B", "-c",
            "from app.execution.staging_workers import _await_host_grant; _await_host_grant()",
        ]
        pod["volumes"] = [{"name": "scratch", "persistentVolumeClaim": {"claimName": volume_name}}]
        job = manifest["metadata"]["name"]
        try:
            self.kubectl("-n", NAMESPACE, "create", "-f", "-", body=manifest)
            controls = self.grant_execution(job, "acquisition", profile["controls"], scratch)
            self.kubectl("-n", NAMESPACE, "wait", "--for=condition=complete", "job/" + job, "--timeout=40s")
            return controls
        finally:
            self.kubectl("-n", NAMESPACE, "delete", "job", job,
                         "--ignore-not-found", "--wait=true", "--timeout=30s")
            self.release(volume_name)

    def keep_readiness_current(self, socket, stop):
        proof = self.directory / "exchange/readiness.json"
        policy_digest = self.options[("acquisition", None)]["controls"]
        profiles = [list(profile) for profile in self.options]
        while not stop.is_set():
            try:
                stage = "network_policy"
                assert network_policy_digest(self.kubectl) == policy_digest
                stage = "runtime_class"
                runtime = json.loads(self.kubectl("get", "runtimeclass", "repolens-sandbox", "-o", "json"))
                assert runtime["handler"] == "runsc"
                stage = "host_swap"
                assert len(Path("/proc/swaps").read_text().splitlines()) == 1
                stage = "broker_socket"
                endpoint = broker_socket_identity(socket, API_UID, BROKER_UID)
                now = int(time())
                payload = _READINESS_DOMAIN + _canonical({
                    "broker": endpoint,
                    "issued_at": now, "expires_at": now + 15, "profiles": profiles,
                })
                stage = "publish_signed_proof"
                pending = proof.with_suffix(".pending")
                root_command(
                    sys.executable, "-I", "-B", "-c",
                    "import os,sys; from pathlib import Path; "
                    "pending=Path(sys.argv[1]); pending.write_bytes(sys.stdin.buffer.read(8193)); "
                    "pending.chmod(0o444); os.replace(pending,sys.argv[2])",
                    str(pending), str(proof),
                    data=json.dumps({"payload": payload.hex(), "signature": self.key.sign(payload).hex()}).encode(),
                )
            except (OSError, KeyError, ValueError, AssertionError, subprocess.SubprocessError):
                print("REPOLENS_AUTHORITY_REFRESH_BLOCKED " + stage, flush=True)
                root_command("rm", "-f", str(proof))
            stop.wait(3)
        root_command("rm", "-f", str(proof))

    def phase(self, request, *, last, expect_failure=False, before_grant=None):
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
        live_controls = self.grant_execution(
            job, request.profile, item["controls"], scratch, before_grant=before_grant,
        )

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
        container, = pod["spec"]["containers"]
        verify_runtime_image(container["image"], status["imageID"],
                             item["options"]["image"], item["config_image_id"])
        exit_code = status["state"]["terminated"]["exitCode"]
        if expect_failure:
            assert exit_code != 0
            root_command("test", "!", "-e", str(worker_path / filename))
        if exit_code != 0:
            signed(inbound / "result.json", self.key,
                   delivery_payload(request, uid, "result", failed=True, host_controls=live_controls))
            # There can be no later scanner to release the retained acquisition.
            self.verify_cleanup(request, uid, job, [*names, source_name], inbound)
            assert expect_failure, f"Private worker failed for profile {request.profile}"
            return {"job_uid": uid, "exit_code": exit_code, "cleanup_verified": True,
                    "host_controls": live_controls}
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
        signed(inbound / "result.json", self.key,
               delivery_payload(request, uid, "result", host_controls=live_controls, **manifest))
        if last or not request.retain_snapshot:
            names.append(source_name)
        self.verify_cleanup(request, uid, job, names, inbound)
        return {"profile": request.profile, "scanner": request.scanner, "image_id": status["imageID"],
                "run_id": request.run_id, "uid": uid, "sha256": manifest["sha256"], "cleanup_verified": True,
                "host_controls": live_controls}


def pinned_local_image(name, config_digest):
    output = root_command("k3s", "ctr", "images", "ls", "name==" + name).decode().splitlines()
    _, record = output
    digest = record.split()[2]
    assert len(digest) == 71 and digest.startswith("sha256:")
    manifest = root_command("k3s", "ctr", "content", "get", digest)
    verify_manifest(digest, manifest, config_digest)
    pinned = name.rsplit(":", 1)[0] + "@" + digest
    root_command("k3s", "ctr", "images", "tag", name, pinned)
    return pinned


def main(out):
    assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
    assert os.uname().machine == "aarch64"
    image_security = json.loads((out / "image-security.json").read_bytes())
    assert image_security["publication_eligible"], "Production worker image vulnerability gate failed"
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
    images = {}
    for worker in ("acquisition", "trivy-worker"):
        build_id, architecture = (out / (worker + "-image.txt")).read_text().split()
        assert architecture == "arm64"
        name = "docker.io/library/repolens-" + worker + ":local"
        images[worker] = (pinned_local_image(name, build_id), build_id)
    profiles = [("acquisition", None, "acquisition"),
                *(("scanner", scanner, "trivy-worker") for scanner in SCANNERS)]
    for profile, scanner, worker in profiles:
        image, build_id = images[worker]
        settings = {"image": image, "require_live_controls": True}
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
        adopt(work / "exchange", 0, 0, "0755")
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
        database = subprocess.Popen(
            ["sudo", "k3s", "kubectl", "-n", "repolens-private", "port-forward",
             "--address", "127.0.0.1", "pod/postgres-0", "18481:5432"],
            stdout=subprocess.DEVNULL,
        )
        try:
            uri = b64decode(kubectl("-n", "repolens-private", "get", "secret", "repolens-runtime-db",
                                   "-o", "jsonpath={.data.url}").strip()).decode()
            parsed = urlsplit(uri)
            authority, _, original = parsed.netloc.rpartition("@")
            assert authority and original and parsed.username == "repolens_runtime"
            uri = urlunsplit(parsed._replace(netloc=authority + "@127.0.0.1:18481"))
            boot(work, kubectl, options, key, public_key, socket, policy_path, out, uri)
        finally:
            if database.poll() is None:
                root_command("kill", "-TERM", str(database.pid))
            database.wait(timeout=10)
            root_command("chown", "-hR", f"{os.getuid()}:{os.getgid()}", str(work))


def boot(work, kubectl, options, key, public_key, socket, policy_path, out, uri):
    cert, tls_key = work / "tls.crt", work / "tls.key"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(tls_key), "-out", str(cert))
    adopt(tls_key, API_UID, API_UID, "0400")
    env = {"ENVIRONMENT": "production", "DATABASE_URL": uri, "CHECKPOINT_BACKEND": "POSTGRES",
           "AI_EXECUTION_MODE": "DETERMINISTIC", "LOCAL_EMBEDDING_ALLOW_DOWNLOAD": "false",
           "AUTH_COOKIE_SECURE": "true", "CORS_ORIGINS": "https://repolens.invalid",
           "TRUSTED_HOSTS": "repolens.invalid,127.0.0.1",
           "ARTIFACT_DEPLOYMENT_MODE": "single_persistent_local",
           "ARTIFACT_ROOT_DIR": str(work / "app/artifacts"), "REPORT_ARTIFACT_DIR": str(work / "app/reports"),
           "GITHUB_DELIVERY_ENABLED": "false", "GITHUB_APP_ENABLED": "false", "GITHUB_PR_REVIEW_WRITE_ENABLED": "false",
           "LOCAL_LLM_ENABLED": "false", "LOCAL_EMBEDDING_ENABLED": "false", "GITHUB_TOKEN": "",
           "SEMGREP_ENABLED": "true", "OSV_SCANNER_ENABLED": "true", "TRIVY_ENABLED": "true",
           "WORKER_ADMISSION_SOCKET_PATH": str(socket), "WORKER_ADMISSION_BROKER_UID": str(BROKER_UID),
           "WORKER_EXECUTION_EXCHANGE": str(work / "exchange"), "WORKER_EXECUTION_AUTHORITY_KEY": public_key}
    api_settings = work / "api-settings.json"
    api_settings.touch(mode=0o600)
    api_settings.write_text(json.dumps(env))
    adopt(api_settings, API_UID, API_UID, "0400")

    def launch(uid, *args):
        directory = work / ("app" if uid == API_UID else "ledger")
        settings_file = str(api_settings) if uid == API_UID else ""
        return subprocess.Popen(["sudo", "setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
                                 "--no-new-privs", "env", "-i", "PATH=/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1",
                                 sys.executable, "-c",
                                 "import json,os,sys; os.chdir(sys.argv[1]); "
                                 "os.environ.update(json.load(open(sys.argv[2])) if sys.argv[2] else {}); "
                                 "os.execv(sys.executable,[sys.executable,*sys.argv[3:]])",
                                 str(directory), settings_file, *args], cwd=work)

    def postgres_ready():
        try:
            with psycopg.connect(uri, connect_timeout=3) as db:
                role, version = db.execute("select current_user, current_setting('server_version_num')::int").fetchone()
                return role == "repolens_runtime" and 160000 <= version < 170000
        except psycopg.OperationalError:
            return False

    wait_for(postgres_ready, 20, "The private PostgreSQL runtime role could not connect")
    broker = launch(BROKER_UID, "-m", "app.execution.worker_admission_service", "--policy", str(policy_path))
    api = launch(API_UID, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18480",
                 "--ssl-certfile", str(cert), "--ssl-keyfile", str(tls_key))
    controller = Provisioner(work, kubectl, options, key)
    owned_jobs = []
    def record(stage, **evidence):
        with (out / "api-worker-stages.jsonl").open("a", encoding="utf-8") as ledger:
            ledger.write(json.dumps({"stage": stage, **evidence}) + "\n")

    stop = Event()
    readiness_authority = Thread(target=controller.keep_readiness_current, args=(socket, stop), daemon=True)
    try:
        import ssl

        with httpx.Client(base_url="https://127.0.0.1:18480", timeout=5, trust_env=False,
                          verify=ssl.create_default_context(cafile=str(cert)),
                          headers={"Origin": "https://repolens.invalid"}) as client:
            def reaches(path, status):
                try:
                    return client.get(path).status_code == status
                except httpx.TransportError:
                    return False
            wait_for(lambda: reaches("/health/live", 200), 40, "Production API did not start")
            assert reaches("/health/ready", 503)
            auth = {"email": "worker-qualification@example.com", "password": "Disposable worker trial 43!"}
            assert client.post("/api/v1/auth/register", json=auth).status_code == 201
            assert client.post("/api/v1/auth/login", json=auth).status_code == 200
            headers = {"X-CSRF-Token": client.cookies["repolens_csrf"], "Idempotency-Key": "private-worker-smoke"}
            unavailable = client.post(
                "/api/v1/scans", json={"repository_url": URL},
                headers={**headers, "Idempotency-Key": "private-worker-authority-not-yet-available"},
            )
            assert unavailable.status_code == 503
            record("A", live=200, ready=503, unavailable_admission=503)
            canary = controller.controls_canary()
            readiness_authority.start()
            wait_for(lambda: reaches("/health/ready", 200), 40, "Production API never became ready")
            record("B", verified_profiles=sorted(scanner for scanner in SCANNERS), acquisition=True, host_controls=canary)
            record("C", ready=200)
            response = client.post("/api/v1/scans", json={"repository_url": URL}, headers=headers)
            assert response.status_code == 202
            scan_id = response.json()["id"]
            record("scan_admitted", http=202, scan_id=scan_id)
            seen, evidence = set(), []

            def dispatch_state(resource_id):
                with psycopg.connect(uri, connect_timeout=3) as db:
                    row = db.execute(
                        "SELECT s.status, w.state, w.attempt_count, a.worker_id "
                        "FROM scans s JOIN execution_work_items w ON w.resource_id=s.id AND w.tenant_id=s.owner_user_id "
                        "LEFT JOIN execution_attempts a ON a.work_item_id=w.id AND a.attempt_number=w.attempt_count "
                        "WHERE s.id=%s AND w.work_kind='SCAN'",
                        (resource_id,),
                    ).fetchone()
                if row is None:
                    raise RuntimeError("The accepted scan has no owned durable work item")
                scan_state, work_state, attempts, worker = row
                owner = ("qualification_host" if worker.split(":", 1)[0] == os.uname().nodename
                         else "other_replica") if worker else "unclaimed"
                return dict(scan_state=scan_state, work_state=work_state, attempts=attempts, dispatcher=owner)

            def wait_for_request(resource_id, label):
                next_check = 0.0

                def new_request():
                    nonlocal next_check
                    files = [file for file in (work / "exchange/requests").glob("*.json") if file not in seen]
                    if len(files) == 1:
                        return files[0]
                    if files:
                        raise RuntimeError("Unexpected concurrent worker requests for the fixture")
                    if monotonic() >= next_check:
                        next_check = monotonic() + 2
                        state = dispatch_state(resource_id)
                        if (state["scan_state"] == "FAILED" or
                                state["work_state"] in {"FAILED", "CANCELLED", "TIMED_OUT"}):
                            raise RuntimeError("The durable scan stopped before the next worker request")
                    return None

                try:
                    return wait_for(new_request, 180, "The scan never requested its next worker")
                except RuntimeError:
                    record("dispatch_stopped", phase=label, **dispatch_state(resource_id))
                    raise

            for scanner in (None, *SCANNERS):
                file = wait_for_request(scan_id, scanner or "acquisition")
                seen.add(file)
                request = read_worker_request(file)
                assert (request.profile, request.scanner) == ("acquisition" if scanner is None else "scanner", scanner)
                owned_jobs.append(job_name(request.profile, request.run_id))
                state = dispatch_state(scan_id)
                assert state["dispatcher"] == "qualification_host" and state["work_state"] == "RUNNING"
                record("worker_requested", profile=request.profile, scanner=scanner, **state)
                evidence.append(controller.phase(request, last=(scanner == SCANNERS[-1])))

            def completed():
                result = client.get("/api/v1/scans/" + scan_id).json()
                if result["status"] == "FAILED":
                    raise RuntimeError("The canonical scan failed after worker handoff")
                return result if result["status"] == "COMPLETED" else None
            result = wait_for(completed, 200, "The canonical scan did not complete")
            assert result["commit_hash"] and not controller.active
            record("D", scan_id=scan_id, state=result["status"])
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
            with psycopg.connect(uri, connect_timeout=3) as db:
                tenant, = db.execute("SELECT owner_user_id FROM scans WHERE id=%s", (scan_id,)).fetchone()
                artifact = db.execute(
                    "SELECT content_digest,revision_id,media_type,payload_locator,payload_size_bytes "
                    "FROM artifacts WHERE id=%s AND tenant_id=%s", (snapshot_id, tenant),
                ).fetchone()
                assert artifact[:3] == (evidence[0]["sha256"], result["commit_hash"], "application/zip")
                results = db.execute(
                    "SELECT revision_id,artifact_type FROM artifacts WHERE id=ANY(%s) AND tenant_id=%s",
                    (list(scanner_artifacts.values()), tenant),
                ).fetchall()
                assert results == [(result["commit_hash"], "SCANNER")] * 3
                sealed, = db.execute(
                    "SELECT count(*) FROM index_snapshots s JOIN index_pins p ON p.snapshot_id=s.id "
                    "AND p.tenant_id=s.tenant_id WHERE s.commit_sha=%s AND s.status='SEALED' "
                    "AND s.tenant_id=%s AND p.referrer_id=%s",
                    (result["commit_hash"], tenant, "scan:" + scan_id),
                ).fetchone()
                assert sealed > 0
            # Inspect the persisted object with the same OS identity that owns
            # its store and the existing root-confined locator implementation.
            locator, size = artifact[3:]
            assert 0 < size <= MAX_BUNDLE_BYTES
            persisted = root_command(
                "setpriv", f"--reuid={API_UID}", f"--regid={API_UID}", "--clear-groups", "--no-new-privs",
                sys.executable, "-I", "-B", "-c",
                "import hashlib,sys; from pathlib import Path; from app.artifacts.store import LocalArtifactStore; "
                "s=LocalArtifactStore(Path(sys.argv[1])); f=s.get(sys.argv[2]); "
                "b=f.read(int(sys.argv[3])+1); f.close(); assert len(b)==int(sys.argv[3]); "
                "print(hashlib.sha256(b).hexdigest())",
                str(work / "app/artifacts"), locator, str(size),
            ).decode().strip()
            assert persisted == evidence[0]["sha256"]
            record("E", source_artifact=snapshot_id, scanner_artifacts=scanner_artifacts,
                   sealed_snapshot_count=sealed, worker_cleanup=True)
            from uuid import uuid4

            missing_branch = "repolens-qualification-missing-" + uuid4().hex
            response = client.post(
                "/api/v1/scans", json={"repository_url": URL, "branch": missing_branch},
                headers={**headers, "Idempotency-Key": "private-worker-failure-smoke"},
            )
            assert response.status_code == 202
            failed_scan = response.json()["id"]
            failure_file = wait_for_request(failed_scan, "controlled_failure")
            failure_request = read_worker_request(failure_file)
            assert failure_request.profile == "acquisition" and failure_request.branch == missing_branch
            owned_jobs.append(job_name(failure_request.profile, failure_request.run_id))
            def admission_counts():
                with psycopg.connect(uri, connect_timeout=3) as db:
                    return db.execute(
                        "SELECT count(DISTINCT w.id), count(r.id) FROM execution_work_items w "
                        "LEFT JOIN execution_resource_reservations r ON r.work_item_id=w.id "
                        "WHERE w.tenant_id=(SELECT id FROM users WHERE email=%s)",
                        (auth["email"],),
                    ).fetchone()

            def withdraw_authority():
                with psycopg.connect(uri, connect_timeout=3) as db:
                    state, active = db.execute(
                        "SELECT w.state, count(r.id) FROM execution_work_items w "
                        "LEFT JOIN execution_resource_reservations r ON r.work_item_id=w.id AND r.state='ACTIVE' "
                        "WHERE w.resource_id=%s GROUP BY w.state",
                        (failed_scan,),
                    ).fetchone()
                assert state == "RUNNING" and active > 0
                stop.set()
                readiness_authority.join(35)
                assert not readiness_authority.is_alive()
                assert not (work / "exchange/readiness.json").exists()
                record("F", in_flight_work_state=state, active_reservations=active)
                assert reaches("/health/live", 200) and reaches("/health/ready", 503)
                record("G", live=200, ready=503)
                before = admission_counts()
                unavailable = client.post(
                    "/api/v1/scans", json={"repository_url": URL},
                    headers={**headers, "Idempotency-Key": "private-worker-authority-unavailable"},
                )
                assert unavailable.status_code == 503
                assert admission_counts() == before

            failure = controller.phase(failure_request, last=True, expect_failure=True,
                                       before_grant=withdraw_authority)
            wait_for(lambda: client.get("/api/v1/scans/" + failed_scan).json()["status"] == "FAILED",
                     45, "A failed worker did not fail the canonical scan")
            assert not controller.active and failure["cleanup_verified"]
            def failed_work_released():
                with psycopg.connect(uri, connect_timeout=3) as db:
                    state, active = db.execute(
                        "SELECT w.state, count(r.id) FROM execution_work_items w "
                        "LEFT JOIN execution_resource_reservations r ON r.work_item_id=w.id AND r.state='ACTIVE' "
                        "WHERE w.resource_id=%s GROUP BY w.state",
                        (failed_scan,),
                    ).fetchone()
                    return state == "FAILED" and active == 0
            wait_for(failed_work_released, 30, "Failed in-flight work did not release its reservations")
            record("H", admission_http=503, existing_work_state="FAILED", remaining_reservations=0,
                   worker_cleanup=True)
            state = {"scope": SCOPE, "production_certification": False, "scan_state": result["status"],
                     "scan_id": scan_id, "commit": result["commit_hash"], "jobs": evidence,
                     "source_artifact": snapshot_id, "scanner_artifacts": scanner_artifacts,
                     "scanner_finding_counts": {tool: coverage[tool]["findings_count"] for tool in tools},
                     "sealed_snapshot_count": sealed, "controlled_failure": failure,
                     "readiness_http_sequence": [503, 200, 503], "unavailable_admission_http": 503,
                     "canary": canary}
            (out / "api-worker-scan.json").write_text(json.dumps(state, indent=2))
    except Exception as error:
        record("stopped", error_type=type(error).__name__)
        raise
    finally:
        stop.set()
        if readiness_authority.ident is not None:
            readiness_authority.join(35)
        for process in (api, broker):
            if process.poll() is None:
                root_command("kill", "-TERM", str(process.pid))
                process.wait(timeout=15)
        for job in owned_jobs:
            kubectl("-n", NAMESPACE, "delete", "job", job, "--ignore-not-found", "--wait=true", "--timeout=30s")
        for name in tuple(controller.active):
            controller.release(name)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
