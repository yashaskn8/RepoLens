"""Exercise candidate Linux isolation primitives on a disposable hosted runner."""

import errno
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from uuid import uuid4

HOST = "198.18.249.1"
GUEST = "198.18.249.2"


def run(*args, timeout=20, check=True, input_text=None):
    return subprocess.run(args, input=input_text, timeout=timeout, check=check, text=True, capture_output=True)


def cgroup():
    location = next(line.split("::", 1)[1] for line in Path("/proc/self/cgroup").read_text().splitlines()
                    if line.startswith("0::"))
    return Path("/sys/fs/cgroup" + location)


def statistic(path, key):
    return int(dict(line.split() for line in path.read_text().splitlines())[key])


def fill_quota(scratch):
    report = {}
    for name, size in (("inodes", 1), ("bytes", 128 * 1024)):
        root = scratch / name
        root.mkdir()
        for count in range(128):
            target = root / str(count)
            try:
                target.write_bytes(b"x" * size)
            except OSError as exc:
                assert exc.errno == errno.ENOSPC
                report[name] = count
                break
        assert name in report
        for item in root.iterdir():
            item.unlink()
        root.rmdir()
    return report


def governed_resources(directory):
    assert (directory / "cpu.max").read_text().strip() == "25000 100000"
    assert int((directory / "pids.max").read_text()) == 12
    assert int((directory / "memory.max").read_text()) == 64 * 1024**2
    assert int((directory / "memory.swap.max").read_text()) == 0
    throttles = statistic(directory / "cpu.stat", "nr_throttled")
    stop = monotonic() + 1.0
    while monotonic() < stop:
        pass
    throttled = statistic(directory / "cpu.stat", "nr_throttled") - throttles
    assert throttled > 0
    children = []
    try:
        for _ in range(14):
            try:
                child = os.fork()
            except OSError as exc:
                assert exc.errno == errno.EAGAIN
                break
            if child == 0:
                sleep(8)
                os._exit(0)
            children.append(child)
        else:
            raise AssertionError("Kernel failed to reject the bounded PID canary")
    finally:
        for child in children:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
    oom = statistic(directory / "memory.events", "oom_kill")
    child = os.fork()
    if child == 0:
        Path("/proc/self/oom_score_adj").write_text("1000")
        pressure = bytearray(96 * 1024**2)
        os._exit(len(pressure) == 0)
    _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL
    assert statistic(directory / "memory.events", "oom_kill") > oom
    return {"throttles_observed": throttled, "children_before_kernel_refusal": len(children), "oom_kill_observed": True}


def worker(mode, work, allowed, denied):
    assert os.geteuid() != 0
    assert (work / "source").read_bytes() == b"own synthetic input"
    for denied_operation in (lambda: (work / "source").write_bytes(b"modified"),
                             lambda: (work / "other-tenant").read_bytes()):
        try:
            denied_operation()
        except OSError as exc:
            assert exc.errno in {errno.EACCES, errno.EROFS, errno.ENOENT}
        else:
            raise AssertionError("Filesystem isolation was ineffective")
    if mode == "scanner":
        try:
            socket.socket(socket.AF_INET).close()
        except OSError as exc:
            assert exc.errno in {errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT}
        else:
            raise AssertionError("Scanner could create an Internet socket")
        return {"read_only": True, "cross_tenant_denied": True, "internet_socket_denied": True,
                "quotas": fill_quota(Path("/run/repolens-native-scratch")),
                "cgroup": governed_resources(cgroup())}
    with socket.create_connection((HOST, allowed), timeout=2) as connection:
        connection.sendall(b"GET / HTTP/1.0\r\n\r\n")
        assert b"200" in connection.recv(128)
    try:
        socket.create_connection((HOST, denied), timeout=1).close()
    except OSError:
        pass
    else:
        raise AssertionError("The acquisition namespace reached the unrelated service")
    return {"read_only": True, "cross_tenant_denied": True, "proxy_path_reached": True, "other_path_denied": True}


class Canary(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args):
        pass


def unit(name, properties, *args, wait=True):
    options = ["--wait", "--pipe"] if wait else []
    try:
        return run("systemd-run", "--quiet", "--service-type=exec", "--unit", name, *options,
                   *("--property=" + value for value in properties), sys.executable, *args, timeout=25)
    except subprocess.CalledProcessError as exc:
        print(exc.stderr[-2400:], file=sys.stderr)
        raise


def qualify(work):
    suffix = uuid4().hex[:6]
    ns, link, peer = "repolens-" + suffix, "rlh" + suffix, "rlg" + suffix
    tool = work / "verify.py"
    tool.write_bytes(Path(__file__).read_bytes())
    work.chmod(0o755)
    (work / "source").write_bytes(b"own synthetic input")
    (work / "source").chmod(0o666)
    (work / "other-tenant").write_bytes(b"unrelated synthetic tenant")
    properties = [
        "DynamicUser=yes", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectHome=yes",
        "ProtectSystem=strict", "PrivateDevices=yes", "PrivateTmp=yes", "ProtectControlGroups=yes",
        "ProtectKernelModules=yes", "ProtectKernelTunables=yes", "KillMode=control-group",
        "TasksMax=12", "MemoryMax=64M", "MemorySwapMax=0", "CPUQuota=25%", "RuntimeMaxSec=18s",
        "TimeoutStopSec=2s", "OOMPolicy=continue", "ReadOnlyPaths=" + str(work / "source"),
        "InaccessiblePaths=" + str(work / "other-tenant"),
        "TemporaryFileSystem=/run/repolens-native-scratch:rw,size=2M,nr_inodes=64,mode=1777,nodev,nosuid,noexec",
    ]
    report = {"scope": "disposable native Linux feasibility", "production_certification": False}
    scan = unit("repolens-native-scanner-" + suffix, properties + [
        "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX",
    ], str(tool), "worker", "scanner", str(work), "0", "0")
    report["scanner"] = json.loads(scan.stdout)

    run("ip", "netns", "add", ns)
    services = []
    try:
        run("ip", "link", "add", link, "type", "veth", "peer", "name", peer, "netns", ns)
        run("ip", "address", "add", HOST + "/30", "dev", link)
        run("ip", "link", "set", link, "up")
        run("ip", "-n", ns, "address", "add", GUEST + "/30", "dev", peer)
        run("ip", "-n", ns, "link", "set", peer, "up")
        for _ in range(2):
            server = HTTPServer((HOST, 0), Canary)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            services.append((server, thread))
            with socket.create_connection((HOST, server.server_port), timeout=1) as control:
                control.sendall(b"GET / HTTP/1.0\r\n\r\n")
                assert b"200" in control.recv(128)
        allowed, denied = [server.server_port for server, _ in services]
        run("ip", "netns", "exec", ns, "nft", "-f", "-", input_text=(
            "table inet repolens { chain output { type filter hook output priority 0; policy drop;\n"
            f"ip daddr {HOST} tcp dport {allowed} accept;\n" + "} }\n"
        ))
        acquisition = unit("repolens-native-acquisition-" + suffix, properties + [
            f"NetworkNamespacePath=/run/netns/{ns}", "RestrictAddressFamilies=AF_UNIX AF_INET",
        ], str(tool), "worker", "acquisition", str(work), str(allowed), str(denied))
        report["acquisition"] = json.loads(acquisition.stdout)
    finally:
        for server, thread in services:
            server.shutdown()
            thread.join(2)
            server.server_close()
        run("ip", "link", "delete", link, check=False)
        run("ip", "netns", "delete", ns)
    assert ns not in run("ip", "netns", "list").stdout

    name = "repolens-native-timeout-" + suffix
    try:
        timeout_properties = [item for item in properties if not item.startswith("RuntimeMaxSec=")]
        deadline = unit(name, [*timeout_properties, "PrivateNetwork=yes", "RuntimeMaxSec=1s"],
                        "-c", "import os,time; os.fork(); time.sleep(8)", wait=False)
        assert deadline.returncode == 0
        deadline_at = monotonic() + 8
        while monotonic() < deadline_at:
            result = run("systemctl", "show", name, "--property=Result", "--value").stdout.strip()
            if result == "timeout" and not (Path("/sys/fs/cgroup/system.slice") / (name + ".service")).exists():
                break
            sleep(0.2)
        assert result == "timeout"
        assert not (Path("/sys/fs/cgroup/system.slice") / (name + ".service")).exists()
        report["timeout_group_removed"] = True
    finally:
        run("systemctl", "stop", name, check=False)
        run("systemctl", "reset-failed", name, check=False)
    return report


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "worker":
        mode, workdir, port, blocked = sys.argv[2:]
        print(json.dumps(worker(mode, Path(workdir), int(port), int(blocked))))
    else:
        assert os.environ.get("GITHUB_ACTIONS") == "true"
        assert os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        assert os.geteuid() == 0
        with TemporaryDirectory(prefix="repolens-native-", dir="/run") as temporary:
            evidence = qualify(Path(temporary))
        print(json.dumps(evidence, indent=2))
