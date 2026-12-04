"""Check the authority publisher against real Linux socket permissions."""

import errno
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from broker_socket import broker_socket_identity

API_UID = 59182
BROKER_UID = 59181


def root(*args):
    subprocess.run(["sudo", "-n", *args], check=True, timeout=10)


def main():
    assert os.geteuid() not in (0, API_UID, BROKER_UID)
    assert API_UID not in {os.getegid(), *os.getgroups()}
    with TemporaryDirectory(prefix="rl-socket-test-", dir="/tmp") as temporary:
        work = Path(temporary)
        work.chmod(0o755)
        directory = work / "socket"
        directory.mkdir()
        root("chown", f"{BROKER_UID}:{API_UID}", str(directory))
        root("chmod", "2750", str(directory))
        try:
            root(
                "setpriv", f"--reuid={BROKER_UID}", f"--regid={BROKER_UID}",
                "--clear-groups", "--no-new-privs", sys.executable, "-I", "-B", "-c",
                "import socket,sys; from pathlib import Path; d=Path(sys.argv[1]); "
                "s=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.bind(str(d/'valid')); "
                "t=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); t.bind(str(d/'wrong-owner')); "
                "(d/'regular-file').touch(); (d/'symlink').symlink_to('valid')",
                str(directory),
            )
            root("chown", f"0:{API_UID}", str(directory / "wrong-owner"))
            try:
                (directory / "valid").lstat()
            except PermissionError as error:
                assert error.errno == errno.EACCES
            else:
                raise AssertionError("The ordinary runner could traverse the private socket directory")

            valid = directory / "valid"
            identity = broker_socket_identity(valid, API_UID, BROKER_UID)
            info = subprocess.check_output(
                ["sudo", "-n", "stat", "-c", "%d %i %u", "--", str(valid)], timeout=10,
            )
            assert identity == [int(value) for value in info.split()]
            assert identity[2] == BROKER_UID
            negatives = ["wrong-owner", "regular-file", "symlink", "missing"]
            for name in negatives:
                try:
                    broker_socket_identity(directory / name, API_UID, BROKER_UID)
                except subprocess.CalledProcessError:
                    continue
                raise AssertionError(f"The publisher accepted {name}")
            print(json.dumps({
                "runner_lstat_errno": errno.EACCES,
                "api_uid": API_UID,
                "broker_uid": BROKER_UID,
                "valid_broker_identity_verified": True,
                "rejected": negatives,
                "directory_mode": "2750",
            }))
        finally:
            root("chown", f"{os.getuid()}:{os.getgid()}", str(directory))
            directory.chmod(0o700)


if __name__ == "__main__":
    main()
