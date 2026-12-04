"""Read the broker socket identity with the API service account's permissions."""

import json
import subprocess
import sys


def broker_socket_identity(path, api_uid, broker_uid):
    # The controller cannot search the private socket directory. Use the
    # same UID, GID and empty supplementary groups as the API process.
    return json.loads(subprocess.check_output(
        ["sudo", "-n", "setpriv", f"--reuid={api_uid}", f"--regid={api_uid}",
         "--clear-groups", "--no-new-privs", sys.executable, "-I", "-B", "-c",
         """import json
import os
import stat
import sys

try:
    endpoint = os.lstat(sys.argv[1])
except OSError as error:
    raise SystemExit(f"broker socket lstat errno={error.errno}") from None
if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != int(sys.argv[2]):
    raise SystemExit("broker socket type or owner mismatch")
print(json.dumps([endpoint.st_dev, endpoint.st_ino, endpoint.st_uid]))
""", str(path), str(broker_uid)],
        timeout=5,
    ))
