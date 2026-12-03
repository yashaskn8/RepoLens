#!/usr/bin/env bash
# Use the existing scanner image and release gate for approved offline assets.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "$(uname -m)" == aarch64 ]]
root="$1"
out="$2"
semgrep='docker.io/semgrep/semgrep@sha256:73ea286a4821d38bd3d892f4a99e13e3688256b9af71bc5fb15b64dae0fe4aa3'
docker pull --platform linux/arm64 "$semgrep"
container=$(docker create --network none --entrypoint /usr/local/bin/osemgrep "$semgrep")
trap 'docker rm "$container" >/dev/null' EXIT
docker cp -L "$container:/usr/local/bin/osemgrep" "$root/usr/local/bin/osemgrep"
chmod 0555 "$root/usr/local/bin/osemgrep"
cat > "$root/opt/repolens/rules/semgrep.yml" <<'YAML'
rules:
  - id: disposable-python-print
    message: Controlled qualification marker
    severity: INFO
    languages: [python]
    pattern: print(...)
YAML

osv="$root/usr/local/bin/osv-scanner"
curl --fail --silent --show-error --location --retry 3 --max-time 90 \
  https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64 -o "$osv"
printf '%s  %s\n' 983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81 "$osv" | sha256sum -c -
chmod 0555 "$osv"
printf '# Disposable offline configuration\n' > "$root/opt/repolens/rules/osv.toml"
database="$root/opt/repolens/scanner-data/osv/osv-scalibr"
for ecosystem in npm PyPI; do
  mkdir -p "$database/$ecosystem"
  curl --fail --silent --show-error --location --retry 3 --max-time 150 --max-filesize 268435456 \
    "https://osv-vulnerabilities.storage.googleapis.com/$ecosystem/all.zip" -o "$database/$ecosystem/all.zip"
done
python3 - "$root" "$out" "$semgrep" <<'PY'
from hashlib import sha256, file_digest
import json
from pathlib import Path
import sys

root, out = map(Path, sys.argv[1:3])

def digest(path):
    with (root / path).open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()

semgrep = {"binary_sha256": digest("usr/local/bin/osemgrep"),
           "config_sha256": digest("opt/repolens/rules/semgrep.yml")}
directory = root / "opt/repolens/scanner-data/osv"
db = {path.relative_to(directory).as_posix(): digest(path.relative_to(root))
      for path in sorted(directory.glob("osv-scalibr/*/all.zip"))}
osv = {"binary_sha256": digest("usr/local/bin/osv-scanner"),
       "config_sha256": digest("opt/repolens/rules/osv.toml"),
       "database_sha256": sha256(json.dumps(db, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
for name, record in (("semgrep", semgrep), ("osv", osv)):
    (out / f"{name}-worker-assets.json").write_text(json.dumps(record, sort_keys=True))
(out / "offline-scanner-upstreams.json").write_text(json.dumps({
    "semgrep_image": sys.argv[3], "osv_version": "2.7.1", "osv_offline_databases": db,
}, sort_keys=True))
PY
