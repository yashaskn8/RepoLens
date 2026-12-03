#!/usr/bin/env bash
# Use the existing scanner image and release gate for approved offline assets.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "$(uname -m)" == aarch64 ]]
root="$1"
out="$2"
semgrep_wheel=$(mktemp)
trap 'rm -f "$semgrep_wheel"' EXIT
curl --fail --silent --show-error --location --retry 3 --max-time 120 --max-filesize 76903712 \
  https://files.pythonhosted.org/packages/3b/47/30ee6b0a2c57f11b050d4fd5ee875c54fad221891b5a7352cb10b05c1315/semgrep-1.187.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl -o "$semgrep_wheel"
printf '%s  %s\n' 79f0a3dc63607fada4ae2225599ab5eef8005124a8484814184df72805afcfc0 "$semgrep_wheel" | sha256sum -c -
# Use the upstream native CLI with audited distribution libraries. It requires
# neither Semgrep's Python wrappers nor the Python dependency pins they impose.
python3 - "$semgrep_wheel" "$root" <<'PY'
from pathlib import Path
from shutil import copyfileobj
import sys
from zipfile import ZipFile

root = Path(sys.argv[2])
with ZipFile(sys.argv[1]) as wheel:
    engine = "semgrep-1.187.0.data/purelib/semgrep/bin/"
    binary = root / "usr/local/bin/osemgrep"
    with wheel.open(engine + "semgrep-core") as src, binary.open("wb") as dst:
        copyfileobj(src, dst)
    binary.chmod(0o555)
    # Keep the engine's bundled tree-sitter ABI. Wolfi currently installs 0.27.
    libraries = binary.parent / "libs"
    libraries.mkdir()
    library = "libtree-sitter.so.0.26"
    (libraries / library).write_bytes(wheel.read(engine + "libs/" + library))
    metadata = root / "opt/repolens/semgrep/semgrep-1.187.0.dist-info"
    metadata.mkdir(parents=True)
    for name in ("METADATA", "WHEEL"):
        (metadata / name).write_bytes(wheel.read("semgrep-1.187.0.dist-info/" + name))
PY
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
python3 - "$root" "$out" <<'PY'
from hashlib import sha256, file_digest
import json
from pathlib import Path
import sys

root, out = map(Path, sys.argv[1:3])

def digest(path):
    with (root / path).open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()

directory = root / "opt/repolens/scanner-data/osv"
db = {path.relative_to(directory).as_posix(): digest(path.relative_to(root))
      for path in sorted(directory.glob("osv-scalibr/*/all.zip"))}
osv = {"binary_sha256": digest("usr/local/bin/osv-scanner"),
       "config_sha256": digest("opt/repolens/rules/osv.toml"),
       "database_sha256": sha256(json.dumps(db, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
(out / "osv-worker-assets.json").write_text(json.dumps(osv, sort_keys=True))
(out / "offline-scanner-upstreams.json").write_text(json.dumps({
    "semgrep_version": "1.187.0", "semgrep_wheel_sha256": "79f0a3dc63607fada4ae2225599ab5eef8005124a8484814184df72805afcfc0",
    "osv_version": "2.7.1", "osv_offline_databases": db,
}, sort_keys=True))
PY
