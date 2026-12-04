#!/usr/bin/env bash
# Scan exact locally built images. No credentials, no package publishing.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
[[ "$(uname -m)" == aarch64 ]]
out="${1:-k3s-evidence}"
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=0.77.0
archive="trivy_${version}_Linux-ARM64.tar.gz"
curl --fail --silent --show-error --location --retry 3 "https://github.com/aquasecurity/trivy/releases/download/v$version/$archive" -o "$work/$archive"
# Exact release asset digest reviewed from upstream release metadata.
(cd "$work"; printf '%s  %s\n' fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 "$archive" | sha256sum -c -; tar -xzf "$archive" trivy)
"$work/trivy" --cache-dir "$work/cache" image --download-db-only --timeout 5m
"$work/trivy" --cache-dir "$work/cache" --version > "$out/trivy-version.txt"
cp "$work/cache/db/metadata.json" "$out/trivy-db-metadata.json"
sha256sum "$work/cache/db/trivy.db" | cut -d ' ' -f 1 > "$out/trivy-db-sha256.txt"
if [[ "${VERIFY_OFFLINE_TRIVY:-false}" == true ]]; then
  assets="$work/verified-scanner-assets"
  assetroot="$assets/rootfs"
  dbdir="$assetroot/opt/repolens/scanner-data/trivy/db"
  binaries="$assetroot/usr/local/bin"
  rules="$assetroot/opt/repolens/rules"
  mkdir -p "$dbdir" "$binaries" "$rules"
  install -m 0555 "$work/trivy" "$binaries/trivy"
  install -m 0444 "$work/cache/db/trivy.db" "$work/cache/db/metadata.json" "$dbdir/"
  printf '{}\n' > "$rules/trivy.yaml"
  target=offline-trivy
  if [[ "${VERIFY_API_WORKER_SCAN:-false}" == true ]]; then
    bash deploy/k3s/private/prepare-offline-scanner-assets.sh "$assetroot" "$out"
    target=offline-scanners
  fi
  python3 - "$assetroot" "$out/trivy-worker-assets.json" <<'PY'
from hashlib import sha256, file_digest
import json, pathlib, sys
assets = pathlib.Path(sys.argv[1])
def digest(name):
    with (assets / name).open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()
database = {name: digest("opt/repolens/scanner-data/trivy/" + name) for name in ("db/trivy.db", "db/metadata.json")}
record = {"binary_sha256": digest("usr/local/bin/trivy"), "config_sha256": digest("opt/repolens/rules/trivy.yaml"),
          "database_sha256": sha256(json.dumps(database, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
pathlib.Path(sys.argv[2]).write_text(json.dumps(record, sort_keys=True))
PY
  docker build --target "$target" --build-context "verified_scanner_assets=$assets" \
    --build-arg "PYTHON_BASE=$(head -n 1 "$out/base-images.txt")" \
    --build-arg "SOURCE_COMMIT=$(cat "$out/source-revision.txt")" -t repolens-trivy-worker:local backend
  docker image inspect --format '{{.Id}} {{.Architecture}}' repolens-trivy-worker:local > "$out/trivy-worker-image.txt"
  if [[ "${VERIFY_API_WORKER_SCAN:-false}" == true ]]; then
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --entrypoint python3 repolens-trivy-worker:local -I -B -c '
import json
from pathlib import Path
from app.execution.staging_workers import OfflineSemgrep, _hash_scanner_asset, semgrep_executable_digest

scanner = OfflineSemgrep()
binary = semgrep_executable_digest(Path(scanner.tool_path))
config, _ = _hash_scanner_asset(Path(scanner.config_path), "configuration", 8 * 1024**2)
print(json.dumps({"binary_sha256": binary, "config_sha256": config}))
' > "$out/semgrep-worker-assets.json"
    docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --tmpfs /scratch:rw,nodev,nosuid,noexec,mode=1777,size=8m --env HOME=/scratch --env TMPDIR=/scratch \
      --entrypoint python3 repolens-trivy-worker:local -I -B - <<'PY' > "$out/real-offline-scanner-fixtures.json"
import asyncio
import json
from pathlib import Path
from app.execution.staging_workers import OfflineOSV, OfflineSemgrep
from app.schemas.static_finding import ToolStatus

root = Path("/scratch/source")
root.mkdir()
(root / "fixture.py").write_text("print('controlled marker')\n")
(root / "requirements.txt").write_text("urllib3==1.25.2\n")

async def main():
    semgrep = await OfflineSemgrep().scan(str(root))
    osv = await OfflineOSV().scan(str(root))
    assert semgrep.status is ToolStatus.COMPLETED, (semgrep.status, semgrep.error_message, semgrep.diagnostic_stderr)
    assert osv.status is ToolStatus.COMPLETED, (osv.status, osv.error_message, osv.diagnostic_stderr)
    assert any(finding.evidence.file_path == "fixture.py" for finding in semgrep.findings)
    assert any("urllib3" in finding.title for finding in osv.findings)
    print(json.dumps({tool.tool: len(tool.findings) for tool in (semgrep, osv)}))

asyncio.run(main())
PY
  fi
  if [[ "${SCANNER_FIXTURE_ONLY:-false}" == true ]]; then
    "$work/trivy" --cache-dir "$work/cache" image --image-src docker --skip-db-update \
      --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL --timeout 5m --format json \
      --output "$out/trivy-worker-vulnerabilities.json" repolens-trivy-worker:local
    python3 - "$out" <<'PY'
import json
from pathlib import Path
import sys

out = Path(sys.argv[1])
report = json.loads((out / "trivy-worker-vulnerabilities.json").read_bytes())
image_id, architecture = (out / "trivy-worker-image.txt").read_text().split()
if architecture != "arm64" or report["Metadata"]["ImageID"] != image_id or not report.get("Results"):
    raise SystemExit("Missing or mismatched ARM64 image vulnerability scan")
findings = [finding for result in report["Results"] for finding in (result.get("Vulnerabilities") or [])]
if any(finding["Severity"] in {"HIGH", "CRITICAL"} for finding in findings):
    raise SystemExit("The scanner image has HIGH or CRITICAL vulnerabilities")
PY
    exit 0
  fi
  docker save repolens-trivy-worker:local | sudo k3s ctr images import -
fi
components=(backend frontend)
for component in acquisition trivy-worker; do
  if [[ -s "$out/$component-image.txt" ]]; then components+=("$component"); fi
done
for component in "${components[@]}"; do
  image="repolens-$component:local"
  "$work/trivy" --cache-dir "$work/cache" image --image-src docker --skip-db-update \
    --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
    --timeout 5m --exit-code 0 --format json --output "$out/$component-vulnerabilities.json" "$image"
  "$work/trivy" --cache-dir "$work/cache" image --image-src docker --skip-db-update --format cyclonedx --timeout 5m \
    --output "$out/$component-sbom.json" "$image"
done
# Inventory the exact frontend image for independent review of the MiniZip
# finding. This evidence is separate from the publication gate below.
frontend_image=$(docker image inspect --format '{{.Id}}' repolens-frontend:local)
verified_frontend_runtime=$(cat "$out/frontend-node-runtime.json")
{
  printf 'image_id=%s\n' "$frontend_image"
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    -e "REPOLENS_VERIFIED_FRONTEND_RUNTIME=$verified_frontend_runtime" "$frontend_image" -e '
      const assert = require("node:assert/strict");
      const crypto = require("node:crypto");
      const fs = require("node:fs");
      const approved = JSON.parse(process.env.REPOLENS_VERIFIED_FRONTEND_RUNTIME);
      const path = require("node:path");
      const metadata = fs.readFileSync("/lib/apk/db/installed", "utf8");
      const packages = metadata.split(/\n\n+/).map(record => ({
        name: /^P:(.+)$/m.exec(record)?.[1],
        version: /^V:(.+)$/m.exec(record)?.[1]
      })).filter(pkg => /^(?:zlib(?:-ng)?(?:-compat)?|.*minizip.*)$/i.test(pkg.name ?? ""));
      console.log("installed_packages", packages.sort((a, b) => a.name.localeCompare(b.name)));
      const names = ["/usr/lib", "/usr/local/lib", "/app"].filter(dir => fs.existsSync(dir))
        .flatMap(dir => fs.readdirSync(dir, {recursive: true}).filter(name => /minizip/i.test(path.basename(name)))
          .map(name => path.join(dir, name)));
      console.log("minizip_named_files", names.sort());
      console.log("node_version", process.version);
      console.log("node_zlib_version", process.versions.zlib);
      console.log("node_openssl_version", process.versions.openssl);
      require("node:tls").createSecureContext();
      require("sharp")({create:{width:1,height:1,channels:3,background:"white"}}).png().toBuffer()
        .then(buffer => {
          if (!buffer.length) throw Error("Sharp produced no data");
          const digest = file => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
          const libraries = process.report.getReport().sharedObjects
            .filter(file => /\/lib(?:ssl|crypto)\.so(?:\.|$)/.test(file));
          assert.equal(process.arch, approved.arch);
          assert.equal(process.versions.node, approved.node);
          assert.equal(process.versions.openssl, approved.openssl);
          assert.equal(digest(process.execPath), approved.node_sha256);
          assert.deepEqual(Object.fromEntries(libraries.map(file => [file, digest(file)])), approved.libraries);
          console.log("verified_openssl_libraries", libraries.sort());
          console.log("sharp_png_bytes", buffer.length);
          console.log("node_quic_build", process.config.variables.node_quic ?? null);
        })
        .catch(error => { console.error(error); process.exitCode = 1; });
    '
  docker image inspect --format 'size_bytes={{.Size}}' "$frontend_image"
} > "$out/frontend-minizip-inventory.txt"
# Publish gate considers all reported HIGH/CRITICAL vulnerabilities, including
# unfixed issues. CI's private deployment may still run for diagnosis.
python3 - "$out" <<'PY'
from datetime import datetime, timezone
from hashlib import sha256
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
metadata = json.loads((p / "trivy-db-metadata.json").read_text())
updated_at = datetime.fromisoformat(metadata["UpdatedAt"].replace("Z", "+00:00"))
observed_at = datetime.now(timezone.utc)
age_seconds = (observed_at - updated_at).total_seconds()
if age_seconds < 0:
    raise SystemExit("Vulnerability database update time is in the future")
database = {"sha256": (p / "trivy-db-sha256.txt").read_text().strip(),
            "updated_at": updated_at.isoformat(), "observed_at": observed_at.isoformat(),
            "age_seconds": round(age_seconds)}
images = (p / "application-images.txt").read_text().splitlines()
components = ["backend", "frontend"]
for name in ("acquisition", "trivy-worker"):
    record = p / f"{name}-image.txt"
    if record.is_file():
        components.append(name)
        images.extend(record.read_text().splitlines())
summary = {}
signed_images = {}
for name, built in zip(components, images, strict=True):
    image_id, architecture = built.split()
    report = json.loads((p / f"{name}-vulnerabilities.json").read_text())
    sbom = json.loads((p / f"{name}-sbom.json").read_text())
    properties = sbom.get("metadata", {}).get("component", {}).get("properties", [])
    if (architecture != "arm64" or report.get("Metadata", {}).get("ImageID") != image_id
            or not any(prop.get("name") == "aquasecurity:trivy:ImageID" and prop.get("value") == image_id
                       for prop in properties)):
        raise SystemExit("Image scan and SBOM must match the built image ID")
    results = report.get("Results")
    if not isinstance(results, list) or not results:
        raise SystemExit("Image scan coverage missing")
    findings = [v for r in results for v in (r.get("Vulnerabilities") or [])]
    summary[name] = {"high": sum(v.get("Severity") == "HIGH" for v in findings),
                     "critical": sum(v.get("Severity") == "CRITICAL" for v in findings)}
    signed_images[name] = {"id": image_id, "architecture": architecture,
                           "scan_sha256": sha256((p / f"{name}-vulnerabilities.json").read_bytes()).hexdigest(),
                           "sbom_sha256": sha256((p / f"{name}-sbom.json").read_bytes()).hexdigest()}
eligible = not any(v["high"] or v["critical"] for v in summary.values())
(p / "image-security.json").write_text(json.dumps({"images": summary, "vulnerability_db": database, "publication_eligible": eligible,
  "production_certification": False}, indent=2))
(p / "signed-image-qualification.json").write_text(json.dumps({
    "source_revision": (p / "source-revision.txt").read_text().strip(), "images": signed_images,
    "vulnerability_db_sha256": database["sha256"], "scope": "disposable runner signature", "production_certification": False,
}, sort_keys=True, indent=2) + "\n")
PY
openssl genpkey -algorithm ED25519 -out "$work/qualification-signing-key.pem"
openssl pkey -in "$work/qualification-signing-key.pem" -pubout -out "$out/image-qualification-key.pem"
openssl pkeyutl -sign -rawin -inkey "$work/qualification-signing-key.pem" \
  -in "$out/signed-image-qualification.json" -out "$out/image-qualification.sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$out/image-qualification-key.pem" \
  -in "$out/signed-image-qualification.json" -sigfile "$out/image-qualification.sig"

if [[ "${COMPARE_PYTHON_BOOKWORM:-false}" == true ]]; then
  [[ "${GITHUB_REF:-}" == refs/tags/qualification-* && "${VERIFY_OFFLINE_TRIVY:-false}" == true ]]
  [[ -s "$out/acquisition-image.txt" && -s "$out/trivy-worker-image.txt" ]]
  mkdir -p "$out/python-bookworm"
  comparison="$out/python-bookworm"
  docker pull python:3.12-slim-bookworm
  base=$(docker image inspect python:3.12-slim-bookworm --format '{{index .RepoDigests 0}}')
  [[ "$base" =~ ^python@sha256:[0-9a-f]{64}$ ]]
  printf '%s\n' "$base" > "$comparison/base-image.txt"
  source=$(cat "$out/source-revision.txt")
  targets=(application acquisition offline-trivy)
  components=(backend acquisition trivy-worker)
  for i in "${!targets[@]}"; do
    component="${components[i]}"
    image="repolens-$component:bookworm-qualification"
    docker build --target "${targets[i]}" --build-context "verified_scanner_assets=$assets" \
      --build-arg "PYTHON_BASE=$base" --build-arg "SOURCE_COMMIT=$source" -t "$image" backend
    docker image inspect --format '{{.Id}} {{.Architecture}}' "$image" > "$comparison/$component-image.txt"
    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --entrypoint python "$image" -I -B -c \
      'import os, ssl, sqlite3, psycopg, redis; from app.execution import staging_workers; assert os.geteuid() == 10001; assert ssl.create_default_context().get_ca_certs(); print(ssl.OPENSSL_VERSION, sqlite3.sqlite_version)' \
      > "$comparison/$component-runtime.txt"
    "$work/trivy" --cache-dir "$work/cache" image --image-src docker --skip-db-update \
      --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
      --timeout 5m --exit-code 0 --format json --output "$comparison/$component-vulnerabilities.json" "$image"
    "$work/trivy" --cache-dir "$work/cache" image --image-src docker --skip-db-update --format cyclonedx --timeout 5m \
      --output "$comparison/$component-sbom.json" "$image"
  done
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint git \
    repolens-acquisition:bookworm-qualification --version >> "$comparison/acquisition-runtime.txt"
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint trivy \
    repolens-trivy-worker:bookworm-qualification --version >> "$comparison/trivy-worker-runtime.txt"
  [[ "$(sha256sum "$work/cache/db/trivy.db" | cut -d ' ' -f 1)" == "$(cat "$out/trivy-db-sha256.txt")" ]]
  python3 deploy/k3s/private/compare-python-image-scans.py "$out" > "$comparison/comparison.json"
  openssl pkeyutl -sign -rawin -inkey "$work/qualification-signing-key.pem" \
    -in "$comparison/comparison.json" -out "$comparison/comparison.sig"
  openssl pkeyutl -verify -rawin -pubin -inkey "$out/image-qualification-key.pem" \
    -in "$comparison/comparison.json" -sigfile "$comparison/comparison.sig"
fi
