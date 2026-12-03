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
components=(backend frontend)
if [[ -s "$out/acquisition-image.txt" ]]; then components+=(acquisition); fi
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
{
  printf 'image_id=%s\n' "$frontend_image"
  docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --entrypoint /nodejs/bin/node "$frontend_image" -e '
      const fs = require("node:fs");
      const path = require("node:path");
      const metadata = "/var/lib/dpkg/status.d";
      const packages = fs.readdirSync(metadata).filter(name =>
        !name.endsWith(".md5sums") && /^(zlib1g|.*minizip.*)$/i.test(name));
      console.log("installed_packages", packages.sort().map(name => {
        const data = fs.readFileSync(path.join(metadata, name), "utf8");
        return {name, version: /^Version: (.+)$/m.exec(data)?.[1]};
      }));
      const names = ["/usr/lib", "/usr/local/lib", "/app"].filter(dir => fs.existsSync(dir))
        .flatMap(dir => fs.readdirSync(dir, {recursive: true}).filter(name => /minizip/i.test(path.basename(name)))
          .map(name => path.join(dir, name)));
      console.log("minizip_named_files", names.sort());
      console.log("node_version", process.version);
      console.log("node_zlib_version", process.versions.zlib);
    '
  docker image inspect --format 'size_bytes={{.Size}}' "$frontend_image"
} > "$out/frontend-minizip-inventory.txt"
# Publish gate considers all reported HIGH/CRITICAL vulnerabilities, including
# unfixed issues. CI's private deployment may still run for diagnosis.
python3 - "$out" <<'PY'
from datetime import datetime, timezone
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
if (p / "acquisition-image.txt").is_file():
    components.append("acquisition")
    images.extend((p / "acquisition-image.txt").read_text().splitlines())
summary = {}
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
eligible = not any(v["high"] or v["critical"] for v in summary.values())
(p / "image-security.json").write_text(json.dumps({"images": summary, "vulnerability_db": database, "publication_eligible": eligible,
  "production_certification": False}, indent=2))
PY
