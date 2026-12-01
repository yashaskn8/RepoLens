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
"$work/trivy" --version > "$out/trivy-version.txt"
for component in backend frontend; do
  image="repolens-$component:local"
  "$work/trivy" image --image-src docker --scanners vuln --severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL \
    --timeout 5m --exit-code 0 --format json --output "$out/$component-vulnerabilities.json" "$image"
  "$work/trivy" image --image-src docker --format cyclonedx --timeout 5m \
    --output "$out/$component-sbom.json" "$image"
done
# Publish gate considers all reported HIGH/CRITICAL vulnerabilities, including
# unfixed issues. CI's private deployment may still run for diagnosis.
python3 - "$out" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
summary = {}
for name in ("backend", "frontend"):
    report = json.loads((p / f"{name}-vulnerabilities.json").read_text())
    results = report.get("Results")
    if not isinstance(results, list) or not results:
        raise SystemExit("Image scan coverage missing")
    findings = [v for r in results for v in (r.get("Vulnerabilities") or [])]
    summary[name] = {"high": sum(v.get("Severity") == "HIGH" for v in findings),
                     "critical": sum(v.get("Severity") == "CRITICAL" for v in findings)}
eligible = not any(v["high"] or v["critical"] for v in summary.values())
(p / "image-security.json").write_text(json.dumps({"images": summary, "publication_eligible": eligible,
  "production_certification": False}, indent=2))
PY
