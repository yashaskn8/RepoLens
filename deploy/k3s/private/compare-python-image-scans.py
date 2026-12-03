"""Compare real qualification-only ARM64 image scans against the same database."""

from hashlib import sha256
import json
from pathlib import Path
import sys


def inventory(directory: Path, name: str, image_id: str, architecture: str):
    report = (directory / f"{name}-vulnerabilities.json").read_bytes()
    sbom = (directory / f"{name}-sbom.json").read_bytes()
    scan = json.loads(report)
    properties = json.loads(sbom)["metadata"]["component"]["properties"]
    if (
        architecture != "arm64"
        or scan["Metadata"]["ImageID"] != image_id
        or not any(p["name"] == "aquasecurity:trivy:ImageID" and p["value"] == image_id for p in properties)
        or not scan["Results"]
    ):
        raise ValueError(f"Incomplete or mismatched ARM64 scan and SBOM for {name}")
    counts = dict.fromkeys(("HIGH", "CRITICAL"), 0)
    keys = set()
    for target in scan["Results"]:
        for finding in target.get("Vulnerabilities") or []:
            severity = finding["Severity"]
            if severity in counts:
                counts[severity] += 1
                keys.add((finding["VulnerabilityID"], target["Type"], finding["PkgName"]))
    return {
        "image_id": image_id,
        "architecture": architecture,
        "os": scan["Metadata"]["OS"],
        "severity": counts,
        "scan_sha256": sha256(report).hexdigest(),
        "sbom_sha256": sha256(sbom).hexdigest(),
    }, keys


def compare(directory: Path):
    candidate = directory / "python-bookworm"
    signed = json.loads((directory / "signed-image-qualification.json").read_bytes())
    components = {}
    for name in ("backend", "acquisition", "trivy-worker"):
        signed_image = signed["images"][name]
        before, old = inventory(directory, name, signed_image["id"], signed_image["architecture"])
        if any(before[key] != signed_image[key] for key in ("scan_sha256", "sbom_sha256")):
            raise ValueError(f"Baseline differs from its signed evidence for {name}")
        after, new = inventory(candidate, name, *(candidate / f"{name}-image.txt").read_text().split())
        if before["os"]["Family"] != "debian" or before["os"]["Name"].split(".")[0] != "13":
            raise ValueError(f"Unexpected baseline OS for {name}")
        if after["os"]["Family"] != "debian" or after["os"]["Name"].split(".")[0] != "12":
            raise ValueError(f"Unexpected candidate OS for {name}")
        components[name] = {
            "baseline": before,
            "bookworm": after,
            "no_longer_high_or_critical": sorted(old - new),
            "new_high_or_critical": sorted(new - old),
        }
    return {
        "source_revision": signed["source_revision"],
        "vulnerability_db_sha256": signed["vulnerability_db_sha256"],
        "trial_count": 1,
        "baseline_python_base": (directory / "base-images.txt").read_text().splitlines()[0],
        "bookworm_python_base": (candidate / "base-image.txt").read_text().strip(),
        "images": components,
        "scope": "disposable comparison, no production certification or publication",
    }


if __name__ == "__main__":
    print(json.dumps(compare(Path(sys.argv[1])), indent=2))
