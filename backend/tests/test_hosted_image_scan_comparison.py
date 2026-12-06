"""Verify the private image comparison preserves provenance and severity."""

import hashlib
import json
from pathlib import Path
from runpy import run_path

import pytest


def test_comparison_binds_both_images_and_counts_new_high_findings(tmp_path):
    script = Path(__file__).resolve().parents[2] / "deploy/k3s/private/compare-python-image-scans.py"
    compare = run_path(str(script))["compare"]
    candidate = tmp_path / "python-bookworm"
    candidate.mkdir()
    (tmp_path / "base-images.txt").write_text("python@sha256:original\n")
    (candidate / "base-image.txt").write_text("python@sha256:bookworm\n")

    def scan(directory, name, image, release, severity):
        report = {
            "Metadata": {"ImageID": image, "OS": {"Family": "debian", "Name": release}},
            "Results": [{"Type": "debian", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-synthetic", "PkgName": "example", "Severity": severity},
            ]}],
        }
        sbom = {"metadata": {"component": {"properties": [{"name": "aquasecurity:trivy:ImageID", "value": image}]}}}
        result = {"id": image, "architecture": "arm64"}
        for suffix, payload, key in (("vulnerabilities", report, "scan_sha256"), ("sbom", sbom, "sbom_sha256")):
            data = json.dumps(payload).encode()
            (directory / f"{name}-{suffix}.json").write_bytes(data)
            result[key] = hashlib.sha256(data).hexdigest()
        return result

    baseline = {}
    for name in ("backend", "acquisition", "trivy-worker"):
        baseline[name] = scan(tmp_path, name, f"old-{name}", "13.8", "MEDIUM")
        scan(candidate, name, f"new-{name}", "12.4", "HIGH")
        (candidate / f"{name}-image.txt").write_text(f"new-{name} arm64\n")
    (tmp_path / "signed-image-qualification.json").write_text(json.dumps({
        "images": baseline, "vulnerability_db_sha256": "same-db", "source_revision": "revision",
    }))
    report = compare(tmp_path)
    assert report["vulnerability_db_sha256"] == "same-db"
    assert all(row["bookworm"]["severity"] == {"HIGH": 1, "CRITICAL": 0} for row in report["images"].values())
    assert report["images"]["backend"]["new_high_or_critical"] == [("CVE-synthetic", "debian", "example")]
    (candidate / "backend-image.txt").write_text("other-image arm64\n")
    with pytest.raises(ValueError, match="mismatched ARM64"):
        compare(tmp_path)
    (candidate / "backend-image.txt").write_text("new-backend arm64\n")
    scan(tmp_path, "backend", "old-backend", "13.8", "HIGH")
    with pytest.raises(ValueError, match="differs from its signed evidence"):
        compare(tmp_path)
