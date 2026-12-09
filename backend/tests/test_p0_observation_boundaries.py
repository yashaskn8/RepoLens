"""Focused P0 regressions; intentionally not a replacement for the frozen corpus."""

import json

import pytest

from app.analysis.core import _hardcoded_credential_findings
from app.analysis.adapters.trivy import TrivyAdapter


@pytest.mark.parametrize("source", [
    "credentialId: { type: [string, 'null'] }",
    "credentialDeviceType: { type: string, enum: [singleDevice, multiDevice] }",
    "credentialBackedUp: { type: [boolean, 'null'] }",
    'REDIS_PASSWORD: "CHANGE_ME_REDIS_PASSWORD_AT_LEAST_32_CHARACTERS"',
    'SERVICE_API_KEY: "CHANGE_ME_SERVICE_API_KEY"',
    "password: {type: string, minLength: 12}",
    "password: [example, placeholder]",
    "password: >- # multiline header is not a scalar value",
    "password: ${RUNTIME_PASSWORD}",
])
def test_non_literal_or_placeholder_is_not_a_credential(source):
    assert _hardcoded_credential_findings("config.yaml", source) == []


@pytest.mark.parametrize("path", ["config.yaml", "examples/config.yaml", "tests/config.yaml"])
def test_synthetic_fixed_credential_remains_detectable(path):
    # Invented value, never used as a real credential.
    findings = _hardcoded_credential_findings(path, 'SERVICE_API_KEY: "R7!zQ2mV9#kL4nT8"')
    assert len(findings) == 1
    assert findings[0].evidence.start_line == 1


def test_trivy_preserves_proposed_resource_locator(tmp_path):
    report = {"Results": [{"Target": "main.tf", "Misconfigurations": [{
        "ID": "TEST-001", "Title": "Synthetic configuration observation",
        "Severity": "HIGH", "CauseMetadata": {
            "Resource": "synthetic.resource", "StartLine": 71, "EndLine": 73,
        },
    }]}]}
    finding = TrivyAdapter().parse_output(json.dumps(report), str(tmp_path))[0]
    assert finding.evidence.start_line == 71
    assert finding.evidence.end_line == 73
    assert finding.raw_details["resource"] == "synthetic.resource"


def test_trivy_missing_location_is_not_fabricated(tmp_path):
    report = {"Results": [{"Target": "main.tf", "Misconfigurations": [{
        "ID": "TEST-001", "Title": "Synthetic configuration observation",
        "Severity": "HIGH",
    }]}]}
    finding = TrivyAdapter().parse_output(json.dumps(report), str(tmp_path))[0]
    assert finding.evidence.start_line is None
    assert finding.evidence.end_line is None
