"""Regression tests for bounded syntax, scoped deployment and dependency observations."""
import pytest
from app.analysis.config_context import ContextUnknown, LocalDeploymentContext, contextual_workload_note, scalar_assignments
from app.analysis.core import _hardcoded_credential_findings
from app.analysis.dependency_context import exact_pypi_pin_note


def test_structured_yaml_scalar_ranges_and_schemas():
    text = """
properties:
  credentialId: {type: string}
  password: {type: string, minLength: 12}
data:
  SERVICE_API_KEY: "CHANGE_ME_SERVICE_API_KEY"
  DB_PASSWORD: |-
    R7!zQ2mV9#kL4nT8
"""
    hits = _hardcoded_credential_findings("fixture.yaml", text)
    assert len(hits) == 1
    assert hits[0].detector_id == "iac.security.hardcoded-db_password"
    assert hits[0].evidence.start_line == 7
    assert hits[0].evidence.end_line == 8


@pytest.mark.parametrize("source", ["a: &value secret\nb: *value", "a: 1\na: 2", "a: !custom value"])
def test_unsupported_yaml_is_not_silently_interpreted(source):
    with pytest.raises(ContextUnknown):
        scalar_assignments(source)


def test_local_overlay_inherits_security_context_and_overrides_image_without_mutating_base():
    files = {
        "base/deploy.yaml": """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: example/app:latest
          securityContext:
            readOnlyRootFilesystem: true
""",
        "base/kustomization.yaml": """
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [deploy.yaml]
""",
        "prod/kustomization.yaml": """
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: production
resources: [../base]
images:
  - name: example/app
    newName: example/app
    digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
patches:
  - path: patch.yaml
    target:
      group: apps
      version: v1
      kind: Deployment
      name: app
""",
        "prod/patch.yaml": """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: SETTING
              value: enabled
""",
    }
    context = LocalDeploymentContext(files, files.get)
    rendered = context.rendered("prod/kustomization.yaml")
    assert rendered is not None
    assert rendered[0].value["metadata"]["namespace"] == "production"
    assert "read-only root filesystems" in contextual_workload_note("prod/patch.yaml", "AVD-KSV-0014", context)
    assert "explicitly require non-root" in contextual_workload_note("prod/patch.yaml", "KSV-0012", context)
    assert "No workload container uses" in contextual_workload_note("prod/patch.yaml", "KSV-0013", context)
    assert context.rendered("base/kustomization.yaml")[0].value["spec"]["template"]["spec"]["containers"][0]["image"] == "example/app:latest"


def test_remote_or_unsupported_kustomization_is_unknown():
    files = {"kustomization.yaml": "kind: Kustomization\nresources: [https://example.invalid/base]"}
    context = LocalDeploymentContext(files, files.get)
    assert context.rendered("kustomization.yaml") is None


def test_exact_dependency_pin_preserves_package_variant_and_conditional_scope():
    observation = {"pkg_name": "sample-package", "installed": "2.6.0+cpu", "ecosystem": "PyPI"}
    assert exact_pypi_pin_note("requirements.txt", "sample_package==2.6.0", observation) is None
    note = exact_pypi_pin_note("requirements.txt", 'sample_package==2.6.0+cpu; python_version >= "3.12"', observation)
    assert note is not None and "line 1" in note and "marker applicability is unresolved" in note
    assert exact_pypi_pin_note("requirements.txt", "sample-package==2.6.0+cpu\nsample-package==2.6.0+cpu", observation) is None


def test_egress_configuration_priority_requires_localized_actual_configuration():
    from app.analysis.severity_context import terraform_priority
    text = 'resource "aws_security_group" "fixture" {\n  egress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    result = terraform_priority("fixture.tf", text, "AWS-0104", 2, 4)
    assert result is not None and result.priority == "MEDIUM"
    assert terraform_priority("fixture.tf", text, "AWS-0104", 1, 1) is None
    assert terraform_priority("fixture.tf", text.replace("egress", "ingress"), "AWS-0104", 2, 4) is None
    assert terraform_priority("fixture.tf", text.replace('    cidr_blocks', '    # cidr_blocks'), "AWS-0104", 2, 4) is None


def test_rule_ids_and_unapplied_deletion_remain_contextual():
    from app.analysis.config_context import normalize_rule_id
    assert normalize_rule_id("AVD-AWS-0104") == "AWS-0104"
    files = {"delete.yaml": "$patch: delete\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: fixture"}
    assert contextual_workload_note("delete.yaml", "KSV-0012", LocalDeploymentContext(files, files.get)) is None


def test_duplicate_effective_resource_identity_is_unknown():
    files = {"kustomization.yaml": "kind: Kustomization\nresources: [base.yaml, base.yaml]",
             "base.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: fixture"}
    assert LocalDeploymentContext(files, files.get).rendered("kustomization.yaml") is None


def test_hash_continuation_is_one_literal_declaration():
    observation = {"pkg_name": "fixture-package", "installed": "1.0", "ecosystem": "PyPI"}
    declaration = "fixture-package==1.0 \\\n    --hash=sha256:" + "a" * 64
    assert "line 1" in exact_pypi_pin_note("requirements.txt", declaration, observation)
    assert exact_pypi_pin_note("requirements.txt", "fixture-package==1.0 \\", observation) is None
    assert exact_pypi_pin_note("requirements.txt", "fixture-package==1.0 --hash=invalid", observation) is None


def test_preparsed_configuration_replay_is_output_equivalent(monkeypatch):
    import app.analysis.config_context as context
    text = 'data:\n  DB_PASSWORD: "SyntheticFixtureOnly-2026"\n  API_KEY: CHANGE_ME_API_KEY\n'
    expected = _hardcoded_credential_findings("fixture.yaml", text)
    assignments = scalar_assignments(text)

    def unexpected_parse(*args, **kwargs):
        raise AssertionError("Already parsed assignments must not trigger another parser pass")

    monkeypatch.setattr(context, "scalar_assignments", unexpected_parse)
    result = _hardcoded_credential_findings("fixture.yaml", text, structured_assignments=assignments)
    assert expected
    exclude = {"id": True, "evidence": {"id"}}
    assert [item.model_dump(exclude=exclude) for item in result] == [item.model_dump(exclude=exclude) for item in expected]
    assert _hardcoded_credential_findings("fixture.yaml", text, structured_assignments=[]) == []

def test_reported_openapi_identifier_is_not_a_credential():
    text = "openapi: 3.1.0\ncomponents:\n  schemas:\n    Credential:\n      properties:\n        credentialId: { type: [string, 'null'] }\n"
    assert _hardcoded_credential_findings("server/openapi.yaml", text) == []
