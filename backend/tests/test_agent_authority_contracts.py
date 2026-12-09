"""Narrow proof regression controls for deterministic specialists."""
import ast
import pytest
from app.analysis.python_correctness import python_correctness_findings
from app.analysis.severity_context import terraform_priority
from app.agent_runtime.execution_authority import scan_execution_authority


@pytest.mark.parametrize("source", [
    "def f(x=[]):\n    x.update({})\n",
    "def f(x=[]):\n    x.append()\n",
    "def f(x={}):\n    x.append(1)\n",
    "def f(x={1}):\n    x[0] = 2\n",
    "def f(x=[]):\n    x -= [1]\n",
])
def test_invalid_collection_operations_not_reported_as_shared_mutation(source):
    assert not any(f.rule_id == "MUTABLE_DEFAULT_MUTATION"
                   for f in python_correctness_findings("fixture.py", ast.parse(source)))


@pytest.mark.parametrize("source", [
    "def f(x=[]):\n    x.append(1)\n",
    "def f(x={}):\n    x['k'] = 1\n",
    "def f(x={1}):\n    x.add(2)\n",
])
def test_supported_collection_mutations_remain_detectable(source):
    assert any(f.rule_id == "MUTABLE_DEFAULT_MUTATION"
               for f in python_correctness_findings("fixture.py", ast.parse(source)))


def test_incomplete_terraform_resource_does_not_support_contextual_priority():
    incomplete = 'resource "aws_security_group" "fixture" {\n  egress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
    assert terraform_priority("fixture.tf", incomplete, "AWS-0104", 3, 3) is None
    assert terraform_priority("fixture.tf", incomplete + "}\n", "AWS-0104", 3, 3) is not None


def test_no_durable_claim_does_not_invent_budget(db_session):
    assert scan_execution_authority(db_session, scan_id="fixture", tenant_id="fixture") is None
