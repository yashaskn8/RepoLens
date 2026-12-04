"""Regression coverage for RepoLens-owned security and request-contract analysis."""

import hashlib
from pathlib import Path

import pytest

from app.analysis.core import analyze_core_repository
from app.graph.builder import build_repository_graph
from app.graph.schemas import ContractMatchStatus
from app.ingestion.parser import parse_file_with_calls
from app.ingestion.schemas import FileEntry, RepositoryManifest


def _entry(path: str, language: str | None, source: str) -> FileEntry:
    symbols, calls = parse_file_with_calls(path, language, source.encode()) if language else ([], [])
    return FileEntry(
        path=path,
        language=language,
        size_bytes=len(source.encode()),
        content_sha256=hashlib.sha256(source.encode()).hexdigest(),
        lines_count=len(source.splitlines()),
        symbols=symbols,
        calls=calls,
    )


def _manifest(entries: list[FileEntry]) -> RepositoryManifest:
    return RepositoryManifest(
        repository_url="https://github.com/example/repo",
        commit_hash="a" * 40,
        total_files=len(entries),
        files=entries,
    )


@pytest.mark.parametrize(("source", "expected"), [
    ("import time as clock\nasync def poll():\n    clock.sleep(1)\n", "ASYNC_BLOCKING_CALL"),
    ("from time import sleep as pause\nasync def poll():\n    pause(1)\n", "ASYNC_BLOCKING_CALL"),
    ("import time\nasync def poll(time):\n    time.sleep(1)\n", None),
    ("import time\nclass Connection:\n    async def poll(self):\n        time.sleep(1)\n", "ASYNC_BLOCKING_CALL"),
    ("import time\nclass Connection:\n    async def poll(self, time):\n        time.sleep(1)\n", None),
    ("import asyncio\nclass Connection:\n    async def poll(self):\n        await asyncio.sleep(1)\n", None),
    ("import time\nclass Connection:\n    def poll(self):\n        time.sleep(1)\n", None),
    ("import time\nclass Connection:\n    async def poll(self):\n        def later():\n            time.sleep(1)\n        return later\n", None),
    ("import time\nasync def poll():\n    def later():\n        time.sleep(1)\n    return later\n", None),
    ("import time\ntime.sleep = replacement\nasync def poll():\n    time.sleep(1)\n", None),
    ("import time\nclock = time\nclock.sleep = replacement\nasync def poll():\n    time.sleep(1)\n", None),
    ("import time\nasync def poll():\n    time.sleep(-1)\n", None),
    ("import time\nasync def poll(delay):\n    time.sleep(delay)\n", None),
    ("import time\nasync def poll():\n    if False:\n        time.sleep(1)\n", None),
    ("def read():\n    try:\n        fetch()\n    except Exception:\n        pass\n", "BROAD_EXCEPTION_SWALLOW"),
    ("def read():\n    try:\n        fetch()\n    except:\n        pass\n", "BROAD_EXCEPTION_SWALLOW"),
    ("def read():\n    try:\n        pass\n    except Exception:\n        pass\n", None),
    ("def read(Exception):\n    try:\n        fetch()\n    except Exception:\n        pass\n", None),
    ("def read():\n    try:\n        fetch()\n    except Exception:\n        raise\n", None),
    ("def read():\n    try:\n        fetch()\n    except Exception:\n        raise\n    except Exception:\n        pass\n", None),
    ("async def store(key, /, *, urgent=False):\n    pass\ndef run():\n    store('x', urgent=True)\n", "UNAWAITED_ASYNC_CALL"),
    ("async def store(key):\n    pass\ndef run():\n    store()\n", None),
    ("async def store():\n    yield 1\ndef run():\n    store()\n", None),
    ("async def store():\n    if False:\n        yield 1\ndef run():\n    store()\n", None),
    ("@wrap\nasync def store():\n    pass\ndef run():\n    store()\n", None),
    ("async def store():\n    pass\nasync def run():\n    await store()\n", None),
    ("async def store():\n    pass\ndef run():\n    return store()\n", None),
])
def test_python_correctness_requires_a_static_binding_and_causal_evidence(tmp_path, source, expected):
    path = "worker.py"
    (tmp_path / path).write_bytes(source.encode("utf-8"))
    result = analyze_core_repository(str(tmp_path), _manifest([_entry(path, "python", source)]))
    findings = [finding for finding in result.findings if finding.category == "correctness"]

    assert [finding.rule_id for finding in findings] == ([expected] if expected else [])
    assert all(finding.evidence.file_path == path and finding.evidence.start_line >= 3 for finding in findings)


def test_python_correctness_rejects_source_outside_manifest_digest(tmp_path):
    path = "worker.py"
    entry = _entry(path, "python", "def read():\n    return 'unchanged'\n")
    (tmp_path / path).write_bytes(b"def read():\n    try:\n        fetch()\n    except Exception:\n        pass\n")

    result = analyze_core_repository(str(tmp_path), _manifest([entry]))

    assert not any(finding.category == "correctness" for finding in result.findings)


@pytest.mark.parametrize(("source", "additional_files", "expected_files"), [
    ("from queues.io import receive as pull\ndef run():\n    pull('inbox')\n",
     {}, {"client.py", "queues/io.py"}),
    ("import queues.io as channel\ndef run():\n    channel.receive('inbox')\n",
     {}, {"client.py", "queues/io.py"}),
    ("from queues import fetch\ndef run():\n    fetch('inbox')\n",
     {"queues/__init__.py": "from .io import receive as fetch\n"}, {"client.py", "queues/__init__.py", "queues/io.py"}),
    ("from dispatch import wrap\ndef run():\n    wrap('inbox')\n",
     {"dispatch.py": "from queues.io import receive\ndef wrap(name):\n    return receive(name)\n"},
     {"client.py", "dispatch.py", "queues/io.py"}),
    ("from dispatch import wrap\ndef run():\n    wrap('inbox')\n",
     {"dispatch.py": "from queues.io import receive\ndef wrap(name):\n    return receive()\n"}, set()),
    ("from dispatch import wrap\ndef run():\n    wrap('inbox')\n",
     {"dispatch.py": "from queues.io import receive\ndef wrap(receive):\n    return receive('inbox')\n"}, set()),
    ("from dispatch import wrap\ndef run():\n    wrap('inbox')\n",
     {"dispatch.py": "from client import run\ndef wrap(name):\n    return run()\n"}, set()),
    ("from queues.io import receive as pull\ndef run(pull):\n    pull('inbox')\n", {}, set()),
    ("from queues.io import receive as pull\ndef run():\n    pull = fake\n    pull('inbox')\n", {}, set()),
    ("from queues.io import receive as pull\ndef run():\n    pull(name='inbox')\n", {}, set()),
    ("from queues.io import receive as pull\nasync def run():\n    await pull('inbox')\n", {}, set()),
    ("from queues.io import receive as pull\ndef run():\n    return pull('inbox')\n", {}, set()),
    ("from queues.io import receive as pull\ndef run():\n    return None\n    pull('inbox')\n", {}, set()),
    ("from queues.io import receive as pull\ndef run():\n    pull('inbox')\n",
     {"queues/io/__init__.py": "async def receive(name, /):\n    pass\n"}, set()),
    ("from queues.io import receive as pull\ndef run():\n    pull('inbox')\n",
     {"queues.py": "value = 1\n"}, set()),
    ("from queues.io import receive as pull\ndef run():\n    pull('inbox')\n",
     {"queues/io.py": "async def receive(name, /):\n    yield name\n"}, set()),
    ("from queues.io import receive as pull\ndef run():\n    pull('inbox')\n",
     {"queues/io.py": "@decorate\nasync def receive(name, /):\n    pass\n"}, set()),
    ("import queues.io as channel\nchannel.receive = alternate\ndef run():\n    channel.receive('inbox')\n", {}, set()),
])
def test_cross_file_coroutine_contract(tmp_path, source, additional_files, expected_files):
    files = {"client.py": source, "queues/io.py": "async def receive(name, /):\n    pass\n", **additional_files}
    for path, text in files.items():
        destination = tmp_path / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(text.encode("utf-8"))
    manifest = _manifest([_entry(path, "python", text) for path, text in files.items()])

    result = analyze_core_repository(str(tmp_path), manifest)

    findings = [finding for finding in result.findings if finding.rule_id == "UNAWAITED_ASYNC_CALL"]
    if not expected_files:
        assert not findings
        return
    finding, = findings
    assert finding.evidence.file_path == "client.py"
    assert finding.evidence.start_line == len(source.splitlines())
    assert {finding.evidence.file_path, *(e["file_path"] for e in finding.raw_details["supporting_evidence"])} == expected_files


def test_client_controlled_identity_is_detected_but_verified_identity_is_not(tmp_path: Path):
    unsafe = """from fastapi import Header, Request
async def set_tenant(request: Request):
    tenant_id = request.headers.get("X-Tenant-ID")
    current_tenant_id.set(tenant_id)

def require_role(x_user_roles: str = Header(None, alias="X-User-Roles")):
    roles = x_user_roles.split(",")
    if not any(role in allowed_roles for role in roles):
        raise ForbiddenError()
"""
    safe = """from fastapi import Header
def set_tenant(x_tenant_id: str = Header(None, alias="X-Tenant-ID")):
    identity = verify_signed_identity(x_tenant_id)
    current_tenant_id.set(identity.tenant_id)
"""
    (tmp_path / "unsafe.py").write_text(unsafe, encoding="utf-8")
    (tmp_path / "safe.py").write_text(safe, encoding="utf-8")
    result = analyze_core_repository(
        str(tmp_path),
        _manifest([_entry("unsafe.py", "python", unsafe), _entry("safe.py", "python", safe)]),
    )

    assert result.status.value == "COMPLETED"
    assert {finding.raw_details["header"] for finding in result.findings} == {"X-Tenant-ID", "X-User-Roles"}
    assert all(finding.evidence.file_path == "unsafe.py" for finding in result.findings)


def test_hardcoded_terraform_credential_is_detected_but_secret_reference_is_not(tmp_path: Path):
    terraform = """resource "aws_db_instance" "primary" {
  password = "FixedProductionPassword123!"
  backup_password = var.database_password
}
"""
    path = tmp_path / "main.tf"
    path.write_text(terraform, encoding="utf-8")
    yaml = """api_key: fixed-yaml-key-1234
password: ${DB_PASSWORD}
secretName: public-tls-certificate-name
secret_id: aws_secretsmanager_secret.database.id
"""
    (tmp_path / "config.yaml").write_text(yaml, encoding="utf-8")
    result = analyze_core_repository(
        str(tmp_path),
        _manifest([_entry("main.tf", None, terraform), _entry("config.yaml", None, yaml)]),
    )

    assert len(result.findings) == 2
    terraform_finding = next(finding for finding in result.findings if finding.evidence.file_path == "main.tf")
    assert terraform_finding.detector_kind == "deterministic_secret"
    assert terraform_finding.evidence.start_line == 2
    serialized = str([finding.model_dump() for finding in result.findings])
    assert "FixedProductionPassword123" not in serialized
    assert "fixed-yaml-key-1234" not in serialized


def test_field_specific_placeholder_directives_are_not_credentials(tmp_path: Path):
    config = """SERVICE_API_KEY: 'change_me_service_api_key'
REDIS_PASSWORD: change_me_redis_password_at_least_32_characters
ADMIN_SIGNING_KEY: "change_me"
BACKUP_PASSWORD: change_me_other_password
SHARED_PASSWORD: change_me_shared_password_7fd0e8f62
PRIVATE_KEY: fixed-synthetic-control-b38c55
"""
    path = tmp_path / "settings.example.yml"
    path.write_text(config, encoding="utf-8")

    result = analyze_core_repository(str(tmp_path), _manifest([_entry(path.name, None, config)]))

    assert {finding.evidence.start_line for finding in result.findings} == {4, 5, 6}
    assert all(finding.detector_kind == "deterministic_secret" for finding in result.findings)
    assert "fixed-synthetic-control" not in result.model_dump_json()


def test_active_configuration_with_placeholder_like_value_remains_a_finding(tmp_path: Path):
    config = "SERVICE_API_KEY: change_me_service_api_key\n"
    path = tmp_path / "settings.production.yml"
    path.write_text(config, encoding="utf-8")

    result = analyze_core_repository(str(tmp_path), _manifest([_entry(path.name, None, config)]))

    assert len(result.findings) == 1
    assert result.findings[0].detector_kind == "deterministic_secret"


def test_ci_fixture_credentials_are_not_reported_as_production_secrets(tmp_path: Path):
    workflow = """env:
  POSTGRES_PASSWORD: postgres
  JWT_SECRET_KEY: ci-test-secret-key-min-32-characters
"""
    path = tmp_path / ".github" / "workflows" / "ci.yml"
    path.parent.mkdir(parents=True)
    path.write_text(workflow, encoding="utf-8")

    result = analyze_core_repository(
        str(tmp_path),
        _manifest([_entry(".github/workflows/ci.yml", None, workflow)]),
    )

    assert result.findings == []


def test_shell_configuration_is_passively_checked_without_flagging_runtime_references(tmp_path: Path):
    script = """#!/bin/sh
DB_PASSWORD=${DB_PASSWORD:?required}
ADMIN_PASSWORD=FixedProductionAdmin987!
"""
    path = tmp_path / "init.sh"
    path.write_text(script, encoding="utf-8")

    result = analyze_core_repository(
        str(tmp_path),
        _manifest([_entry("init.sh", "shell", script)]),
    )

    assert len(result.findings) == 1
    assert result.findings[0].evidence.start_line == 3
    assert "FixedProductionAdmin987" not in str(result.findings[0].model_dump())


def test_routes_prefixes_parameters_and_missing_endpoints_match_exactly():
    backend = """from fastapi import APIRouter
router = APIRouter(prefix="/api/v1/items")
@router.get("/{item_id}")
async def get_item(item_id: str):
    return item_id
"""
    frontend = """export async function load(itemId: string) {
  await apiClient.get(`/api/v1/items/${itemId}`)
  await apiClient.get("/api/v1/orders")
}
"""
    graph = build_repository_graph(_manifest([
        _entry("services/items/router.py", "python", backend),
        _entry("frontend/api.ts", "typescript", frontend),
    ]))
    report = graph.evaluate_route_contracts()

    assert report.total_frontend_requests == 2
    statuses = {match.frontend_url: match.status for match in report.matches}
    assert statuses["/api/v1/items/${itemId}"] == ContractMatchStatus.MATCHED
    assert statuses["/api/v1/orders"] == ContractMatchStatus.UNMATCHED_FRONTEND_REQUEST


def test_payload_type_required_nested_and_optional_contracts():
    schemas = """from pydantic import BaseModel, Field
class ReserveItem(BaseModel):
    product_id: str
    quantity: int

class ReserveRequest(BaseModel):
    items: list[ReserveItem] = Field(..., min_length=1)

class OrderItem(BaseModel):
    product_id: str
    quantity: int
    unit_price: float

class OrderCreate(BaseModel):
    items: list[OrderItem]
    idempotency_key: str
    note: str | None = None
"""
    backend = """from fastapi import APIRouter
from .schemas import ReserveRequest, OrderCreate
router = APIRouter(prefix="/api/v1")
@router.post("/reserve")
async def reserve(payload: ReserveRequest):
    return payload

@router.post("/orders")
async def order(payload: OrderCreate):
    return payload
"""
    frontend = """const reserveItems = [{ product_id: "p1", quantity: 1 }]
const lineItems = products.map((item) => ({ product_id: item.id, quantity: item.quantity }))
export async function submit() {
  await apiClient.post("/api/v1/reserve", reserveItems)
  await apiClient.post("/api/v1/orders", { items: lineItems })
}
"""
    graph = build_repository_graph(_manifest([
        _entry("services/orders/schemas.py", "python", schemas),
        _entry("services/orders/router.py", "python", backend),
        _entry("frontend/checkout.ts", "typescript", frontend),
    ]))
    report = graph.evaluate_route_contracts()
    matches = {match.frontend_url: match for match in report.matches}

    reserve = matches["/api/v1/reserve"]
    assert reserve.status == ContractMatchStatus.REQUEST_BODY_TYPE_MISMATCH
    orders = matches["/api/v1/orders"]
    assert orders.status == ContractMatchStatus.REQUEST_BODY_MISSING_REQUIRED_FIELDS
    assert orders.missing_required_fields == ["idempotency_key"]
    assert orders.missing_item_fields == {"items": ["unit_price"]}
    assert "note" not in orders.missing_required_fields
    assert report.payload_mismatch_count == 2


def test_matching_payload_omits_only_optional_field_without_finding():
    source = """from fastapi import APIRouter
from pydantic import BaseModel
class CreateItem(BaseModel):
    name: str
    note: str | None = None
router = APIRouter(prefix="/api")
@router.post("/items")
async def create(payload: CreateItem):
    return payload
"""
    frontend = 'apiClient.post("/api/items", { name: "item" })'
    graph = build_repository_graph(_manifest([
        _entry("app.py", "python", source),
        _entry("client.ts", "typescript", frontend),
    ]))

    report = graph.evaluate_route_contracts()
    assert report.matched_count == 1
    assert report.payload_mismatch_count == 0
    assert report.matches[0].status == ContractMatchStatus.MATCHED


def test_dynamic_and_test_only_requests_do_not_create_endpoint_claims():
    source = """export async function load(url: string) {
  await fetch(url)
}
"""
    test_source = 'apiClient.get("/api/v1/test-only")'
    graph = build_repository_graph(_manifest([
        _entry("frontend/client.ts", "typescript", source),
        _entry("frontend/client.test.ts", "typescript", test_source),
    ]))

    report = graph.evaluate_route_contracts()
    assert report.total_frontend_requests == 0
    assert report.matches == []


def test_fetch_json_body_is_checked_against_required_schema_fields():
    backend = """from fastapi import APIRouter
from pydantic import BaseModel, Field
class CreateItem(BaseModel):
    name: str
    labels: list[str] = Field(default_factory=list)
router = APIRouter(prefix="/api")
@router.post("/items")
async def create(payload: CreateItem):
    return payload
"""
    frontend = """fetch("/api/items", {
  method: "POST",
  body: JSON.stringify({ labels: [] })
})
"""
    graph = build_repository_graph(_manifest([
        _entry("app.py", "python", backend),
        _entry("client.ts", "typescript", frontend),
    ]))

    report = graph.evaluate_route_contracts()
    assert report.payload_mismatch_count == 1
    assert report.matches[0].missing_required_fields == ["name"]
    assert "labels" not in report.matches[0].missing_required_fields


def test_core_command_injection_detects_tainted_shell_but_abstains_on_safe_or_sanitized(tmp_path: Path):
    unsafe = """import subprocess
def run_ping(host: str):
    cmd = f"ping -c 1 {host}"
    return subprocess.run(cmd, shell=True, check=False)
"""
    safe_list = """import subprocess
def run_ping_safe(host: str):
    return subprocess.run(["ping", "-c", "1", host], check=False)
"""
    safe_literal = """import subprocess
def uptime():
    return subprocess.run(["uptime"], capture_output=True, check=False)
"""
    sanitized = """import subprocess
def run_sanitized(task_spec: str):
    clean = sanitize_external_command(task_spec)
    return subprocess.run(clean, shell=True)
"""
    files = {
        "unsafe.py": unsafe,
        "safe_list.py": safe_list,
        "safe_literal.py": safe_literal,
        "sanitized.py": sanitized,
    }
    entries = []
    for name, src in files.items():
        (tmp_path / name).write_text(src, encoding="utf-8")
        entries.append(_entry(name, "python", src))
    result = analyze_core_repository(str(tmp_path), _manifest(entries))

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "python.security.command-injection-shell"
    assert finding.evidence.file_path == "unsafe.py"
    assert finding.evidence.start_line == 4
    assert finding.raw_details["sink_kind"] == "INPUT_TO_COMMAND"


def test_core_dynamic_sql_detects_formatted_queries_and_ignores_parameterized_queries(tmp_path: Path):
    unsafe = """import sqlite3
def find_user(name: str):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE name = '{name}'"
    cur.execute(query)
    return cur.fetchall()
"""
    safe_param = """import sqlite3
def find_user_safe(name: str):
    # Misleading SQL injection comment
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE name = ?"
    cur.execute(query, (name,))
    return cur.fetchall()
"""
    safe_cast = """import sqlite3
def find_by_id(user_id: str):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (int(user_id),))
    return cur.fetchall()
"""
    files = {"unsafe.py": unsafe, "safe_param.py": safe_param, "safe_cast.py": safe_cast}
    entries = []
    for name, src in files.items():
        (tmp_path / name).write_text(src, encoding="utf-8")
        entries.append(_entry(name, "python", src))
    result = analyze_core_repository(str(tmp_path), _manifest(entries))

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "python.security.sql-injection-dynamic"
    assert finding.evidence.file_path == "unsafe.py"
    assert finding.evidence.start_line == 6
    assert finding.raw_details["sink_kind"] == "INPUT_TO_DATABASE"
