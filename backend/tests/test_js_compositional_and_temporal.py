"""Differential Node.js, JS/TS compositional, temporal/async, context-FP, and multi-wave tests."""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.agent_runtime.js_compositional import SafeJSExecutor, analyze_js_workspace_causality
from app.agent_runtime.temporal_explorer import (
    compute_method_rw_sets,
    explore_temporal_and_async_violations,
    prune_commuting_sequences,
    transitions_commute,
)
from app.analysis.core import build_scan_causal_intelligence
from app.analysis.python_correctness import python_correctness_findings
from app.ingestion.manifest import FileEntry, RepositoryManifest


def _run_node_eval(js_code: str, fn_call: str) -> tuple[str, object]:
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary unavailable")
    wrapper = (
        f"{js_code}\n"
        f"(async () => {{\n"
        f"  try {{\n"
        f"    const v = await ({fn_call});\n"
        f"    process.stdout.write(JSON.stringify({{outcome:'RETURNED', value: v === undefined ? '__undefined__' : v}}));\n"
        f"  }} catch (e) {{\n"
        f"    process.stdout.write(JSON.stringify({{outcome:'RAISED', exc: e && e.name ? e.name : 'Error'}}));\n"
        f"  }}\n"
        f"}})();\n"
    )
    proc = subprocess.run([node, "-e", wrapper], capture_output=True, text=True, timeout=5, check=True)
    data = json.loads(proc.stdout)
    return data["outcome"], data.get("value", data.get("exc"))


@pytest.mark.parametrize(
    "name,code,fn_name,args,node_call",
    [
        (
            "closure_and_lexical_scope",
            "function makeAdder(base) { let acc = base; return (x) => { acc += x; return acc; }; }\n"
            "function run() { const add = makeAdder(10); add(3); return add(5); }",
            "run", [], "run()",
        ),
        (
            "shared_array_alias_identity",
            "function run() { const a = [1, 2]; const b = a; b.push(3); return [a.length, a === b]; }",
            "run", [], "run()",
        ),
        (
            "null_undefined_strict_vs_loose",
            "function run() { return [null === undefined, null == undefined, 0 == '', 0 === '', NaN === NaN]; }",
            "run", [], "run()",
        ),
        (
            "truthiness_and_nullish_coalescing",
            "function run() { const z = 0; return [z || 99, z ?? 99, null ?? 7, undefined ?? 8, Boolean([])]; }",
            "run", [], "run()",
        ),
        (
            "optional_chaining_vs_deref",
            "function run(x) { return x?.a?.b ?? 'safe'; }",
            "run", [None], "run(null)",
        ),
        (
            "null_deref_throws_typeerror",
            "function run(x) { return x.name; }",
            "run", [None], "run(null)",
        ),
        (
            "try_catch_finally_override",
            "function run() { try { throw new Error('boom'); } finally { return 42; } }",
            "run", [], "run()",
        ),
        (
            "class_inheritance_super",
            "class Base { constructor(x) { this.x = x; } get() { return this.x; } }\n"
            "class Child extends Base { constructor(x) { super(x * 2); } get() { return this.x + 1; } }\n"
            "function run() { const c = new Child(5); return c.get(); }",
            "run", [], "run()",
        ),
        (
            "async_await_fulfilled",
            "async function helper(v) { return v + 10; }\n"
            "async function run() { const a = await helper(5); return a * 2; }",
            "run", [], "run()",
        ),
        (
            "async_await_rejected",
            "async function fail() { throw new TypeError('bad'); }\n"
            "async function run() { return await fail(); }",
            "run", [], "run()",
        ),
        (
            "ieee754_float_precision",
            "function run() { return (0.1 + 0.2) === 0.3; }",
            "run", [], "run()",
        ),
    ],
)
def test_safe_js_executor_differential_against_nodejs(name, code, fn_name, args, node_call):
    # Replace Boolean([]) with !![] in our supported subset
    code_eval = code.replace("Boolean([])", "!![]")
    ex = SafeJSExecutor({"mod.js": code_eval.encode("utf-8")})
    res = ex.call_function("mod.js", fn_name, args)
    node_outcome, node_val = _run_node_eval(code_eval, node_call)
    assert res.outcome == node_outcome, f"{name}: SafeJSExecutor={res} vs Node={node_outcome}:{node_val}"
    if node_outcome == "RETURNED":
        assert res.return_value == node_val, f"{name}: got {res.return_value!r} vs Node {node_val!r}"
    else:
        assert res.exception_type == node_val, f"{name}: got {res.exception_type!r} vs Node {node_val!r}"


def test_js_compositional_cross_module_aliasing_partial_mutation_and_controls(tmp_path: Path):
    # Defective JS/TS workspace: cross-module nullish deref + shared mutable alias + partial mutation + async TOCTOU
    (tmp_path / "repo.js").write_text(
        "export function findUser(id) {\n"
        "  if (!id) { return null; }\n"
        "  return { name: 'Alice' };\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "service.js").write_text(
        "import { findUser } from './repo.js';\n"
        "export function greetUser(id) {\n"
        "  const user = findUser(id);\n"
        "  return user.name;\n"
        "}\n"
        "export class Bag {\n"
        "  constructor() { this._items = []; this.total = 0; }\n"
        "  getItems() { return this._items; }\n"
        "  addChecked(val) {\n"
        "    this.total += val;\n"
        "    if (val < 0) { throw new Error('negative'); }\n"
        "  }\n"
        "}\n"
        "export function tamper() {\n"
        "  const b = new Bag();\n"
        "  const view = b.getItems();\n"
        "  view.push('corrupt');\n"
        "}\n"
        "export class AsyncWallet {\n"
        "  constructor() { this.balance = 100; }\n"
        "  async withdraw(amount) {\n"
        "    if (this.balance < amount) { throw new Error('low'); }\n"
        "    await Promise.resolve();\n"
        "    this.balance -= amount;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    # Clean safe JS control (uses optional chaining, spread copy, validate-before-mutate)
    (tmp_path / "safe.js").write_text(
        "import { findUser } from './repo.js';\n"
        "export function safeGreet(id) {\n"
        "  const user = findUser(id);\n"
        "  return user?.name ?? 'Guest';\n"
        "}\n"
        "export class SafeBag {\n"
        "  constructor() { this._items = []; this.total = 0; }\n"
        "  getItems() { return [...this._items]; }\n"
        "  addChecked(val) {\n"
        "    if (val < 0) { throw new Error('negative'); }\n"
        "    this.total += val;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )

    files = [
        FileEntry(path=fn, size_bytes=(tmp_path / fn).stat().st_size, extension=".js", language="javascript")
        for fn in ("repo.js", "service.js", "safe.js")
    ]
    manifest = RepositoryManifest(
        repository_url="https://github.com/example/js-app", branch="main", commit_sha="b" * 40,
        commit_hash="b" * 40, total_files=len(files), total_size_bytes=sum(f.size_bytes for f in files),
        languages={"javascript": len(files)}, files=files,
    )
    ci = build_scan_causal_intelligence(str(tmp_path), manifest, tenant_id="t-js")
    assert ci["engine_statuses"]["JS_TS_COMPOSITIONAL_ENGINE"]["status"] == "COMPLETED"

    concs = ci["admitted_conclusions"]
    codes = {c["code"] for c in concs}
    assert "JS_CROSS_MODULE_NULLISH_DEREFERENCE" in codes
    assert "JS_SHARED_MUTABLE_ALIAS_CORRUPTION" in codes
    assert "JS_PARTIAL_STATE_MUTATION_ON_ERROR" in codes
    assert "JS_ASYNC_TOCTOU_RACE_ACROSS_AWAIT" in codes

    # Independently proof-checked concrete JS witnesses must be confirmed!
    verified_js = [c for c in concs if c.get("proof_verified") is True]
    assert len(verified_js) >= 2
    assert all(c["confirmation_scope"] == "EXISTENTIAL_WITNESS" for c in verified_js)
    # Zero false positives on safe.js!
    assert all(c["path"] != "safe.js" for c in concs)


def test_temporal_async_toctou_cancellation_and_por():
    buggy_py = (
        "class AsyncLedger:\n"
        "    def __init__(self):\n"
        "        self.balance = 100\n"
        "        self.lock = object()\n"
        "    async def withdraw_race(self, amount, io):\n"
        "        if self.balance < amount:\n"
        "            raise ValueError('insufficient')\n"
        "        await io()\n"
        "        self.balance -= amount\n"
        "    async def withdraw_safe(self, amount, io):\n"
        "        async with self.lock:\n"
        "            if self.balance < amount:\n"
        "                raise ValueError('insufficient')\n"
        "            await io()\n"
        "            self.balance -= amount\n"
        "    async def leak_on_cancel(self, io):\n"
        "        await self.lock.acquire()\n"
        "        await io()\n"
        "        self.lock.release()\n"
        "    async def safe_cancel(self, io):\n"
        "        await self.lock.acquire()\n"
        "        try:\n"
        "            await io()\n"
        "        finally:\n"
        "            self.lock.release()\n"
        "    def touch_a(self):\n"
        "        self.a = 1\n"
        "    def touch_b(self):\n"
        "        self.b = 2\n"
    )
    mod = ast.parse(buggy_py)
    exps = explore_temporal_and_async_violations({"ledger.py": mod})
    by_fn = {(e.failure_location["function"], e.defect_code) for e in exps}
    assert ("AsyncLedger.withdraw_race", "ASYNC_TOCTOU_RACE_ACROSS_AWAIT") in by_fn
    assert ("AsyncLedger.leak_on_cancel", "ASYNC_CANCELLATION_RESOURCE_LEAK") in by_fn
    assert all("safe" not in fn for fn, _ in by_fn)

    # Partial-Order Reduction soundness on disjoint attributes
    cls = mod.body[0]
    rw = {m.name: compute_method_rw_sets(m) for m in cls.body if isinstance(m, ast.FunctionDef)}
    assert transitions_commute(rw["touch_a"], rw["touch_b"]) is True
    assert prune_commuting_sequences(rw, ("touch_b",), "touch_a") is True
    assert prune_commuting_sequences(rw, ("touch_a",), "touch_b") is False


def test_context_sensitive_broad_exception_swallow():
    src = (
        "def optional_import_probe():\n"
        "    try:\n"
        "        import nonexistent_fast_lib\n"
        "    except Exception:\n"
        "        pass\n"
        "\n"
        "def cleanup_socket(sock):\n"
        "    try:\n"
        "        sock.close()\n"
        "    except Exception:\n"
        "        pass\n"
        "\n"
        "def test_validation_context(client):\n"
        "    captured = []\n"
        "    try:\n"
        "        client.get('/invalid')\n"
        "    except Exception:\n"
        "        pass\n"
        "    assert captured is not None\n"
        "\n"
        "def process_payment(gateway):\n"
        "    try:\n"
        "        gateway.charge(100)\n"
        "    except Exception:\n"
        "        pass\n"
        "\n"
        "def test_bad_silent_swallow(service):\n"
        "    try:\n"
        "        service.commit()\n"
        "    except Exception:\n"
        "        pass\n"
    ).encode("utf-8")
    findings = [f for f in python_correctness_findings("app/payments.py", ast.parse(src.decode("utf-8"))) if f.rule_id == "BROAD_EXCEPTION_SWALLOW"]
    flagged_lines = {f.evidence.start_line for f in findings}
    # Intentional suppression contexts must NOT fire (lines 4, 10, 17), while real defects in prod (24) & unasserted test (30) MUST fire!
    assert 4 not in flagged_lines
    assert 10 not in flagged_lines
    assert 17 not in flagged_lines
    assert 24 in flagged_lines
    assert 30 in flagged_lines


def test_adaptive_multi_wave_expands_coverage_under_same_budget(tmp_path: Path):
    mfiles = []
    for i in range(65):
        fn = f"mod_{i:03d}.py"
        body = f"def fn_{i}(x):\n    return x + {i}\n"
        if i == 55:
            body = (
                "def masked_in_wave_2(x):\n"
                "    try:\n"
                "        return 10 / x\n"
                "    finally:\n"
                "        return 0\n"
            )
        (tmp_path / fn).write_text(body, encoding="utf-8")
        mfiles.append(FileEntry(path=fn, size_bytes=len(body), extension=".py", language="python"))
    manifest = RepositoryManifest(
        repository_url="https://github.com/example/large-waves", branch="main", commit_sha="c" * 40,
        commit_hash="c" * 40, total_files=len(mfiles), total_size_bytes=sum(f.size_bytes for f in mfiles),
        languages={"python": len(mfiles)}, files=mfiles,
    )
    ci = build_scan_causal_intelligence(str(tmp_path), manifest, max_files=25, max_seconds=10.0, tenant_id="t-wave")
    cov = ci["semantic_coverage"]
    assert cov["waves_executed"] >= 2
    assert cov["deeply_analyzed_files"] > 25
    assert any(c["code"] == "FINALLY_EXCEPTION_MASKING" and c["path"] == "mod_055.py" for c in ci["admitted_conclusions"])


def test_state_machine_explorer_strict_deadline_prevents_downstream_starvation():
    import time
    from app.agent_runtime.source_bound_semantics import explore_state_machine_violations

    src = """
class Vault:
    def __init__(self, bal=100):
        self.bal = bal
        self.frozen = False
    def check_invariant(self):
        return self.bal >= 0
    def drain(self):
        self.bal -= 200
"""
    mods = {"vault.py": ast.parse(src)}
    # Expired deadline must immediately return [] without burning budget
    assert explore_state_machine_violations(mods, deadline=time.monotonic() - 1.0) == []
    # Generous deadline finds the real invariant violation
    found = explore_state_machine_violations(mods, deadline=time.monotonic() + 5.0)
    assert any(v.class_name == "Vault" for v in found)


def test_chat_reasoner_routes_embedded_file_contract_questions():
    from app.services.repository_chat import route_question

    routed = route_question(
        "Does the reported producer behavior in lib/application.js genuinely violate its contract?",
        {},
    )
    assert routed["intent"] == "scan_reasoned"
    assert routed["anchor"] == "lib/application.js"
