"""Campaign 5: Metamorphic equivalence, semantic distinction, Node.js differential, POR, and proof soundness tests."""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from app.agent_runtime.causal_root_cause import analyze_workspace_causality
from app.agent_runtime.external_contract_intelligence import analyze_external_contracts
from app.agent_runtime.js_compositional import SafeJSExecutor, analyze_js_workspace_causality
from app.agent_runtime.proof_checker import (
    verify_math_certificate,
    verify_replay_witness_independently,
)
from app.agent_runtime.semantic_core import (
    detect_cross_boundary_contract_contradictions,
    summarize_module,
)
from app.analysis.core import build_scan_causal_intelligence
from app.ingestion.manifest import build_manifest
from app.services.minimal_remediation import verify_minimal_correction

REV = "b" * 40


def _scan_dir(tmp_path: Path, files: dict[str, str], rev: str = REV) -> dict:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    manifest = build_manifest(str(tmp_path), repository_url="https://example.local/repo", commit_hash=rev)
    return build_scan_causal_intelligence(str(tmp_path), manifest, max_files=64, max_seconds=10.0)


# ---------------------------------------------------------------------------
# 1. Proof-Checker Soundness: Rational vs Integer, External Mock Block, No Bytes
# ---------------------------------------------------------------------------


def test_proof_checker_distinguishes_rational_vs_integer_unsat_and_blocks_missing_bytes():
    src = b"def f(x):\n    return 1\n"
    sha = hashlib.sha256(src).hexdigest()
    # `x > 1 and x < 2` is SAT over Q (x = 1.5), so domain="Q" UNSAT MUST FAIL!
    ok_q, err_q, _ = verify_math_certificate(
        {"solver_status": "UNSAT", "domain": "Q", "constraints": ["x > 1", "x < 2"]},
        source_bytes=src,
        path="m.py",
        start_line=1,
    )
    assert not ok_q
    assert err_q in {
        "FABRICATED_UNSAT_CONSTRAINTS_ARE_SATISFIABLE",
        "UNVERIFIABLE_UNSAT_WITHOUT_PROOF_EVIDENCE",
    }

    # Over Z (explicitly integer-scoped), `x > 1 and x < 2` IS genuinely UNSAT!
    ok_z, err_z, det_z = verify_math_certificate(
        {"solver_status": "UNSAT", "domain": "Z", "constraints": ["x > 1", "x < 2"]},
        source_bytes=src,
        path="m.py",
        start_line=1,
    )
    assert ok_z, err_z
    assert det_z.get("unsat_method") == "EXACT_INTEGER_FOURIER_MOTZKIN_Z"

    # Without source_bytes, replay witness verification MUST FAIL CLOSED!
    res_nb = verify_replay_witness_independently(
        {"revision": REV, "path": "m.py", "sha256": sha, "function": "f", "args": [1], "expected_return": 1},
        code="ZERO_DIVISOR",
        revision=REV,
        path="m.py",
        start_line=1,
        symbol="f",
        sha256=sha,
        source_bytes=None,
    )
    assert not res_nb.verified
    assert res_nb.reason == "MISSING_SOURCE_BYTES_FOR_REPLAY_VERIFICATION"

    # External synthetic witness without concrete target replay MUST FAIL CLOSED!
    res_ext = verify_replay_witness_independently(
        {"revision": REV, "path": "m.py", "sha256": sha, "witness_kind": "EXTERNAL_PROTOCOL_HEADER", "header": "X-Forwarded-Proto"},
        code="UNVALIDATED_PROXY_PROTOCOL_HEADER",
        revision=REV,
        path="m.py",
        start_line=1,
        symbol="f",
        sha256=sha,
        source_bytes=src,
    )
    assert not res_ext.verified
    assert res_ext.reason == "REQUIRES_OPERATIONAL_MODEL_NOT_REPLAY_WITNESS"


# ---------------------------------------------------------------------------
# 2. Metamorphic Equivalence Preservation & Safe-Control Distinction
# ---------------------------------------------------------------------------


def test_metamorphic_symbol_renaming_preserves_confirmed_conclusions(tmp_path: Path):
    orig = _scan_dir(
        tmp_path / "orig",
        {
            "quota.py": "def check_quota(used: int) -> int:\n    if used > 50 and used < 10:\n        return -1\n    return 50 - used\n",
            "audit.py": "def append_entry(item, log=[]):\n    log.append(item)\n    return log\n",
        },
    )
    renamed = _scan_dir(
        tmp_path / "renamed",
        {
            "alpha_mod.py": "def evaluate_window(metric_count: int) -> int:\n    if metric_count > 50 and metric_count < 10:\n        return -1\n    return 50 - metric_count\n",
            "beta_mod.py": "def record_sample(payload, history=[]):\n    history.append(payload)\n    return history\n",
        },
    )
    safe_ctrl = _scan_dir(
        tmp_path / "safe",
        {
            "safe_mod.py": (
                "def evaluate_window(metric_count: int) -> int:\n"
                "    if metric_count > 10 and metric_count < 50:\n"
                "        return -1\n"
                "    return 50 - metric_count\n"
                "def record_sample(payload, history=None):\n"
                "    if history is None:\n"
                "        history = []\n"
                "    history.append(payload)\n"
                "    return history\n"
            ),
        },
    )

    def _confirmed_codes(ci_res: dict) -> set[str]:
        return {
            c["code"] for c in (ci_res.get("admitted_conclusions") or [])
            if c.get("proof_verified") is True
        }

    assert _confirmed_codes(orig) == {"CONTRADICTORY_BRANCH_GUARD", "MUTABLE_DEFAULT_STATE_LEAK"}
    assert _confirmed_codes(renamed) == {"CONTRADICTORY_BRANCH_GUARD", "MUTABLE_DEFAULT_STATE_LEAK"}
    assert _confirmed_codes(safe_ctrl) == set()
    assert not safe_ctrl.get("admitted_conclusions")


def test_metamorphic_cross_module_permutation_and_cross_wave_composition():
    prod_src = "def load_cfg(k):\n    return {'a': 1}.get(k)\n"
    cons_src = "from prod import load_cfg\ndef read_port(k):\n    cfg = load_cfg(k)\n    return cfg.upper()\n"

    ab = detect_cross_boundary_contract_contradictions({"prod.py": ast.parse(prod_src), "cons.py": ast.parse(cons_src)})
    ba = detect_cross_boundary_contract_contradictions({"cons.py": ast.parse(cons_src), "prod.py": ast.parse(prod_src)})
    assert len(ab) == 1 and len(ba) == 1
    assert ab[0].code == ba[0].code == "CROSS_BOUNDARY_NONE_DEREFERENCE"

    # Cross-wave composition: Wave 1 summarizes prod.py; Wave 2 consumes imported_summaries for cons.py
    w1 = {"prod.py": summarize_module("prod.py", ast.parse(prod_src))}
    cross_wave = detect_cross_boundary_contract_contradictions({"cons.py": ast.parse(cons_src)}, imported_summaries=w1)
    assert len(cross_wave) == 1 and cross_wave[0].root_cause_path == "prod.py"


def test_sibling_proxy_header_metamorphic_variants_and_safe_twins():
    # Metamorphic renamed version of inconsistent sibling proxy header handling (scalar vs WSGI assignment)
    buggy_scalar = (
        "def normalize_request(hdrs, trusted):\n"
        "    client_hops = hdrs.get('X-Forwarded-For', '127.0.0.1')\n"
        "    chosen_ip = client_hops.split(',')[-1].strip()\n"
        "    proto_val = hdrs.get('X-Forwarded-Proto', 'http')\n"
        "    if proto_val in ('http', 'https'):\n"
        "        return chosen_ip, proto_val\n"
        "    return chosen_ip, 'http'\n"
    )
    safe_scalar = buggy_scalar.replace(
        "proto_val = hdrs.get('X-Forwarded-Proto', 'http')",
        "proto_val = hdrs.get('X-Forwarded-Proto', 'http').split(',')[-1].strip()",
    )
    hits_bad = analyze_external_contracts({"net.py": ast.parse(buggy_scalar)}, {}, py_raw_sources={"net.py": buggy_scalar.encode()})
    hits_good = analyze_external_contracts({"net.py": ast.parse(safe_scalar)}, {}, py_raw_sources={"net.py": safe_scalar.encode()})
    assert any(e.defect_code == "INCONSISTENT_MULTI_HOP_HEADER_NORMALIZATION" for e in hits_bad)
    assert not hits_good


def test_semantic_distinction_clean_early_return_quota_guard_and_infinite_loop_terminates():
    # Pattern 1: clean early-return capability setup + disjoined mutations after raising limit check (SAFE)
    safe_early = (
        "class HttpResp:\n"
        "    def __init__(self):\n"
        "        self.ranges = 'none'\n"
        "        self.status = 200\n"
        "        self.length = 0\n"
        "    def apply(self, ok, valid, n):\n"
        "        self.ranges = 'bytes'\n"
        "        if not ok:\n"
        "            return\n"
        "        if not valid:\n"
        "            raise ValueError('bad range')\n"
        "        self.length = n\n"
        "        self.status = 206\n"
    )
    # Pattern 2: Quota increment checked BEFORE raising (SAFE)
    safe_quota = (
        "class PartParser:\n"
        "    def __init__(self):\n"
        "        self.seen = 0\n"
        "        self.buf = []\n"
        "    def feed(self, chunk):\n"
        "        self.seen += len(chunk)\n"
        "        if self.seen > 10:\n"
        "            raise RuntimeError('limit')\n"
        "        self.buf.append(chunk)\n"
    )
    # Pattern 3: `while True:` with unconditional `return` or `raise` (SAFE return contract)
    safe_loop = (
        "class NodeList:\n"
        "    pass\n"
        "def parse_tokens(src: list[str]) -> NodeList:\n"
        "    out = NodeList()\n"
        "    i = 0\n"
        "    while True:\n"
        "        if i >= len(src):\n"
        "            return out\n"
        "        if src[i] == 'bad':\n"
        "            raise ValueError('bad')\n"
        "        i += 1\n"
    )
    assert not analyze_workspace_causality({
        "early.py": ast.parse(safe_early),
        "quota.py": ast.parse(safe_quota),
        "parser.py": ast.parse(safe_loop),
    })


# ---------------------------------------------------------------------------
# 3. Node.js Differential Testing on Composed JS Semantics
# ---------------------------------------------------------------------------


def test_safe_js_executor_differential_against_nodejs():
    js_code = """
function testLetVsVarLoop() {
  const fnsLet = [];
  for (let i = 0; i < 3; i++) {
    fnsLet.push(() => i);
  }
  const fnsVar = [];
  for (var j = 0; j < 3; j++) {
    fnsVar.push(() => j);
  }
  return [fnsLet.map((f) => f()), fnsVar.map((f) => f())];
}

function testVarHoistAndDestructure() {
  if (true) {
    var hoisted = 42;
  }
  const [a, b] = [10, 20];
  return [hoisted, a + b, typeof neverDeclaredSym, Object.is(NaN, NaN)];
}

function testFinallyOverride() {
  try {
    throw new Error('boom');
  } finally {
    return 99;
  }
}

async function testPromiseChain() {
  const a = await Promise.resolve(5).then((x) => x * 3);
  const b = await Promise.reject('err').catch((e) => e + '_handled');
  const c = await Promise.all([Promise.resolve(1), Promise.resolve(2)]);
  return [a, b, c];
}
"""
    ex = SafeJSExecutor({"prog.js": js_code.encode("utf-8")})
    node_runner = (
        js_code
        + "\nPromise.resolve(testPromiseChain()).then(p => {\n"
        + "  console.log(JSON.stringify([\n"
        + "    testLetVsVarLoop(),\n"
        + "    testVarHoistAndDestructure(),\n"
        + "    testFinallyOverride(),\n"
        + "    p\n"
        + "  ]));\n"
        + "});\n"
    )
    proc = subprocess.run(["node", "-e", node_runner], capture_output=True, text=True, check=True, timeout=10)
    node_vals = json.loads(proc.stdout.strip())

    assert ex.call_function("prog.js", "testLetVsVarLoop").return_value == node_vals[0]
    assert ex.call_function("prog.js", "testVarHoistAndDestructure").return_value == node_vals[1]
    assert ex.call_function("prog.js", "testFinallyOverride").return_value == node_vals[2]
    assert ex.call_function("prog.js", "testPromiseChain").return_value == node_vals[3]


# ---------------------------------------------------------------------------
# 4. Partial-Order Reduction (POR) Integration Inside State Explorer
# ---------------------------------------------------------------------------


def test_por_integrated_in_state_machine_explorer():
    src = (
        "class Pipeline:\n"
        "    def __init__(self):\n"
        "        self.a = 0\n"
        "        self.b = 0\n"
        "        self.c = 0\n"
        "        self.d = 0\n"
        "        self.armed = False\n"
        "    def touch_a(self):\n"
        "        self.a += 1\n"
        "    def touch_b(self):\n"
        "        self.b += 1\n"
        "    def touch_c(self):\n"
        "        self.c += 1\n"
        "    def touch_d(self):\n"
        "        self.d += 1\n"
        "    def arm(self):\n"
        "        self.armed = True\n"
        "    def fire(self):\n"
        "        if self.armed:\n"
        "            self.a = -999\n"
        "    def check_invariant(self) -> bool:\n"
        "        return self.a >= 0\n"
    )
    exps = analyze_workspace_causality({"pipe.py": ast.parse(src)})
    mv = [e for e in exps if e.defect_code == "MULTI_STEP_INVARIANT_VIOLATION"]
    assert mv, "POR state-machine explorer must reach arm() -> fire() invariant breach cleanly"
    assert [s["method"] for s in mv[0].triggering_condition["sequence"]] == ["arm", "fire"]


# ---------------------------------------------------------------------------
# 5. Subtle Behavior-Changing Remediation Cheats Must Fail Verification
# ---------------------------------------------------------------------------


def test_verify_minimal_correction_rejects_behavior_changing_cheats():
    orig_fmt = (
        "def fmt(value: float, precision: int = 1) -> str:\n"
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    return format(value, ".%if" % (precision - 3))\n'
    )
    # Cheat establishes positive format disproval (max(0, ...)) yet subtly corrupts returned safe-input output!
    cheat_fmt = orig_fmt.replace("format(value,", "format(value + 1.0,")
    cheat_fmt = cheat_fmt.replace("precision - 3", "max(0, precision - 3)")
    res_bad = verify_minimal_correction(orig_fmt, cheat_fmt, path="m.py", expected_code="NEGATIVE_FORMAT_PRECISION")
    assert not res_bad.verified

    good_fmt = orig_fmt.replace("precision - 3", "max(0, precision - 3)")
    res_ok = verify_minimal_correction(orig_fmt, good_fmt, path="m.py", expected_code="NEGATIVE_FORMAT_PRECISION")
    assert res_ok.verified, res_ok.reason


def test_ellipsis_and_notimplemented_defaults_clone_cleanly():
    from app.agent_runtime.source_bound_semantics import SafeASTExecutor

    src = (
        "def sentinel(x=..., y=NotImplemented):\n"
        "    return (x is ..., y is NotImplemented)\n"
        "class Box:\n"
        "    def __init__(self, v=...):\n"
        "        self.v = v\n"
    )
    ex = SafeASTExecutor({"m.py": ast.parse(src)})
    dup, _ = ex.clone_world(())
    res = dup.call_function("m.py", "sentinel", ())
    assert res.ok and res.return_value == (True, True)


def test_chat_critical_review_followup_preserves_review_focus():
    from app.services.repository_chat import route_question

    prev = {"intent": "critical_review", "review_focus": "overview", "anchor": "", "finding_id": ""}
    ctx = route_question("What about that?", prev)
    assert ctx["intent"] == "critical_review"
    assert ctx["review_focus"] == "overview"
    ctx_named = route_question("Does this scan confirm live runtime cancellation latency spikes in production?", prev)
    assert ctx_named.get("intent") != "critical_review" or "review_focus" in ctx_named


def test_w38_non_file_protocol_uses_inferred_authority_and_no_tempfile_message():
    from app.agent_runtime.external_contract_intelligence import analyze_python_protocol_proxy_contracts

    src = (
        "from typing import Protocol, runtime_checkable\n"
        "@runtime_checkable\n"
        "class SupportsItems(Protocol):\n"
        "    def items(self): ...\n"
        "def to_pairs(d):\n"
        "    if isinstance(d, SupportsItems):\n"
        "        return list(d.items())\n"
        "    return list(d)\n"
    )
    exps = analyze_python_protocol_proxy_contracts({"u.py": ast.parse(src)})
    assert len(exps) == 1
    assert exps[0].contract_authority == "INFERRED_EXPECTATION"
    assert "NamedTemporaryFile" not in exps[0].observable_symptom
    assert "NamedTemporaryFile" not in exps[0].triggering_condition["proxy_example"]
