"""Generalized external-contract engine: positive mechanisms, deceptive safe controls, proof checking."""

from __future__ import annotations

import ast
import hashlib

from app.agent_runtime.external_contract_intelligence import analyze_external_contracts
from app.agent_runtime.proof_checker import verify_replay_witness_independently

REV = "a" * 40


def _py(src: str, path: str = "m.py"):
    return {path: ast.parse(src)}, {path: src.encode()}


def test_python_runtime_protocol_isinstance_without_hasattr_flagged_and_proof_checked():
    src = (
        "from typing import Protocol, runtime_checkable\n"
        "@runtime_checkable\n"
        "class SupportsRead(Protocol):\n"
        "    def read(self): ...\n"
        "def load(fp):\n"
        "    if isinstance(fp, SupportsRead):\n"
        "        return fp.read()\n"
        "    return fp\n"
    )
    mods, raw = _py(src)
    exps = analyze_external_contracts(mods, {}, py_raw_sources=raw)
    exp = next(e for e in exps if e.defect_code == "RUNTIME_PROTOCOL_ISINSTANCE_REJECTS_GETATTR_PROXY")
    sha = hashlib.sha256(src.encode()).hexdigest()
    res = verify_replay_witness_independently(
        {
            "revision": REV, "path": "m.py", "sha256": sha,
            "witness_kind": "EXTERNAL_RUNTIME_PROTOCOL_PROXY",
            "target_var": "fp", "required_method": "read",
        },
        code=exp.defect_code, revision=REV, path="m.py",
        start_line=exp.failure_location["line"], symbol="load", sha256=sha, source_bytes=src.encode(),
    )
    # Campaign 5 hardening: modeled external witnesses WITHOUT concrete source-bound execution
    # of the actual target function must NOT manufacture EXISTENTIAL_WITNESS replay authority!
    assert not res.verified
    assert res.reason == "REQUIRES_OPERATIONAL_MODEL_NOT_REPLAY_WITNESS"


def test_python_protocol_with_hasattr_fallback_is_safe_control():
    src = (
        "from typing import Protocol, runtime_checkable\n"
        "@runtime_checkable\n"
        "class SupportsRead(Protocol):\n"
        "    def read(self): ...\n"
        "def load(fp):\n"
        "    if isinstance(fp, SupportsRead) or hasattr(fp, 'read'):\n"
        "        return fp.read()\n"
        "    return fp\n"
    )
    mods, raw = _py(src)
    assert not analyze_external_contracts(mods, {}, py_raw_sources=raw)


def test_forged_protocol_witness_on_safe_source_is_rejected():
    src = (
        "def load(fp):\n"
        "    if isinstance(fp, (str, bytes)) or hasattr(fp, 'read'):\n"
        "        return fp\n"
    )
    sha = hashlib.sha256(src.encode()).hexdigest()
    res = verify_replay_witness_independently(
        {"revision": REV, "path": "m.py", "sha256": sha,
         "witness_kind": "EXTERNAL_RUNTIME_PROTOCOL_PROXY", "target_var": "fp", "required_method": "read"},
        code="RUNTIME_PROTOCOL_ISINSTANCE_REJECTS_GETATTR_PROXY", revision=REV, path="m.py",
        start_line=2, symbol="load", sha256=sha, source_bytes=src.encode(),
    )
    assert not res.verified


def test_js_proxy_protocol_header_unvalidated_flagged_and_allowlisted_safe():
    bad = (
        "module.exports = {\n"
        "  get protocol () {\n"
        "    const proto = this.get('X-Forwarded-Proto')\n"
        "    return proto ? proto.split(',')[0].toLowerCase() : 'http'\n"
        "  }\n"
        "}\n"
    )
    good = (
        "module.exports = {\n"
        "  get protocol () {\n"
        "    const proto = this.get('X-Forwarded-Proto')\n"
        "    const first = proto.split(',').find(v => v)\n"
        "    return first === 'https' || first === 'http' ? first : 'http'\n"
        "  }\n"
        "}\n"
    )
    bad_exps = analyze_external_contracts({}, {"lib/req.js": ("javascript", bad.encode())})
    good_exps = analyze_external_contracts({}, {"lib/req.js": ("javascript", good.encode())})
    assert any(e.defect_code == "UNVALIDATED_PROXY_PROTOCOL_HEADER" for e in bad_exps)
    assert not good_exps


def test_js_prototype_walk_with_visited_set_is_safe_and_unguarded_is_flagged():
    unguarded = (
        "function hasToJSON(o) {\n"
        "  let p = Object.getPrototypeOf(o)\n"
        "  while (p && p !== Object.prototype) {\n"
        "    if (Object.prototype.hasOwnProperty.call(p, 'toJSON')) return true\n"
        "    p = Object.getPrototypeOf(p)\n"
        "  }\n"
        "  return false\n"
        "}\n"
    )
    guarded = unguarded.replace("let p =", "const seen = new Set([o])\n  let p =").replace("while (p &&", "while (p && !seen.has(p) &&")
    assert any(
        e.defect_code == "UNGUARDED_PROTOTYPE_CYCLE_WALK"
        for e in analyze_external_contracts({}, {"lib/u.js": ("javascript", unguarded.encode())})
    )
    assert not analyze_external_contracts({}, {"lib/u.js": ("javascript", guarded.encode())})
