"""Bounded concrete witness synthesizer and confirmation-gap classifier.

Synthesizes minimal, revision-bound, executable replay witness candidates for
proposed causal findings and submits them to the independent `proof_checker`
kernel. This module NEVER grants confirmation authority itself: a finding is
promoted to `SOURCE_BOUND_CONCRETE_WITNESS` (existential defect confirmation)
ONLY if `verify_replay_witness_independently` reproduces the exact failure on
acquired source bytes in a fresh isolated interpreter.

When concrete execution cannot confirm a finding, emits a structured
`confirmation_gap` explaining the exact missing evidence.

Strictly deterministic, zero-LLM, read-only, bounded.
"""

from __future__ import annotations

import ast
import hashlib
from fractions import Fraction
from typing import Any

from app.agent_runtime.proof_checker import verify_replay_witness_independently
from app.agent_runtime.source_bound_semantics import SafeASTExecutor, SafeInstance

_EXTERNAL_IO_MODULES = frozenset({
    "os", "sys", "socket", "subprocess", "http", "urllib", "requests",
    "httpx", "aiohttp", "pymongo", "motor", "redis", "psycopg2", "sqlalchemy",
    "sqlite3", "asyncio", "threading", "multiprocessing", "pathlib", "shutil",
    "tempfile", "fastapi", "starlette", "flask", "django", "celery",
})

_SCALAR_PROBES: tuple[Any, ...] = (0, -1, 1, 2, -5, 10, 100, "", [], {}, None, 0.1, False, True)


def _norm_path(p: str | None) -> str:
    return p.replace("\\", "/").strip() if isinstance(p, str) else ""


def _dependency_digests_for(paths: set[str], workspace_sources: dict[str, bytes]) -> dict[str, str]:
    out: dict[str, str] = {}
    norm_ws = {_norm_path(k): v for k, v in workspace_sources.items()}
    for p in sorted(paths):
        np = _norm_path(p)
        raw = norm_ws.get(np)
        if isinstance(raw, (bytes, bytearray)):
            out[np] = hashlib.sha256(bytes(raw)).hexdigest()
    return out


def _uses_external_runtime(tree: ast.Module, fn_name: str | None = None) -> bool:
    imported_ext: set[str] = set()
    defined_classes = {n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for al in node.names:
                root = al.name.split(".", 1)[0]
                if root in _EXTERNAL_IO_MODULES:
                    imported_ext.add(al.asname or root)
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            if root in _EXTERNAL_IO_MODULES:
                for al in node.names:
                    imported_ext.add(al.asname or al.name)
    target_node: ast.AST = tree
    param_names: set[str] = set()
    if fn_name:
        short = fn_name.rsplit(".", 1)[-1]
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == short:
                target_node = n
                param_names = {
                    a.arg for a in (*n.args.posonlyargs, *n.args.args, *n.args.kwonlyargs)
                    if a.arg not in {"self", "cls"}
                }
                break
    for n in ast.walk(target_node):
        if isinstance(n, ast.Name) and n.id in imported_ext:
            return True
        # Unmodeled external parameter objects invoked via method calls (`conn.write()`, `tx.post()`, `session.commit()`)
        if (
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id in param_names
            and n.func.attr not in {"append", "extend", "pop", "get", "items", "keys", "values", "strip", "lower", "upper", "split"}
            and not defined_classes
        ):
            return True
    return False


def _find_py_fn_and_class(tree: ast.Module, symbol: str) -> tuple[ast.ClassDef | None, ast.FunctionDef | None]:
    if "." in symbol:
        cls_nm, m_nm = symbol.rsplit(".", 1)
        for n in tree.body:
            if isinstance(n, ast.ClassDef) and n.name == cls_nm:
                for item in n.body:
                    if isinstance(item, ast.FunctionDef) and item.name == m_nm:
                        return n, item
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name == symbol:
            return None, n
    for n in tree.body:
        if isinstance(n, ast.ClassDef):
            for item in n.body:
                if isinstance(item, ast.FunctionDef) and item.name == symbol:
                    return n, item
    return None, None


def _default_ctor_args(cls_node: ast.ClassDef) -> list[list[Any]]:
    init = next((m for m in cls_node.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"), None)
    if init is None:
        return [[]]
    req = len(init.args.args) - 1 - len(init.args.defaults)
    if req <= 0:
        return [[]]
    if req == 1:
        return [[10], [0], [[]], [{}], ["init"], [100]]
    if req == 2:
        return [[10, 10], [0, 0], ["a", 10], [[], {}]]
    return []


def _synthesize_call_arg_candidates(fn_node: ast.FunctionDef, *, is_method: bool) -> list[list[Any]]:
    args = fn_node.args.args[1:] if is_method else fn_node.args.args
    n_total = len(args)
    n_req = max(0, n_total - len(fn_node.args.defaults))
    if n_total == 0:
        return [[]]
    candidates: list[list[Any]] = []
    if n_req == 0:
        candidates.append([])
    if n_total == 1:
        for v in _SCALAR_PROBES:
            candidates.append([v])
        candidates.append([[0.1] * 10])
        candidates.append([[1, 2, 3]])
    elif n_total == 2:
        pairs = [
            [0, 0], [1, 0], [0, 1], [-1, 1], [10, -5], [10, 200],
            [[], 1], [[1, 2], 0], ["bad", -1], [None, 1], [1, None],
            [[0.1] * 10, 0.1], [{"a": 1}, "missing"], [2, 2],
        ]
        candidates.extend(pairs)
    elif n_total == 3:
        candidates.extend([
            [0, 0, 0], [1, 1, 1], [2, 2, 4], [2, 3, 6], [10, -1, 0],
            ["k", None, -1], [[], 0, 1], [100, 200, -1],
        ])
    return candidates[:24]


def classify_confirmation_gap(
    *,
    code: str,
    path: str,
    symbol: str,
    source_bytes: bytes | None,
    last_reason: str | None = None,
) -> str:
    """Classify why a conditional finding could not be independently confirmed."""
    norm_code = (code or "").upper()
    norm_p = _norm_path(path).lower()
    if norm_code.startswith("CROSS_LANGUAGE_"):
        return "MISSING_RUNTIME_HTTP_BOUNDARY_MODEL"
    if norm_code in {"RESOURCE_DOUBLE_CLOSE", "UNAWAITED_COROUTINE"}:
        return "MISSING_EXTERNAL_RUNTIME_MODEL"
    if last_reason and "UNSUPPORTED" in last_reason:
        return "UNSUPPORTED_LANGUAGE_BEHAVIOR"
    if last_reason and "DEPENDENCY" in last_reason:
        return "MISSING_DEPENDENCY_INFORMATION"
    if source_bytes is not None and norm_p.endswith(".py"):
        try:
            tree = ast.parse(source_bytes.decode("utf-8", errors="replace"))
            if _uses_external_runtime(tree, symbol):
                return "MISSING_EXTERNAL_RUNTIME_MODEL"
        except Exception:
            return "UNSUPPORTED_LANGUAGE_BEHAVIOR"
    if source_bytes is not None and norm_p.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        # Detect calls on unmodeled parameter/external objects in JS/TS (e.g. `await session.commit()`)
        try:
            src_txt = source_bytes.decode("utf-8", errors="replace")
            if last_reason and "not defined" in last_reason:
                return "MISSING_EXTERNAL_RUNTIME_MODEL"
            if last_reason and "UNSUPPORTED" in last_reason:
                return "UNSUPPORTED_LANGUAGE_BEHAVIOR"
            from app.agent_runtime.js_compositional import _js_fn_uses_external_receiver
            if _js_fn_uses_external_receiver(norm_p, source_bytes, symbol):
                return "MISSING_EXTERNAL_RUNTIME_MODEL"
        except Exception:
            pass
    if norm_code in {"SPEC_TEST_CONTRADICTION", "FALLBACK_CONTRACT_ENUM_DIVERGENCE"}:
        return "MISSING_BEHAVIORAL_CONTRACT"
    return "MISSING_REACHABLE_WITNESS"


def synthesize_and_check_witness(
    *,
    exp: Any,
    path: str,
    start_line: int,
    symbol: str,
    revision: str,
    sha256: str,
    source_bytes: bytes | None,
    workspace_sources: dict[str, bytes],
) -> tuple[dict[str, Any] | None, str | None]:
    """Attempt bounded synthesis of an executable replay witness and independently verify it
    via `proof_checker.verify_replay_witness_independently`.

    Returns `(verified_witness_dict, None)` on independent confirmation, or
    `(None, confirmation_gap_code)` when confirmation cannot be established.
    """
    norm_p = _norm_path(path)
    if source_bytes is None:
        return None, "MISSING_SOURCE_BYTES"

    # Compute dependency digests for all paths referenced in propagation_chain
    dep_paths = {norm_p}
    for step in (getattr(exp, "propagation_chain", ()) or ()):
        if isinstance(step, dict) and isinstance(step.get("path"), str) and step["path"]:
            dep_paths.add(_norm_path(step["path"]))
    dep_digests = _dependency_digests_for(dep_paths, workspace_sources)
    base_bind = {
        "revision": revision,
        "path": norm_p,
        "sha256": sha256,
        "dependency_digests": dep_digests,
    }

    code = str(getattr(exp, "defect_code", "") or "")
    trig = getattr(exp, "triggering_condition", None)
    trig_d = trig if isinstance(trig, dict) else {}
    rc = getattr(exp, "root_cause", None)
    rc_d = rc if isinstance(rc, dict) else {}
    cf = rc_d.get("counterfactual") if isinstance(rc_d.get("counterfactual"), dict) else {}
    obligation = str(getattr(exp, "violated_invariant", "") or getattr(exp, "observable_symptom", "") or "")

    def _try_verify(candidate: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        res = verify_replay_witness_independently(
            candidate,
            code=code,
            revision=revision,
            path=norm_p,
            start_line=start_line,
            symbol=symbol,
            sha256=sha256,
            source_bytes=source_bytes,
            obligation=obligation,
            workspace_sources=workspace_sources,
        )
        return (candidate, None) if res.verified else (None, res.reason)

    # Structured external-contract witnesses (JS/TS AND Python) verified independently against source bytes
    norm_code = code.upper()
    if norm_code == "UNVALIDATED_PROXY_PROTOCOL_HEADER":
        cand = {
            **base_bind,
            "witness_kind": "EXTERNAL_PROTOCOL_HEADER",
            "header": str(trig_d.get("header") or "X-Forwarded-Proto"),
            "witness_empty_leading": str(trig_d.get("witness_empty_leading") or ", https"),
            "witness_invalid_scheme": str(trig_d.get("witness_invalid_scheme") or "https;"),
        }
        ok_w, err = _try_verify(cand)
        if ok_w is not None:
            return ok_w, None
        return None, classify_confirmation_gap(code=code, path=norm_p, symbol=symbol, source_bytes=source_bytes, last_reason=err)

    if norm_code == "UNGUARDED_PROTOTYPE_CYCLE_WALK":
        cand = {
            **base_bind,
            "witness_kind": "EXTERNAL_PROTOTYPE_CYCLE",
            "function": symbol,
        }
        ok_w, err = _try_verify(cand)
        if ok_w is not None:
            return ok_w, None
        return None, classify_confirmation_gap(code=code, path=norm_p, symbol=symbol, source_bytes=source_bytes, last_reason=err)

    if norm_code == "BACKTRACKING_SERIALIZER_SHARED_SUBGRAPH_BLOWUP":
        cand = {
            **base_bind,
            "witness_kind": "EXTERNAL_DAG_BACKTRACKING",
            "function": symbol,
            "backtrack_mechanism": str(trig_d.get("backtrack_mechanism") or ""),
        }
        ok_w, err = _try_verify(cand)
        if ok_w is not None:
            return ok_w, None
        return None, classify_confirmation_gap(code=code, path=norm_p, symbol=symbol, source_bytes=source_bytes, last_reason=err)

    if norm_code == "RUNTIME_PROTOCOL_ISINSTANCE_REJECTS_GETATTR_PROXY":
        cand = {
            **base_bind,
            "witness_kind": "EXTERNAL_RUNTIME_PROTOCOL_PROXY",
            "target_var": str(trig_d.get("target_var") or ""),
            "required_method": str(trig_d.get("required_method") or ""),
            "protocol_alias": str(trig_d.get("protocol_alias") or ""),
        }
        ok_w, err = _try_verify(cand)
        if ok_w is not None:
            return ok_w, None
        return None, classify_confirmation_gap(code=code, path=norm_p, symbol=symbol, source_bytes=source_bytes, last_reason=err)

    # JS / TS witnesses handled by SafeJSExecutor when candidate witness already supplied
    if norm_p.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        if isinstance(cf.get("js_replay_witness"), dict):
            cand = {**base_bind, **cf["js_replay_witness"]}
            ok_w, err = _try_verify(cand)
            if ok_w is not None:
                return ok_w, None
            return None, classify_confirmation_gap(code=code, path=norm_p, symbol=symbol, source_bytes=source_bytes, last_reason=err)
        return None, classify_confirmation_gap(code=code, path=norm_p, symbol=symbol, source_bytes=source_bytes)

    if not norm_p.lower().endswith(".py"):
        return None, "UNSUPPORTED_LANGUAGE_BEHAVIOR"

    try:
        tree = ast.parse(source_bytes.decode("utf-8", errors="replace"))
    except (SyntaxError, RecursionError, ValueError):
        return None, "UNSUPPORTED_LANGUAGE_BEHAVIOR"

    modules: dict[str, ast.Module] = {norm_p: tree}
    for wp, wb in workspace_sources.items():
        nwp = _norm_path(wp)
        if nwp == norm_p or not nwp.lower().endswith(".py") or not isinstance(wb, (bytes, bytearray)):
            continue
        try:
            modules[nwp] = ast.parse(bytes(wb).decode("utf-8", errors="replace"))
        except Exception:
            continue

    last_err: str | None = None

    # 1. Multi-step state-machine sequence already discovered by state explorer
    seq = trig_d.get("sequence")
    if isinstance(seq, (list, tuple)) and seq and isinstance(seq[0], dict) and "method" in seq[0]:
        import re as _re
        cls_name = symbol.split(".", 1)[0] if "." in symbol else str(rc_d.get("function") or "").split(".", 1)[0]
        inv_method = None
        m_inv = _re.search(r"`[A-Za-z_][A-Za-z0-9_]*\.([A-Za-z_][A-Za-z0-9_]*)`", obligation)
        if m_inv:
            inv_method = m_inv.group(1)
        if not inv_method:
            fail_fn = str(getattr(exp, "failure_location", {}).get("function") or "")
            if "." in fail_fn:
                inv_method = fail_fn.rsplit(".", 1)[-1]
        origin_fn = str(rc_d.get("function") or "")
        origin_m = origin_fn.rsplit(".", 1)[-1] if "." in origin_fn else None
        clean_seq = [{"method": s["method"], "args": list(s.get("args") or ())} for s in seq]
        if cls_name:
            for exp_exc in ("AssertionError", "InvariantFalse", None):
                cand = {
                    **base_bind,
                    "class_name": cls_name,
                    "sequence": clean_seq,
                    "invariant_method": inv_method if inv_method and inv_method != clean_seq[-1]["method"] else None,
                    "claimed_origin_method": origin_m if origin_m and any(s["method"] == origin_m for s in clean_seq) else None,
                }
                if exp_exc is not None:
                    cand["expected_exception"] = exp_exc
                ok_w, last_err = _try_verify(cand)
                if ok_w is not None:
                    return ok_w, None

    # 1b. Cross-instance shared class-attribute mutation (instantiate two independent instances A & B)
    if code.upper() == "CROSS_INSTANCE_SHARED_STATE_CORRUPTION":
        cls_node_ci, fn_node_ci = _find_py_fn_and_class(tree, symbol)
        if cls_node_ci is not None and fn_node_ci is not None:
            shared_attr = str(trig_d.get("shared_attr") or trig_d.get("attribute") or "")
            if not shared_attr:
                # Infer class-level mutable list/dict/set attribute from AST
                for st in cls_node_ci.body:
                    if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) and isinstance(st.value, (ast.List, ast.Dict, ast.Set)):
                        shared_attr = st.targets[0].id
                        break
            if shared_attr:
                for ctor_args in _default_ctor_args(cls_node_ci):
                    for m_args in _synthesize_call_arg_candidates(fn_node_ci, is_method=True)[:12]:
                        cand = {
                            **base_bind,
                            "class_name": cls_node_ci.name,
                            "ctor_args": ctor_args,
                            "sequence": [{"method": fn_node_ci.name, "args": m_args}],
                            "check_cross_instance_leak": True,
                            "shared_attr": shared_attr,
                        }
                        ok_w, last_err = _try_verify(cand)
                        if ok_w is not None:
                            return ok_w, None

    # 1c. Test-vs-Spec-vs-Implementation concrete contradiction
    if code.upper() == "TEST_SPEC_IMPLEMENTATION_CONTRADICTION" and "inputs" in trig_d and "impl_actual" in trig_d:
        fn_short = symbol.rsplit(".", 1)[-1]
        in_args = list(trig_d["inputs"]) if isinstance(trig_d["inputs"], (list, tuple)) else [trig_d["inputs"]]
        cand = {
            **base_bind,
            "entry_path": norm_p,
            "function": fn_short,
            "args": in_args,
            "expected_return": trig_d["impl_actual"],
        }
        ok_w, last_err = _try_verify(cand)
        if ok_w is not None:
            return ok_w, None

    # 1d. Mutable default aliasing leak (2-call sequential replay in one fresh executor!)
    if code.upper() == "MUTABLE_DEFAULT_STATE_LEAK":
        cls_node_md, fn_node_md = _find_py_fn_and_class(tree, symbol)
        if fn_node_md is not None and cls_node_md is None:
            pos_args = [*fn_node_md.args.posonlyargs, *fn_node_md.args.args]
            defaults = fn_node_md.args.defaults
            n_req = max(0, len(pos_args) - len(defaults))
            if defaults and n_req <= 2:
                call_args_list = [["a"], ["b"]] if n_req == 1 else ([[]] if n_req == 0 else [[1, 1], [2, 2]])
                c1 = call_args_list[0]
                c2 = call_args_list[-1]
                cand = {
                    **base_bind,
                    "entry_path": norm_p,
                    "function": fn_node_md.name,
                    "calls": [{"args": c1}, {"args": c2}],
                    "expect_state_leak": True,
                }
                ok_w, last_err = _try_verify(cand)
                if ok_w is not None:
                    return ok_w, None
                # Retry numeric required args if string failed (e.g., `item + 1` in body)
                if n_req == 1:
                    cand["calls"] = [{"args": [1]}, {"args": [2]}]
                    ok_w, last_err = _try_verify(cand)
                    if ok_w is not None:
                        return ok_w, None

    # 2. WP / Nonlinear / Function witness with explicit `inputs` or `witness_inputs`
    w_inputs = trig_d.get("inputs") if isinstance(trig_d.get("inputs"), dict) else (
        cf.get("witness_inputs") if isinstance(cf.get("witness_inputs"), dict) else None
    )
    if isinstance(w_inputs, dict) and w_inputs:
        fn_short = symbol.rsplit(".", 1)[-1]
        sym_exc = str(getattr(exp, "observable_symptom", "") or "").split(":", 1)[0].strip()
        exp_exc = sym_exc if sym_exc.endswith("Error") else (
            "ZeroDivisionError" if "ZERO_DIVISOR" in code.upper() else "AssertionError"
        )
        cand = {
            **base_bind,
            "entry_path": norm_p,
            "function": fn_short,
            "witness_inputs": dict(w_inputs),
            "expected_exception": exp_exc,
        }
        ok_w, last_err = _try_verify(cand)
        if ok_w is not None:
            return ok_w, None

    # 3. Cross-boundary / consumer function replay (ZeroDivisionError / AttributeError / TypeError)
    cls_node, fn_node = _find_py_fn_and_class(tree, symbol)
    if code.upper() in {
        "CROSS_BOUNDARY_ZERO_DIVISOR",
        "UPSTREAM_EMPTY_COLLECTION_ZERO_DIVISOR",
        "CROSS_BOUNDARY_NONE_DEREFERENCE",
        "CROSS_MODULE_CONTRACT_CONTRADICTION",
        "ZERO_DIVISOR",
        "UNCONDITIONAL_SELF_RECURSION",
    } and fn_node is not None and cls_node is None:
        ex = SafeASTExecutor(modules)
        for c_args in _synthesize_call_arg_candidates(fn_node, is_method=False):
            res = ex.call_function(norm_p, fn_node.name, args=c_args)
            if res.outcome == "RAISED" and res.exception_type in {"ZeroDivisionError", "AttributeError", "TypeError", "KeyError", "IndexError", "RecursionError", "AssertionError"}:
                cand = {
                    **base_bind,
                    "entry_path": norm_p,
                    "function": fn_node.name,
                    "args": c_args,
                    "expected_exception": res.exception_type,
                }
                ok_w, last_err = _try_verify(cand)
                if ok_w is not None:
                    return ok_w, None

    # 4. Partial state mutation on error (instantiate class, find probe input that raises after mutating attr)
    if code.upper() == "PARTIAL_STATE_MUTATION_ON_ERROR" and cls_node is not None and fn_node is not None:
        mut_attr = str(trig_d.get("mutated_attr") or "")
        if mut_attr:
            ex = SafeASTExecutor(modules)
            for ctor_args in _default_ctor_args(cls_node):
                for m_args in _synthesize_call_arg_candidates(fn_node, is_method=True):
                    inst, ires = ex.instantiate_class(norm_p, cls_node.name, args=ctor_args)
                    if not ires.ok or not isinstance(inst, SafeInstance):
                        continue
                    init_val = repr(inst.attrs.get(mut_attr))
                    r = ex.call_method(inst, fn_node.name, args=m_args)
                    if r.outcome == "RAISED" and mut_attr in inst.attrs and repr(inst.attrs.get(mut_attr)) != init_val:
                        cand = {
                            **base_bind,
                            "class_name": cls_node.name,
                            "ctor_args": ctor_args,
                            "sequence": [{"method": fn_node.name, "args": m_args}],
                            "check_attr_dirty": mut_attr,
                        }
                        ok_w, last_err = _try_verify(cand)
                        if ok_w is not None:
                            return ok_w, None

    # 5. Shared mutable alias corruption (verify accessor returns exact same heap object identity as internal attr!)
    if code.upper() == "SHARED_MUTABLE_ALIAS_CORRUPTION":
        c_nm = str(trig_d.get("class") or "")
        acc_m = str(trig_d.get("accessor") or "")
        attr_nm = str(trig_d.get("attribute") or "")
        if c_nm and acc_m and attr_nm:
            target_cls = next((n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == c_nm), None)
            if target_cls is not None:
                for ctor_args in _default_ctor_args(target_cls):
                    cand = {
                        **base_bind,
                        "class_name": c_nm,
                        "ctor_args": ctor_args,
                        "sequence": [{"method": acc_m, "args": []}],
                        "check_alias_corruption": True,
                        "accessor_method": acc_m,
                        "target_attr": attr_nm,
                    }
                    ok_w, last_err = _try_verify(cand)
                    if ok_w is not None:
                        return ok_w, None

    # 6. Cache invalidation asymmetry (key-normalization mismatch OR stale cached reader!)
    if code.upper() == "CACHE_INVALIDATION_ASYMMETRY" and cls_node is not None:
        # 6a. Write/invalidate key-normalization mismatch (`put(input_key, val)` -> `invalidate(input_key)` leaves `stored_key` in store!)
        input_key = trig_d.get("input_key")
        stored_key = trig_d.get("stored_key")
        store_attr = str(trig_d.get("store") or "")
        rc_fn = str(rc_d.get("function") or "")
        write_m = rc_fn.rsplit(".", 1)[-1] if "." in rc_fn else ""
        inv_m = fn_node.name if fn_node is not None else ""
        if input_key is not None and stored_key is not None and store_attr and write_m and inv_m:
            w_node = next((m for m in cls_node.body if isinstance(m, ast.FunctionDef) and m.name == write_m), None)
            w_nargs = len(w_node.args.args) - 1 if w_node is not None else 2
            w_args = [input_key, "val"] if w_nargs == 2 else ([input_key] if w_nargs == 1 else [input_key, "val", 1])
            for ctor_args in _default_ctor_args(cls_node):
                cand = {
                    **base_bind,
                    "class_name": cls_node.name,
                    "ctor_args": ctor_args,
                    "sequence": [
                        {"method": write_m, "args": w_args},
                        {"method": inv_m, "args": [input_key]},
                    ],
                    "check_store_key_persists": True,
                    "store_attr": store_attr,
                    "expected_persisted_key": stored_key,
                }
                ok_w, last_err = _try_verify(cand)
                if ok_w is not None:
                    return ok_w, None

        # 6b. Cached reader staleness
        read_m = str(trig_d.get("reader_method") or trig_d.get("cached_reader") or "")
        mut_m = str(trig_d.get("mutator_method") or (fn_node.name if fn_node else ""))
        mut_node = next((m for m in cls_node.body if isinstance(m, ast.FunctionDef) and m.name == mut_m), None)
        read_node = next((m for m in cls_node.body if isinstance(m, ast.FunctionDef) and m.name == read_m), None)
        if mut_node is not None and read_node is not None:
            ex = SafeASTExecutor(modules)
            for ctor_args in _default_ctor_args(cls_node):
                for m_args in _synthesize_call_arg_candidates(mut_node, is_method=True)[:10]:
                    inst1, ir1 = ex.instantiate_class(norm_p, cls_node.name, args=ctor_args)
                    if not ir1.ok or not isinstance(inst1, SafeInstance):
                        continue
                    r_before = ex.call_method(inst1, read_m, args=[])
                    if not r_before.ok:
                        continue
                    r_mut = ex.call_method(inst1, mut_m, args=m_args)
                    if not r_mut.ok:
                        continue
                    r_after = ex.call_method(inst1, read_m, args=[])
                    if not r_after.ok:
                        continue
                    inst2, ir2 = ex.instantiate_class(norm_p, cls_node.name, args=ctor_args)
                    if not ir2.ok or not isinstance(inst2, SafeInstance):
                        continue
                    if not ex.call_method(inst2, mut_m, args=m_args).ok:
                        continue
                    r_fresh = ex.call_method(inst2, read_m, args=[])
                    if r_fresh.ok and r_after.return_value != r_fresh.return_value:
                        cand = {
                            **base_bind,
                            "class_name": cls_node.name,
                            "ctor_args": ctor_args,
                            "sequence": [{"method": read_m, "args": []}, {"method": mut_m, "args": m_args}],
                            "check_cache_stale_attr": True,
                            "read_method": read_m,
                            "read_args": [],
                            "expected_fresh_value": r_fresh.return_value,
                        }
                        ok_w, last_err = _try_verify(cand)
                        if ok_w is not None:
                            return ok_w, None

    # 7. Accumulation rounding drift (compare real SafeASTExecutor return vs exact Fraction sum)
    if code.upper() == "ACCUMULATION_ROUNDING_DRIFT" and fn_node is not None and cls_node is None:
        ex = SafeASTExecutor(modules)
        n_params = len(fn_node.args.args)
        ndigits = int(trig_d.get("ndigits", 2) or 2)
        if n_params == 1:
            probes = [([0.1] * 10,), ([1 / 30] * 3,), ([0.034, 0.034, 0.034],)]
            for p_args in probes:
                res = ex.call_function(norm_p, fn_node.name, args=list(p_args))
                exact = round(float(sum(Fraction(str(v)) for v in p_args[0])), ndigits)
                if res.outcome == "RETURNED" and isinstance(res.return_value, (int, float)) and abs(float(res.return_value) - exact) > 1e-9:
                    cand = {
                        **base_bind,
                        "entry_path": norm_p,
                        "function": fn_node.name,
                        "args": list(p_args),
                        "expect_diff_from": exact,
                    }
                    ok_w, last_err = _try_verify(cand)
                    if ok_w is not None:
                        return ok_w, None
        elif n_params == 2:
            probes2 = [([1.0, 1.0, 1.0], 1.0 / 30.0), ([10.0, 10.0, 10.0], 0.0034)]
            for items_v, rate_v in probes2:
                res = ex.call_function(norm_p, fn_node.name, args=[items_v, rate_v])
                exact = round(float(sum(Fraction(str(v)) * Fraction(str(rate_v)) for v in items_v)), ndigits)
                if res.outcome == "RETURNED" and isinstance(res.return_value, (int, float)) and abs(float(res.return_value) - exact) > 1e-9:
                    cand = {
                        **base_bind,
                        "entry_path": norm_p,
                        "function": fn_node.name,
                        "args": [items_v, rate_v],
                        "expect_diff_from": exact,
                    }
                    ok_w, last_err = _try_verify(cand)
                    if ok_w is not None:
                        return ok_w, None

    # 8. Fail-open authorization fallback (prove exception input returns True!)
    if code.upper() == "FAIL_OPEN_AUTHORIZATION_FALLBACK" and fn_node is not None and cls_node is None:
        ex = SafeASTExecutor(modules)
        for c_args in _synthesize_call_arg_candidates(fn_node, is_method=False):
            res = ex.call_function(norm_p, fn_node.name, args=c_args)
            if res.outcome == "RETURNED" and res.return_value is True:
                cand = {
                    **base_bind,
                    "entry_path": norm_p,
                    "function": fn_node.name,
                    "args": c_args,
                    "expected_return": True,
                }
                ok_w, last_err = _try_verify(cand)
                if ok_w is not None:
                    return ok_w, None

    # 9. Finally exception masking (prove raising input returns normally instead of propagating!)
    if code.upper() == "FINALLY_EXCEPTION_MASKING" and fn_node is not None and cls_node is None:
        if str(trig_d.get("finally_abrupt_kind") or "") == "return":
            ex = SafeASTExecutor(modules)
            for c_args in _synthesize_call_arg_candidates(fn_node, is_method=False):
                res = ex.call_function(norm_p, fn_node.name, args=c_args)
                if res.outcome == "RETURNED":
                    cand = {
                        **base_bind,
                        "entry_path": norm_p,
                        "function": fn_node.name,
                        "args": c_args,
                        "expected_return": res.return_value,
                    }
                    ok_w, last_err = _try_verify(cand)
                    if ok_w is not None:
                        return ok_w, None

    return None, classify_confirmation_gap(
        code=code,
        path=norm_p,
        symbol=symbol,
        source_bytes=source_bytes,
        last_reason=last_err,
    )


__all__ = [
    "classify_confirmation_gap",
    "synthesize_and_check_witness",
]
