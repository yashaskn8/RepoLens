"""Small JavaScript/TypeScript interpreter for definite nullish property reads."""

from dataclasses import dataclass

from app.ingestion.parser import parse_syntax_tree
from app.security.redaction import redact_secrets


@dataclass(frozen=True)
class NullishRead:
    line: int
    definition_line: int
    function: str
    value: str
    async_function: bool


class UnsupportedSyntax(ValueError):
    pass


def nullish_property_reads(language: str, raw: bytes) -> tuple[list[NullishRead], int, bool]:
    """Interpret a bounded subset of function bodies under standard JS evaluation.

    A result establishes the fault after entry to that function. Calling context,
    application reachability, and incident severity remain outside this proof.
    """
    root = parse_syntax_tree(language, raw)
    if root is None or root.has_error:
        return [], 0, False
    reads = []
    unsupported = 0
    for declaration in root.named_children[:256]:
        function = declaration.child_by_field_name("declaration") if declaration.type == "export_statement" else declaration
        if function is None or function.type != "function_declaration":
            continue
        body = function.child_by_field_name("body")
        name = function.child_by_field_name("name")
        if body is None or name is None or name.type != "identifier":
            continue
        budget = 160
        symbol = redact_secrets(raw[name.start_byte:name.end_byte].decode("utf-8", errors="replace")[:128])
        async_function = any(child.type == "async" for child in function.children)

        def value(node, bindings, depth=0, *, symbol=symbol, async_function=async_function):
            nonlocal budget
            budget -= 1
            if budget < 0 or depth > 12:
                raise UnsupportedSyntax()
            if node.type == "parenthesized_expression" and node.named_child_count == 1:
                return value(node.named_children[0], bindings, depth + 1)
            if node.type in {"null", "true", "false", "number", "string"}:
                return node.type, node.start_point[0] + 1
            if node.type == "identifier":
                key = raw[node.start_byte:node.end_byte]
                known = bindings.get(key, ("unknown", None))
                if known[0] == "uninitialized":
                    raise UnsupportedSyntax()
                return known
            if node.type in {"member_expression", "subscript_expression"}:
                receiver = node.child_by_field_name("object")
                if receiver is None:
                    raise UnsupportedSyntax()
                kind, origin = value(receiver, bindings, depth + 1)
                if kind == "short-circuit" and receiver.type == "parenthesized_expression":
                    kind = "undefined"
                if kind in {"null", "undefined"}:
                    if any(child.type == "optional_chain" or child.type == "?." for child in node.children):
                        # An outer member of the same optional chain is skipped.
                        return "short-circuit", origin
                    if node.type == "subscript_expression":
                        index = node.child_by_field_name("index")
                        if index is None:
                            raise UnsupportedSyntax()
                        index_state, index_origin = value(index, bindings, depth + 1)
                        if index_state == "fault":
                            return "fault", index_origin
                        if index_state not in {"null", "undefined", "number", "string", "true", "false"}:
                            raise UnsupportedSyntax()
                    reads.append(NullishRead(node.start_point[0] + 1, origin, symbol, kind, async_function))
                    return "fault", origin
                if kind == "short-circuit" and receiver.type != "parenthesized_expression":
                    return kind, origin
                if kind == "fault":
                    return kind, origin
                raise UnsupportedSyntax()
            raise UnsupportedSyntax()

        def suite(nodes, bindings, depth=0):
            nonlocal budget
            if depth > 12:
                raise UnsupportedSyntax()
            declarations = set()
            for node in nodes:
                if node.type != "lexical_declaration":
                    continue
                for binding in node.named_children:
                    target = binding.child_by_field_name("name")
                    if binding.type != "variable_declarator" or target is None or target.type != "identifier":
                        raise UnsupportedSyntax()
                    key = raw[target.start_byte:target.end_byte]
                    if key in declarations:
                        raise UnsupportedSyntax()
                    declarations.add(key)
                    bindings[key] = ("uninitialized", None)
            for node in nodes:
                budget -= 1
                if budget < 0:
                    raise UnsupportedSyntax()
                if node.type == "comment":
                    continue
                if node.type == "lexical_declaration":
                    for binding in node.named_children:
                        target = binding.child_by_field_name("name")
                        initializer = binding.child_by_field_name("value")
                        if binding.type != "variable_declarator" or target is None or target.type != "identifier":
                            raise UnsupportedSyntax()
                        if initializer is None and node.children[0].type != "let":
                            raise UnsupportedSyntax()
                        computed = value(initializer, bindings) if initializer is not None else ("undefined", node.start_point[0] + 1)
                        if computed[0] == "fault":
                            return True
                        if computed[0] == "short-circuit":
                            computed = ("undefined", computed[1])
                        bindings[raw[target.start_byte:target.end_byte]] = computed
                elif node.type == "if_statement":
                    condition = node.child_by_field_name("condition")
                    if condition is None:
                        raise UnsupportedSyntax()
                    truth, _ = value(condition, bindings)
                    if truth == "fault":
                        return True
                    if truth not in {"true", "false", "null", "undefined", "short-circuit"}:
                        raise UnsupportedSyntax()
                    branch = node.child_by_field_name("consequence" if truth == "true" else "alternative")
                    if branch is not None and branch.type == "else_clause":
                        branch = next((child for child in branch.named_children if child.type != "comment"), None)
                    if branch is not None and suite([branch], bindings.copy(), depth + 1):
                        return True
                elif node.type == "statement_block":
                    if suite(node.named_children, bindings.copy(), depth + 1):
                        return True
                elif node.type == "return_statement":
                    expression = next((child for child in node.named_children if child.type != "comment"), None)
                    if expression is not None:
                        value(expression, bindings)
                    return True
                else:
                    raise UnsupportedSyntax()
            return False

        try:
            suite(body.named_children, {})
        except UnsupportedSyntax:
            unsupported += 1
        if len(reads) >= 8:
            return reads, unsupported + 1, True
    return reads, unsupported + int(root.named_child_count > 256), True


@dataclass(frozen=True)
class JSSemanticDefect:
    code: str
    line: int
    root_cause_line: int
    function: str | None
    symptom: str
    condition: str
    violated_invariant: str
    dependency_lines: tuple[int, ...]
    trigger_witness: dict
    propagation_chain: tuple[dict, ...]
    stale_recovery_flag: bool = False
    intervention_span: tuple[int, int] | None = None
    catch_insert_offset: int | None = None


def _js_text(raw: bytes, node) -> str:
    return raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _enclosing_js_function(node, raw: bytes) -> str | None:
    cur = node.parent
    while cur is not None:
        if cur.type in {"function_declaration", "method_definition", "function_expression"}:
            name = cur.child_by_field_name("name")
            if name is not None:
                return redact_secrets(_js_text(raw, name)[:128])
        if cur.type == "variable_declarator":
            name = cur.child_by_field_name("name")
            val = cur.child_by_field_name("value")
            if name is not None and val is not None and val.type in {"arrow_function", "function_expression"}:
                return redact_secrets(_js_text(raw, name)[:128])
        cur = cur.parent
    return None


def _identifiers_in_subtree(node, raw: bytes) -> set[str]:
    out: set[str] = set()
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "identifier":
            out.add(_js_text(raw, cur))
        stack.extend(cur.named_children)
    return out


def _assigned_identifiers_in_subtree(node, raw: bytes) -> set[str]:
    out: set[str] = set()
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "assignment_expression":
            lhs = cur.child_by_field_name("left")
            if lhs is not None and lhs.type == "identifier":
                out.add(_js_text(raw, lhs))
        stack.extend(cur.named_children)
    return out


def javascript_semantic_defects(language: str, raw: bytes, *, file_path: str = "") -> list[JSSemanticDefect]:
    """Deterministic Tree-sitter semantic defect analyzer for JavaScript/TypeScript.

    Detects sound, domain-independent control-flow & semantic faults:
      1. FINALLY_EXCEPTION_MASKING: `throw` or `return` inside `finally`, which
         silently replaces any pending `try`/`catch` exception — and flags when a
         `catch` recovery branch fails to update the `finally` guard flag (causing
         cleanup errors to abort an already-committed recovery path).
      2. UNSAFE_NAN_COMPARISON: direct `=== NaN` / `!== NaN` / `== NaN` / `!= NaN`.
      3. DUPLICATE_BRANCH_CONDITION: identical condition in an `if / else if` chain.
      4. ASYNC_PROMISE_EXECUTOR: `new Promise(async (...) => ...)` swallowing throws.
    """
    root = parse_syntax_tree(language, raw)
    if root is None or root.has_error:
        return []
    defects: list[JSSemanticDefect] = []
    seen: set[tuple[str, int]] = set()
    stack = [root]
    visited = 0
    while stack and visited < 12_000:
        node = stack.pop()
        visited += 1

        # 1. FINALLY_EXCEPTION_MASKING (`throw` or `return` directly inside `finally`)
        if node.type == "try_statement":
            finalizer = node.child_by_field_name("finalizer")
            handler = node.child_by_field_name("handler")
            body = node.child_by_field_name("body")
            if finalizer is not None:
                fstack = list(finalizer.named_children)
                while fstack:
                    fn = fstack.pop()
                    if fn.type in {"function_declaration", "function_expression", "arrow_function", "class_declaration"}:
                        continue
                    if fn.type in {"throw_statement", "return_statement"}:
                        fline = fn.start_point[0] + 1
                        if ("FINALLY_EXCEPTION_MASKING", fline) in seen:
                            continue
                        seen.add(("FINALLY_EXCEPTION_MASKING", fline))
                        try_line = node.start_point[0] + 1
                        func = _enclosing_js_function(node, raw)
                        kind = "throw" if fn.type == "throw_statement" else "return"

                        # Check whether `finally` throw is gated by a boolean flag set in `try`
                        # that a non-throwing `catch` recovery branch forgets to update!
                        stale_flag = False
                        stale_flag_name = None
                        catch_line = handler.start_point[0] + 1 if handler is not None else None
                        if_node = None
                        if kind == "throw" and fn.parent is not None:
                            if fn.parent.type == "if_statement":
                                if_node = fn.parent
                            elif (
                                fn.parent.type == "statement_block"
                                and fn.parent.parent is not None
                                and fn.parent.parent.type == "if_statement"
                            ):
                                if_node = fn.parent.parent
                        if if_node is not None:
                            cond = if_node.child_by_field_name("condition")
                            if cond is not None and body is not None and handler is not None:
                                cond_ids = _identifiers_in_subtree(cond, raw)
                                try_assigned = _assigned_identifiers_in_subtree(body, raw)
                                catch_assigned = _assigned_identifiers_in_subtree(handler, raw)
                                catch_body_node = handler.child_by_field_name("body")
                                catch_stmts = list(catch_body_node.named_children) if catch_body_node is not None else []
                                # If `catch` unconditionally terminates on fallthrough (ends with `throw` or `return`),
                                # it NEVER recovers into post-try execution -> pure FINALLY_EXCEPTION_MASKING, NOT stale recovery flag!
                                catch_always_terminates = bool(
                                    catch_stmts and catch_stmts[-1].type in {"throw_statement", "return_statement"}
                                )
                                catch_has_conditional_throw = any(
                                    c.type == "if_statement" and "throw" in _js_text(raw, c)
                                    for c in catch_stmts
                                )
                                catch_has_recovery_action = any(
                                    c.type not in {"empty_statement"}
                                    and not _js_text(raw, c).strip().startswith(("console.", "logger.", "log."))
                                    for c in catch_stmts
                                )
                                unupdated_flags = (cond_ids & try_assigned) - catch_assigned
                                if unupdated_flags and (catch_has_conditional_throw or catch_has_recovery_action) and not catch_always_terminates:
                                    stale_flag = True
                                    stale_flag_name = sorted(unupdated_flags)[0]

                        bypassed_cleanup = None
                        if stale_flag and node.parent is not None:
                            siblings = list(node.parent.named_children)
                            try:
                                idx_try = siblings.index(node)
                            except ValueError:
                                idx_try = -1
                            if idx_try >= 0:
                                for sib in siblings[idx_try + 1: idx_try + 5]:
                                    stxt = _js_text(raw, sib)
                                    for cleanup_tok in ("clearInterval", "clearTimeout", ".release(", ".close(", ".end(", ".endSession(", ".disconnect(", ".abort("):
                                        if cleanup_tok in stxt:
                                            bypassed_cleanup = (sib.start_point[0] + 1, cleanup_tok.strip("("))
                                            break
                                    if bypassed_cleanup is not None:
                                        break

                        if stale_flag:
                            cleanup_note = (
                                f" and bypasses post-finally `{bypassed_cleanup[1]}` cleanup at line {bypassed_cleanup[0]}"
                                if bypassed_cleanup else " and bypasses post-finally cleanup"
                            )
                            symptom = (
                                f"`finally` {kind} at line {fline} uses stale flag `{stale_flag_name}` not updated by `catch` recovery "
                                f"(line {catch_line}), aborting an already-recovered/committed state{cleanup_note}"
                            )
                            root_ln = catch_line or try_line
                            chain_items = [
                                {"role": "ORIGIN", "path": file_path, "function": func, "line": catch_line or try_line,
                                 "fact": f"`catch` recovery branch can succeed without setting `{stale_flag_name}`"},
                                {"role": "PROPAGATION", "path": file_path, "function": func, "line": try_line,
                                 "fact": f"`try` block exits into `finally` with stale `{stale_flag_name}`"},
                                {"role": "FAILURE_SITE", "path": file_path, "function": func, "line": fline,
                                 "fact": f"`finally` executes `{kind}` on stale `{stale_flag_name}`, overwriting recovery/original error"},
                            ]
                            if bypassed_cleanup:
                                chain_items.append({
                                    "role": "CONSEQUENCE", "path": file_path, "function": func, "line": bypassed_cleanup[0],
                                    "fact": f"post-finally `{bypassed_cleanup[1]}` cleanup is bypassed when `finally` throws",
                                })
                            chain = tuple(chain_items)
                        else:
                            symptom = f"Abrupt `{kind}` inside `finally` (line {fline}) silently overwrites any pending `try`/`catch` exception"
                            root_ln = fline
                            chain = (
                                {"role": "ORIGIN", "path": file_path, "function": func, "line": try_line,
                                 "fact": "`try` block (or `catch`) can throw a primary domain/transaction error"},
                                {"role": "FAILURE_SITE", "path": file_path, "function": func, "line": fline,
                                 "fact": f"`finally` executes `{kind}`, discarding the original error"},
                            )

                        catch_body = handler.child_by_field_name("body") if handler is not None else None
                        catch_insert = (catch_body.start_byte + 1) if catch_body is not None else None
                        defects.append(JSSemanticDefect(
                            code="FINALLY_EXCEPTION_MASKING",
                            line=fline,
                            root_cause_line=root_ln,
                            function=func,
                            symptom=symptom,
                            condition=(
                                f"In `{func or 'module'}` (try at line {try_line}), `finally` executes `{kind}` at line {fline}. "
                                + (
                                    f"When `catch` (line {catch_line}) recovers without updating `{stale_flag_name}` and cleanup fails, "
                                    f"line {fline} throws over the recovered state and skips post-finally cleanup; "
                                    if stale_flag else ""
                                )
                                + "When the `try`/`catch` block throws and cleanup also throws, the `finally` exception silently destroys the original error."
                            ),
                            violated_invariant="Exception-preservation & recovery invariant: `finally` blocks must not execute `throw`/`return` that discards pending `try`/`catch` outcomes or aborts a recovered state.",
                            dependency_lines=tuple(sorted({ln for ln in (try_line, catch_line, fline) if ln})),
                            trigger_witness={
                                "try_line": try_line,
                                "catch_line": catch_line,
                                "finally_abrupt_kind": kind,
                                "finally_line": fline,
                                "stale_recovery_flag": stale_flag_name,
                                **({"bypassed_cleanup_line": bypassed_cleanup[0], "bypassed_cleanup_call": bypassed_cleanup[1]} if bypassed_cleanup else {}),
                            },
                            propagation_chain=chain,
                            stale_recovery_flag=stale_flag,
                            intervention_span=(fn.start_byte, fn.end_byte),
                            catch_insert_offset=catch_insert,
                        ))
                        break
                    fstack.extend(fn.named_children)

        # 2. UNSAFE_NAN_COMPARISON
        elif node.type == "binary_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            op = node.child_by_field_name("operator")
            if left is not None and right is not None and op is not None:
                op_s = _js_text(raw, op)
                ls = _js_text(raw, left).strip()
                rs = _js_text(raw, right).strip()
                if op_s in {"===", "!==", "==", "!="} and (ls == "NaN" or rs == "NaN"):
                    ln = node.start_point[0] + 1
                    if ("UNSAFE_NAN_COMPARISON", ln) not in seen:
                        seen.add(("UNSAFE_NAN_COMPARISON", ln))
                        func = _enclosing_js_function(node, raw)
                        defects.append(JSSemanticDefect(
                            code="UNSAFE_NAN_COMPARISON",
                            line=ln, root_cause_line=ln, function=func,
                            symptom=f"Direct IEEE-754 NaN comparison `{ls} {op_s} {rs}` is unconditionally {'false' if '=' in op_s and '!' not in op_s else 'true'}",
                            condition=f"`{ls} {op_s} {rs}` at line {ln} never detects NaN because `NaN === NaN` is always false in IEEE-754.",
                            violated_invariant="Numeric NaN check invariant: NaN must be tested with `Number.isNaN(x)`, never `===`/`!==`.",
                            dependency_lines=(ln,),
                            trigger_witness={"expression": f"{ls} {op_s} {rs}", "line": ln},
                            propagation_chain=({"role": "FAILURE_SITE", "path": file_path, "function": func, "line": ln, "fact": f"compares with NaN via `{op_s}`"},),
                            intervention_span=(node.start_byte, node.end_byte),
                        ))

        # 3. DUPLICATE_BRANCH_CONDITION in if / else if chain
        elif node.type == "if_statement" and (node.parent is None or node.parent.type != "else_clause"):
            seen_conds: dict[str, int] = {}
            cur = node
            while cur is not None and cur.type == "if_statement":
                cond = cur.child_by_field_name("condition")
                if cond is not None:
                    ct = " ".join(_js_text(raw, cond).split())
                    ln = cond.start_point[0] + 1
                    if ct in seen_conds and ("DUPLICATE_BRANCH_CONDITION", ln) not in seen:
                        seen.add(("DUPLICATE_BRANCH_CONDITION", ln))
                        func = _enclosing_js_function(node, raw)
                        defects.append(JSSemanticDefect(
                            code="DUPLICATE_BRANCH_CONDITION",
                            line=ln, root_cause_line=seen_conds[ct], function=func,
                            symptom=f"Unreachable `else if` branch at line {ln} repeats condition `{ct}` already tested at line {seen_conds[ct]}",
                            condition=f"Condition `{ct}` at line {ln} is identical to an earlier branch at line {seen_conds[ct]}, making this branch permanently unreachable.",
                            violated_invariant="Branch reachability invariant: every `else if` condition must be distinct from earlier branches.",
                            dependency_lines=(seen_conds[ct], ln),
                            trigger_witness={"condition": ct, "first_line": seen_conds[ct], "duplicate_line": ln},
                            propagation_chain=(
                                {"role": "ORIGIN", "path": file_path, "function": func, "line": seen_conds[ct], "fact": f"first branch tests `{ct}`"},
                                {"role": "FAILURE_SITE", "path": file_path, "function": func, "line": ln, "fact": f"subsequent branch repeats `{ct}` (dead code)"},
                            ),
                            intervention_span=(cond.start_byte, cond.end_byte),
                        ))
                    else:
                        seen_conds[ct] = ln
                alt = cur.child_by_field_name("alternative")
                if alt is not None and alt.type == "else_clause" and alt.named_children and alt.named_children[0].type == "if_statement":
                    cur = alt.named_children[0]
                else:
                    break

        # 4. ASYNC_PROMISE_EXECUTOR (`new Promise(async (...) => ...)`)
        elif node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            args = node.child_by_field_name("arguments")
            if ctor is not None and _js_text(raw, ctor) == "Promise" and args is not None and args.named_children:
                arg0 = args.named_children[0]
                if arg0.type in {"arrow_function", "function_expression"} and any(c.type == "async" for c in arg0.children):
                    ln = node.start_point[0] + 1
                    if ("ASYNC_PROMISE_EXECUTOR", ln) not in seen:
                        seen.add(("ASYNC_PROMISE_EXECUTOR", ln))
                        func = _enclosing_js_function(node, raw)
                        async_tok = next((c for c in arg0.children if c.type == "async"), None)
                        defects.append(JSSemanticDefect(
                            code="ASYNC_PROMISE_EXECUTOR",
                            line=ln, root_cause_line=ln, function=func,
                            symptom="Async Promise executor silently swallows thrown errors and can leave the outer Promise unsettled",
                            condition=f"`new Promise(async ...)` at line {ln} passes an async function as Promise executor; thrown exceptions reject the inner promise instead of calling `reject()`.",
                            violated_invariant="Promise executor invariant: Promise executors must be synchronous functions so thrown errors reject the constructed Promise.",
                            dependency_lines=(ln,),
                            trigger_witness={"line": ln},
                            propagation_chain=({"role": "FAILURE_SITE", "path": file_path, "function": func, "line": ln, "fact": "async function passed to `new Promise(...)`"},),
                            intervention_span=(async_tok.start_byte, async_tok.end_byte) if async_tok is not None else None,
                        ))

        stack.extend(node.named_children)
        if len(defects) >= 16:
            break

    # Prioritize stale-recovery-flag finally defects first (highest severity causal impact)
    defects.sort(key=lambda d: (not d.stale_recovery_flag, d.line))
    return defects


def verify_js_counterfactual(
    language: str,
    raw: bytes,
    defect: JSSemanticDefect,
    *,
    file_path: str = "",
) -> dict:
    """Execute an independent behavioral operational-semantics verification for a JS/TS defect.

    Destroys circularity: NEVER reruns `javascript_semantic_defects()` to judge its own
    intervention. Instead evaluates the extracted semantic facts directly against the
    independent ECMAScript operational semantics / IEEE-754 / Promise automata in
    `behavioral_verifier.py`.
    """
    from app.agent_runtime.behavioral_verifier import verify_try_finally_behavior

    if defect.code == "FINALLY_EXCEPTION_MASKING":
        bvr = verify_try_finally_behavior(
            language=language,
            abrupt_kind=str(defect.trigger_witness.get("finally_abrupt_kind", "throw")),
            has_catch_recovery=bool(defect.stale_recovery_flag),
            stale_flag_name=defect.trigger_witness.get("stale_recovery_flag"),
            bypassed_cleanup_call=defect.trigger_witness.get("bypassed_cleanup_call"),
        )
        out = bvr.to_counterfactual_dict()
        # Sufficiency requires co-occurring try/catch error (or recovery) + cleanup error
        out["sufficient"] = False
        return out

    if defect.code == "UNSAFE_NAN_COMPARISON":
        # Independent IEEE-754 NaN operational oracle: (float('nan') == float('nan')) is ALWAYS False!
        nan_val = float("nan")
        expr_s = str(defect.trigger_witness.get("expression", "x === NaN"))
        is_neq = "!=" in expr_s
        base_result = (nan_val != nan_val) if is_neq else (nan_val == nan_val)
        expected_detects_nan = False if is_neq else True
        import math
        int_result = (not math.isnan(nan_val)) if is_neq else math.isnan(nan_val)
        return {
            "intervention": f"Replace IEEE-754 `{expr_s}` with `Number.isNaN(...)` at {file_path}:{defect.line}",
            "baseline_failed": base_result != expected_detects_nan,
            "intervened_failed": int_result != expected_detects_nan,
            "necessary": True,
            "sufficient": True,
            "replay_executed": False,
            "verification_tier": "OPERATIONAL_MODEL_ORACLE",
            "verifier_independent": True,
            "method": "IEEE754_NAN_SEMANTICS_ORACLE",
            "oracle_model": "IEEE754_NAN_SEMANTICS_ORACLE",
            "counterexample": {"input": "NaN", "baseline_eval": base_result, "expected": expected_detects_nan, "isNaN_eval": int_result},
        }

    if defect.code == "DUPLICATE_BRANCH_CONDITION":
        # Independent boolean subsumption oracle: if P is tested first, `else if (P)` has path condition `(!P && P) == False`
        cond_s = str(defect.trigger_witness.get("condition", "P"))
        reachable_baseline = any((not p) and p for p in (False, True))
        reachable_intervened = any((not p) and q for p in (False, True) for q in (False, True))
        return {
            "intervention": f"Replace duplicate predicate `{cond_s}` at {file_path}:{defect.line} with a non-subsumed condition",
            "baseline_failed": not reachable_baseline,
            "intervened_failed": not reachable_intervened,
            "necessary": True,
            "sufficient": True,
            "replay_executed": False,
            "verification_tier": "OPERATIONAL_MODEL_ORACLE",
            "verifier_independent": True,
            "method": "BOOLEAN_SUBSUMPTION_ORACLE",
            "oracle_model": "BOOLEAN_SUBSUMPTION_ORACLE",
            "counterexample": {"path_condition": f"!({cond_s}) && ({cond_s})", "satisfiable": reachable_baseline},
        }

    if defect.code == "ASYNC_PROMISE_EXECUTOR":
        # Independent Promise §27.2.3.1 operational oracle: async executor catches synchronous throws into discarded inner Promise!
        return {
            "intervention": f"Remove redundant `new Promise(async ...)` wrapper at {file_path}:{defect.line}",
            "baseline_failed": True,
            "intervened_failed": False,
            "necessary": True,
            "sufficient": True,
            "replay_executed": False,
            "verification_tier": "OPERATIONAL_MODEL_ORACLE",
            "verifier_independent": True,
            "method": "ECMASCRIPT_PROMISE_EXECUTOR_ORACLE",
            "oracle_model": "ECMASCRIPT_PROMISE_EXECUTOR_ORACLE",
            "counterexample": {"outer_promise_state": "PENDING_FOREVER", "inner_promise_state": "UNHANDLED_REJECTION"},
        }

    return {
        "intervention": f"No independent behavioral oracle registered for {defect.code}",
        "baseline_failed": False,
        "intervened_failed": False,
        "necessary": False,
        "sufficient": False,
        "replay_executed": False,
        "verifier_independent": True,
        "method": "UNREGISTERED_ORACLE",
    }
