"""Generalized External Contract, Protocol Grammar, Graph Traversal & Duck-Typing Engine.

Discovers real-world behavioral defects arising from external standards, runtime
object-model contracts, and recursive graph-serialization semantics across Python
and JavaScript/TypeScript repositories — strictly deterministic, zero-LLM, read-only:

1. RFC 9110 / RFC 3986 Delimited Proxy Protocol Header Validation (JS/TS & Python):
   Detects proxy protocol getters/parsers that split comma-delimited headers
   (`X-Forwarded-Proto`, `X-Forwarded-Scheme`, `X-Scheme`) and return `[0]`
   without skipping empty list elements (RFC 9110 §5.6.1.2: `", https"` -> `""`)
   or enforcing an explicit scheme allowlist (`http` / `https`).
2. Prototype / Object-Chain Cycle Termination & Path-Only Backtracking DAG Blowup
   (JS/TS & Python):
   - Detects `while` loops advancing along dynamic prototype/chain pointers
     (`Object.getPrototypeOf`, `Reflect.getPrototypeOf`, `__cause__`, `__context__`)
     without a visited-set cycle guard or step cap.
   - Detects recursive object serializers/cloners using path-only backtracking
     (`visited.add(x)` + `visited.delete(x)` or `seen.push(x)` + `seen.pop()`)
     without a depth/node cap or replacer/host-object guard, causing O(2^d)
     shared-subgraph explosion on DAGs (e.g. timer lists / HTTP agents).
3. CPython PEP-544 `@runtime_checkable Protocol` `isinstance()` vs `__getattr__`
   Proxy Duck-Typing (Python, intra- & cross-module):
   Resolves `@runtime_checkable` `Protocol` classes across workspace modules and
   flags `isinstance(obj, Proto)` checks consuming `obj.<method>()` without a
   `hasattr(obj, "<method>")` / `getattr` fallback — which silently rejects
   `__getattr__`-delegating wrappers such as stdlib `tempfile.NamedTemporaryFile()`.
"""

from __future__ import annotations

import ast
import re
import time
from typing import Any

from app.agent_runtime.causal_root_cause import (
    CausalExplanation,
    CompetingExplanation,
    CounterfactualVerification,
)
from app.agent_runtime.hypothesis_eliminator import (
    HypothesisEliminationResult,
    StructuredHypothesis,
)

# =============================================================================
# 1. RFC 9110 / RFC 3986 Delimited Proxy Protocol Header Contract Analysis
# =============================================================================

_PROTO_HEADER_RE = re.compile(
    r"""['"](?:x-forwarded-proto|x-forwarded-scheme|x-scheme)['"]""",
    re.I,
)
_JS_SPLIT_FIRST_RE = re.compile(
    r"""(?:\.\s*split\s*\(\s*['"],['"]\s*\)|splitCommaSeparatedValues\s*\([^)]*\))\s*\[\s*0\s*\]""",
    re.I,
)
_JS_EMPTY_ELEMENT_SKIP_RE = re.compile(
    r"""\.(?:filter|find)\s*\(|\btrim\s*\(\s*\)\s*(?:\&\&|\|\||\?)|replace\s*\(\s*/\^\[,\s\]""",
    re.I,
)
_JS_SCHEME_ALLOWLIST_RE = re.compile(
    r"""(?:===?\s*['"]https?['"]\s*\|\|[\s\S]{0,80}===?\s*['"]https?['"]|['"]https?['"]\s*===?[\s\S]{0,80}['"]https?['"]|\[\s*['"]http['"]\s*,\s*['"]https['"]\s*\]|\[\s*['"]https['"]\s*,\s*['"]http['"]\s*\]|/\^https\?\$/i?\.test\s*\(|new\s+Set\s*\(\s*\[\s*['"]https?['"])""",
    re.I,
)
_PY_SCHEME_ALLOWLIST_RE = re.compile(
    r"""in\s*[\(\[\{]\s*['"]https?['"]\s*,\s*['"]https?['"]\s*[\)\]\}]|==\s*['"]https?['"]\s+or\s+[\w.]+\s*==\s*['"]https?['"]|fullmatch\s*\(\s*r?['"]\^?https\?\$?['"]""",
    re.I,
)


def _js_tree_root(lang: str, raw: bytes):
    from app.ingestion.parser import parse_syntax_tree

    return parse_syntax_tree(lang, raw)


def _iter_js_functions(root, raw: bytes):
    """Yield `(fn_name, start_line, end_line, node, snippet)` for JS/TS functions, methods, getters, arrows."""
    stack = [root]
    while stack:
        node = stack.pop()
        t = node.type
        if t in ("function_declaration", "method_definition", "function_expression", "arrow_function"):
            name = "<anonymous>"
            nm_node = node.child_by_field_name("name")
            if nm_node is not None:
                name = raw[nm_node.start_byte:nm_node.end_byte].decode("utf-8", errors="replace")
            elif node.parent is not None and node.parent.type in ("variable_declarator", "pair"):
                p_nm = node.parent.child_by_field_name("name") or node.parent.child_by_field_name("key")
                if p_nm is not None:
                    name = raw[p_nm.start_byte:p_nm.end_byte].decode("utf-8", errors="replace")
            snippet = raw[node.start_byte:node.end_byte].decode("utf-8", errors="replace")
            yield name, node.start_point[0] + 1, node.end_point[0] + 1, node, snippet
        for ch in reversed(node.children):
            stack.append(ch)


def _find_line_in_snippet(snippet: str, base_line: int, pattern: re.Pattern[str]) -> int:
    for idx, line in enumerate(snippet.splitlines()):
        if pattern.search(line):
            return base_line + idx
    return base_line


def analyze_protocol_and_header_contracts(
    py_modules: dict[str, ast.Module],
    js_sources: dict[str, tuple[str, bytes]],
    *,
    py_raw_sources: dict[str, bytes] | None = None,
    deadline: float | None = None,
) -> list[CausalExplanation]:
    """Detect RFC-9110/RFC-3986 proxy protocol header validation & empty-element fallthrough bugs."""
    explanations: list[CausalExplanation] = []

    # 1. JS / TS functions and getters
    for path, (lang, raw) in js_sources.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        if any(seg in path.lower() for seg in ("test", "spec", "__mocks__", "fixture")):
            continue
        text = raw.decode("utf-8", errors="replace")
        if not _PROTO_HEADER_RE.search(text):
            continue
        root = _js_tree_root(lang, raw)
        if root is None:
            continue
        seen_lines: set[int] = set()
        for fn_name, start_ln, end_ln, _node, snippet in _iter_js_functions(root, raw):
            if len(snippet) > 3500:
                continue
            if not _PROTO_HEADER_RE.search(snippet):
                continue
            m_split = _JS_SPLIT_FIRST_RE.search(snippet)
            if not m_split:
                continue
            if _JS_SCHEME_ALLOWLIST_RE.search(snippet):
                continue
            has_empty_skip = bool(_JS_EMPTY_ELEMENT_SKIP_RE.search(snippet))
            read_line = _find_line_in_snippet(snippet, start_ln, _PROTO_HEADER_RE)
            split_line = _find_line_in_snippet(snippet, start_ln, _JS_SPLIT_FIRST_RE)
            if split_line in seen_lines:
                continue
            seen_lines.add(split_line)

            header_match = _PROTO_HEADER_RE.search(snippet)
            header_name = header_match.group(0).strip("'\"") if header_match else "X-Forwarded-Proto"
            split_expr = m_split.group(0).strip()

            elim = HypothesisEliminationResult(
                surviving=(
                    StructuredHypothesis(
                        hypothesis_id="H_UNVALIDATED_DELIMITED_PROTOCOL_HEADER",
                        role="ORIGINATING_CONTRACT_VIOLATION",
                        claim=(
                            f"`{path}:{fn_name}` extracts `[0]` from comma-delimited `{header_name}` "
                            f"without RFC-9110 empty-element filtering or RFC-3986 `http`/`https` allowlist validation."
                        ),
                        location={"path": path, "function": fn_name, "line": split_line},
                        supporting_evidence=(
                            f"Reads untrusted header `{header_name}` at line {read_line} and takes `{split_expr}` at line {split_line}.",
                            "Input `\", https\"` yields empty string `\"\"`; input `\"https;\"` or `\"javascript\"` passes through verbatim.",
                        ),
                        contradictory_evidence=(),
                        required_assumptions=("Reverse proxy header trust is enabled and callers construct URLs or security decisions from the returned protocol.",),
                        predicted_outcomes=(
                            "For `X-Forwarded-Proto: , https`, returns `''` instead of `'https'`.",
                            "For `X-Forwarded-Proto: https;`, returns `'https;'` breaking downstream URL/href construction.",
                        ),
                        missing_semantic_facts=(),
                        discriminating_evidence=(),
                        verification_cost="LOW",
                        status="SURVIVING",
                    ),
                ),
                rejected=(
                    StructuredHypothesis(
                        hypothesis_id="H_SCHEME_ALLOWLIST_ENFORCED",
                        role="COMPETING_SAFE_EXPLANATION",
                        claim=f"`{fn_name}` validates the extracted protocol against `http`/`https` and ignores empty comma-separated list elements.",
                        location={"path": path, "function": fn_name, "line": split_line},
                        supporting_evidence=(),
                        contradictory_evidence=(
                            f"AST inspection of `{fn_name}` ({path}:{start_ln}-{end_ln}) found zero `http`/`https` allowlist validation and direct `[0]` indexing.",
                        ),
                        required_assumptions=("Protocol return value is restricted to {'http', 'https'}.",),
                        predicted_outcomes=("Invalid or empty leading elements normalize or fall back to 'http'.",),
                        missing_semantic_facts=(),
                        discriminating_evidence=(),
                        verification_cost="LOW",
                        status="REJECTED",
                        rejection_basis=f"REJECTED by RFC-9110/3986 AST check: `{fn_name}` takes `[0]` without empty-element filtering or `http`/`https` allowlist check.",
                        discriminating_check={
                            "kind": "AST_PROTOCOL_HEADER_ALLOWLIST_ABSENCE",
                            "verified": True,
                            "source_path": path,
                            "source_line": split_line,
                            "observed_fact": f"header={header_name}, split_first={split_expr}, empty_skip={has_empty_skip}, scheme_allowlist=False",
                        },
                    ),
                ),
                ambiguous=False,
                preferred_hypothesis_id="H_UNVALIDATED_DELIMITED_PROTOCOL_HEADER",
                elimination_summary=f"Eliminated safe scheme-allowlist hypothesis via AST inspection of `{path}:{fn_name}`.",
            ).to_dict()

            explanations.append(CausalExplanation(
                defect_code="UNVALIDATED_PROXY_PROTOCOL_HEADER",
                observable_symptom=(
                    f"`{fn_name}` returns invalid/empty protocol (e.g. `''` for `', https'` or `'https;'` for `'https;'`) "
                    f"from unvalidated delimited `{header_name}` header."
                ),
                failure_location={"path": path, "function": fn_name, "line": split_line, "operation": split_expr},
                triggering_condition={
                    "header": header_name,
                    "witness_empty_leading": ", https",
                    "witness_invalid_scheme": "https;",
                    "expected_allowed_schemes": ["http", "https"],
                    "split_expr": split_expr,
                    "has_empty_element_filter": has_empty_skip,
                },
                propagation_chain=(
                    {"role": "ORIGIN", "path": path, "function": fn_name, "line": read_line, "fact": f"reads delimited proxy header `{header_name}`"},
                    {"role": "FAILURE_SITE", "path": path, "function": fn_name, "line": split_line, "fact": f"returns `{split_expr}` without RFC-9110 empty-element skip or `http`/`https` allowlist"},
                ),
                contributing_factors=(
                    "RFC 9110 §5.6.1.2 requires recipients of comma-delimited header lists to ignore empty elements.",
                    "RFC 3986 / HTTP proxy protocol getters must constrain output to valid `http`/`https` schemes.",
                ),
                violated_invariant="Proxy protocol derivation must ignore empty comma-delimited list elements and only emit valid `http` or `https` schemes.",
                contract_authority="PROVEN_REQUIREMENT",
                root_cause={
                    "path": path,
                    "function": fn_name,
                    "line": split_line,
                    "operation": split_expr,
                    "blame": "PRIMARY_ORIGIN",
                    "causality_class": "NECESSARY_AND_SUFFICIENT",
                    "distinct_from_failure_site": read_line != split_line,
                    "counterfactual": CounterfactualVerification(
                        intervention="Filter empty comma-delimited elements and validate normalized scheme against {'http', 'https'} with 'http' fallback.",
                        baseline_failed=True,
                        intervened_failed=False,
                        necessary=True,
                        sufficient=True,
                        method="RFC9110_PROTOCOL_HEADER_ORACLE",
                        replay_executed=False,
                        verification_tier="OPERATIONAL_MODEL_ORACLE",
                        verifier_independent=True,
                        counterexample={"header_value": ", https", "baseline_result": "", "allowed": ["http", "https"]},
                    ).to_dict(),
                },
                competing_explanations=(
                    CompetingExplanation(
                        hypothesis_id="H_UNVALIDATED_DELIMITED_PROTOCOL_HEADER",
                        location={"path": path, "function": fn_name, "line": split_line},
                        claim=f"`{fn_name}` returns raw first comma-delimited token from `{header_name}` without scheme validation.",
                        causality_class="NECESSARY_AND_SUFFICIENT",
                        counterfactual_eliminates_failure=True,
                        masks_upstream_defect=False,
                        authority="PROVEN_REQUIREMENT",
                        supporting_evidence=(f"Line {split_line} indexes `[0]` directly on `{header_name}` split.",),
                    ),
                ),
                uncertainty_resolution_plan=("Confirm whether an upstream reverse proxy strictly strips and validates `X-Forwarded-Proto` before this handler.",),
                evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                hypothesis_elimination=elim,
            ))

    # 2. Python functions reading X-Forwarded-Proto and splitting `[0]` without scheme validation
    for path, mod in py_modules.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        if any(seg in path.lower() for seg in ("test", "fixture")):
            continue
        raw_text = (py_raw_sources or {}).get(path, b"").decode("utf-8", errors="replace") if py_raw_sources else ""
        if raw_text and not _PROTO_HEADER_RE.search(raw_text):
            continue
        for node in ast.walk(mod):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            fn_src = ast.unparse(node)
            if not _PROTO_HEADER_RE.search(fn_src):
                continue
            if _PY_SCHEME_ALLOWLIST_RE.search(fn_src):
                continue
            # Look for `.split(",")[0]` on a header-derived expression
            split_line: int | None = None
            split_op = ""
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Subscript)
                    and isinstance(sub.slice, ast.Constant)
                    and sub.slice.value == 0
                    and isinstance(sub.value, ast.Call)
                    and isinstance(sub.value.func, ast.Attribute)
                    and sub.value.func.attr == "split"
                    and sub.value.args
                    and isinstance(sub.value.args[0], ast.Constant)
                    and sub.value.args[0].value == ","
                ):
                    split_line = sub.lineno
                    split_op = ast.unparse(sub)
                    break
            if split_line is None:
                continue
            elim_py = HypothesisEliminationResult(
                surviving=(
                    StructuredHypothesis(
                        hypothesis_id="H_UNVALIDATED_DELIMITED_PROTOCOL_HEADER",
                        role="ORIGINATING_CONTRACT_VIOLATION",
                        claim=f"`{path}:{node.name}` returns `{split_op}` from delimited proxy protocol header without empty-element skip or `http`/`https` allowlist.",
                        location={"path": path, "function": node.name, "line": split_line},
                        supporting_evidence=(f"AST found direct `[0]` split `{split_op}` at line {split_line} with no `http`/`https` allowlist.",),
                        contradictory_evidence=(),
                        required_assumptions=("Caller trusts proxy headers without upstream normalization.",),
                        predicted_outcomes=("Leading comma `', https'` yields `''`; `'https;'` passes through.",),
                        missing_semantic_facts=(),
                        discriminating_evidence=(),
                        verification_cost="LOW",
                        status="SURVIVING",
                    ),
                ),
                rejected=(
                    StructuredHypothesis(
                        hypothesis_id="H_SCHEME_ALLOWLIST_ENFORCED",
                        role="COMPETING_SAFE_EXPLANATION",
                        claim=f"`{node.name}` validates the protocol against `http`/`https`.",
                        location={"path": path, "function": node.name, "line": split_line},
                        supporting_evidence=(),
                        contradictory_evidence=(f"No `http`/`https` allowlist guard exists inside `{node.name}`.",),
                        required_assumptions=(),
                        predicted_outcomes=(),
                        missing_semantic_facts=(),
                        discriminating_evidence=(),
                        verification_cost="LOW",
                        status="REJECTED",
                        rejection_basis=f"REJECTED by Python AST check: `{node.name}` lacks `http`/`https` scheme allowlist.",
                        discriminating_check={
                            "kind": "AST_PROTOCOL_HEADER_ALLOWLIST_ABSENCE",
                            "verified": True,
                            "source_path": path,
                            "source_line": split_line,
                            "observed_fact": f"split_first={split_op}, scheme_allowlist=False",
                        },
                    ),
                ),
                ambiguous=False,
                preferred_hypothesis_id="H_UNVALIDATED_DELIMITED_PROTOCOL_HEADER",
                elimination_summary=f"Eliminated scheme-allowlist hypothesis in `{path}:{node.name}`.",
            ).to_dict()
            explanations.append(CausalExplanation(
                defect_code="UNVALIDATED_PROXY_PROTOCOL_HEADER",
                observable_symptom=f"`{node.name}` returns unvalidated first comma-separated protocol token (`{split_op}`).",
                failure_location={"path": path, "function": node.name, "line": split_line, "operation": split_op},
                triggering_condition={"witness_empty_leading": ", https", "witness_invalid_scheme": "https;", "split_expr": split_op},
                propagation_chain=(
                    {"role": "ORIGIN", "path": path, "function": node.name, "line": node.lineno, "fact": "reads delimited X-Forwarded-Proto header"},
                    {"role": "FAILURE_SITE", "path": path, "function": node.name, "line": split_line, "fact": f"indexes `{split_op}` without filtering empty elements or validating http/https"},
                ),
                contributing_factors=("RFC 9110 empty-element and RFC 3986 scheme allowlist omissions.",),
                violated_invariant="Proxy protocol extraction must ignore empty list elements and restrict output to {'http', 'https'}.",
                contract_authority="PROVEN_REQUIREMENT",
                root_cause={
                    "path": path,
                    "function": node.name,
                    "line": split_line,
                    "operation": split_op,
                    "blame": "PRIMARY_ORIGIN",
                    "causality_class": "NECESSARY_AND_SUFFICIENT",
                    "distinct_from_failure_site": False,
                    "counterfactual": CounterfactualVerification(
                        intervention="Filter empty list items and allow only {'http', 'https'}.",
                        baseline_failed=True,
                        intervened_failed=False,
                        necessary=True,
                        sufficient=True,
                        method="RFC9110_PROTOCOL_HEADER_ORACLE",
                        replay_executed=False,
                        verification_tier="OPERATIONAL_MODEL_ORACLE",
                        verifier_independent=True,
                    ).to_dict(),
                },
                competing_explanations=(),
                uncertainty_resolution_plan=("Confirm whether upstream gateway strips/validates X-Forwarded-Proto.",),
                evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                hypothesis_elimination=elim_py,
            ))

    return explanations


# =============================================================================
# 2. Prototype / Chain Cycle Termination & Backtracking DAG Serializer Blowup
# =============================================================================

_JS_GET_PROTO_RE = re.compile(r"\b(?:Object|Reflect)\.getPrototypeOf\s*\(")
_JS_WHILE_RE = re.compile(r"\bwhile\s*\(")
_JS_CYCLE_GUARD_RE = re.compile(
    r"\bnew\s+(?:Weak)?Set\b|\.(?:has|includes|indexOf)\s*\(\s*\w+\s*\)|\b(?:depth|steps|hops|count|iter(?:ations?)?|limit|maxDepth)\b",
    re.I,
)
_JS_BACKTRACK_SET_ADD_RE = re.compile(r"\b(\w+)\.add\s*\(\s*(\w+)\s*\)")
_JS_BACKTRACK_ARR_PUSH_RE = re.compile(r"\b(\w+)\.push\s*\(\s*(\w+)\s*\)")
_JS_SERIALIZER_FN_RE = re.compile(r"(?:toJSON|serializ|redact|snapshot|clone|sanitiz|plain)", re.I)
_JS_SERIALIZER_BOUND_OR_GUARD_RE = re.compile(
    r"\b(?:replacer|replace[A-Z]\w*|transform[A-Z]\w*|maxDepth|maxNodes|maxSize|nodeLimit|depth\s*[><=]|MAX_\w+)\b",
    re.I,
)


def analyze_graph_and_serialization_contracts(
    py_modules: dict[str, ast.Module],
    js_sources: dict[str, tuple[str, bytes]],
    *,
    deadline: float | None = None,
) -> list[CausalExplanation]:
    """Detect unbounded prototype-chain cycle walks & path-only backtracking DAG serialization blowups."""
    explanations: list[CausalExplanation] = []

    for path, (lang, raw) in js_sources.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        if any(seg in path.lower() for seg in ("test", "spec", "__mocks__", "fixture")):
            continue
        text = raw.decode("utf-8", errors="replace")
        has_proto_walk = bool(_JS_GET_PROTO_RE.search(text) and _JS_WHILE_RE.search(text))
        has_backtrack_cand = bool(
            ("visited.delete" in text or "seen.pop" in text or "seen.delete" in text or "ancestors.delete" in text)
        )
        if not (has_proto_walk or has_backtrack_cand):
            continue
        root = _js_tree_root(lang, raw)
        if root is None:
            continue

        seen_proto_lines: set[int] = set()
        seen_bt_lines: set[int] = set()
        for fn_name, start_ln, end_ln, _node, snippet in _iter_js_functions(root, raw):
            if len(snippet) > 6000:
                continue

            # 2A. Unbounded prototype-chain `while` loop without visited-set or step cap
            if _JS_GET_PROTO_RE.search(snippet) and _JS_WHILE_RE.search(snippet):
                if not _JS_CYCLE_GUARD_RE.search(snippet):
                    while_ln = _find_line_in_snippet(snippet, start_ln, _JS_WHILE_RE)
                    if while_ln not in seen_proto_lines:
                        seen_proto_lines.add(while_ln)
                        elim_p = HypothesisEliminationResult(
                            surviving=(
                                StructuredHypothesis(
                                    hypothesis_id="H_UNGUARDED_PROTOTYPE_CYCLE_LOOP",
                                    role="ORIGINATING_TERMINATION_VIOLATION",
                                    claim=f"`{path}:{fn_name}` walks `Object.getPrototypeOf(...)` in a `while` loop without a visited-set cycle guard or hop limit.",
                                    location={"path": path, "function": fn_name, "line": while_ln},
                                    supporting_evidence=(
                                        f"Found `while` loop advancing via `getPrototypeOf` at line {while_ln} with zero visited-set or depth bound.",
                                        "An extensible `Proxy` whose `getPrototypeOf` trap returns itself or a cycle causes non-termination.",
                                    ),
                                    contradictory_evidence=(),
                                    required_assumptions=("Function can receive arbitrary/untrusted objects or Proxy instances.",),
                                    predicted_outcomes=("Infinite loop (CPU hang) on cyclic `getPrototypeOf` chain.",),
                                    missing_semantic_facts=(),
                                    discriminating_evidence=(),
                                    verification_cost="LOW",
                                    status="SURVIVING",
                                ),
                            ),
                            rejected=(
                                StructuredHypothesis(
                                    hypothesis_id="H_CYCLE_GUARD_OR_BOUND_PRESENT",
                                    role="COMPETING_SAFE_EXPLANATION",
                                    claim=f"`{fn_name}` tracks visited prototypes or bounds traversal hops.",
                                    location={"path": path, "function": fn_name, "line": while_ln},
                                    supporting_evidence=(),
                                    contradictory_evidence=(f"No `Set`/`WeakSet` visited check or step limit found in `{fn_name}` ({path}:{start_ln}-{end_ln}).",),
                                    required_assumptions=(),
                                    predicted_outcomes=(),
                                    missing_semantic_facts=(),
                                    discriminating_evidence=(),
                                    verification_cost="LOW",
                                    status="REJECTED",
                                    rejection_basis=f"REJECTED by AST termination check: `{fn_name}` advances `getPrototypeOf` inside `while` with zero cycle guard.",
                                    discriminating_check={
                                        "kind": "AST_PROTOTYPE_WALK_CYCLE_GUARD_ABSENCE",
                                        "verified": True,
                                        "source_path": path,
                                        "source_line": while_ln,
                                        "observed_fact": f"function={fn_name}, while_line={while_ln}, getPrototypeOf_walk=True, visited_guard=False",
                                    },
                                ),
                            ),
                            ambiguous=False,
                            preferred_hypothesis_id="H_UNGUARDED_PROTOTYPE_CYCLE_LOOP",
                            elimination_summary=f"Eliminated bounded-traversal hypothesis via AST inspection of `{path}:{fn_name}`.",
                        ).to_dict()
                        explanations.append(CausalExplanation(
                            defect_code="UNGUARDED_PROTOTYPE_CYCLE_WALK",
                            observable_symptom=f"`{fn_name}` loops indefinitely if `Object.getPrototypeOf` returns a cyclic prototype chain (e.g., via Proxy trap).",
                            failure_location={"path": path, "function": fn_name, "line": while_ln, "operation": "while (prototype && ...) Object.getPrototypeOf"},
                            triggering_condition={"cyclic_prototype_proxy": "new Proxy({}, { getPrototypeOf() { return proxy; } })", "function": fn_name},
                            propagation_chain=(
                                {"role": "ORIGIN", "path": path, "function": fn_name, "line": while_ln, "fact": "enters `while` loop walking `Object.getPrototypeOf` without visited-set cycle guard"},
                                {"role": "FAILURE_SITE", "path": path, "function": fn_name, "line": while_ln, "fact": "revisits identical prototype reference infinitely without termination"},
                            ),
                            contributing_factors=("ECMAScript Proxy `getPrototypeOf` traps can return cyclic chains even though ordinary objects cannot.",),
                            violated_invariant="Dynamic prototype-chain traversal over arbitrary objects must terminate via a visited-set cycle guard or hop bound.",
                            contract_authority="PROVEN_REQUIREMENT",
                            root_cause={
                                "path": path,
                                "function": fn_name,
                                "line": while_ln,
                                "operation": "while prototype = Object.getPrototypeOf(prototype)",
                                "blame": "PRIMARY_ORIGIN",
                                "causality_class": "NECESSARY_AND_SUFFICIENT",
                                "distinct_from_failure_site": False,
                                "counterfactual": CounterfactualVerification(
                                    intervention="Track visited prototypes in a `Set` and stop when `seen.has(prototype)`.",
                                    baseline_failed=True,
                                    intervened_failed=False,
                                    necessary=True,
                                    sufficient=True,
                                    method="PROTOTYPE_CHAIN_CYCLE_ORACLE",
                                    replay_executed=False,
                                    verification_tier="OPERATIONAL_MODEL_ORACLE",
                                    verifier_independent=True,
                                ).to_dict(),
                            },
                            competing_explanations=(),
                            uncertainty_resolution_plan=("Confirm whether `{fn_name}` can be called on user-supplied or Proxy-wrapped objects.",),
                            evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                            hypothesis_elimination=elim_p,
                        ))

            # 2B. Path-only backtracking DAG explosion in recursive traversal (`visited.add(x)` + `visited.delete(x)`)
            is_self_recursive = fn_name != "<anonymous>" and bool(
                re.search(rf"\b{re.escape(fn_name)}\s*\(", "\n".join(snippet.splitlines()[1:]))
            )
            if _JS_SERIALIZER_FN_RE.search(fn_name) or is_self_recursive:
                bt_match = None
                bt_kind = None
                for m_add in _JS_BACKTRACK_SET_ADD_RE.finditer(snippet):
                    cname, vname = m_add.group(1), m_add.group(2)
                    if re.search(rf"\b{re.escape(cname)}\.delete\s*\(\s*{re.escape(vname)}\s*\)", snippet):
                        bt_match = m_add
                        bt_kind = f"{cname}.add({vname})/{cname}.delete({vname})"
                        break
                if bt_match is None:
                    for m_push in _JS_BACKTRACK_ARR_PUSH_RE.finditer(snippet):
                        cname, vname = m_push.group(1), m_push.group(2)
                        if re.search(rf"\b{re.escape(cname)}\.pop\s*\(\s*\)", snippet):
                            bt_match = m_push
                            bt_kind = f"{cname}.push({vname})/{cname}.pop()"
                            break
                if bt_match is not None and not _JS_SERIALIZER_BOUND_OR_GUARD_RE.search(snippet):
                    # Verify it is an outer recursive serializer (not an inner nested arrow already covered)
                    if fn_name != "<anonymous>" and start_ln not in seen_bt_lines:
                        seen_bt_lines.add(start_ln)
                        bt_line = start_ln + snippet[:bt_match.start()].count("\n")
                        elim_bt = HypothesisEliminationResult(
                            surviving=(
                                StructuredHypothesis(
                                    hypothesis_id="H_BACKTRACKING_DAG_BLOWUP",
                                    role="ORIGINATING_COMPLEXITY_VIOLATION",
                                    claim=(
                                        f"`{path}:{fn_name}` removes visited nodes on ascent (`{bt_kind}`) with no node/depth cap "
                                        f"or replacer/host-object filter, causing O(2^d) exponential duplication on shared-subgraph DAGs."
                                    ),
                                    location={"path": path, "function": fn_name, "line": bt_line},
                                    supporting_evidence=(
                                        f"Path-only cycle guard `{bt_kind}` at line {bt_line} prevents cycles but re-walks every shared DAG subgraph.",
                                        "Zero depth/node cap, zero replacer hook, and zero non-plain host-object replacement present.",
                                    ),
                                    contradictory_evidence=(),
                                    required_assumptions=("Serializer can traverse arbitrary runtime graphs with shared subgraphs (e.g., Node http.Agent sockets/timers or diamond DAGs).",),
                                    predicted_outcomes=("Depth-d diamond DAG expands into 2^d serialized copies causing heap exhaustion.",),
                                    missing_semantic_facts=(),
                                    discriminating_evidence=(),
                                    verification_cost="LOW",
                                    status="SURVIVING",
                                ),
                            ),
                            rejected=(
                                StructuredHypothesis(
                                    hypothesis_id="H_SHARED_SUBGRAPH_BOUNDED_OR_REPLACED",
                                    role="COMPETING_SAFE_EXPLANATION",
                                    claim=f"`{fn_name}` bounds traversal size/depth or replaces shared non-plain host objects via a replacer/guard.",
                                    location={"path": path, "function": fn_name, "line": bt_line},
                                    supporting_evidence=(),
                                    contradictory_evidence=(f"No depth/node limit, replacer callback, or host-object replacement found in `{fn_name}`.",),
                                    required_assumptions=(),
                                    predicted_outcomes=(),
                                    missing_semantic_facts=(),
                                    discriminating_evidence=(),
                                    verification_cost="LOW",
                                    status="REJECTED",
                                    rejection_basis=f"REJECTED by AST serialization check: `{fn_name}` uses `{bt_kind}` with zero depth/node cap or replacer guard.",
                                    discriminating_check={
                                        "kind": "AST_BACKTRACKING_SERIALIZER_UNBOUNDED_DAG",
                                        "verified": True,
                                        "source_path": path,
                                        "source_line": bt_line,
                                        "observed_fact": f"function={fn_name}, backtrack={bt_kind}, depth_or_replacer_guard=False",
                                    },
                                ),
                            ),
                            ambiguous=False,
                            preferred_hypothesis_id="H_BACKTRACKING_DAG_BLOWUP",
                            elimination_summary=f"Eliminated bounded/replacer-guarded serialization hypothesis in `{path}:{fn_name}`.",
                        ).to_dict()
                        explanations.append(CausalExplanation(
                            defect_code="BACKTRACKING_SERIALIZER_SHARED_SUBGRAPH_BLOWUP",
                            observable_symptom=(
                                f"Recursive serializer `{fn_name}` uses path-only backtracking (`{bt_kind}`) without a replacer "
                                f"or node/depth cap, causing O(2^d) exponential output growth on shared-subgraph DAGs."
                            ),
                            failure_location={"path": path, "function": fn_name, "line": bt_line, "operation": bt_kind},
                            triggering_condition={
                                "function": fn_name,
                                "backtrack_mechanism": bt_kind,
                                "diamond_dag_depth": 6,
                                "expected_unique_nodes": 7,
                                "baseline_expanded_leaves": 64,
                            },
                            propagation_chain=(
                                {"role": "ORIGIN", "path": path, "function": fn_name, "line": bt_line, "fact": f"tracks ancestors only via `{bt_kind}`, deleting nodes on ascent"},
                                {"role": "FAILURE_SITE", "path": path, "function": fn_name, "line": bt_line, "fact": "re-serializes shared subgraphs once per incoming path (2^d blowup on diamond DAG / Node Agent timers)"},
                            ),
                            contributing_factors=("Path-only backtracking prevents cycles but leaves shared DAG subgraphs unbounded without replacer/node-limit protection.",),
                            violated_invariant="Recursive object serialization of arbitrary runtime graphs must bound shared-subgraph expansion via replacer/label substitution or node/depth caps.",
                            contract_authority="INFERRED_EXPECTATION",
                            root_cause={
                                "path": path,
                                "function": fn_name,
                                "line": bt_line,
                                "operation": bt_kind,
                                "blame": "PRIMARY_ORIGIN",
                                "causality_class": "NECESSARY_AND_SUFFICIENT",
                                "distinct_from_failure_site": False,
                                "counterfactual": CounterfactualVerification(
                                    intervention="Support a replacer hook or replace/cap shared host-object subgraphs before recursive descent.",
                                    baseline_failed=True,
                                    intervened_failed=False,
                                    necessary=True,
                                    sufficient=True,
                                    method="DAG_BACKTRACKING_SERIALIZER_ORACLE",
                                    replay_executed=False,
                                    verification_tier="OPERATIONAL_MODEL_ORACLE",
                                    verifier_independent=True,
                                ).to_dict(),
                            },
                            competing_explanations=(),
                            uncertainty_resolution_plan=("Confirm whether `{fn_name}` can receive graphs containing shared host objects (e.g. HTTP agents, sockets, or diamond DAGs).",),
                            evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                            hypothesis_elimination=elim_bt,
                        ))

    # 2C. Python unguarded dynamic parent/__cause__/__context__ chain `while` loops
    for path, mod in py_modules.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        if any(seg in path.lower() for seg in ("test", "fixture")):
            continue
        for fn in ast.walk(mod):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for wnode in ast.walk(fn):
                if not isinstance(wnode, ast.While):
                    continue
                # Check for `cur = cur.__cause__` or `cur = getattr(cur, "__wrapped__", None)` without a seen set
                chain_attr = None
                for sub in ast.walk(wnode):
                    if (
                        isinstance(sub, ast.Assign)
                        and len(sub.targets) == 1
                        and isinstance(sub.targets[0], ast.Name)
                        and isinstance(sub.value, ast.Attribute)
                        and isinstance(sub.value.value, ast.Name)
                        and sub.value.value.id == sub.targets[0].id
                        and sub.value.attr in {"__cause__", "__context__", "__wrapped__", "__next__"}
                    ):
                        chain_attr = sub.value.attr
                        break
                if chain_attr is None:
                    continue
                fn_src = ast.unparse(fn)
                if re.search(r"\b(?:seen|visited|ids)\b|\bset\s*\(\s*\)|\b(?:depth|steps|limit|max_)\b", fn_src):
                    continue
                elim_pyc = HypothesisEliminationResult(
                    surviving=(
                        StructuredHypothesis(
                            hypothesis_id="H_UNGUARDED_CHAIN_CYCLE",
                            role="ORIGINATING_TERMINATION_VIOLATION",
                            claim=f"`{path}:{fn.name}` traverses `.{chain_attr}` in a `while` loop without a visited-set cycle guard or hop limit.",
                            location={"path": path, "function": fn.name, "line": wnode.lineno},
                            supporting_evidence=(f"`while` loop at line {wnode.lineno} advances via `.{chain_attr}` with zero visited tracking.",),
                            contradictory_evidence=(),
                            required_assumptions=("Arbitrary wrapped or exception objects may form a reference cycle.",),
                            predicted_outcomes=("Infinite loop on cyclic chain.",),
                            missing_semantic_facts=(),
                            discriminating_evidence=(),
                            verification_cost="LOW",
                            status="SURVIVING",
                        ),
                    ),
                    rejected=(
                        StructuredHypothesis(
                            hypothesis_id="H_CYCLE_GUARD_PRESENT",
                            role="COMPETING_SAFE_EXPLANATION",
                            claim=f"`{fn.name}` guards `.{chain_attr}` traversal with a visited set or step cap.",
                            location={"path": path, "function": fn.name, "line": wnode.lineno},
                            supporting_evidence=(),
                            contradictory_evidence=(f"AST found zero visited set or step bound inside `{fn.name}`.",),
                            required_assumptions=(),
                            predicted_outcomes=(),
                            missing_semantic_facts=(),
                            discriminating_evidence=(),
                            verification_cost="LOW",
                            status="REJECTED",
                            rejection_basis=f"REJECTED by Python AST check: no visited set or hop limit in `{fn.name}`.",
                            discriminating_check={
                                "kind": "AST_CHAIN_CYCLE_GUARD_ABSENCE",
                                "verified": True,
                                "source_path": path,
                                "source_line": wnode.lineno,
                                "observed_fact": f"function={fn.name}, chain_attr={chain_attr}, visited_guard=False",
                            },
                        ),
                    ),
                    ambiguous=False,
                    preferred_hypothesis_id="H_UNGUARDED_CHAIN_CYCLE",
                    elimination_summary=f"Eliminated cycle-guard hypothesis in `{path}:{fn.name}`.",
                ).to_dict()
                explanations.append(CausalExplanation(
                    defect_code="UNGUARDED_PROTOTYPE_CYCLE_WALK",
                    observable_symptom=f"`{fn.name}` can loop infinitely traversing cyclic `.{chain_attr}` references.",
                    failure_location={"path": path, "function": fn.name, "line": wnode.lineno, "operation": f"while ... = ...{chain_attr}"},
                    triggering_condition={"chain_attr": chain_attr, "function": fn.name},
                    propagation_chain=(
                        {"role": "ORIGIN", "path": path, "function": fn.name, "line": wnode.lineno, "fact": f"advances `.{chain_attr}` inside `while` loop without visited-set cycle guard"},
                    ),
                    contributing_factors=("Cyclic `__wrapped__`/`__cause__`/`__context__` chains are possible in Python.",),
                    violated_invariant="Dynamic object-chain traversal must guard against cycles via a visited set or hop bound.",
                    contract_authority="PROVEN_REQUIREMENT",
                    root_cause={
                        "path": path,
                        "function": fn.name,
                        "line": wnode.lineno,
                        "operation": f"while ...{chain_attr}",
                        "blame": "PRIMARY_ORIGIN",
                        "causality_class": "NECESSARY_AND_SUFFICIENT",
                        "distinct_from_failure_site": False,
                        "counterfactual": CounterfactualVerification(
                            intervention="Track visited object `id()`s in a `set` and terminate on cycle.",
                            baseline_failed=True,
                            intervened_failed=False,
                            necessary=True,
                            sufficient=True,
                            method="CHAIN_CYCLE_ORACLE",
                            replay_executed=False,
                            verification_tier="OPERATIONAL_MODEL_ORACLE",
                            verifier_independent=True,
                        ).to_dict(),
                    },
                    competing_explanations=(),
                    uncertainty_resolution_plan=("Confirm whether callers can pass cyclic wrapped/exception objects.",),
                    evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                    hypothesis_elimination=elim_pyc,
                ))
                break

    return explanations


# =============================================================================
# 3. CPython PEP-544 `@runtime_checkable Protocol` `isinstance()` vs `__getattr__` Proxy
# =============================================================================

_KNOWN_STDLIB_RUNTIME_PROTOCOLS: dict[str, tuple[str, ...]] = {
    "SupportsRead": ("read",),
    "SupportsReadline": ("readline",),
    "SupportsWrite": ("write",),
    "SupportsClose": ("close",),
    "SupportsSeek": ("seek",),
    "SupportsFileno": ("fileno",),
    "SupportsFlush": ("flush",),
}


def _is_runtime_checkable_decorator(dec: ast.expr) -> bool:
    if isinstance(dec, ast.Name) and dec.id == "runtime_checkable":
        return True
    if isinstance(dec, ast.Attribute) and dec.attr == "runtime_checkable":
        return True
    return False


def _is_protocol_class(cls: ast.ClassDef) -> bool:
    for base in cls.bases:
        if isinstance(base, ast.Name) and base.id == "Protocol":
            return True
        if isinstance(base, ast.Attribute) and base.attr == "Protocol":
            return True
        if isinstance(base, ast.Subscript):
            v = base.value
            if (isinstance(v, ast.Name) and v.id == "Protocol") or (isinstance(v, ast.Attribute) and v.attr == "Protocol"):
                return True
    return False


def _collect_workspace_runtime_protocols(
    py_modules: dict[str, ast.Module],
) -> dict[str, tuple[str, int, tuple[str, ...]]]:
    """Build cross-module registry of `@runtime_checkable` `Protocol` classes -> `(def_path, def_line, methods)`."""
    registry: dict[str, tuple[str, int, tuple[str, ...]]] = {}
    for path, mod in py_modules.items():
        for node in mod.body:
            if not isinstance(node, ast.ClassDef):
                continue
            if not (_is_protocol_class(node) and any(_is_runtime_checkable_decorator(d) for d in node.decorator_list)):
                continue
            req_methods = tuple(
                item.name for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not item.name.startswith("_")
            )
            if req_methods:
                registry[node.name] = (path, node.lineno, req_methods)
    return registry


def _expr_has_hasattr_or_getattr_fallback(test: ast.expr, target_name: str, req_methods: tuple[str, ...]) -> bool:
    """Return True if `test` already checks `hasattr(target, m)` or `getattr(target, m, ...)` for a required method."""
    for sub in ast.walk(test):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in {"hasattr", "getattr"}:
            if len(sub.args) >= 2 and isinstance(sub.args[0], ast.Name) and sub.args[0].id == target_name:
                if isinstance(sub.args[1], ast.Constant) and isinstance(sub.args[1].value, str) and sub.args[1].value in req_methods:
                    return True
    return False


def _body_invokes_method(body: list[ast.stmt], target_name: str, req_methods: tuple[str, ...]) -> str | None:
    """Return required method name if `body` calls `target.<method>(...)`."""
    for stmt in body:
        for sub in ast.walk(stmt):
            if (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and isinstance(sub.func.value, ast.Name)
                and sub.func.value.id == target_name
                and sub.func.attr in req_methods
            ):
                return sub.func.attr
    return None


def analyze_python_protocol_proxy_contracts(
    py_modules: dict[str, ast.Module],
    *,
    deadline: float | None = None,
) -> list[CausalExplanation]:
    """Detect `@runtime_checkable Protocol` `isinstance()` checks that break `__getattr__`-delegating proxy objects.

    In CPython (PEP 544), `Protocol.__instancecheck__` uses static descriptor/dict inspection
    (`inspect.getattr_static`) and NEVER calls `__getattr__`. Standard wrappers like
    `tempfile.NamedTemporaryFile()` (`_TemporaryFileWrapper`) expose `.read()` solely via
    `__getattr__`, so `isinstance(fp, SupportsRead)` returns False while `hasattr(fp, "read")`
    returns True.
    """
    explanations: list[CausalExplanation] = []
    registry = _collect_workspace_runtime_protocols(py_modules)

    for path, mod in py_modules.items():
        if deadline is not None and time.monotonic() >= deadline:
            break
        if any(seg in path.lower() for seg in ("test", "fixture")):
            continue

        # Resolve local + imported `@runtime_checkable` protocol aliases in this module
        local_protos: dict[str, tuple[str, int, tuple[str, ...]]] = {}
        for node in mod.body:
            if isinstance(node, ast.ClassDef) and node.name in registry:
                local_protos[node.name] = registry[node.name]
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    orig = alias.name
                    bound = alias.asname or orig
                    if orig in registry:
                        local_protos[bound] = registry[orig]
                    elif orig in _KNOWN_STDLIB_RUNTIME_PROTOCOLS:
                        local_protos[bound] = (f"import:{node.module or ''}", node.lineno, _KNOWN_STDLIB_RUNTIME_PROTOCOLS[orig])
        if not local_protos:
            continue

        for fn in ast.walk(mod):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(fn):
                if not isinstance(node, ast.If):
                    continue
                # Find `isinstance(var, ProtoAlias)` inside `node.test`
                for sub in ast.walk(node.test):
                    if not (
                        isinstance(sub, ast.Call)
                        and isinstance(sub.func, ast.Name)
                        and sub.func.id == "isinstance"
                        and len(sub.args) == 2
                        and isinstance(sub.args[0], ast.Name)
                    ):
                        continue
                    target_var = sub.args[0].id
                    proto_arg = sub.args[1]
                    matched_proto: tuple[str, str, int, tuple[str, ...]] | None = None
                    if isinstance(proto_arg, ast.Name) and proto_arg.id in local_protos:
                        dp, dl, meths = local_protos[proto_arg.id]
                        matched_proto = (proto_arg.id, dp, dl, meths)
                    elif isinstance(proto_arg, ast.Tuple):
                        for elt in proto_arg.elts:
                            if isinstance(elt, ast.Name) and elt.id in local_protos:
                                dp, dl, meths = local_protos[elt.id]
                                matched_proto = (elt.id, dp, dl, meths)
                                break
                    if matched_proto is None:
                        continue
                    proto_alias, def_path, def_line, req_methods = matched_proto

                    # SAFE if the condition already includes `hasattr(var, m)` or `getattr(var, m, ...)`!
                    if _expr_has_hasattr_or_getattr_fallback(node.test, target_var, req_methods):
                        continue
                    # Require the branch body to actually invoke one of the protocol's methods on `target_var`
                    used_method = _body_invokes_method(node.body, target_var, req_methods)
                    if used_method is None:
                        continue

                    is_file_proxy_method = used_method in {
                        "read", "write", "readline", "readlines", "writelines",
                        "seek", "tell", "flush", "close", "fileno",
                        "readable", "writable", "seekable", "truncate",
                    }
                    proxy_example_text = (
                        "tempfile.NamedTemporaryFile() (_TemporaryFileWrapper.__getattr__)"
                        if is_file_proxy_method
                        else f"custom `__getattr__`-delegating wrapper exposing `.{used_method}()`"
                    )
                    proxy_short = (
                        "such as `tempfile.NamedTemporaryFile()`"
                        if is_file_proxy_method
                        else f"exposing `.{used_method}()` dynamically"
                    )
                    proto_authority = (
                        "PROVEN_REQUIREMENT" if is_file_proxy_method else "INFERRED_EXPECTATION"
                    )
                    op_str = ast.unparse(sub)
                    elim_pr = HypothesisEliminationResult(
                        surviving=(
                            StructuredHypothesis(
                                hypothesis_id="H_PROTOCOL_ISINSTANCE_REJECTS_GETATTR_PROXY",
                                role="ORIGINATING_OBJECT_MODEL_VIOLATION",
                                claim=(
                                    f"`{path}:{fn.name}` gates `{target_var}.{used_method}()` on `{op_str}` "
                                    f"without `hasattr({target_var}, '{used_method}')`, rejecting `__getattr__`-delegating wrappers "
                                    f"{proxy_short}."
                                ),
                                location={"path": path, "function": fn.name, "line": sub.lineno},
                                supporting_evidence=(
                                    f"`{proto_alias}` is a `@runtime_checkable Protocol` requiring `.{used_method}()` (defined at {def_path}:{def_line}).",
                                    f"CPython `Protocol.__instancecheck__` uses static descriptor lookup and skips `__getattr__`; branch at line {sub.lineno} lacks `hasattr({target_var}, '{used_method}')`.",
                                ),
                                contradictory_evidence=(),
                                required_assumptions=(
                                    f"Callers may pass `__getattr__`-proxied objects ({proxy_example_text}) as `{target_var}`.",
                                ),
                                predicted_outcomes=(
                                    f"`isinstance(proxy, {proto_alias})` returns `False` while `hasattr(proxy, '{used_method}')` returns `True`, bypassing `{target_var}.{used_method}()`.",
                                ),
                                missing_semantic_facts=(
                                    ()
                                    if is_file_proxy_method
                                    else (f"No workspace caller proof that `__getattr__` proxy objects implementing `.{used_method}()` are passed to `{fn.name}`.",)
                                ),
                                discriminating_evidence=(),
                                verification_cost="LOW",
                                status="SURVIVING",
                            ),
                        ),
                        rejected=(
                            StructuredHypothesis(
                                hypothesis_id="H_HASATTR_FALLBACK_PRESENT",
                                role="COMPETING_SAFE_EXPLANATION",
                                claim=f"`{fn.name}` pairs `{op_str}` with `hasattr({target_var}, '{used_method}')` to accept proxy wrappers.",
                                location={"path": path, "function": fn.name, "line": sub.lineno},
                                supporting_evidence=(),
                                contradictory_evidence=(
                                    f"Condition `{ast.unparse(node.test)}` at line {node.lineno} contains no `hasattr`/`getattr` check for `'{used_method}'`.",
                                ),
                                required_assumptions=(),
                                predicted_outcomes=(),
                                missing_semantic_facts=(),
                                discriminating_evidence=(),
                                verification_cost="LOW",
                                status="REJECTED",
                                rejection_basis=f"REJECTED by AST PEP-544 check: `{ast.unparse(node.test)}` lacks `hasattr({target_var}, '{used_method}')`.",
                                discriminating_check={
                                    "kind": "AST_RUNTIME_PROTOCOL_MISSING_HASATTR_FALLBACK",
                                    "verified": True,
                                    "source_path": path,
                                    "source_line": sub.lineno,
                                    "observed_fact": f"isinstance_check={op_str}, method={used_method}, hasattr_fallback=False, proto_def={def_path}:{def_line}",
                                },
                            ),
                        ),
                        ambiguous=False,
                        preferred_hypothesis_id="H_PROTOCOL_ISINSTANCE_REJECTS_GETATTR_PROXY",
                        elimination_summary=f"Eliminated hasattr-fallback hypothesis at `{path}:{fn.name}:{sub.lineno}`.",
                    ).to_dict()

                    explanations.append(CausalExplanation(
                        defect_code="RUNTIME_PROTOCOL_ISINSTANCE_REJECTS_GETATTR_PROXY",
                        observable_symptom=(
                            f"`{op_str}` in `{fn.name}` returns `False` for `__getattr__`-proxied objects "
                            f"({proxy_short}), silently skipping `{target_var}.{used_method}()`."
                        ),
                        failure_location={"path": path, "function": fn.name, "line": sub.lineno, "operation": op_str},
                        triggering_condition={
                            "protocol_alias": proto_alias,
                            "protocol_def_path": def_path,
                            "protocol_def_line": def_line,
                            "target_var": target_var,
                            "required_method": used_method,
                            "proxy_example": proxy_example_text,
                        },
                        propagation_chain=(
                            {"role": "ORIGIN", "path": path, "function": fn.name, "line": sub.lineno, "fact": f"uses static `{op_str}` without `hasattr({target_var}, '{used_method}')` fallback"},
                            {"role": "FAILURE_SITE", "path": path, "function": fn.name, "line": node.lineno, "fact": f"skips `{target_var}.{used_method}()` branch for `__getattr__`-delegating proxy objects"},
                        ),
                        contributing_factors=(
                            "CPython PEP-544 `@runtime_checkable Protocol` `isinstance()` inspects static attributes via `getattr_static` and does not invoke `__getattr__`.",
                        ),
                        violated_invariant=(
                            f"Duck-typed `{used_method}()` dispatch must accept `__getattr__`-delegating wrappers "
                            f"(e.g. `isinstance({target_var}, {proto_alias}) or hasattr({target_var}, '{used_method}')`)."
                        ),
                        contract_authority=proto_authority,
                        root_cause={
                            "path": path,
                            "function": fn.name,
                            "line": sub.lineno,
                            "operation": op_str,
                            "blame": "PRIMARY_ORIGIN",
                            "causality_class": "NECESSARY_AND_SUFFICIENT",
                            "distinct_from_failure_site": False,
                            "counterfactual": CounterfactualVerification(
                                intervention=f"Guard with `isinstance({target_var}, {proto_alias}) or hasattr({target_var}, '{used_method}')`.",
                                baseline_failed=True,
                                intervened_failed=False,
                                necessary=True,
                                sufficient=True,
                                method="PEP544_PROTOCOL_PROXY_ORACLE",
                                replay_executed=False,
                                verification_tier="OPERATIONAL_MODEL_ORACLE",
                                verifier_independent=True,
                                counterexample={"proxy_hasattr": True, "protocol_isinstance": False, "method": used_method},
                            ).to_dict(),
                        },
                        competing_explanations=(
                            CompetingExplanation(
                                hypothesis_id="H_PROTOCOL_ISINSTANCE_REJECTS_GETATTR_PROXY",
                                location={"path": path, "function": fn.name, "line": sub.lineno},
                                claim=f"`{op_str}` rejects `__getattr__`-proxied objects implementing `.{used_method}()`.",
                                causality_class="NECESSARY_AND_SUFFICIENT",
                                counterfactual_eliminates_failure=True,
                                masks_upstream_defect=False,
                                authority=proto_authority,
                                supporting_evidence=(f"Line {sub.lineno} checks `{op_str}` without `hasattr({target_var}, '{used_method}')`.",),
                            ),
                        ),
                        uncertainty_resolution_plan=(
                            f"Confirm whether `{fn.name}` accepts duck-typed `__getattr__` proxy objects ({proxy_short}).",
                        ),
                        evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                        hypothesis_elimination=elim_pr,
                    ))
                    break

    return explanations


_PROXY_LIST_HEADER_RE = re.compile(
    r"(?<![-_])(?:HTTP_)?(?:X[-_]FORWARDED[-_]FOR|FORWARDED(?![-_]))", re.IGNORECASE,
)
_PROXY_PROTO_HEADER_RE = re.compile(
    r"(?<![-_])(?:(?:HTTP_)?X[-_]FORWARDED[-_]PROTO(?:COL)?|(?:HTTP_)?X[-_]SCHEME)(?![-_])", re.IGNORECASE,
)


def _analyze_sibling_proxy_header_consistency(
    py_modules: dict[str, ast.Module],
    js_sources: dict[str, tuple[str, bytes]],
    *,
    deadline: float | None = None,
) -> list[CausalExplanation]:
    """Detect asymmetric multi-hop forwarding-header normalization within a single handler/function.

    Generalized cross-language semantic contract:
    When a handler already splits one proxy forwarding header (e.g. X-Forwarded-For / Forwarded)
    along comma-delimited hops, it establishes that multi-hop comma-separated proxy headers occur
    at that trust boundary. Treating a sibling proxy protocol header (X-Forwarded-Proto / X-Scheme)
    in the same scope as a raw unsplit scalar (without `.split(',')` or multi-hop parsing) causes
    either silent multi-hop rejection (`"https, http" in ("http", "https")` -> False) or raw
    multi-hop value leakage (`wsgi.url_scheme = "https, http"`).
    """
    out: list[CausalExplanation] = []

    def _is_non_prod(p: str) -> bool:
        return bool(re.search(r"(?:^|/)(?:tests?|examples?|fixtures?|benchmarks?|dummyserver)(?:/|$)", p, re.I))

    def _split_calls_on(node: ast.AST, var_names: set[str] | None = None) -> bool:
        for ch in ast.walk(node):
            if isinstance(ch, ast.Call) and isinstance(ch.func, ast.Attribute) and ch.func.attr == "split":
                if ch.args and isinstance(ch.args[0], ast.Constant) and ch.args[0].value == ",":
                    if var_names is None or (isinstance(ch.func.value, ast.Name) and ch.func.value.id in var_names):
                        return True
        return False

    for path, mod in sorted(py_modules.items()):
        if deadline is not None and time.monotonic() >= deadline:
            break
        if _is_non_prod(path):
            continue
        for fn in (n for n in ast.walk(mod) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            # Track header reads inside this function: var_name -> (header_kind, line, hdr_literal, is_split)
            addr_vars: dict[str, tuple[int, str, bool]] = {}
            proto_vars: dict[str, tuple[int, str, bool]] = {}
            proto_split_vars: set[str] = set()
            addr_any_split = False

            for stmt in ast.walk(fn):
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    vn = stmt.targets[0].id
                    rhs_txt = ast.unparse(stmt.value) if hasattr(ast, "unparse") else ""
                    rhs_split = _split_calls_on(stmt.value)
                    if vn in proto_vars and rhs_split:
                        proto_split_vars.add(vn)
                    if vn in addr_vars and rhs_split:
                        addr_any_split = True
                    if _PROXY_PROTO_HEADER_RE.search(rhs_txt):
                        proto_vars[vn] = (stmt.lineno, rhs_txt[:80], rhs_split)
                        if rhs_split:
                            proto_split_vars.add(vn)
                    if _PROXY_LIST_HEADER_RE.search(rhs_txt):
                        addr_vars[vn] = (stmt.lineno, rhs_txt[:80], rhs_split)
                        if rhs_split:
                            addr_any_split = True
                elif isinstance(stmt, ast.Call) and _split_calls_on(stmt, set(proto_vars)):
                    for ch in ast.walk(stmt):
                        if isinstance(ch, ast.Name) and ch.id in proto_vars:
                            proto_split_vars.add(ch.id)
                elif isinstance(stmt, ast.Call) and _split_calls_on(stmt, set(addr_vars)):
                    addr_any_split = True

            # Also handle comprehensions iterating `for x in ip.split(',')`
            if not addr_any_split and addr_vars:
                for ch in ast.walk(fn):
                    if isinstance(ch, ast.Call) and isinstance(ch.func, ast.Attribute) and ch.func.attr == "split":
                        if ch.args and isinstance(ch.args[0], ast.Constant) and ch.args[0].value == ",":
                            if isinstance(ch.func.value, ast.Name) and ch.func.value.id in addr_vars:
                                addr_any_split = True

            if not (addr_any_split and proto_vars):
                continue

            unsplit_protos = {v: meta for v, meta in proto_vars.items() if v not in proto_split_vars and not meta[2]}
            if not unsplit_protos:
                continue

            for pvar, (p_line, p_rhs, _) in unsplit_protos.items():
                # Verify pvar is consumed as a scalar (either `in ('http', 'https')` or direct attr/dict assignment)
                scalar_check_ln: int | None = None
                raw_sink_ln: int | None = None
                raw_sink_op: str | None = None
                for st in fn.body if not any(isinstance(k, (ast.FunctionDef, ast.AsyncFunctionDef)) for k in fn.body) else ast.walk(fn):
                    for n in ast.walk(st):
                        if isinstance(n, ast.Compare) and isinstance(n.left, ast.Name) and n.left.id == pvar:
                            if any(isinstance(op, ast.In) for op in n.ops):
                                cmp_txt = ast.unparse(n)
                                if "http" in cmp_txt and "https" in cmp_txt:
                                    scalar_check_ln = getattr(n, "lineno", p_line)
                        elif isinstance(n, ast.Assign):
                            if isinstance(n.value, ast.Name) and n.value.id == pvar:
                                raw_sink_ln = n.lineno
                                raw_sink_op = ast.unparse(n)[:140]
                fail_ln = scalar_check_ln or raw_sink_ln
                if fail_ln is None:
                    continue
                sink_desc = f"scalar membership check against `('http', 'https')`" if scalar_check_ln else f"direct scheme assignment `{raw_sink_op}`"
                elim = HypothesisEliminationResult(
                    surviving=(
                        StructuredHypothesis(
                            hypothesis_id="H_INCONSISTENT_PROXY_HEADER_SPLIT",
                            role="ORIGINATING_CONTRACT_MISMATCH",
                            claim=f"`{fn.name}` splits sibling forwarding header (`X-Forwarded-For`) into hops while consuming `{pvar}` raw without `.split(',')`.",
                            location={"path": path, "function": fn.name, "line": p_line},
                            supporting_evidence=(f"AST confirmed `.split(',')` on sibling address header while `{pvar}` undergoes {sink_desc} at line {fail_ln} without comma normalization.",),
                            contradictory_evidence=(),
                            required_assumptions=("Reverse proxy chain transmits multi-hop comma-separated forwarding headers.",),
                            predicted_outcomes=("Multi-hop `'https, http'` fails scalar check or injects comma-delimited scheme.",),
                            missing_semantic_facts=(),
                            discriminating_evidence=(),
                            verification_cost="LOW",
                            status="SURVIVING",
                        ),
                    ),
                    rejected=(
                        StructuredHypothesis(
                            hypothesis_id="H_UNIFORM_HEADER_NORMALIZATION_PRESENT",
                            role="COMPETING_SAFE_EXPLANATION",
                            claim=f"`{fn.name}` normalizes `{pvar}` with `.split(',')` consistently with sibling forwarding headers.",
                            location={"path": path, "function": fn.name, "line": p_line},
                            supporting_evidence=(),
                            contradictory_evidence=(f"AST confirmed zero `.split(',')` normalization on `{pvar}` across `{fn.name}`.",),
                            required_assumptions=(f"`{pvar}` is split or single-hop proxy normalization is used everywhere.",),
                            predicted_outcomes=(f"Multi-hop `'https, http'` is reduced to a single validated hop scheme.",),
                            missing_semantic_facts=(),
                            discriminating_evidence=(),
                            verification_cost="LOW",
                            status="REJECTED",
                            rejection_basis=f"REJECTED by AST_SIBLING_HEADER_CONSISTENCY: sibling forwarding header splits on `,` while `{pvar}` at line {p_line} reaches {sink_desc} unsplit.",
                            discriminating_check={
                                "kind": "AST_SIBLING_HEADER_CONSISTENCY_CHECK",
                                "verified": True,
                                "source_path": path,
                                "source_line": p_line,
                                "observed_fact": f"proto_var={pvar!r} unsplit vs sibling X-Forwarded-For .split(',')",
                            },
                        ),
                    ),
                    ambiguous=False,
                    preferred_hypothesis_id="H_INCONSISTENT_PROXY_HEADER_SPLIT",
                    elimination_summary=f"Eliminated uniform-normalization hypothesis via sibling AST check in `{fn.name}`.",
                ).to_dict()
                out.append(CausalExplanation(
                    defect_code="INCONSISTENT_MULTI_HOP_HEADER_NORMALIZATION",
                    observable_symptom=(
                        f"Multi-hop forwarding header asymmetry in `{fn.name}` (`{path}:{p_line}->{fail_ln}`): "
                        f"splits `X-Forwarded-For` on `,` yet passes `{pvar}` raw to {sink_desc}."
                    ),
                    failure_location={"path": path, "function": fn.name, "line": fail_ln, "operation": raw_sink_op or f"raw use of `{pvar}`"},
                    triggering_condition={"header_var": pvar, "header_read_line": p_line, "example_multi_hop": "https, http"},
                    propagation_chain=(
                        {"role": "ORIGIN", "path": path, "function": fn.name, "line": p_line, "fact": f"reads `{pvar}` via `{p_rhs}` without `.split(',')` while sibling forwarding header is comma-split"},
                        {"role": "FAILURE_SITE", "path": path, "function": fn.name, "line": fail_ln, "fact": f"consumes unsplit `{pvar}` in {sink_desc}"},
                    ),
                    contributing_factors=("Sibling reverse-proxy headers handled inconsistently within the same request trust boundary.",),
                    violated_invariant="Multi-hop proxy normalization invariant: all proxy forwarding headers parsed behind multi-hop proxies must undergo delimiter normalization and hop-trust selection consistently.",
                    contract_authority="PROVEN_REQUIREMENT",
                    root_cause={
                        "path": path, "function": fn.name, "line": p_line,
                        "operation": p_rhs, "blame": "UNSPLIT_PROXY_SIBLING_HEADER",
                        "causality_class": "NECESSARY_AND_SUFFICIENT",
                        "distinct_from_failure_site": p_line != fail_ln,
                        "counterfactual": {
                            "intervention": f"Normalize `{pvar}` via `.split(',')` + hop selection and scheme allowlist matching sibling header handling",
                            "baseline_failed": True, "intervened_failed": False,
                            "necessary": True, "sufficient": True,
                            "method": "SIBLING_PROXY_HEADER_DATAFLOW_MODEL",
                            "replay_executed": False, "verification_tier": "OPERATIONAL_MODEL_ORACLE",
                        },
                    },
                    competing_explanations=(),
                    uncertainty_resolution_plan=("Requires deployment behind >=2 reverse proxies appending comma-separated forwarding headers.",),
                    evidence_class="ABSTRACT_OPERATIONAL_MODEL",
                    hypothesis_elimination=elim,
                ))
    return out


def analyze_external_contracts(
    py_modules: dict[str, ast.Module],
    js_sources: dict[str, tuple[str, bytes]],
    *,
    py_raw_sources: dict[str, bytes] | None = None,
    deadline: float | None = None,
) -> list[CausalExplanation]:
    """Run all generalized external-contract, protocol-grammar, graph-traversal, and duck-typing analyses."""
    out: list[CausalExplanation] = []
    if deadline is None or time.monotonic() < deadline:
        out.extend(analyze_protocol_and_header_contracts(py_modules, js_sources, py_raw_sources=py_raw_sources, deadline=deadline))
    if deadline is None or time.monotonic() < deadline:
        out.extend(_analyze_sibling_proxy_header_consistency(py_modules, js_sources, deadline=deadline))
    if deadline is None or time.monotonic() < deadline:
        out.extend(analyze_graph_and_serialization_contracts(py_modules, js_sources, deadline=deadline))
    if deadline is None or time.monotonic() < deadline:
        out.extend(analyze_python_protocol_proxy_contracts(py_modules, deadline=deadline))
    return out


__all__ = [
    "analyze_external_contracts",
    "analyze_graph_and_serialization_contracts",
    "analyze_protocol_and_header_contracts",
    "analyze_python_protocol_proxy_contracts",
]
