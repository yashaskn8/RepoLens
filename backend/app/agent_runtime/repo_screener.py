"""Revision-bound lightweight repository-wide semantic screener.

Separates fast, O(N) repository-wide semantic screening from bounded deep
causal verification so critical defects in large multi-language repositories
are never hidden by alphabetical ordering, directory placement, language
interleaving, or missing pre-existing security signals.

Strictly analytical, deterministic, read-only, and LLM-independent:
- Reads exclusively from the pinned repository snapshot blobs.
- Caches compact screening summaries strictly by `(blob_id, language)`.
- Never inflates `MAX_FILES` or replaces deep verification; instead ranks
  genuine multi-construct semantic anomalies and cross-boundary contracts
  into the bounded deep verification budget and identifies cross-module /
  cross-language partner files for demand-driven loading.
"""

from __future__ import annotations

import ast
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass

_MAX_CACHE_ENTRIES = 8192
_SCREEN_CACHE_LOCK = threading.RLock()
_SCREEN_CACHE: OrderedDict[tuple[str, str], "FileScreenSummary"] = OrderedDict()

# Fast, domain-independent structural anomaly markers (zero repo-specific paths/rules)
_PY_FINALLY_RE = re.compile(r"\bfinally\s*:")
_PY_FINALLY_ABRUPT_RE = re.compile(r"\bfinally\s*:[\s\S]{0,600}?\b(raise\s+\w|return\b)")
_PY_FDOPEN_RE = re.compile(r"\bos\.open\b[\s\S]{0,800}?\bos\.fdopen\b[\s\S]{0,800}?\bos\.close\b")
_PY_SELF_MUT_RAISE_RE = re.compile(r"\bself\.\w+\s*(?:[+\-*]?=|\.append\(|\.pop\()[\s\S]{0,700}?\bif\b[^\n]*:[\s\S]{0,200}?\braise\b[\s\S]{0,300}?\bself\.\w+\s*=")
_PY_LOOP_ROUND_RE = re.compile(r"\bfor\b[\s\S]{0,400}?\b(?:round|int)\s*\(")
_PY_CACHE_POP_RE = re.compile(r"\bself\.\w+\[[^\]]+\]\s*=[\s\S]{0,1200}?\b(?:\.pop\(|del\s+self\.)")
_PY_SCHEMA_VALIDATOR_RE = re.compile(r"\bclass\s+\w+\([^)]*BaseModel[^)]*\)[\s\S]{0,2500}?\bmodel_validator\b")
_PY_ASYNC_DEF_RE = re.compile(r"\basync\s+def\s+\w+")
_PY_IMPORT_RE = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.M)
_PY_ROUTE_RE = re.compile(r"@\w+\.(?:get|post|put|patch|delete)\(\s*['\"](/[^'\"]{1,120})['\"]")

_JS_FINALLY_KW_RE = re.compile(r"\bfinally\s*\{")
_JS_NAN_CMP_RE = re.compile(r"(?:===|!==|==|!=)\s*NaN\b|\bNaN\s*(?:===|!==|==|!=)")
_JS_ASYNC_PROMISE_RE = re.compile(r"\bnew\s+Promise\s*\(\s*async\b")
_JS_LOOP_ROUND_RE = re.compile(r"\bfor\s*\([\s\S]{0,400}?\bMath\.(?:round|floor|trunc)\s*\(")
_JS_FALLBACK_CONTRACT_RE = re.compile(r"\bfallback\s*:\s*true\b")
_JS_FINITE_SET_VALIDATOR_RE = re.compile(r"\bnew\s+Set\s*\(\s*\[[\s\S]{0,4000}?\bObject\.keys\([^)]+\)\.length\s*!==?")
_JS_FINITE_GUARD_RE = re.compile(r"\bif\s*\(\s*Number\.isFinite\(")
_JS_FINITE_REJECT_RE = re.compile(r"!Number\.isFinite\(")
_JS_IMPORT_RE = re.compile(r"""(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))""")
_JS_HTTP_CALL_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|request|postJson)\s*\(\s*(?:`[^`]*?(/[^`'"\s?$]{1,100})`|['"]([^'"]*?/[^'"\s?]{1,100})['"])""")
_JS_ROUTE_RE = re.compile(r"""\b(?:router|app)\.(?:get|post|put|patch|delete)\(\s*['"](/[^'"]{1,120})['"]""")


def _extract_balanced_brace_block(text: str, open_brace_idx: int, *, max_len: int = 2000) -> tuple[str, int] | None:
    """Extract the exact brace-balanced `{ ... }` slice starting at `open_brace_idx` in O(len)."""
    if open_brace_idx < 0 or open_brace_idx >= len(text) or text[open_brace_idx] != "{":
        return None
    depth = 0
    end = min(len(text), open_brace_idx + max_len)
    for i in range(open_brace_idx, end):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1:i], i + 1
    return None


def _js_finally_abrupt_signals(text: str) -> tuple[bool, bool]:
    """Return (has_abrupt_in_finally, has_conditional_flag_throw_in_finally) using exact brace balancing."""
    has_abrupt = False
    has_flag_throw = False
    for m in _JS_FINALLY_KW_RE.finditer(text):
        blk = _extract_balanced_brace_block(text, m.end() - 1)
        if blk is None:
            continue
        body, _ = blk
        if re.search(r"\b(?:throw|return)\b", body):
            has_abrupt = True
            if re.search(r"\bif\s*\(\s*!\w+\s*\)\s*throw\b", body):
                has_flag_throw = True
    return has_abrupt, has_flag_throw


def _js_has_silent_finite_drop(text: str) -> bool:
    """True when a file both strictly checks `!Number.isFinite(...)` and has an `if (Number.isFinite(...)) { ... }` without `else`."""
    if not _JS_FINITE_REJECT_RE.search(text):
        return False
    for m in _JS_FINITE_GUARD_RE.finditer(text):
        # Find the `{` after the `if (...)` condition
        brace_idx = text.find("{", m.end(), min(len(text), m.end() + 120))
        if brace_idx < 0:
            continue
        blk = _extract_balanced_brace_block(text, brace_idx)
        if blk is None:
            continue
        body, after_idx = blk
        trailing = text[after_idx:after_idx + 24].lstrip()
        if trailing.startswith("else"):
            continue
        if not re.search(r"\b(?:return|throw)\b", body) and re.search(r"(?:\.set\(|\.push\(|\+=)", body):
            return True
    return False

_NON_PROD_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|testing|fixtures?|mocks?|examples?|benchmarks?|docs?|node_modules|dist|build)(?:/|$)",
    re.I,
)


@dataclass(frozen=True)
class FileScreenSummary:
    path: str
    language: str
    blob_id: str
    risk_score: int
    signals: tuple[str, ...]
    imported_stems: tuple[str, ...]
    api_endpoints_defined: tuple[str, ...]
    api_endpoints_called: tuple[str, ...]
    is_non_prod: bool
    py_function_summaries: tuple[tuple[str, str], ...] = ()
    has_stateful_class: bool = False
    schema_names: tuple[str, ...] = ()
    has_doctest: bool = False
    is_test_file: bool = False


def _screen_python_ast_signals(text: str) -> tuple[int, list[str], list[tuple[str, str]], bool, list[str], bool]:
    """Fast O(N) filename-agnostic Python AST semantic screening (bounded by AST node cap)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return 0, [], [], False, [], False

    score = 0
    signals: list[str] = []
    fn_summaries: list[tuple[str, str]] = []
    has_stateful_class = False
    schema_names: list[str] = []
    has_doctest = False

    node_count = 0
    for _ in ast.walk(tree):
        node_count += 1
        if node_count > 6000:
            break
    if node_count > 6000:
        return 0, [], [], False, [], False

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            base_names = {
                (b.id if isinstance(b, ast.Name) else b.attr if isinstance(b, ast.Attribute) else "")
                for b in node.bases
            }
            if "BaseModel" in base_names or "TypedDict" in base_names:
                schema_names.append(node.name)
            has_mutable_cls_attr = False
            has_invariant = False
            has_alias_getter = False
            for item in node.body:
                if isinstance(item, ast.Assign) and isinstance(item.value, (ast.List, ast.Dict, ast.Set)):
                    has_mutable_cls_attr = True
                elif isinstance(item, ast.FunctionDef):
                    if item.name in {"check_invariant", "verify", "audit", "invariant"}:
                        has_invariant = True
                    for sub in ast.walk(item):
                        if isinstance(sub, ast.Assert):
                            has_invariant = True
                        elif (
                            isinstance(sub, ast.Return)
                            and isinstance(sub.value, ast.Attribute)
                            and isinstance(sub.value.value, ast.Name)
                            and sub.value.value.id == "self"
                        ):
                            has_alias_getter = True
            if has_mutable_cls_attr:
                has_stateful_class = True
                score += 100
                signals.append("PYTHON_SHARED_MUTABLE_CLASS_STATE")
            if has_invariant:
                has_stateful_class = True
                score += 95
                signals.append("PYTHON_STATEFUL_INVARIANT_CLASS")
            if has_alias_getter and len(node.body) >= 2:
                has_stateful_class = True
                score += 75
                signals.append("PYTHON_MUTABLE_ALIAS_ACCESSOR")

        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node) or ""
            if ">>>" in doc:
                has_doctest = True
            # Mutable defaults
            if any(
                isinstance(d, (ast.List, ast.Dict, ast.Set))
                for d in (*node.args.defaults, *(kd for kd in node.args.kw_defaults if kd is not None))
            ):
                score += 90
                signals.append("PYTHON_MUTABLE_DEFAULT")

            # Summarize producer return shapes & consumer risky call-uses
            for sub in ast.walk(node):
                if isinstance(sub, ast.Return):
                    ret_vals = [sub.value]
                    while ret_vals:
                        rv = ret_vals.pop()
                        if isinstance(rv, ast.IfExp):
                            ret_vals.extend((rv.body, rv.orelse))
                        elif rv is None or (isinstance(rv, ast.Constant) and rv.value is None):
                            fn_summaries.append((node.name, "RETURNS_NONE"))
                        elif isinstance(rv, (ast.List, ast.Tuple, ast.Dict, ast.Set)) and not getattr(rv, "elts", getattr(rv, "keys", [])):
                            fn_summaries.append((node.name, "RETURNS_EMPTY"))
                        elif isinstance(rv, ast.ListComp):
                            fn_summaries.append((node.name, "RETURNS_EMPTY"))
                        elif isinstance(rv, ast.Constant) and rv.value == 0:
                            fn_summaries.append((node.name, "RETURNS_ZERO"))
                elif isinstance(sub, ast.BinOp) and isinstance(sub.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                    if isinstance(sub.right, ast.BinOp):
                        score += 85
                        signals.append("PYTHON_RELATIONAL_DIVISION")
                    if isinstance(sub.right, ast.Call) and isinstance(sub.right.func, ast.Name) and sub.right.func.id == "len":
                        fn_summaries.append((node.name, "DIVIDES_LEN"))
                elif isinstance(sub, ast.BoolOp) and isinstance(sub.op, ast.And) and len(sub.values) >= 2:
                    # Quick contradictory range guard check: `x > a and x < b` where a >= b
                    gt_bounds: dict[str, int] = {}
                    lt_bounds: dict[str, int] = {}
                    for v in sub.values:
                        if (
                            isinstance(v, ast.Compare)
                            and len(v.ops) == 1
                            and isinstance(v.left, ast.Name)
                            and isinstance(v.comparators[0], ast.Constant)
                            and type(v.comparators[0].value) is int
                        ):
                            nm = v.left.id
                            val = v.comparators[0].value
                            if isinstance(v.ops[0], (ast.Gt, ast.GtE)):
                                gt_bounds[nm] = max(gt_bounds.get(nm, val), val)
                            elif isinstance(v.ops[0], (ast.Lt, ast.LtE)):
                                lt_bounds[nm] = min(lt_bounds.get(nm, val), val)
                    for nm in set(gt_bounds) & set(lt_bounds):
                        if gt_bounds[nm] >= lt_bounds[nm]:
                            score += 95
                            signals.append("PYTHON_CONTRADICTORY_GUARD")
                            break
                elif isinstance(sub, ast.Try) and sub.handlers and sub.finalbody:
                    if any(isinstance(f, ast.If) for f in sub.finalbody):
                        score += 95
                        signals.append("PYTHON_TRY_EXCEPT_FINALLY_BRANCH")
                elif isinstance(sub, ast.Call):
                    if isinstance(sub.func, ast.Name) and sub.func.id not in {"len", "sum", "range", "print", "int", "str", "float", "list", "dict", "set"}:
                        fn_summaries.append((node.name, f"CALLS:{sub.func.id}"))
                    elif isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                        fn_summaries.append((node.name, f"CALLS:{sub.func.attr}"))

    return (
        min(score, 260),
        list(dict.fromkeys(signals))[:12],
        list(dict.fromkeys(fn_summaries))[:24],
        has_stateful_class,
        list(dict.fromkeys(schema_names))[:12],
        has_doctest,
    )


def screen_source_bytes(path: str, language: str, blob_id: str, raw: bytes) -> FileScreenSummary:
    """Compute (or reuse cached) lightweight semantic screening summary for one pinned file."""
    cache_key = (blob_id, language)
    if blob_id:
        with _SCREEN_CACHE_LOCK:
            cached = _SCREEN_CACHE.get(cache_key)
            if cached is not None and cached.path == path:
                _SCREEN_CACHE.move_to_end(cache_key)
                return cached

    text = raw.decode("utf-8", errors="replace")
    is_non_prod = bool(_NON_PROD_PATH_RE.search(path))
    score = 0
    signals: list[str] = []
    imported: list[str] = []
    defined_eps: list[str] = []
    called_eps: list[str] = []
    py_fn_summaries: list[tuple[str, str]] = []
    has_stateful_class = False
    schema_names: list[str] = []
    has_doctest = False
    is_test_file = is_non_prod or path.rsplit("/", 1)[-1].startswith("test_") or path.endswith("_test.py")

    if language == "python":
        if _PY_FDOPEN_RE.search(text):
            score += 110
            signals.append("FD_OWNERSHIP_TRANSFER_CLOSE")
        if _PY_FINALLY_RE.search(text) and _PY_FINALLY_ABRUPT_RE.search(text):
            score += 105
            signals.append("PYTHON_FINALLY_ABRUPT")
        if _PY_SELF_MUT_RAISE_RE.search(text):
            score += 105
            signals.append("PYTHON_MUTATION_BEFORE_RAISE")
        if _PY_SCHEMA_VALIDATOR_RE.search(text):
            score += 90
            signals.append("PYTHON_SCHEMA_CONTRACT")
        if _PY_CACHE_POP_RE.search(text):
            score += 75
            signals.append("PYTHON_CACHE_LIFECYCLE")
        if _PY_LOOP_ROUND_RE.search(text):
            score += 60
            signals.append("PYTHON_LOOP_ROUNDING")
        if _PY_ASYNC_DEF_RE.search(text):
            score += 8
            signals.append("PYTHON_ASYNC_MODULE")
        if len(raw) <= 192 * 1024:
            ast_score, ast_sigs, py_fn_summaries, has_stateful_class, schema_names, has_doctest = _screen_python_ast_signals(text)
            score += ast_score
            signals.extend(ast_sigs)
        for m in _PY_IMPORT_RE.finditer(text):
            mod = (m.group(1) or m.group(2) or "").strip(".")
            if mod:
                imported.append(mod.replace(".", "/"))
        for m in _PY_ROUTE_RE.finditer(text):
            defined_eps.append(m.group(1))
        if defined_eps:
            score += 20
            signals.append("PYTHON_HTTP_BOUNDARY_PROVIDER")
    else:
        has_abrupt, has_flag_throw = _js_finally_abrupt_signals(text)
        if has_flag_throw:
            score += 120
            signals.append("JS_STALE_RECOVERY_FINALLY_THROW")
        elif has_abrupt:
            score += 100
            signals.append("JS_FINALLY_ABRUPT")
        if _JS_FALLBACK_CONTRACT_RE.search(text):
            score += 105
            signals.append("JS_FALLBACK_PRODUCER")
        if _JS_FINITE_SET_VALIDATOR_RE.search(text):
            score += 100
            signals.append("JS_FINITE_SET_VALIDATOR")
        if _js_has_silent_finite_drop(text):
            score += 105
            signals.append("JS_SILENT_FINITE_DROP")
        if _JS_NAN_CMP_RE.search(text):
            score += 90
            signals.append("JS_NAN_COMPARISON")
        if _JS_ASYNC_PROMISE_RE.search(text):
            score += 90
            signals.append("JS_ASYNC_PROMISE_EXECUTOR")
        if _JS_LOOP_ROUND_RE.search(text):
            score += 55
            signals.append("JS_LOOP_ROUNDING")
        for m in _JS_IMPORT_RE.finditer(text):
            ref = (m.group(1) or m.group(2) or "").strip()
            if ref.startswith("."):
                imported.append(ref)
        for m in _JS_ROUTE_RE.finditer(text):
            defined_eps.append(m.group(1))
        for m in _JS_HTTP_CALL_RE.finditer(text):
            ep = m.group(1) or m.group(2)
            if ep:
                idx = ep.find("/")
                if idx >= 0:
                    called_eps.append(ep[idx:])
        if defined_eps:
            score += 12
            signals.append("JS_HTTP_BOUNDARY_PROVIDER")
        if called_eps:
            score += 18
            signals.append("JS_HTTP_BOUNDARY_CONSUMER")

    # Principled external-contract & object-model screening signals (Py + JS/TS)
    if re.search(r"""['"](?:x-forwarded-proto|x-forwarded-scheme|x-scheme)['"]""", text, re.I):
        score += 14
        signals.append("PROXY_PROTOCOL_HEADER_PARSE")
    if language == "python" and ("runtime_checkable" in text or "SupportsRead" in text or "SupportsWrite" in text):
        score += 14
        signals.append("RUNTIME_CHECKABLE_PROTOCOL")
    if language != "python":
        if "getPrototypeOf" in text and "while" in text:
            score += 12
            signals.append("PROTOTYPE_CHAIN_WALK")
        if ("visited.delete" in text or "seen.pop" in text) and re.search(r"(?:toJSON|serializ|redact)", text, re.I):
            score += 12
            signals.append("BACKTRACKING_OBJECT_SERIALIZER")

    if is_non_prod and score > 0:
        # Deprioritize tests/fixtures below production code without excluding them from coverage.
        score = max(1, score // 4)

    summary = FileScreenSummary(
        path=path,
        language=language,
        blob_id=blob_id,
        risk_score=score,
        signals=tuple(dict.fromkeys(signals))[:16],
        imported_stems=tuple(dict.fromkeys(imported))[:16],
        api_endpoints_defined=tuple(dict.fromkeys(defined_eps))[:24],
        api_endpoints_called=tuple(dict.fromkeys(called_eps))[:24],
        is_non_prod=is_non_prod,
        py_function_summaries=tuple(py_fn_summaries),
        has_stateful_class=has_stateful_class,
        schema_names=tuple(schema_names),
        has_doctest=has_doctest,
        is_test_file=is_test_file,
    )
    if blob_id:
        with _SCREEN_CACHE_LOCK:
            _SCREEN_CACHE[cache_key] = summary
            _SCREEN_CACHE.move_to_end(cache_key)
            while len(_SCREEN_CACHE) > _MAX_CACHE_ENTRIES:
                _SCREEN_CACHE.popitem(last=False)
    return summary


def link_screen_partners(
    summaries: list[FileScreenSummary],
) -> tuple[list[FileScreenSummary], dict[str, set[str]]]:
    """Compute cross-language HTTP partners, Python cross-module producer/consumer
    partners, and JS/TS relative contract partners over screened summaries."""
    import posixpath

    providers_by_ep: dict[str, list[str]] = {}
    consumers_by_ep: dict[str, list[str]] = {}
    for summ in summaries:
        for ep in summ.api_endpoints_defined:
            providers_by_ep.setdefault(ep, []).append(summ.path)
        for ep in summ.api_endpoints_called:
            consumers_by_ep.setdefault(ep, []).append(summ.path)

    partners: dict[str, set[str]] = {}
    boosted_paths: set[str] = set()
    for ep, callers in consumers_by_ep.items():
        providers = providers_by_ep.get(ep)
        if not providers:
            continue
        for c in callers:
            for p in providers:
                if c != p:
                    partners.setdefault(c, set()).add(p)
                    partners.setdefault(p, set()).add(c)
                    boosted_paths.add(c)
                    boosted_paths.add(p)

    py_producers_by_fn: dict[str, list[str]] = {}
    for s in summaries:
        if s.language != "python" or s.is_non_prod:
            continue
        for fn_name, tag in s.py_function_summaries:
            if tag in {"RETURNS_NONE", "RETURNS_EMPTY", "RETURNS_ZERO"}:
                py_producers_by_fn.setdefault(fn_name, []).append(s.path)
    for s in summaries:
        if s.language != "python" or s.is_non_prod:
            continue
        imported_tail_set = {stem.rsplit("/", 1)[-1] for stem in s.imported_stems}
        for _, tag in s.py_function_summaries:
            if tag.startswith("CALLS:"):
                callee = tag.split(":", 1)[1]
                for prod_path in py_producers_by_fn.get(callee, ()):
                    if prod_path == s.path:
                        continue
                    prod_stem = prod_path.rsplit("/", 1)[-1].removesuffix(".py")
                    if prod_stem in imported_tail_set or any(prod_path.endswith(f"{st}.py") for st in s.imported_stems):
                        partners.setdefault(s.path, set()).add(prod_path)
                        partners.setdefault(prod_path, set()).add(s.path)
                        boosted_paths.add(s.path)
                        boosted_paths.add(prod_path)

    summary_by_path = {s.path: s for s in summaries}
    for s in summaries:
        if s.language == "python" or s.risk_score < 80 or s.is_non_prod:
            continue
        base_dir = posixpath.dirname(s.path)
        for rel in s.imported_stems:
            if not rel.startswith("."):
                continue
            resolved = posixpath.normpath(posixpath.join(base_dir, rel))
            for cand in (resolved, f"{resolved}.js", f"{resolved}.ts", f"{resolved}.tsx", f"{resolved}/index.js", f"{resolved}/index.ts"):
                target_s = summary_by_path.get(cand)
                if target_s is not None and cand != s.path and (
                    "JS_FINITE_SET_VALIDATOR" in target_s.signals
                    or "JS_FALLBACK_PRODUCER" in target_s.signals
                    or target_s.risk_score >= 80
                ):
                    partners.setdefault(s.path, set()).add(cand)
                    break

    ranked: list[FileScreenSummary] = []
    for s in summaries:
        if s.path in boosted_paths and not s.is_non_prod:
            ranked.append(FileScreenSummary(
                path=s.path, language=s.language, blob_id=s.blob_id,
                risk_score=s.risk_score + 30,
                signals=(*s.signals, "CROSS_BOUNDARY_API_PAIR"),
                imported_stems=s.imported_stems,
                api_endpoints_defined=s.api_endpoints_defined,
                api_endpoints_called=s.api_endpoints_called,
                is_non_prod=s.is_non_prod,
                py_function_summaries=s.py_function_summaries,
                has_stateful_class=s.has_stateful_class,
                schema_names=s.schema_names,
                has_doctest=s.has_doctest,
                is_test_file=s.is_test_file,
            ))
        else:
            ranked.append(s)

    ranked.sort(key=lambda item: (-item.risk_score, item.path))
    return ranked, partners


def screen_repository_inventory(
    index,
    entries: list[tuple[str, object, str]],  # (path, file_entry, language)
    *,
    max_file_bytes: int,
    max_screen_files: int = 2400,
    deadline: float | None = None,
    check_stop=None,
) -> tuple[list[FileScreenSummary], dict[str, set[str]]]:
    """Screen all eligible repository blobs in O(N) and return ranked summaries + cross-boundary pairs.

    Returns:
      - summaries: all screened `FileScreenSummary` objects sorted by `(-risk_score, path)`
      - cross_boundary_partners: mapping `path -> set[partner_paths]` linking callers and
        providers sharing a normalized HTTP route path across Python and JS/TS!
    """
    import time

    summaries: list[FileScreenSummary] = []

    for path, entry, language in entries[:max_screen_files]:
        if check_stop is not None:
            check_stop()
        if deadline is not None and time.monotonic() >= deadline:
            break
        size_bytes = getattr(entry, "size_bytes", 0) or 0
        if size_bytes <= 0 or size_bytes > max_file_bytes:
            continue
        blob_id = getattr(entry, "object_id", None) or ""
        if not blob_id:
            continue
        try:
            raw = index.inventory.read_object(blob_id, kind="blob", max_bytes=max_file_bytes)
        except Exception:
            continue
        if not raw:
            continue
        summ = screen_source_bytes(path, language, blob_id, raw)
        summaries.append(summ)

    return link_screen_partners(summaries)
