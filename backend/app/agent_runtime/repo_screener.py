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

import re
from collections import OrderedDict
from dataclasses import dataclass

_MAX_CACHE_ENTRIES = 8192
_SCREEN_CACHE: OrderedDict[tuple[str, str], "FileScreenSummary"] = OrderedDict()

# Fast, domain-independent structural anomaly markers (zero repo-specific paths/rules)
_PY_FINALLY_RE = re.compile(r"\bfinally\s*:")
_PY_FINALLY_ABRUPT_RE = re.compile(r"\bfinally\s*:[\s\S]{0,600}?\b(raise\s+\w|return\b)")
_PY_FDOPEN_RE = re.compile(r"\bos\.open\b[\s\S]{0,800}?\bos\.fdopen\b[\s\S]{0,800}?\bos\.close\b")
_PY_SELF_MUT_RAISE_RE = re.compile(r"\bself\.\w+\s*(?:[+\-*]?=|\.append\(|\.pop\()[\s\S]{0,500}?\braise\b")
_PY_LOOP_ROUND_RE = re.compile(r"\bfor\b[\s\S]{0,400}?\b(?:round|int)\s*\(")
_PY_CACHE_POP_RE = re.compile(r"\bself\.\w+\[[^\]]+\]\s*=[\s\S]{0,1200}?\b(?:\.pop\(|del\s+self\.)")
_PY_ASYNC_DEF_RE = re.compile(r"\basync\s+def\s+\w+")
_PY_IMPORT_RE = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.M)
_PY_ROUTE_RE = re.compile(r"@\w+\.(?:get|post|put|patch|delete)\(\s*['\"](/[^'\"]{1,120})['\"]")

_JS_FINALLY_THROW_RE = re.compile(r"\bfinally\s*\{[\s\S]{0,500}?\b(?:throw\b|return\b)")
_JS_STALE_RECOVERY_RE = re.compile(r"\bcatch\s*\([^)]*\)[\s\S]{0,600}?\bfinally\s*\{[\s\S]{0,400}?\bif\s*\(\s*!\w+\s*\)\s*throw\b")
_JS_NAN_CMP_RE = re.compile(r"(?:===|!==|==|!=)\s*NaN\b|\bNaN\s*(?:===|!==|==|!=)")
_JS_ASYNC_PROMISE_RE = re.compile(r"\bnew\s+Promise\s*\(\s*async\b")
_JS_LOOP_ROUND_RE = re.compile(r"\bfor\s*\([\s\S]{0,400}?\bMath\.(?:round|floor|trunc)\s*\(")
_JS_IMPORT_RE = re.compile(r"""(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))""")
_JS_HTTP_CALL_RE = re.compile(r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|request|postJson)\s*\(\s*(?:`[^`]*?(/[^`'"\s?$]{1,100})`|['"]([^'"]*?/[^'"\s?]{1,100})['"])""")
_JS_ROUTE_RE = re.compile(r"""\b(?:router|app)\.(?:get|post|put|patch|delete)\(\s*['"](/[^'"]{1,120})['"]""")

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


def screen_source_bytes(path: str, language: str, blob_id: str, raw: bytes) -> FileScreenSummary:
    """Compute (or reuse cached) lightweight semantic screening summary for one pinned file."""
    cache_key = (blob_id, language)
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

    if language == "python":
        if _PY_FDOPEN_RE.search(text):
            score += 95
            signals.append("FD_OWNERSHIP_TRANSFER_CLOSE")
        if _PY_FINALLY_RE.search(text) and _PY_FINALLY_ABRUPT_RE.search(text):
            score += 90
            signals.append("PYTHON_FINALLY_ABRUPT")
        if _PY_SELF_MUT_RAISE_RE.search(text):
            score += 75
            signals.append("PYTHON_MUTATION_BEFORE_RAISE")
        if _PY_CACHE_POP_RE.search(text):
            score += 70
            signals.append("PYTHON_CACHE_LIFECYCLE")
        if _PY_LOOP_ROUND_RE.search(text):
            score += 55
            signals.append("PYTHON_LOOP_ROUNDING")
        if _PY_ASYNC_DEF_RE.search(text):
            score += 10
            signals.append("PYTHON_ASYNC_MODULE")
        for m in _PY_IMPORT_RE.finditer(text):
            mod = (m.group(1) or m.group(2) or "").strip(".")
            if mod:
                imported.append(mod.replace(".", "/"))
        for m in _PY_ROUTE_RE.finditer(text):
            defined_eps.append(m.group(1))
        if defined_eps:
            score += 45
            signals.append("PYTHON_HTTP_BOUNDARY_PROVIDER")
    else:
        if _JS_STALE_RECOVERY_RE.search(text):
            score += 115
            signals.append("JS_STALE_RECOVERY_FINALLY_THROW")
        elif _JS_FINALLY_THROW_RE.search(text):
            score += 95
            signals.append("JS_FINALLY_ABRUPT")
        if _JS_NAN_CMP_RE.search(text):
            score += 85
            signals.append("JS_NAN_COMPARISON")
        if _JS_ASYNC_PROMISE_RE.search(text):
            score += 85
            signals.append("JS_ASYNC_PROMISE_EXECUTOR")
        if _JS_LOOP_ROUND_RE.search(text):
            score += 50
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
            score += 35
            signals.append("JS_HTTP_BOUNDARY_PROVIDER")
        if called_eps:
            score += 40
            signals.append("JS_HTTP_BOUNDARY_CONSUMER")

    if is_non_prod and score > 0:
        # Deprioritize tests/fixtures below production code without excluding them from coverage.
        score = max(1, score // 4)

    summary = FileScreenSummary(
        path=path,
        language=language,
        blob_id=blob_id,
        risk_score=score,
        signals=tuple(signals),
        imported_stems=tuple(dict.fromkeys(imported))[:16],
        api_endpoints_defined=tuple(dict.fromkeys(defined_eps))[:24],
        api_endpoints_called=tuple(dict.fromkeys(called_eps))[:24],
        is_non_prod=is_non_prod,
    )
    _SCREEN_CACHE[cache_key] = summary
    if len(_SCREEN_CACHE) > _MAX_CACHE_ENTRIES:
        _SCREEN_CACHE.popitem(last=False)
    return summary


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
    providers_by_ep: dict[str, list[str]] = {}
    consumers_by_ep: dict[str, list[str]] = {}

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
        for ep in summ.api_endpoints_defined:
            providers_by_ep.setdefault(ep, []).append(path)
        for ep in summ.api_endpoints_called:
            consumers_by_ep.setdefault(ep, []).append(path)

    # Link cross-language / cross-service HTTP caller-provider pairs and boost their rank!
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

    ranked: list[FileScreenSummary] = []
    for s in summaries:
        if s.path in boosted_paths and not s.is_non_prod:
            ranked.append(FileScreenSummary(
                path=s.path, language=s.language, blob_id=s.blob_id,
                risk_score=s.risk_score + 60,
                signals=(*s.signals, "CROSS_BOUNDARY_API_PAIR"),
                imported_stems=s.imported_stems,
                api_endpoints_defined=s.api_endpoints_defined,
                api_endpoints_called=s.api_endpoints_called,
                is_non_prod=s.is_non_prod,
            ))
        else:
            ranked.append(s)

    ranked.sort(key=lambda item: (-item.risk_score, item.path))
    return ranked, partners
