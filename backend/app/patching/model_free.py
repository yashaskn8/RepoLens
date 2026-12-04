"""A deliberately narrow, source-attested Python correctness rewrite."""
import ast
import difflib
import hashlib
import re

from app.analysis.python_correctness import python_correctness_findings
from app.ingestion.parser import python_scope_bindings
from app.patching.schemas import PatchProposal
from app.patching.validator import validate_patch_proposal
from app.planning.model_free import supports_model_free_plan
from app.planning.validator import validate_fix_plan


def supports_model_free_patch(finding):
    return supports_model_free_plan(finding) and finding.detector_id in {"ASYNC_BLOCKING_CALL", "UNAWAITED_ASYNC_CALL"}


def build_model_free_patch(finding, plan, sources, manifest):
    def unavailable():
        raise ValueError("No supported deterministic rewrite for this exact source.")

    if not supports_model_free_patch(finding) or manifest is None:
        unavailable()
    ev = finding.evidences[0]
    path, line = ev.file_path, ev.start_line
    if (not line or ev.end_line != line or plan.finding_id != finding.id
        or set(sources) != {path} or plan.files_expected_to_change != [path]
        or not re.fullmatch(r"[A-Za-z0-9_./-]+[.]py", path)
        or not validate_fix_plan(plan, finding, manifest=manifest).is_valid):
        unavailable()
    source = sources[path]
    data = source.encode("utf-8")
    entry = next((x for x in manifest.files if x.path == path), None)
    if (entry is None or entry.is_binary or entry.skipped_reason is not None
        or entry.size_bytes != len(data) or entry.content_sha256 != hashlib.sha256(data).hexdigest()
        or not source.endswith("\n") or "\r" in source or "\x00" in source):
        unavailable()
    tree = ast.parse(source)
    matches = [x for x in python_correctness_findings(path, tree)
               if x.rule_id == finding.detector_id and x.evidence.start_line == line]
    if len(matches) != 1:
        unavailable()
    if finding.detector_id == "UNAWAITED_ASYNC_CALL":
        # The detector independently proves a direct call to a prior coroutine.
        # Only direct, single-line statements of module-level async functions
        # are supported. Never insert an event loop or change sync callers.
        owners = [(f, n) for f in tree.body if isinstance(f, ast.AsyncFunctionDef)
                  and not f.decorator_list for n in f.body
                  if isinstance(n, ast.Expr) and n.lineno == line]
        if len(owners) != 1:
            unavailable()
        _, statement = owners[0]
        call = statement.value
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or statement.end_lineno != line:
            unavailable()
        lines = source.splitlines(keepends=True)
        match = re.fullmatch(r"( +)([A-Za-z_][A-Za-z0-9_]*[(][)]\n)", lines[line - 1])
        if not match or call.args or call.keywords:
            unavailable()
        changed = lines.copy()
        changed[line - 1] = match[1] + "await " + match[2]
        return _finish(finding, plan, manifest, path, line, lines, changed,
            "Await one source-attested discarded coroutine.",
            "The coroutine body will run; ordering, side effects, and cancellation require maintainer review.")

    # Only existing, unaliased asyncio imports and direct statements in a
    # module-level async function; do not insert imports or rewrite nested scopes.
    imports = [n for n in tree.body if isinstance(n, ast.Import)
               and any(a.name == "asyncio" and a.asname is None for a in n.names)]
    if len(imports) != 1 or python_scope_bindings(tree.body)["asyncio"] != 1:
        unavailable()
    for n in ast.walk(tree):
        if (isinstance(n, (ast.Global, ast.Nonlocal)) and "asyncio" in n.names
            or isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names)
            or isinstance(n, ast.Attribute) and n.attr == "sleep" and isinstance(n.ctx, (ast.Store, ast.Del))):
            unavailable()
    owners = [(f, n) for f in tree.body if isinstance(f, ast.AsyncFunctionDef)
              and not f.decorator_list for n in f.body if isinstance(n, ast.Expr) and n.lineno == line]
    if len(owners) != 1:
        unavailable()
    fn, statement = owners[0]
    if imports[0].lineno >= fn.lineno or python_scope_bindings(fn.body)["asyncio"] or any(
        a.arg == "asyncio" for a in ast.walk(fn.args) if isinstance(a, ast.arg)
    ):
        unavailable()
    call = statement.value
    if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute) or not (
        isinstance(call.func.value, ast.Name) and call.func.value.id == "time" and call.func.attr == "sleep"
    ):
        unavailable()
    lines = source.splitlines(keepends=True)
    old_line = lines[line - 1]
    match = re.fullmatch(r"( +)time[.]sleep[(]([0-9]+(?:[.][0-9]+)?)[)]\n", old_line)
    if not match or statement.end_lineno != line:
        unavailable()
    changed = lines.copy()
    changed[line - 1] = match[1] + "await asyncio.sleep(" + match[2] + ")\n"
    return _finish(finding, plan, manifest, path, line, lines, changed,
        "Replace one source-attested synchronous delay with an awaited asynchronous delay.",
        "Other tasks can run during the delay; cancellation and scheduling behavior require maintainer review.")


def _finish(finding, plan, manifest, path, line, lines, changed, explanation, behavior):
    after = ast.parse("".join(changed))
    if any(x.rule_id == finding.detector_id and x.evidence.start_line == line
           for x in python_correctness_findings(path, after)):
        raise ValueError("No supported deterministic rewrite for this exact source.")
    diff = "".join(difflib.unified_diff(lines, changed, fromfile="a/" + path, tofile="b/" + path))
    proposal = PatchProposal(
        finding_id=finding.id, plan_id=plan.id, unified_diff=diff, files_modified=[path],
        explanation=explanation, expected_behavior_change=behavior,
        generated_tests_or_test_plan=plan.validation_plan,
    )
    proposal.validation_report = validate_patch_proposal(proposal, plan, manifest=manifest, repo_files={path})
    if not proposal.validation_report.is_valid:
        raise ValueError("No supported deterministic rewrite for this exact source.")
    return proposal
