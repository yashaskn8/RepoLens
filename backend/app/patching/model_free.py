"""A deliberately narrow, source-attested Python correctness rewrite."""
import ast
from collections import Counter
import difflib
import hashlib
import re

from app.analysis.python_correctness import (
    BINDING_RULE, EXACT_REWRITES, exact_rewrite, python_correctness_findings, unshadowed_asyncio,
)
from app.ingestion.parser import python_scope_bindings
from app.patching.schemas import PatchProposal
from app.patching.validator import validate_patch_proposal
from app.planning.model_free import supports_model_free_plan
from app.planning.validator import validate_fix_plan
from app.patching.route_repair import supports_route_plan, build_route_patch


def supports_model_free_patch(finding):
    if finding.detector_id in EXACT_REWRITES:
        digest = (finding.scanner_observation or {}).get("rewrite_source_sha256", "")
        return (supports_model_free_plan(finding) and len(finding.evidences) == 1
                and bool(re.fullmatch("[a-f0-9]{64}", digest)))
    return supports_model_free_plan(finding) and (supports_route_plan(finding) or finding.detector_id in {
        "ASYNC_BLOCKING_CALL", "UNAWAITED_ASYNC_CALL", "MUTABLE_DEFAULT_MUTATION",
        "BROAD_EXCEPTION_SWALLOW",
    })


REVISION_COMMAND = "preserve-explicit-none"


def supports_model_free_revision(finding):
    return (supports_model_free_patch(finding)
            and finding.detector_id == "MUTABLE_DEFAULT_MUTATION"
            and len(finding.evidences) == 1)


def build_model_free_patch(finding, plan, sources, manifest, *, revision_command=None):
    def unavailable():
        raise ValueError("No supported deterministic rewrite for this exact source.")

    if not supports_model_free_patch(finding) or manifest is None:
        unavailable()
    if revision_command is not None and (revision_command != REVISION_COMMAND or not supports_model_free_revision(finding)):
        unavailable()
    if not validate_fix_plan(plan, finding, manifest=manifest).is_valid:
        unavailable()
    if supports_route_plan(finding):
        return build_route_patch(finding, plan, sources, manifest)
    if len(finding.evidences) > 1:
        paths = [ev.file_path for ev in finding.evidences]
        if set(sources) != set(paths) or plan.files_expected_to_change != paths:
            unavailable()
        pieces = []
        for ev in finding.evidences:
            subfinding = finding.model_copy(update={"evidences": [ev]})
            from app.planning.model_free import build_model_free_plan
            subplan = build_model_free_plan(subfinding, manifest=manifest)
            pieces.append(build_model_free_patch(subfinding, subplan, {ev.file_path: sources[ev.file_path]}, manifest))
        proposal = PatchProposal(finding_id=finding.id, plan_id=plan.id,
            unified_diff="".join(p.unified_diff for p in pieces), files_modified=paths,
            explanation="Combine independently source-attested local transformations; no cross-file equivalence claim.",
            expected_behavior_change=" ".join(dict.fromkeys(p.expected_behavior_change for p in pieces)),
            generated_tests_or_test_plan=plan.validation_plan)
        proposal.validation_report = validate_patch_proposal(proposal, plan, manifest=manifest, repo_files=set(paths))
        if not proposal.validation_report.is_valid:
            unavailable()
        return proposal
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
    occurrences = [x for x in python_correctness_findings(path, tree, stdlib_asyncio=unshadowed_asyncio(manifest))
                   if x.rule_id == finding.detector_id]
    if sum(x.evidence.start_line == line for x in occurrences) != 1:
        unavailable()
    if finding.detector_id in EXACT_REWRITES:
        # Independently recompute eligibility even with a recorded scope.
        updated = exact_rewrite(source, finding.detector_id, line)
        if (len(occurrences) != 1 or updated is None
                or finding.scanner_observation["rewrite_source_sha256"] != entry.content_sha256):
            unavailable()
        lines = source.splitlines(keepends=True)
        changed = updated.splitlines(keepends=True)
        if finding.detector_id == BINDING_RULE:
            return _finish(finding, plan, manifest, path, line, lines, changed,
                "Remove the second of two identical adjacent literal keywords.",
                "The module can compile. Confirm the intended call in a trusted test environment.")
        if finding.detector_id == "ASYNC_DELAY_DISCARDED":
            return _finish(finding, plan, manifest, path, line, lines, changed,
                "Await the existing asyncio delay, keeping its argument and surrounding control flow.",
                "The task can now suspend and receive cancellation here. Review ordering and cleanup.")
        return _finish(finding, plan, manifest, path, line, lines, changed,
            "Return the same iterator immediately. The existing asynchronous __anext__ remains unchanged.",
            "Python 3.7+ can obtain the iterator directly. Review explicit callers and test iteration and exhaustion.")
    if finding.detector_id == "BROAD_EXCEPTION_SWALLOW":
        # Explicitly propose propagation, not a claim that callers tolerate it.
        # Only a single pass in an independently detected broad handler.
        handlers = [node for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)
                    and node.lineno == line and len(node.body) == 1
                    and isinstance(node.body[0], ast.Pass)]
        if len(handlers) != 1:
            unavailable()
        handler = handlers[0]
        statement = handler.body[0]
        lines = source.splitlines(keepends=True)
        match = re.fullmatch(r"( +)pass\n", lines[statement.lineno - 1])
        if not match or statement.end_lineno != statement.lineno or statement.lineno <= line:
            unavailable()
        changed = lines.copy()
        changed[statement.lineno - 1] = match[1] + "raise\n"
        return _finish(finding, plan, manifest, path, line, lines, changed,
            "Propagate the caught exception instead of silently discarding it.",
            "Previously swallowed exceptions will escape this handler. Maintainers must confirm the exception contract and cleanup behavior.")

    if finding.detector_id == "MUTABLE_DEFAULT_MUTATION":
        # Only a simple top-level, undecorated function with one literal empty
        # list/dict default; explicitly supplied None changes semantics.
        owners = [fn for fn in tree.body if isinstance(fn, ast.FunctionDef)
                  and fn.lineno == line and not fn.decorator_list]
        if len(owners) != 1:
            unavailable()
        fn = owners[0]
        args = fn.args
        if (args.posonlyargs or args.vararg or args.kwarg or args.kwonlyargs
                or len(args.args) != 1 or len(args.defaults) != 1
                or args.args[0].annotation is not None or fn.returns is not None
                or ast.get_docstring(fn) is not None):
            unavailable()
        default = args.defaults[0]
        kind = "[]" if isinstance(default, ast.List) and not default.elts else "{}" if isinstance(default, ast.Dict) and not default.keys else None
        lines = source.splitlines(keepends=True)
        header = re.fullmatch(r"def ([A-Za-z_][A-Za-z0-9_]*)\(([A-Za-z_][A-Za-z0-9_]*)=(\[\]|\{\})\):\n", lines[line - 1])
        if (kind is None or header is None or header[2] != args.args[0].arg
                or header[3] != kind or not fn.body or fn.body[0].lineno != line + 1
                or fn.body[0].col_offset != 4):
            unavailable()
        param = header[2]
        changed = lines.copy()
        if revision_command == REVISION_COMMAND:
            # This alternative preserves explicit None. Only support an isolated
            # module-level function with no competing module bindings or sentinel.
            sentinel = "_repolens_missing_default"
            if (len(tree.body) != 1 or tree.body[0] is not fn or line != 1
                    or re.search(r"\b(?:object|_repolens_missing_default|globals|locals|eval|exec)\b", source)):
                unavailable()
            changed[line - 1:line] = [
                f"{sentinel} = object()\n",
                f"def {header[1]}({param}={sentinel}):\n",
                f"    if {param} is {sentinel}:\n",
                f"        {param} = {kind}\n",
            ]
            return _finish(finding, plan, manifest, path, line, lines, changed,
                "Use a distinct sentinel for omitted arguments; preserve explicitly supplied None.",
                "Omitted calls allocate a fresh collection; explicit None is passed through. Signature introspection and serialization may change.",
                inserted_lines=3)
        changed[line - 1:line] = [
            f"def {header[1]}({param}=None):\n",
            f"    if {param} is None:\n",
            f"        {param} = {kind}\n",
        ]
        return _finish(finding, plan, manifest, path, line, lines, changed,
            "Replace one source-attested shared empty default with per-call initialization.",
            "Explicit None will now initialize a collection; review signature, shared-state intent and caller compatibility.",
            inserted_lines=2)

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


def _finish(finding, plan, manifest, path, line, lines, changed, explanation, behavior, inserted_lines=0):
    def detected(source_lines):
        return Counter(
            (item.rule_id, item.evidence.start_line, item.evidence.end_line)
            for item in python_correctness_findings(path, ast.parse("".join(source_lines)),
                                                    stdlib_asyncio=unshadowed_asyncio(manifest))
        )

    before = detected(lines)
    after = detected(changed)
    expected = Counter()
    for (rule, start, end), count in before.items():
        if rule == finding.detector_id and start == line:
            continue
        expected[(rule, start + inserted_lines if start > line else start,
                  end + inserted_lines if end > line else end)] += count
    if any(rule == finding.detector_id and start == line for rule, start, _ in after) or after - expected:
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
