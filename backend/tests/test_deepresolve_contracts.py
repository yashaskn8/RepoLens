"""Adversarial and general-purpose tests for source-attested static contract analysis."""

from __future__ import annotations

import hashlib
import pytest

from app.agent_runtime.deepresolve_contracts import attested_contract_analysis
from app.services.causal_investigation import CausalInvestigation, SourceReference, _python


def _ref(path: str, text: str) -> tuple[SourceReference, bytes]:
    raw = text.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    lines = max(1, len(text.splitlines()))
    return SourceReference(
        path=path, language="python", start=1, end=lines, blob=blob, sha256=digest, projection="test",
    ), raw


def test_format_precision_requires_documented_contract_and_disproves_clamped_fix():
    undocumented = 'def fmt(value: float, precision: int = 1):\n    return format(value, ".%if" % (precision - 3))\n'
    ref, raw = _ref("u.py", undocumented)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == [] and disprovals == []

    documented_bug = (
        'def fmt(value: float, precision: int = 1) -> str:\n'
        '    """Format value.\n\n    Args:\n        value: number\n        precision: digits\n    Returns:\n        formatted\n    """\n'
        '    return format(value, ".%if" % (precision - 3))\n'
    )
    ref, raw = _ref("bug.py", documented_bug)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [p.code for p in proofs] == ["NEGATIVE_FORMAT_PRECISION"]
    assert proofs[0].certificate["precision"] < 0
    assert disprovals == []

    documented_fix = documented_bug.replace("(precision - 3)", "max(0, precision - 3)")
    ref, raw = _ref("fix.py", documented_fix)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []
    assert [d.code for d in disprovals] == ["NEGATIVE_FORMAT_PRECISION"]


def test_stream_finalization_order_proof_and_del_disproval():
    buggy = (
        "import io\n"
        "class Mirror(io.BytesIO):\n"
        "    def __init__(self, target):\n"
        "        self._target = target\n"
        "    def flush(self):\n"
        "        self._target.flush()\n"
        "class Bundle:\n"
        "    def __init__(self):\n"
        "        self.base = io.BytesIO()\n"
        "        self.mirror = Mirror(self.base)\n"
    )
    ref, raw = _ref("streams.py", buggy)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [p.code for p in proofs] == ["DEPENDENT_STREAM_FINALIZATION_ORDER"]
    assert disprovals == []

    fixed = buggy + (
        "    def __del__(self):\n"
        "        self.mirror.close()\n"
        "        self.base.close()\n"
    )
    ref, raw = _ref("streams_fixed.py", fixed)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []
    assert [d.code for d in disprovals] == ["DEPENDENT_STREAM_FINALIZATION_ORDER"]

    # Wrong close order (base closed before mirror) must still be proven buggy!
    wrong_order = buggy + (
        "    def __del__(self):\n"
        "        self.base.close()\n"
        "        self.mirror.close()\n"
    )
    ref, raw = _ref("streams_wrong.py", wrong_order)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [p.code for p in proofs] == ["DEPENDENT_STREAM_FINALIZATION_ORDER"]
    assert disprovals == []


def test_empty_prefix_separator_proof_disproval_and_stripped_control():
    buggy = (
        'def render_help(raw, flag):\n'
        '    if raw:\n'
        '        text = raw\n'
        '    else:\n'
        '        text = ""\n'
        '    if flag:\n'
        '        text = f"{text} [OLD]"\n'
        '    return text\n'
    )
    ref, raw = _ref("help.py", buggy)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [p.code for p in proofs] == ["EMPTY_PREFIX_SEPARATOR"]
    assert disprovals == []

    fixed = buggy.replace('text = f"{text} [OLD]"', 'text = f"{text} [OLD]" if text else "[OLD]"')
    ref, raw = _ref("help_fix.py", fixed)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []
    assert [d.code for d in disprovals] == ["EMPTY_PREFIX_SEPARATOR"]

    stripped = buggy.replace("return text", "return text.lstrip()")
    ref, raw = _ref("help_strip.py", stripped)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []


def test_lifecycle_close_before_open_proof_and_guard_disproval():
    buggy = (
        "class Worker:\n"
        "    def start(self): pass\n"
        "    def close(self): pass\n"
        "class Pipeline:\n"
        "    def __init__(self):\n"
        "        self.worker = Worker()\n"
        "    def open(self):\n"
        "        self.worker.start()\n"
        "    def close(self):\n"
        "        self.worker.close()\n"
    )
    ref, raw = _ref("pipe.py", buggy)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [p.code for p in proofs] == ["RESOURCE_CLOSE_BEFORE_OPEN"]
    assert disprovals == []

    fixed = (
        "class Worker:\n"
        "    def start(self): pass\n"
        "    def close(self): pass\n"
        "class Pipeline:\n"
        "    def __init__(self):\n"
        "        self._opened = False\n"
        "        self.worker = Worker()\n"
        "    def open(self):\n"
        "        self.worker.start()\n"
        "        self._opened = True\n"
        "    def close(self):\n"
        "        if not self._opened:\n"
        "            return\n"
        "        self.worker.close()\n"
    )
    ref, raw = _ref("pipe_fix.py", fixed)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []
    assert [d.code for d in disprovals] == ["RESOURCE_CLOSE_BEFORE_OPEN"]


def test_unconditionally_wrapped_output_does_not_false_confirm():
    # Models Console.log-like wrapper that transforms collected renderables before output.
    wrapped = (
        "from typing import Protocol\n"
        "class Renderable(Protocol):\n"
        "    def __render__(self): ...\n"
        "class NewLine:\n"
        "    def __render__(self):\n"
        '        yield "\\n"\n'
        "class Console:\n"
        "    def _collect(self, objects, sep, end):\n"
        "        text = []\n"
        "        for obj in objects:\n"
        "            if isinstance(obj, Renderable):\n"
        "                yield obj\n"
        "            else:\n"
        "                text.append(str(obj))\n"
        "        if text:\n"
        "            yield sep.join(text) + end\n"
        "    def log(self, *objects, sep=' ', end='\\n'):\n"
        '        """Log content.\n\n        Args:\n            end (str, optional): String to write at end.\n        """\n'
        "        if not objects:\n"
        "            objects = (NewLine(),)\n"
        "        items = self._collect(objects, sep, end)\n"
        "        items = [self._wrap(items)]\n"
        "        return items\n"
    )
    ref, raw = _ref("console.py", wrapped)
    proofs, _ = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []


def test_causal_investigation_rejects_unattested_contract_proofs():
    # Without ref in report.evidence, _python must never emit a VERIFIED_STATIC_DEFECT contract proof.
    buggy = (
        'def render_help(raw, flag):\n'
        '    if raw:\n'
        '        text = raw\n'
        '    else:\n'
        '        text = ""\n'
        '    if flag:\n'
        '        text = f"{text} [OLD]"\n'
        '    return text\n'
    )
    ref, raw = _ref("unattested.py", buggy)
    report = CausalInvestigation(investigation_id="unattested", revision="a" * 40)
    _python(ref, raw, report)
    assert not any(h.state == "VERIFIED_STATIC_DEFECT" for h in report.hypotheses)


# =============================================================================
# Adversarial Red-Team Controls: False-Disproval & False-Confirmation Attacks
# =============================================================================

@pytest.mark.parametrize("case_name,source", [
    (
        "compound_and_guard_in_if_leaves_else_vulnerable",
        "class Meter:\n"
        "    def update(self, now, history, flag):\n"
        "        if now == history[0][0] and flag:\n"
        "            return 0.0\n"
        "        else:\n"
        "            return 10.0 / (now - history[0][0])\n",
    ),
    (
        "negated_equality_in_if_runs_else_when_equal",
        "class Meter:\n"
        "    def update(self, now, history):\n"
        "        if not (now == history[0][0]):\n"
        "            return 0.0\n"
        "        else:\n"
        "            return 10.0 / (now - history[0][0])\n",
    ),
    (
        "variable_reassigned_after_valid_guard",
        "class Meter:\n"
        "    def update(self, now, history):\n"
        "        if now == history[0][0]:\n"
        "            return 0.0\n"
        "        else:\n"
        "            now = history[0][0]\n"
        "            return 10.0 / (now - history[0][0])\n",
    ),
    (
        "container_mutated_after_valid_guard",
        "class Meter:\n"
        "    def update(self, now, history):\n"
        "        if now == history[0][0]:\n"
        "            return 0.0\n"
        "        else:\n"
        "            history.popleft()\n"
        "            return 10.0 / (now - history[0][0])\n",
    ),
    (
        "reassigned_after_early_return_guard",
        "class Meter:\n"
        "    def update(self, now, history):\n"
        "        if now == history[0][0]:\n"
        "            return 0.0\n"
        "        now = history[0][0]\n"
        "        return 10.0 / (now - history[0][0])\n",
    ),
])
def test_adversarial_clock_history_controls_never_falsely_disprove(case_name, source):
    ref, raw = _ref(f"{case_name}.py", source)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "ZERO_DIVISOR" for d in disprovals), f"False disproval on {case_name}: {disprovals}"


def test_sound_clock_history_guards_disprove_valid_cases():
    valid_else = (
        "class Meter:\n"
        "    def update(self, now, history):\n"
        "        if len(history) == 0 or now == history[0][0]:\n"
        "            return 0.0\n"
        "        else:\n"
        "            return 10.0 / (now - history[0][0])\n"
    )
    ref, raw = _ref("valid_else.py", valid_else)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [d.code for d in disprovals] == ["ZERO_DIVISOR"]

    valid_then = (
        "class Meter:\n"
        "    def update(self, now, history, flag):\n"
        "        if flag and now != history[0][0]:\n"
        "            return 10.0 / (now - history[0][0])\n"
        "        return 0.0\n"
    )
    ref, raw = _ref("valid_then.py", valid_then)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [d.code for d in disprovals] == ["ZERO_DIVISOR"]


def test_adversarial_shadowed_builtins_and_reassignments_block_false_disprovals():
    # 1. Shadowed max() cannot disprove NEGATIVE_FORMAT_PRECISION
    shadowed_max = (
        'def max(a, b):\n    return b\n'
        'def fmt(value: float, precision: int = 1) -> str:\n'
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    return format(value, ".%if" % max(0, precision - 3))\n'
    )
    ref, raw = _ref("shadow_max.py", shadowed_max)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "NEGATIVE_FORMAT_PRECISION" for d in disprovals)

    # 2. Try/except ValueError prevents false proof of uncaught ValueError
    caught_fmt = (
        'def fmt(value: float, precision: int = 1) -> str:\n'
        '    """Format.\n\n    Args:\n        value: v\n        precision: p\n    Returns:\n        s\n    """\n'
        '    try:\n'
        '        return format(value, ".%if" % (precision - 3))\n'
        '    except ValueError:\n'
        '        return str(value)\n'
    )
    ref, raw = _ref("caught_fmt.py", caught_fmt)
    proofs, _ = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []

    # 3. Reassigning delta after abs(delta) blocks NEGATIVE_TIMEDELTA_NORMALIZATION disproval
    reassigned_delta = (
        "def naturaldelta(delta, orig):\n"
        "    delta = abs(delta)\n"
        "    delta = orig\n"
        "    return delta.days, delta.seconds\n"
    )
    ref, raw = _ref("reassigned_delta.py", reassigned_delta)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "NEGATIVE_TIMEDELTA_NORMALIZATION" for d in disprovals)

    # 4. Shadowed abs() blocks NEGATIVE_TIMEDELTA_NORMALIZATION disproval
    shadowed_abs = (
        "def abs(x):\n    return x\n"
        "def naturaldelta(delta):\n"
        "    delta = abs(delta)\n"
        "    return delta.days, delta.seconds\n"
    )
    ref, raw = _ref("shadow_abs.py", shadowed_abs)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "NEGATIVE_TIMEDELTA_NORMALIZATION" for d in disprovals)

    # 5. Reassigning value inside isinstance(value, str) blocks LARGE_INTEGER_ROUNDING disproval
    reassigned_int = (
        'def naturalsize(value) -> str:\n'
        '    """Format integer bytes.\n\n    Args:\n        value: int bytes\n    Returns:\n        str\n    """\n'
        '    if isinstance(value, str):\n'
        '        value = 10**20\n'
        '        value = float(value)\n'
        '    return str(value)\n'
    )
    ref, raw = _ref("reassigned_int.py", reassigned_int)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "LARGE_INTEGER_ROUNDING" for d in disprovals)


def test_adversarial_output_lifecycle_and_prefix_controls():
    # 1. splitlines(keepends=False) is LOSSY -> must prove defect, NEVER disprove!
    lossy_explicit = (
        "class AnsiDecoder:\n"
        '    """Translate ANSI."""\n'
        "    def decode(self, text: str):\n"
        '        """Decode ANSI."""\n'
        "        for line in text.splitlines(keepends=False):\n"
        "            yield self.decode_line(line)\n"
        "    def decode_line(self, line: str):\n"
        "        return line\n"
    )
    ref, raw = _ref("lossy_explicit.py", lossy_explicit)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert [p.code for p in proofs] == ["OUTPUT_CONTRACT_VIOLATION"]
    assert disprovals == []

    # 2. splitlines(flag) with unknown dynamic flag -> neither prove nor disprove!
    dynamic_flag = lossy_explicit.replace("keepends=False", "keepends=flag")
    ref, raw = _ref("dyn_flag.py", dynamic_flag)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == [] and disprovals == []

    # 3. Empty-prefix IfExp whose orelse STILL starts with space -> must NOT disprove!
    bad_orelse = (
        'def render_help(raw, flag):\n'
        '    if raw:\n'
        '        text = raw\n'
        '    else:\n'
        '        text = ""\n'
        '    if flag:\n'
        '        text = f"{text} [OLD]" if text else " [OLD]"\n'
        '    return text\n'
    )
    ref, raw = _ref("bad_orelse.py", bad_orelse)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "EMPTY_PREFIX_SEPARATOR" for d in disprovals)

    # 4. Terminating empty branch -> "" never reaches formatting -> must NOT false-confirm!
    terminating_empty = (
        'def render_help(raw, flag):\n'
        '    if raw:\n'
        '        text = raw\n'
        '    else:\n'
        '        text = ""\n'
        '        return text\n'
        '    if flag:\n'
        '        text = f"{text} [OLD]"\n'
        '    return text\n'
    )
    ref, raw = _ref("term_empty.py", terminating_empty)
    proofs, _ = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []

    # 5. Stream wrapper checking `.closed` before `.flush()` -> must NOT false-confirm!
    guarded_wrapper = (
        "import io\n"
        "class SafeMirror(io.BytesIO):\n"
        "    def __init__(self, target):\n"
        "        self._target = target\n"
        "    def flush(self):\n"
        "        if not self._target.closed:\n"
        "            self._target.flush()\n"
        "class Bundle:\n"
        "    def __init__(self):\n"
        "        self.base = io.BytesIO()\n"
        "        self.mirror = SafeMirror(self.base)\n"
    )
    ref, raw = _ref("safe_mirror.py", guarded_wrapper)
    proofs, _ = attested_contract_analysis(raw, ref, "a" * 40)
    assert proofs == []

    # 6. Lifecycle flag overwritten True in __init__ or close() -> must NOT falsely disprove!
    broken_flag = (
        "class Worker:\n"
        "    def start(self): pass\n"
        "    def close(self): pass\n"
        "class Pipeline:\n"
        "    def __init__(self):\n"
        "        self._opened = False\n"
        "        self._opened = True\n"
        "        self.worker = Worker()\n"
        "    def open(self):\n"
        "        self.worker.start()\n"
        "        self._opened = True\n"
        "    def close(self):\n"
        "        if not self._opened:\n"
        "            return\n"
        "        self.worker.close()\n"
    )
    ref, raw = _ref("broken_flag.py", broken_flag)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "RESOURCE_CLOSE_BEFORE_OPEN" for d in disprovals)
    assert [p.code for p in proofs] == ["RESOURCE_CLOSE_BEFORE_OPEN"]

    # 7. Compound AND on early-return guard (`if not self._opened and extra: return`) -> must NOT falsely disprove!
    compound_and_lifecycle = (
        "class Worker:\n"
        "    def start(self): pass\n"
        "    def close(self): pass\n"
        "class Pipeline:\n"
        "    def __init__(self):\n"
        "        self._opened = False\n"
        "        self.worker = Worker()\n"
        "    def open(self):\n"
        "        self.worker.start()\n"
        "        self._opened = True\n"
        "    def close(self, extra=False):\n"
        "        if not self._opened and extra:\n"
        "            return\n"
        "        self.worker.close()\n"
    )
    ref, raw = _ref("compound_and_lifecycle.py", compound_and_lifecycle)
    proofs, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "RESOURCE_CLOSE_BEFORE_OPEN" for d in disprovals)
    assert [p.code for p in proofs] == ["RESOURCE_CLOSE_BEFORE_OPEN"]

    # 8. Empty-print `else` still emitting marker `NewLine()` -> must NOT falsely disprove!
    bad_print_else = (
        "class NewLine:\n"
        "    pass\n"
        "class Console:\n"
        "    def print(self, *objects, end='\\n'):\n"
        '        """Print."""\n'
        "        if not objects:\n"
        "            if end == '\\n':\n"
        "                objects = (NewLine(),)\n"
        "            else:\n"
        "                objects = (NewLine(),)\n"
        "        return objects\n"
    )
    ref, raw = _ref("bad_print_else.py", bad_print_else)
    _, disprovals = attested_contract_analysis(raw, ref, "a" * 40)
    assert not any(d.code == "OUTPUT_CONTRACT_VIOLATION" for d in disprovals)

