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
