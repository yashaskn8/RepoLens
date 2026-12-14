"""Proof boundaries for public, documented sampling intervals."""
import ast
from uuid import uuid4

import pytest

from app.agents.deterministic import scanner_candidates
from app.analysis.python_correctness import python_correctness_findings
from tests.test_receiver_contract import analyze
from tests.test_verifier_rigor import _run_verifier


SAMPLE = '''from collections import deque
from time import monotonic as instant

class Meter:
    def __init__(self, period: float = 0.5, span: int = 4, warmup: int = 1):
        """
        :param period: Sampling interval in seconds
        :param span: History length in seconds
        :param warmup: Waiting time in seconds before reporting a rate
        """
        self.items = deque(maxlen=int(span / period))
        self.minimum = int(warmup / period)
        self.amount = 0

    def report(self):
        tick = instant()
        points = self.items
        points.append((tick, self.amount))
        if len(points) >= self.minimum:
            return sum(q for _, q in points) / (tick - points[0][0])
        return None
'''


def scan(src):
    return scanner_candidates(python_correctness_findings("meter.py", ast.parse(src)),
                              scan_id=uuid4(), python_correctness=True)


@pytest.mark.asyncio
async def test_first_sample_equivalence_is_not_a_repeated_clock_assumption(tmp_path):
    claim, = analyze(SAMPLE)
    proof = claim.witness["certificate"]
    assert claim.location.start == 20 and claim.code == "ZERO_DIVISOR"
    assert proof["contract"]["arguments"] == {"period": 1.0, "span": 4, "warmup": 1}
    assert proof["clock_reads"] == proof["calls"] == 1
    assert proof["operands"] == [0, 0.0] and proof["unsupported"] == []
    assert not analyze(SAMPLE, stale=True)
    candidate, = scan(SAMPLE)
    target = tmp_path / "meter.py"
    target.write_bytes(SAMPLE.encode())
    result = await _run_verifier({"candidate_findings": [candidate]}, str(tmp_path))
    stored, = result["verified_findings"]
    assert stored.evidences[0].start_line == 20
    tampered = candidate.model_copy(deep=True)
    tampered.scanner_observation["certificate_sha256"] = "b" * 64
    assert not (await _run_verifier({"candidate_findings": [tampered]}, str(tmp_path)))["verified_findings"]
    target.write_bytes(SAMPLE.replace(">= self.minimum", "> self.minimum").encode())
    assert not (await _run_verifier({"candidate_findings": [candidate]}, str(tmp_path)))["verified_findings"]


@pytest.mark.parametrize("before, after", [
    (" >= self.minimum", " >= self.minimum and tick != points[0][0]"),
    (" >= self.minimum", " > self.minimum"),
    (" >= self.minimum", " >= max(2, self.minimum)"),
    ("tick - points[0][0]", "tick - points[0][0] or 0.1"),
    ("tick - points[0][0]", "instant() - points[0][0]"),
    ("self.items = ", "if period >= warmup:\n            raise ValueError()\n        self.items = "),
    ("self.amount = 0", "self.amount = 0\n        self.items.append((1., 1))"),
    ("self.amount = 0", "self.amount = read_total()"),
    ("self.amount = 0", "raise ValueError()\n        self.amount = 0"),
    ("self.amount = 0", "self.amount = 0\n        self.report = lambda: 42"),
    ("Sampling interval in seconds", "Sampling interval in seconds, must be less than the waiting time"),
    (":param warmup:", ":param nonexistent:"),
    ("period: float", "period: str"),
    ("class Meter:", "class Meter:\n    def __setattr__(self, key, value):\n        pass"),
    ("def report(self):", "def _private(self):"),
    ("tick = instant()", "return 0\n        tick = instant()"),
    ("tick = instant()", "tick = instant()\n        tick = 0"),
    ("tick = instant()", "tick = instant()\n        raise ValueError()"),
    ("def report(self):", "def report(self):\n        \"\"\"Call only after seeding the buffer.\"\"\""),
    ("points.append((tick", "points.append((tick + 1"),
    ("return sum", "return unknown(sum"),
    ("tick - points[0][0]", "points[0][0] - tick"),
    ("from time", "from fake_time"),
    ("class Meter:", "int = lambda _: 4\nclass Meter:"),
    ("class Meter:", "class Meter(object):"),
    ("self.minimum = ", "period = 0.5\n        self.minimum = "),
    ("return None", "return None\n        yield False"),
])
def test_guarded_or_unsupported_construction_is_never_confirmed(before, after):
    source = SAMPLE.replace(before, after)
    assert source != SAMPLE
    if after == "return unknown(sum":
        source = source.replace("points[0][0])", "points[0][0]))")
    assert not analyze(source)
    assert not scan(source)


@pytest.mark.parametrize("original, replacement", [
    ("class Meter:", "class Meter:\n    def other(self): return 0"),
    ("amount = 0", "amount = 0\n        self.unused = None"),
    ("instant()", "instant()"),
])
def test_same_first_sample_different_clock_declarations(original, replacement):
    src = SAMPLE.replace(original, replacement).replace("monotonic as instant", "perf_counter as instant")
    if "unused" in src:
        assert not scan(src)
    else:
        assert len(scan(src)) == 1


@pytest.mark.parametrize("change", [
    lambda text: text + "\nsetattr(Meter, 'report', lambda _: 8)\n",
    lambda text: text + "\nMeter.report = lambda _: 5\n",
    lambda text: text.replace("class Meter:", "globals()['sum'] = None\nclass Meter:"),
    lambda text: text.replace("seconds\n        :param span", "seconds excluding equal warmup\n        :param span"),
    lambda text: text.replace("seconds\n        :param span", "seconds strictly shorter relative to warmup\n        :param span"),
    lambda text: text.replace("elif ", "if ").replace("self.amount = 0", "self.amount = unknown()"),
    lambda text: text.replace("tick = instant()", "tick = instant()\n        if tick != 1000:\n            return 0"),
    lambda text: text.replace("q for _, q", "_ for _, q"),
    lambda text: text.replace("def report(self):", "def report(sum):").replace("self.", "sum.").replace("__init__(self,", "__init__(sum,"),
    lambda text: text.replace("amount = 0", "amount = 0\n        self.__dict__ = 1"),
    lambda text: text.replace("class Meter:", "from custom import int\nclass Meter:"),
    lambda text: text.replace("amount = 0", "amount = 0\n        self.items.clear()"),
    lambda text: text.replace("def report(self):", "def report(self):\n        global len"),
    lambda text: text.replace("span: int = 4", "span: int = 0"),
    lambda text: text.replace("span: int = 4", "span: int = 4").replace("warmup: int = 1", "warmup: int = 1000"),
    lambda text: text.replace("points = self.items", "points = self.items\n        points = []"),
    lambda text: text.replace("def report(self):", "def report(self):\n        if self.items:\n            return None"),
    lambda text: text.replace("import monotonic", "import gmtime"),
])
def test_inconsistent_units_rebinding_and_broken_initial_state(change):
    text = change(SAMPLE)
    assert text != SAMPLE
    assert not scan(text)
    assert not analyze(text)


@pytest.mark.parametrize("extra", [
    "\nclass Other:\n    ignored = (setattr(Meter, 'report', 0),)\n",
    "\nclass Other:\n    def effect(self, x=setattr(Meter, 'report', None)):\n        return x\n",
    "\nclass Other:\n    ignored = (1 / 0,)\n",
])
def test_class_body_effects_preclude_first_sample_admission(extra):
    assert not analyze(SAMPLE + extra)
    assert not scan(SAMPLE + extra)
