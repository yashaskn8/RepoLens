import ast
import hashlib
import inspect
import pytest
from app.agent_runtime.deepresolve_frames import FrameReplay
from app.services.causal_investigation import CausalInvestigation, _python
from app.services.source_review import SourceReference


def sample(expr="99"):
    return f'''class Buffer:
    """
    >>> b = Buffer(3)
    >>> b.put(0, 1)
    """
    def __init__(self, count: int) -> None:
        """count: size of array"""
        self.cells = [0] * count

    def put(self, slot: int, number: int) -> None:
        """Set slot to number"""
        self.cells[slot] = number

    def read(self, start: int, stop: int) -> int:
        """Maximum value of range [start, stop)"""
        return {expr}
'''


def analyze(text, stale=False):
    raw = text.encode()
    ref = SourceReference(path="model.py", language="python", start=1, end=len(raw.splitlines()),
        blob=hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest(),
        sha256="0"*64 if stale else hashlib.sha256(raw).hexdigest(), projection="fixture")
    report = CausalInvestigation(investigation_id="test", revision="a"*40, evidence=[ref])
    _python(ref, raw, report)
    return [h for h in report.hypotheses if h.state == "VERIFIED_STATIC_DEFECT"]


def test_documented_receiver():
    claim, = analyze(sample())
    proof = claim.witness["certificate"]
    assert proof["actual"] == 99 and proof["expected"] == 1
    assert proof["contract"]["kind"] == "DOCUMENTED_RANGE_REDUCTION"
    assert proof["calls"][0]["args"] == [3]


@pytest.mark.parametrize("text", [
    sample("max(self.cells)"),
    sample().replace("Set slot", "Possibly set slot"),
    sample().replace("class Buffer:", "class Buffer(Base):"),
    sample().replace("Set slot to number", "Set slot to number unless it is reserved"),
    sample().replace("self.cells =", "self.cells = missing() or"),
    sample().replace("Maximum value", "Minimum or maximum value"),
    sample().replace("return 99", "return self.read(start, stop)"),
    sample().replace("def read", "@property\n    def read"),
    sample().replace("def put", "def __getattr__(self, name): return 99\n    def put"),
])
def test_unsupported_or_correct(text):
    assert not analyze(text)


def test_stale():
    assert not analyze(sample(), stale=True)


def test_replay_guidance_and_citations():
    from app.services.repository_chat import investigation_answer

    claim, = analyze(sample("self.cells[start]").replace("= number\n", "= number + 1\n"))
    report = CausalInvestigation(investigation_id="test", revision="a"*40,
                                 status=claim.state, hypotheses=[claim])
    why = investigation_answer(report, "cause")
    assert "index 0" in why["markdown"] and "line 12" in why["markdown"]
    assert "line 16" in why["markdown"]
    fix = investigation_answer(report, "repair")
    assert "No correction has been independently verified" in fix["markdown"]
    assert "all 3" in fix["markdown"] and "subranges" in fix["markdown"]
    assert {12, 16} <= {citation["start"] for citation in fix["citations"]}


@pytest.mark.parametrize("text", [
    sample().replace("count: size of array", "count: size of array\n        Zero is a sentinel"),
    sample().replace(">>> b =", "Positions start at 1.\n    >>> b ="),
    sample().replace("count: int", "count: None"),
])
def test_unverified_constructor_domain(text):
    assert not analyze(text)


def test_alias_recursion_and_scoped_comprehensions():
    text = sample("count_out(self.cells, left=start)").replace(
        "self.cells[slot] = number", "alias = self.cells\n        alias[slot] = number + 1")
    text += """
def count_out(items, left=0):
    if left == len(items):
        return 0
    selected = {i: items[i] for i in range(len(items)) if i == left}
    part = [selected[i] for i in selected for j in range(1)]
    return max(part[0], count_out(items, left + 1))
"""
    claim, = analyze(text)
    proof = claim.witness["certificate"]
    assert proof["actual"] == 2 and proof["peak_depth"] == 5
    lines = text.splitlines()
    assert lines[proof["reads"][0]["write"] - 1].strip() == "alias[slot] = number + 1"
    assert lines[proof["line"] - 1].strip() == "return count_out(self.cells, left=start)"
    assert not analyze(text.replace("number + 1", "number"))


@pytest.mark.parametrize("extra", [
    "    >>> b.read(0, 3)\n    99",
    "    Positions are one-based.",
])
def test_conflicting_documentation(extra):
    assert not analyze(sample().replace("    >>> b.put(0, 1)", "    >>> b.put(0, 1)\n" + extra))


class Counter:
    def __init__(self, seed):
        self.data = [seed]

    def advance(self, other, count):
        original = count
        if count:
            other.data[0] = other.data[0] + 1
            self.advance(other, count - 1)
        self.data[0] = self.data[0] + original
        return self

    def interrupt(self, divisor):
        self.data[0] = 10
        self.divide(divisor)
        self.data[0] = 20

    def divide(self, divisor):
        return 5 // divisor


@pytest.mark.parametrize("shared", [False, True])
def test_owned_objects_match_trusted_fixture(shared):
    replay = FrameReplay(ast.parse(inspect.getsource(Counter)))
    a = replay.construct("Counter", [4])
    b = a if shared else replay.construct("Counter", [4])
    x = Counter(4)
    y = x if shared else Counter(4)
    for count in (2, 3):
        assert replay.method(a, "advance", [b, count]) is a
        assert x.advance(y, count) is x
        assert (a.fields["data"], b.fields["data"]) == (x.data, y.data)
    with pytest.raises(ZeroDivisionError):
        x.interrupt(0)
    with pytest.raises(ZeroDivisionError):
        replay.method(a, "interrupt", [0])
    assert replay.depth == 0 and not replay.values
    assert a.fields["data"] == x.data == [10]


@pytest.mark.parametrize("expr", [
    "100 if stop > len(self.cells) else max(self.cells)",
    "max([self.cells[i] for i in range(start, stop)])",
    "max(self.cells) // (stop - stop)",
])
def test_no_confirmation_for_unreachable_or_interrupted_result(expr):
    assert not analyze(sample(expr))
