import hashlib

import pytest

from app.agent_runtime.deepresolve_output import documented_exception
from app.services.causal_investigation import CausalInvestigation, _python
from app.services.source_review import SourceReference


def example(body="return 10 // n", examples=">>> rate(0)\n    0"):
    return f'def rate(n):\n    """{examples}\n    """\n    {body}\n'.encode()


def analyze(raw, *, attested=True):
    ref = SourceReference(path="unit.py", language="python", start=1, end=len(raw.splitlines()),
                          blob=hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest(),
                          sha256=hashlib.sha256(raw).hexdigest(), projection="index")
    report = CausalInvestigation(investigation_id="development", revision="a" * 40)
    if attested:
        report.evidence.append(ref)
    _python(ref, raw, report)
    return ref, report


@pytest.mark.parametrize("name,raw,expected", [
    ("exception", example(), True),
    ("corrected", example("return 0 if n == 0 else 10 // n"), False),
    ("handled", example("try:\n        return 10 // n\n    except ZeroDivisionError:\n        return 0"), False),
    ("outside_example", example(examples=">>> rate(2)\n    5"), False),
    ("contradiction", example(examples=">>> rate(0)\n    0\n    >>> rate(0)\n    1"), False),
    ("unsupported", example("return 10 // transform(n)"), False),
    ("invalid_input", example(examples=">>> rate(False)\n    0"), False),
    ("caught_by_wrapper", b"@recover\n" + example(), False),
    ("other_operator", example("return n % 0"), True),
    ("rebound", example() + b"rate = other\n", False),
])
def test_documented_exception(name, raw, expected):
    _, report = analyze(raw)
    assert sum(h.state == "VERIFIED_STATIC_DEFECT" for h in report.hypotheses) == int(expected)


def test_proof_is_reconstructed_from_attested_bytes():
    raw = example()
    ref, report = analyze(raw)
    claim, = report.hypotheses
    proposed = claim.witness.copy()
    proof = proposed.pop("certificate")
    assert proof["revision"] == report.revision and proof["blob"] == ref.blob
    assert proof["operands"] == [10, 0] and proof["uncaught"] == "ZeroDivisionError"
    assert proof["contract"]["expected"] == 0 and proof["unsupported"] == []
    assert documented_exception(raw, ref, report.revision, proposed) == proof
    for field, wrong in (("trace", [1, 5]), ("inputs", [1]), ("column", 0), ("code", "UNBOUND_LOCAL")):
        assert documented_exception(raw, ref, report.revision, {**proposed, field: wrong}) is None
    for field in ("blob", "sha256"):
        unbound = ref.model_copy(update={field: "0" * len(getattr(ref, field))})
        assert documented_exception(raw, unbound, report.revision, proposed) is None
    corrected = example("return 10 // 1")
    other, _ = analyze(corrected)
    assert documented_exception(corrected, ref, report.revision, proposed) is None
    assert documented_exception(corrected, other, report.revision, proposed) is None
    assert analyze(raw, attested=False)[1].hypotheses[0].state == "CONDITIONAL"


def test_documented_input_precedes_an_undocumented_failure():
    raw = example("box = [n]\n    alias = box\n    alias[0] = 0\n    return 1 // box[0]",
                  examples=">>> rate(97)\n    1")
    ref, report = analyze(raw)
    claim, = [item for item in report.hypotheses if item.state == "VERIFIED_STATIC_DEFECT"]
    assert claim.witness["inputs"] == [97]
    assert claim.witness["certificate"]["writes"][0]["before"] == 97
    assert not any(h.state == "VERIFIED_STATIC_DEFECT" for h in analyze(raw, attested=False)[1].hypotheses)


@pytest.mark.parametrize("body", [
    "row = [n]\n    a = row\n    a[0] = 2\n    return 1 // row[0]",
    "row = [1]\n    a = row\n    a[0] = n\n    a[0] = 2\n    return 1 // row[0]",
    "row = [2]\n    a = row\n    a = [1]\n    a[0] = n\n    return 1 // row[0]",
    "row = [n]\n    try:\n        return 1 // row[0]\n    finally:\n        return 0",
    "row = [n]\n    try:\n        return 1 // row[0]\n    except ZeroDivisionError:\n        return 0",
    "row = [n]\n    if n:\n        return 1 // row[0]\n    return 0",
])
def test_no_false_mutation_confirmation(body):
    _, report = analyze(example(body))
    assert not any(h.state != "UNRESOLVED" for h in report.hypotheses)
