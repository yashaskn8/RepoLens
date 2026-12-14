"""A component witness alone is insufficient. Check the public result and its bindings."""
from datetime import timedelta

import pytest

from tests.test_coroutine_contracts import scan
from tests.test_receiver_contract import analyze
from tests.test_verifier_rigor import _run_verifier


ELAPSED = '''from datetime import timedelta

def render(delta: timedelta):
    """Return the magnitude of a time interval without tense.

    Args:
        delta (datetime.timedelta): Duration measured to seconds.
    Returns:
        str: Elapsed time.
    """
    d = abs(delta.days)
    s = abs(delta.seconds)
    if d == 1:
        return "one day"
    if s == 1:
        return "one second"
    return "other"
'''

LOCALIZED = '''import gettext as tr
from threading import local

catalogs = {None: tr.NullTranslations()}
selection = local()

def active():
    try:
        return catalogs[selection.language]
    except (KeyError, AttributeError):
        return catalogs[None]

def label(value):
    return active().gettext(value)
'''


def wrapped():
    return ("from dictionary import label as caption\n" +
            ELAPSED.replace('return "one day"', 'return caption("one day")')
            .replace('return "one second"', 'return caption("one second")'))


def test_directionless_elapsed_value_has_an_exact_unit_obligation():
    proof, = analyze(ELAPSED)
    assert proof.code == "NEGATIVE_TIMEDELTA_NORMALIZATION" and proof.location.start == 11
    cert = proof.witness["certificate"]
    assert cert["actual_seconds"] == timedelta(days=1).total_seconds()
    assert cert["expected_seconds"] == abs(timedelta(seconds=-1)).total_seconds()
    assert cert["returns"] == [14, 16, 16]  # negative, positive, magnitude intervention
    assert not analyze(ELAPSED, stale=True)


@pytest.mark.asyncio
async def test_default_catalog_rechecked_before_publication(tmp_path):
    target = wrapped()
    assert not analyze(target)  # No verified provider.
    _, (candidate,) = scan(tmp_path, {"entry.py": target, "dictionary.py": LOCALIZED})
    assert candidate.evidences[0].start_line == 12
    result = await _run_verifier({"candidate_findings": [candidate]}, str(tmp_path))
    verified, = result["verified_findings"]
    assert {e.file_path for e in verified.evidences} == {"entry.py", "dictionary.py"}
    for changed in [LOCALIZED + "# modified\n", LOCALIZED.replace("gettext(value)", "gettext('one second')")]:
        (tmp_path / "dictionary.py").write_bytes(changed.encode())
        result = await _run_verifier({"candidate_findings": [candidate]}, str(tmp_path))
        assert not result["verified_findings"]


@pytest.mark.parametrize("before, after", [
    ("d = abs", "delta = abs(delta)\n    d = abs"),
    ("if d == 1", "if delta.days < 0:\n        return 'one second'\n    if d == 1"),
    ("d = abs", "if delta.days < 0:\n        raise ValueError()\n    d = abs"),
    ("if d == 1", "extra()\n    if d == 1"),
    ("one day", "one second"),
    ("one day", "something"),
    ("one second", "one hour"),
    ("one day", "one month"),
    ("delta (datetime.timedelta)", "other (datetime.timedelta)"),
    ("Duration measured", "Positive duration measured"),
    ("without tense.", "without tense. Negative durations are rounded up."),
    ("without tense.", "without tense. We handle only positive intervals."),
    ("def render", "@decorate\ndef render"),
    ("def render", "abs = replacement\ndef render"),
    ("def render", "from elsewhere import *\ndef render"),
    ("return \"other\"", "return \"other\"\n    yield 1"),
    ("s = abs(delta.seconds)", "s = abs(delta.seconds)\n    d = 0"),
])
def test_no_proof_of_public_contradiction(before, after):
    src = ELAPSED.replace(before, after)
    assert src != ELAPSED
    assert not analyze(src)


@pytest.mark.parametrize("before, after", [
    ("tr.NullTranslations()", "tr.GNUTranslations()"),
    ("catalogs[None]", "catalogs['fr']"),
    ("selection = local()", "selection = local()\nselection.language = 'custom'"),
    ("def active()", "@dec\ndef active()"),
    ("except (KeyError, AttributeError)", "except KeyError"),
    ("return active().gettext(value)", "return 'one second'"),
    ("return active().gettext(value)", "return active().gettext(value)\n    yield 'one day'"),
    ("tr.NullTranslations()", "make_provider()"),
    ("def label(value)", "def label(value, extra)"),
    ("def active()", "catalogs.clear()\ndef active()"),
    ("selection.language", "selection.__dict__"),
])
def test_unknown_translator_and_rebinding_cannot_confirm(tmp_path, before, after):
    _, items = scan(tmp_path, {"entry.py": wrapped(), "dictionary.py": LOCALIZED.replace(before, after)})
    assert not items


@pytest.mark.parametrize("mutation", [
    lambda text: text.replace("delta: timedelta", "delta: str"),
    lambda text: text.replace("def render(", "def render(").replace("delta: timedelta):", "delta: timedelta) -> int:"),
    lambda text: text + '\ndef another(x=globals().clear()):\n    pass\n',
    lambda text: text.replace("return \"one day\"", "return \"one day\"").replace("one second", "zero days"),
    lambda text: text.replace("Elapsed time.", "Elapsed time. Requires a nonnegative value."),
    lambda text: text.replace("def render", "__all__ = [None][2]\ndef render"),
    lambda text: text.replace("def render", "del abs\ndef render"),
])
def test_duration_binding_contract_and_initialization_must_agree(mutation):
    text = mutation(ELAPSED)
    assert text != ELAPSED
    assert not analyze(text)


def test_elapsed_contract_extends_to_a_different_exact_unit():
    text = ELAPSED.replace("s == 1", "s == 60").replace("one second", "one minute")
    item, = analyze(text)
    assert item.witness["certificate"]["expected_seconds"] == 60
    assert item.witness["certificate"]["input_seconds"] == -60


def test_passive_container_default_in_unrelated_definition_preserves_evidence():
    text = ELAPSED + "\ndef other(*, flags=('a', 2), values=()):\n    pass\n"
    assert len(analyze(text)) == 1
    assert not analyze(text.replace("2)", "factory())"))
