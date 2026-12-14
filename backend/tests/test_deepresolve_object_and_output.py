import ast
import io
from random import Random
from textwrap import dedent

import pytest

from app.agent_runtime.deepresolve_path_witness import find_witness, valid_witness
from app.agent_runtime.deepresolve_protocol import (
    find_protocol_witness,
    valid_protocol_witness,
)
from app.services.causal_investigation import CausalInvestigation, _python
from app.services.source_review import SourceReference
from app.services.repository_chat import investigation_answer


def test_bound_cleanup_closes_aliased_backing_stream():
    source = dedent("""
        import io
        class Owner:
            def __init__(self, stream):
                self.stream = stream
            def get_stream(self):
                return self.stream
            def finish(self):
                self.stream.close()
        def save():
            sink = io.BytesIO()
            owner = Owner(sink)
            writer = io.BufferedWriter(owner.get_stream())
            cleanup = owner.finish
            writer.write(b"a")
            cleanup()
            writer.flush()
    """).strip()
    proof = find_protocol_witness(source, 16)
    assert valid_protocol_witness(proof, 16, 16)
    assert proof["code"] == "DEPENDENT_STREAM_FINALIZATION_ORDER"
    assert proof["state_line"] == 15
    assert proof["object_sites"] == [3, 4, 5, 6, 7, 8]
    assert find_protocol_witness(source.replace("    cleanup()\n", "    pass\n"), 16) is None
    assert find_protocol_witness(source.replace("class Owner:", "class Owner(Unknown):"), 16) is None
    tampered = {**proof, "object_sites": [17]}
    assert not valid_protocol_witness(tampered, 16, 16)


def test_owned_stream_closes_through_context_alias():
    source = dedent("""
        import io
        class Owner:
            def __init__(self, stream):
                self.stream = stream
        def save():
            with io.StringIO() as sink:
                owner = Owner(sink)
                owner.stream.write("bounded output")
            owner.stream.flush()
    """).strip()
    proof = find_protocol_witness(source, 9)
    assert valid_protocol_witness(proof, 9, 9)
    assert proof["code"] == "STREAM_CLOSED"
    assert proof["state_line"] == 6


def test_normal_investigation_replays_flush_after_idempotent_resource_cleanup():
    source = dedent("""
        import io
        def write_ordered():
            sink = io.BytesIO()
            writer = io.BufferedWriter(sink)
            writer.write(b"pending")
            sink.close()
            writer.close()
            writer.flush()
    """).strip()
    reference = SourceReference(path="output.py", language="python", start=1, end=8,
                                blob="b" * 40, sha256="c" * 64, projection="test")

    def assess(text):
        report = CausalInvestigation(investigation_id="cleanup", revision="a" * 40)
        _python(reference, text.encode(), report)
        return report

    report = assess(source)
    witness, = report.hypotheses
    assert (witness.state, witness.code, witness.location.start) == (
        "CONDITIONAL", "DEPENDENT_STREAM_FINALIZATION_ORDER", 8,
    )
    assert witness.witness["state_line"] == 6
    assert not assess(source.replace("    writer.close()\n    writer.flush()", "    writer.close()")).hypotheses

    sink = io.BytesIO()
    writer = io.BufferedWriter(sink)
    writer.write(b"pending")
    sink.close()
    assert writer.close() is None
    with pytest.raises(ValueError):
        writer.flush()


def test_attribute_reassignment_and_finally_propagate_across_calls():
    source = dedent("""
        import io
        class Owner:
            def __init__(self, stream):
                self.stream = stream
            def replace(self, substitute):
                try:
                    return self.stream
                finally:
                    self.stream = substitute
                    self.stream.close()
        def save():
            first = io.StringIO()
            second = io.StringIO()
            owner = Owner(first)
            original = owner.replace(second)
            original.write("first stays open")
            owner.stream.flush()
    """).strip()
    witness = find_protocol_witness(source, 17)
    assert valid_protocol_witness(witness, 17, 17)
    assert witness["origin_line"] == 13
    assert witness["state_line"] == 15
    assert witness["object_sites"] == [3, 4, 5, 6, 7, 9, 10]
    assert find_protocol_witness(source.replace("owner.stream.flush()", "original.flush()"), 17) is None


def test_unresolved_callee_blocks_resource_argument_replay():
    source = dedent("""
        import io
        def save():
            stream = io.StringIO()
            stream.close()
            consume(stream.flush())
            consume = None
    """).strip()
    assert find_protocol_witness(source, 5) is None


def test_output_violation_needs_an_explicit_contract():
    source = dedent("""
        import logging
        def label(enabled: int):
            prefix = "Title" if enabled else ""
            rendered = f"{prefix} {'deprecated'}"
            assert rendered == rendered.lstrip()
            return rendered
    """).strip()
    proof = find_witness(source, 5, scoped_tree=ast.parse(source))
    assert valid_witness(proof, 5, 6)
    assert proof["code"] == "ASSERTION_FAILED"
    assert proof["inputs"] == [0]
    assert proof["dependency_lines"] == [3, 4]
    fixed = source.replace('rendered = f"{prefix} {\'deprecated\'}"', 'rendered = prefix + " deprecated" if prefix else "deprecated"')
    assert find_witness(fixed, 5, scoped_tree=ast.parse(fixed)) is None
    unconstrained = source.replace("assert rendered == rendered.lstrip()", "pass")
    assert find_witness(unconstrained, 5, scoped_tree=ast.parse(unconstrained)) is None
    report = CausalInvestigation(investigation_id="output-contract", revision="a" * 40)
    reference = SourceReference(path="label.py", language="python", start=1, end=6,
                                blob="b" * 40, sha256="c" * 64, projection="test")
    _python(reference, source.encode(), report)
    candidate, = report.candidate_assessments
    assert candidate.disposition == "CONDITIONAL"
    assert candidate.stages[-1] == "EVIDENCE_ADMITTED"
    assert "with assertions enabled" in report.hypotheses[0].condition


def output_report(source):
    location = SourceReference(path="output.py", language="python", start=1, end=len(source.splitlines()),
                               blob="b" * 40, sha256="c" * 64, projection="test")
    report = CausalInvestigation(investigation_id="output", revision="a" * 40)
    _python(location, source.encode(), report)
    return report


def test_line_decoder_reports_a_real_collision_without_assuming_its_contract():
    source = dedent('''
        class Reader:
            def convert(self, value: str):
                for chunk in value.splitlines():
                    yield self.render(chunk)
    ''').strip()
    result = output_report(source)
    witness, = result.hypotheses
    assert (witness.state, witness.code, witness.function, witness.location.start) == (
        'CONDITIONAL', 'OUTPUT_CONTRACT_VIOLATION', 'convert', 3,
    )
    assert witness.witness['input_pair'] == ['x', 'x\n']
    assert witness.witness['line_lists'] == [['x'], ['x']]
    assert not output_report(source.replace('splitlines()', 'splitlines(keepends=True)')).hypotheses
    assert not output_report(source.replace('self.render(chunk)', 'self.render(chunk, value)')).hypotheses


def test_same_revision_literal_documented_example_can_establish_output_contract():
    source = dedent(r'''
        def normalize(value):
            r"""Round-trip line endings.

            >>> normalize('a\n')
            'a\n'
            """
            return ''.join(value.splitlines())
    ''').strip()
    report = output_report(source)
    witness, = report.hypotheses
    assert (witness.state, witness.code, witness.location.start) == ('VERIFIED_STATIC_DEFECT', 'OUTPUT_CONTRACT_VIOLATION', 7)
    assert witness.witness['contract'] == {'kind': 'LITERAL_DOCUMENTED_EXAMPLE', 'start': 2, 'end': 6}
    assert witness.witness['expected'] == 'a\n' and witness.witness['actual'] == 'a'
    assert not output_report(source.replace('splitlines()', 'splitlines(True)')).hypotheses
    assert not output_report(source.replace("normalize('a\\n')", "normalize(read())")).hypotheses
    assert not output_report(source + '\nnormalize = other').hypotheses
    report.status = 'VERIFIED_STATIC_DEFECT'
    answer = investigation_answer(report, 'verification')
    assert any(cite['label'] == 'Documented output contract' and cite['start'] == 2 and cite['end'] == 6
               and cite['ref'] == 'b' * 40 for cite in answer['citations'])
    conflict = source.replace(
        "    \"\"\"\n    return", "    >>> normalize('a\\n')\n    'a'\n    \"\"\"\n    return",
    )
    assert not output_report(conflict).hypotheses
    shadowed_example = source.replace(
        "    >>> normalize('a\\n')", "    >>> normalize = lambda value: value\n    >>> normalize('a\\n')",
    )
    assert not output_report(shadowed_example).hypotheses
    modified_directives = source.replace("normalize('a\\n')", "normalize('a\\n')  # doctest: +SKIP")
    assert not output_report(modified_directives).hypotheses


def test_documented_line_roundtrip_agrees_with_builtin_keepends_property():
    rng = Random(101997)
    for _ in range(96):
        supplied = ''.join(rng.choices('aZ \r\n\t\u2028', k=rng.randrange(20)))
        # The published splitlines contract retains terminators with keepends.
        assert ''.join(supplied.splitlines(keepends=True)) == supplied
        source = (
            'def reconstruct(value):\n    r"""Round-trip text.\n'
            f'    >>> reconstruct({supplied!r})\n    {supplied!r}\n    """\n'
            "    return ''.join(value.splitlines())"
        )
        expected_loss = any(token in supplied for token in ('\r', '\n', '\u2028'))
        assert bool(output_report(source).hypotheses) == expected_loss
        assert not output_report(source.replace('splitlines()', 'splitlines(True)')).hypotheses


EMPTY_OUTPUT = dedent('''
    class Marker:
        def __init__(self, copies=1):
            self.copies = copies

        def emit(self):
            yield Chunk(";" * self.copies)

    class Writer:
        def send(self, *parts, tail=";"):
            "tail (str): String to write at end of output."
            if not parts:
                parts = (Marker(),)
            return self.pack(parts, tail)

        def pack(self, items, ending):
            pending = []
            def flush():
                if pending:
                    output(pending, ending)
            for item in items:
                if isinstance(item, Marker):
                    flush()
                    yield item
                else:
                    pending.append(item)
            flush()
''')


def test_empty_output_tracks_fixed_marker_and_guarded_terminator():
    claim, = output_report(EMPTY_OUTPUT).hypotheses
    assert claim.state == "CONDITIONAL"
    assert claim.function == "send"
    assert claim.witness["fallback_length"] == 1
    assert claim.witness["requested_length"] == 0
    assert claim.witness["assumed_pending_empty"] is True
    assert claim.location.start == 13
    assert {7, 14, 19, 22} <= set(claim.dependency_lines)


def test_empty_output_rejects_forwarded_dynamic_and_contradictory_paths():
    for before, after in (
        ("Marker(),", "tail,"),
        ("Marker(),", "factory(),"),
        ("if pending:", "if pending or ending:"),
        ("for item in items:", "pending.append(';')\n        for item in items:"),
        ("output(pending, ending)", "output(pending, ending)\n        output(ending)"),
        ("String to write at end of output.", "Ignored for empty input."),
        ("self.copies = copies", "self.copies = unknown()"),
        ("if isinstance(item, Marker):", "if isinstance(item, str):"),
    ):
        assert before in EMPTY_OUTPUT
        assert not output_report(EMPTY_OUTPUT.replace(before, after)).hypotheses
