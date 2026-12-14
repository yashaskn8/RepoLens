"""The public correction loop accepts scheduling hints only, never target code."""
import json

import pytest

from app.evaluation.improvement.cli import main
from app.evaluation.improvement.digest import canonical_digest


def test_offline_feedback_reruns_known_misses_first(tmp_path, capsys):
    path = tmp_path / "first.json"
    assert main(["regress", "--pairs", "4", "--output", str(path)]) in (0, 1)
    receipt = json.loads(path.read_bytes())
    assert len(receipt["observations"]) == 4
    assert receipt["false_confirmations"] == 0
    # Even a syntactically valid prior failure is only a scheduling hint.
    prior = receipt["observations"][-1]
    prior["outcome"] = "MISS"
    receipt["digest"] = canonical_digest({k:v for k,v in receipt.items() if k != "digest"})
    path.write_text(json.dumps(receipt), encoding="utf8")
    capsys.readouterr()
    assert main(["regress", "--pairs", "8", "--previous", str(path)]) == 0
    after = json.loads(capsys.readouterr().out)
    assert after["observations"][0]["id"] == prior["id"]
    assert after["observations"][0]["outcome"] == "MATCH"
    assert after["confirmed"] == 8 and after["false_confirmations"] == 0
    assert len({item["id"] for item in after["observations"]}) == 8
    assert after["previous_digest"] == receipt["digest"]
    assert not any(key in json.dumps(after) for key in ("def ", "class ", ">>>"))


@pytest.mark.parametrize("issue", ["bad_digest", "unexpected", "private", "duplicate", "oversized"])
def test_never_use_untrusted_receipts_as_programs(tmp_path, issue):
    receipt = tmp_path / ("private.json" if issue == "private" else "hints.json")
    row = {"id": 1, "outcome": "MISS"}
    report = {"schema": "semantic-regress/1", "observations": [row]}
    if issue == "unexpected":
        row["source"] = "data"
    if issue == "duplicate":
        report["observations"].append(row)
    if issue == "oversized":
        report["observations"] = [{"id": i, "outcome": "MATCH"} for i in range(129)]
    report["digest"] = "0" * 64 if issue == "bad_digest" else canonical_digest(report)
    receipt.write_text(json.dumps(report), encoding="utf-8")
    out = tmp_path / "out.json"
    assert main(["regress", "--previous", str(receipt), "--output", str(out)]) == 2
    assert not out.exists()
