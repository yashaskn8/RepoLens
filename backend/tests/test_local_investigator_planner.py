"""Local investigation is bounded evidence gathering, not semantic confirmation."""

from app.agent_runtime.local_planner import select_local_observation
from app.agent_runtime.schemas import (
    EvidenceLedgerEntry, InvestigatorAction, InvestigatorFindingContext,
    InvestigatorTargetState, VerifierGap,
)
from app.agent_runtime.stuck_detector import tool_call_fingerprint


SNAPSHOT = "a" * 40


def target():
    return InvestigatorTargetState(
        finding=InvestigatorFindingContext(
            finding_id="fixture", title="Possible correctness issue",
            description="Unresolved source question", primary_file="module.py",
            primary_start_line=3, primary_end_line=300,
            repository_snapshot=SNAPSHOT,
        ),
        verifier_gap=VerifierGap(finding_id="fixture", reason="Insufficient evidence"),
    )


def test_local_planner_never_repeats_or_confirms():
    state = target()
    tools = {"inspect_file", "read_source_slice", "inspect_symbol", "find_callers", "find_callees"}
    first = select_local_observation(state, available_tools=tools, snapshot_id=SNAPSHOT)
    assert first.tool_name == "inspect_file"
    state.call_fingerprints.append(tool_call_fingerprint("fixture", first.tool_name, first.arguments))
    second = select_local_observation(state, available_tools=tools, snapshot_id=SNAPSHOT)
    assert second.tool_name == "read_source_slice"
    assert second.arguments["end_line"] == 42
    state.call_fingerprints.append(tool_call_fingerprint("fixture", second.tool_name, second.arguments))
    assert select_local_observation(state, available_tools=tools, snapshot_id=SNAPSHOT).action == InvestigatorAction.ABSTAIN


def test_local_planner_never_uses_wrong_snapshot_or_exhausted_budget():
    state = target()
    tools = {"inspect_file"}
    assert select_local_observation(state, available_tools=tools, snapshot_id="b" * 40).action == InvestigatorAction.ABSTAIN
    state.budget.tool_calls = state.budget.max_tool_calls
    assert select_local_observation(state, available_tools=tools, snapshot_id=SNAPSHOT).action == InvestigatorAction.ABSTAIN


def test_local_planner_uses_only_unambiguous_current_observed_identity():
    state = target()
    tools = {"inspect_symbol"}
    entry = EvidenceLedgerEntry(
        evidence_id="observed", source="registry", tool="inspect_file", status="SUCCESS",
        repository_snapshot=SNAPSHOT, tool_contract_version="2.0.0",
        file_path="module.py", symbol_id="symbol-1", fact_summary="Observed source symbol.",
    )
    state.evidence_ledger = [entry]
    decision = select_local_observation(state, available_tools=tools, snapshot_id=SNAPSHOT)
    assert decision.arguments["symbol_id"] == "symbol-1"
    state.evidence_ledger.append(entry.model_copy(update={"symbol_id": "symbol-2"}))
    assert select_local_observation(state, available_tools=tools, snapshot_id=SNAPSHOT).action == InvestigatorAction.ABSTAIN
