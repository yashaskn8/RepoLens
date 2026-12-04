"""Bounded evidence selection without model inference or publication authority."""

from app.agent_runtime.schemas import (
    InvestigatorAction, InvestigatorDecision, InvestigatorTargetState,
)
from app.agent_runtime.stuck_detector import tool_call_fingerprint


def select_local_observation(
    target: InvestigatorTargetState,
    *,
    available_tools: set[str],
    snapshot_id: str,
) -> InvestigatorDecision:
    """Choose a new read-only observation, or explicitly leave the claim unresolved.

    All tool calls still pass the investigator's existing authorization, schema,
    budget, snapshot and progress checks. This planner never confirms a finding.
    """
    finding = target.finding
    if (
        snapshot_id != finding.repository_snapshot
        or target.budget.tool_calls >= target.budget.max_tool_calls
    ):
        return InvestigatorDecision(
            action=InvestigatorAction.ABSTAIN,
            reason="Snapshot authority or observation budget is unavailable.",
        )

    choices: list[tuple[str, dict, str]] = []
    path = finding.primary_file
    if path:
        choices.append(("inspect_file", {"file_path": path}, "Establish current file and parser coverage."))
        start = finding.primary_start_line
        end = finding.primary_end_line or start
        if start is not None and end is not None and end >= start:
            choices.append((
                "read_source_slice",
                {"file_path": path, "start_line": start, "end_line": min(end, start + 39)},
                "Inspect the bounded primary source span.",
            ))

    # Only identities returned by successful, snapshot-bound tools are eligible.
    symbols = sorted({
        item.symbol_id for item in target.evidence_ledger
        if item.symbol_id and item.evidence_id
        and item.tool != "initial_attestation"
        and item.status == "SUCCESS"
        and item.repository_snapshot == snapshot_id
        and item.file_path == path
    })
    if len(symbols) == 1:
        symbol = symbols[0]
        choices.extend([
            ("inspect_symbol", {"symbol_id": symbol}, "Inspect the uniquely observed symbol."),
            ("find_callers", {"symbol_id": symbol, "max_results": 12}, "Check incoming call relationships."),
            ("find_callees", {"symbol_id": symbol, "max_results": 12}, "Check outgoing call relationships."),
        ])

    for name, arguments, reason in choices:
        if name not in available_tools:
            continue
        arguments = {**arguments, "snapshot_id": snapshot_id}
        fingerprint = tool_call_fingerprint(finding.finding_id, name, arguments)
        if fingerprint not in target.call_fingerprints:
            return InvestigatorDecision(
                action=InvestigatorAction.TOOL_CALL,
                tool_name=name, arguments=arguments, reason=reason,
            )
    return InvestigatorDecision(
        action=InvestigatorAction.ABSTAIN,
        reason="No new authorized local observation can independently resolve the remaining claim.",
    )
