# Local inference boundary (initial qualification candidate)

The opt-in `AI_EXECUTION_MODE=LOCAL_ONLY` restricts model dispatch to the
existing admitted Ollama classification/extraction capabilities. It does
not add code reasoning or semantic verification capabilities. Set
`LOCAL_LLM_ENABLED=true` and provision an appropriate local model separately.
`DETERMINISTIC` denies all generation, while `HYBRID` retains existing
routing behavior. Both restricted modes disable remote reranking, skip the
AI response cache, and conservatively disable exact and incremental finding
reuse until mode-specific provenance has been qualified.

This is an application-level inference policy, not an OS network sandbox.
A loopback service must itself be configured for offline inference and
independently verified; repository acquisition, scanners, database updates,
optional integrations and telemetry require a separate egress audit.
Missing local reasoning or verification must not be treated as a clean scan.
The current capability registry and evidence verification requirements are
unchanged. No model quality or full offline readiness claim is made.
