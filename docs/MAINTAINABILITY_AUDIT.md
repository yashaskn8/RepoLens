# Maintainability audit

The CI reachability reports are candidate inventories, not automatic deletion
lists. At commit eb298beb72f85ae6faa58d6c3f55837e2ae414a2, the backend report
parsed 634 Python files (402 application modules, 103,039 application lines),
with no parse failures or direct unreachable statements, one disconnected
module and 245 symbol candidates. The frontend compiler reported zero unused
diagnostics and four disconnected modules.

This cleanup removes the unused Drawer component, ChangeAnalysisExperience
re-export, three private helper definitions and an unused SHA constant.
The older change-analysis and scan workspaces and legacy scan recovery
module have dedicated regression callers; they are not removed merely for
being outside the main runtime entry graph. The old architecture plan is
historical documentation, not a current import map.

CI now treats direct statements following terminators and compiler unused
diagnostics as failures. Dynamic framework hooks, CLI modules, test-only
contracts and exported types remain subject to manual review. No claim is
made that all dead code has been found.

The source snapshot staging handoff verifies the entire declared inventory
before writing source, rejects duplicate manifest keys, case aliases,
file/directory collisions and malformed archive entries. The destination
must remain a private worker directory. These checks are not a substitute
for production kernel isolation, durable artifact admission, or an external
security audit. Existing production capability gates remain closed.
