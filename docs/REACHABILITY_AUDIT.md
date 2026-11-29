# Repository reachability audit

Run from the exact checked-out revision:

```sh
python scripts/reachability_audit.py --output backend-reachability.json
cd frontend
npm ci
node scripts/reachability-audit.mjs frontend-reachability.json
```

CI uploads both inventories. Python parses tracked source without importing the application, distinguishes runtime from test/tooling references, lists possible module roots, candidate definitions and direct statements following unconditional terminators. Parse failures are listed explicitly; an application parse failure fails the step. The frontend uses the existing TypeScript compiler to inspect static imports and unused/unreachable diagnostics, cross-file export references and CSS class candidates.

Review candidates in context before repairing or consolidating implementations. Decorators, callbacks, dynamic imports, reflection, framework entry points, type-only references and computed styles make static reachability incomplete. The reports are advisory, not an automated deletion list, a security attestation, or proof of zero dead code. No tests or application permissions are relaxed.
