# RepoLens Agent2Agent (A2A) Interoperability

RepoLens implements the **Agent2Agent (A2A) Protocol v1.0** (with optional v0.3 JSON-RPC/REST compatibility enabled by `A2A_V03_COMPAT_ENABLED=true`) using the official `a2a-sdk[fastapi]==1.4.1` runtime wired directly into RepoLens authentication, tenant isolation, durable SQL execution, evidence verification, and OpenTelemetry observability.

## Discovery & Protocol Endpoints

| Endpoint | Binding | Auth Required | Purpose |
| :--- | :--- | :--- | :--- |
| `GET /.well-known/agent-card.json` | Discovery | No | Canonical AgentCard with supported bindings, skills, ETag caching |
| `POST /api/v1/auth/a2a-token` | Token Issuance | Email + Password | Issue revocable opaque Bearer token (`UserSessionModel`) |
| `POST /api/v1/auth/a2a-token/revoke` | Token Revocation | Bearer | Revoke current A2A Bearer session token |
| `POST /api/v1/a2a` | `JSONRPC` v1.0 (+ v0.3) | Bearer or Cookie+CSRF | `SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, `GetExtendedAgentCard` |
| `/api/v1/a2a/message:send`, `/tasks/{id}`, etc. | `HTTP+JSON` REST | Bearer or Cookie+CSRF | Canonical A2A REST endpoints (also tenant-scoped at `/api/v1/a2a/{tenant}/...`) |

## Exposed RepoLens Skills

1. **`inspect-repository-evidence`** (`scan_id`, optional `query`/`file_path`/`symbol`/`fact_kind`) — Read-only inspection over canonical verified findings and persisted `IndexSnapshot` / `IndexFact` projections; reports `abstained: true` when coverage or matches are missing.
2. **`verify-finding-claims`** (`finding_id`) — Audits atomic claims, evidence anchors, and canonical verification status without fabricating proof.
3. **`analyze-repository`** (`repository_url`, optional `branch`, `idempotency_key`) — Submits a passive, read-only scan through `WorkSubmissionService` (`WorkKind.SCAN`) and `DurableWorkDispatcher`.
4. **`analyze-pull-request-impact`** (`repository_url`, `base_commit_sha`, `head_commit_sha`) — Runs dual-revision structural diff & blast-radius analysis (`WorkKind.CHANGE_ANALYSIS`) without GitHub write mutations.
5. **`propose-remediation-plan`** (`finding_id`, `mode: "fix_plan" | "patch"`) — Generates a remediation proposal for a confirmed finding and pauses at `TASK_STATE_INPUT_REQUIRED` awaiting human approval (`POST /api/v1/patches/{id}/approve`).

## Quickstart Example

```bash
# 1. Discover Agent Card
curl -s http://127.0.0.1:8000/.well-known/agent-card.json | jq .skills[].id

# 2. Obtain a revocable Bearer token
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/api/v1/auth/a2a-token \
  -H "Content-Type: application/json" \
  -d '{"email":"operator@example.com","password":"..."}' | jq -r .access_token)

# 3. Call GetExtendedAgentCard over JSON-RPC 2.0
curl -s -X POST http://127.0.0.1:8000/api/v1/a2a \
  -H "Authorization: Bearer $TOKEN" \
  -H "A2A-Version: 1.0" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":"1","method":"GetExtendedAgentCard","params":{}}'
```

## Security & Trust Boundaries

- **Fail-Closed Auth & Tenant Binding**: Anonymous calls to protocol routes fail with HTTP `401`; cross-tenant task IDs return `404`/`TaskNotFoundError`; spoofed `tenant` fields are rejected.
- **Durable State Across Restarts**: `RepoLensA2ATaskStore` persists tasks in the `a2a_tasks` SQL table linked via foreign key to `execution_work_items` and reconciles status on recovery.
- **Outbound SSRF & Untrusted Peer Confinement**: `RepoLensA2AClient` rejects non-HTTPS peers (unless loopback is explicitly enabled outside production), blocks private/link-local/metadata IPs, redacts secrets, and tags peer outputs as untrusted external data.
