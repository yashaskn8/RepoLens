# Local split-process execution (opt-in)

The default embedded mode is unchanged. For development with a persistent database,
run the API and durable worker in separate PowerShell terminals from the same backend
directory, using the same environment, database and artifact locations. Apply migrations
once before either process starts. Do not put the role in the shared .env file.

API terminal:
```powershell
$env:EXECUTION_ROLE='api'
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Worker terminal:
```powershell
$env:EXECUTION_ROLE='worker'
uv run python -m app.execution.local_worker
```

Frontend terminal (from frontend): `npm.cmd run dev`.

The API submits durable jobs; the worker polls and claims them using existing leases.
Stopping or restarting the API does not directly cancel a separate worker process.
Stopping the worker interrupts execution; eligible jobs recover through existing lease
expiry and checkpoint logic. Use one worker process for SQLite; roles do not split the
database or provide OS-enforced sandboxing. Do not use this local mode for production.
Existing synchronous execution paths are not migrated by this change.

Qualification is required before treating API restarts, browser disconnects or latency
improvements as verified. Do not infer completion from a healthy HTTP endpoint.
