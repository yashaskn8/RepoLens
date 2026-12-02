# Authenticated scan-list benchmark

The scan-history endpoint used one findings query per scan and one lazy evidence query per confirmed finding. The batch loader resolves only the requested page of the authenticated owner's scans. It streams confirmed findings in batches of 250, loads their evidence in sets, and runs the existing commit-bound grounding check before counting each finding.

## Reproduction

From `backend`, use the locked Python environment. The runner creates and migrates a temporary SQLite file, registers and signs in two synthetic users, and exercises the real application through its ASGI interface. The model and outbound delivery paths stay disabled. For the baseline, run the same benchmark file against commit `888a0baa58656ad81123a78724251a515e26ba2e`.

```powershell
python -m app.benchmarks.authenticated_scan_list --output output/authenticated-scan-list.json
python -m pytest tests/test_scans_api.py tests/test_phase8_tenant_isolation.py tests/test_finding_grounding.py -q
```

The fixture contains 36 scans for the measured user, one scan for the other user, and 12 findings per scan. The endpoint returns the newest 20 owned scans, with six canonical findings each. The fixture checks rejection of stale-commit evidence, altered snippets, and unverified findings. Each arm runs five trials at each concurrency with 12 measured requests and three warmups per worker. It records per-request latency, SQL execution time, SQL statement groups, response size, and per-trial wall and process CPU time.

## Recorded comparison

These are medians across five trials on Windows 11, Python 3.12.10, and SQLAlchemy 2.1.4. Both arms used the same SQLite fixture and produced the same response digest. Anonymous requests returned 401 and either user's request for the other user's scan returned 404.

| Concurrent clients | p95 baseline | p95 batched | Throughput baseline | Throughput batched | SQL statements per request |
| --- | --- | --- | --- | --- | --- |
| 1 | 143.96 ms | 17.41 ms | 7.46 requests/s | 70.99 requests/s | 223 → 5 |
| 4 | 457.13 ms | 236.76 ms | 10.49 requests/s | 32.37 requests/s | 223 → 5 |
| 8 | 946.72 ms | 464.67 ms | 9.36 requests/s | 25.29 requests/s | 223 → 5 |

At four concurrent clients, p95 ranges across the five trials were 387.27–604.01 ms before batching and 207.05–269.35 ms after. Median process CPU per completed request at that level was 181.64 ms before and 50.78 ms after. The application-level regression also verifies a page with 252 confirmed rows across two evidence batches and checks that the findings query receives only the scan IDs on that page.

This benchmark covers authenticated reads over preseeded state in one SQLite process. The next comparisons require a disposable PostgreSQL workload and a benchmark that includes queueing and actual analysis execution.
