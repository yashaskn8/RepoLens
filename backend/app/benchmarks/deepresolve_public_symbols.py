"""Frozen public symbol-location probes; not a fault-localization benchmark."""
from app.agent_runtime.deepresolve_source_index import retrieve_source_locations

CASES = {
    "humanize": ("python-humanize/humanize", "2ddb5903cdc1c7e6eb6b083f4f99f73db50aecd9", (
        ("naturalsize", "src/humanize/filesize.py", 36),
        ("fractional", "src/humanize/number.py", 321),
        ("precisedelta", "src/humanize/time.py", 451),
        ("natural_list", "src/humanize/lists.py", 12),
    )),
    "weaviate": ("weaviate/weaviate-python-client", "3e548f8f9936fb907566f6e7e7eede40c5274b8b", (
        ("client_credentials", "weaviate/auth.py", 91),
        ("get_restore_status", "weaviate/backup/executor.py", 396),
        ("_get_and_validate_create_restore_arguments", "weaviate/backup/executor.py", 522),
        ("WeaviateAsyncClient", "weaviate/client.py", 34),
    )),
}


def rank_location(candidates, path, line):
    return next((rank for rank, row in enumerate(candidates[:20], 1)
                 if row["file_path"] == path and row["start_line"] <= line <= row["end_line"]), None)


def evaluate(db, *, name, tenant, repository_url, revision, scan_id):
    if name not in CASES:
        raise ValueError("Unknown public benchmark repository")
    repository, expected_revision, cases = CASES[name]
    if repository_url != f"https://github.com/{repository}.git" or revision != expected_revision:
        raise ValueError("Public benchmark revision mismatch")
    rows = []
    for symbol, path, line in cases:
        result = retrieve_source_locations(db, tenant=tenant, repository_url=repository_url,
                    revision=revision, scan_id=scan_id, anchor_texts=(symbol,))
        rank = rank_location(result["source_candidates"], path, line)
        rows.append({"symbol": symbol, "target_path": path, "target_line": line, "rank": rank,
                     "index_status": result["source_index_status"]})
    return {"kind": "PUBLIC_DEV_EXACT_SYMBOL_LOCATION", "cases": len(rows),
            "hits_at_20": sum(row["rank"] is not None for row in rows),
            "reciprocal_rank_sum": sum(1 / row["rank"] for row in rows if row["rank"] is not None),
            "results": rows}
