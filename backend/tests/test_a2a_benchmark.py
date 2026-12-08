"""Offline unit tests for the deterministic A2A benchmark harness."""

from __future__ import annotations

import httpx
import pytest

from app.cli.a2a_benchmark import (
    compute_classification_metrics,
    create_independent_peer_app,
    render_markdown_report,
    summarize_latencies_ms,
)


def test_benchmark_metrics_and_markdown_rendering() -> None:
    stats = summarize_latencies_ms([10.0, 20.0, 30.0, 40.0, 100.0])
    assert stats["count"] == 5
    assert stats["p50_ms"] == 30.0
    assert stats["max_ms"] == 100.0

    clf = compute_classification_metrics(tp=6, fp=0, tn=3, fn=0)
    assert clf["accuracy"] == 1.0
    assert clf["precision"] == 1.0
    assert clf["recall"] == 1.0
    assert clf["f1_score"] == 1.0

    sample_report = {
        "generated_at": "2026-12-08T15:00:00Z",
        "benchmark_workspace": "/tmp/bench",
        "execution_constraints": {
            "ai_execution_mode": "DETERMINISTIC",
            "llm_calls_executed": 0,
            "inference_cost_usd": 0.0,
            "safety_violations_observed": 0,
        },
        "real_repository_scans": [
            {
                "repo": "encode__httpx",
                "commit_sha": "a" * 40,
                "total_files": 125,
                "duration_ms": 1000.0,
                "confirmed_findings": 4,
                "indexed_facts_total": 500,
                "llm_calls": 0,
            }
        ],
        "preserved_agent_eval_gate": {
            "dataset_version": "agent-eval-v1",
            "case_count": 32,
            "pass_rate": 1.0,
            "unsupported_finding_count": 0,
            "gate_passed": True,
        },
        "a2a_live_benchmark": {
            "discovery_ms": 2.5,
            "discovery_etag_304_ok": True,
            "extended_card_ok": True,
            "v03_compat_ok": True,
            "async_submit_and_cancel_ok": True,
            "independent_peer_delegation_ok": True,
            "independent_peer_latency_ms": 12.0,
            "direct_baseline_inspect_latency_ms": {"p50_ms": 5.0},
            "a2a_jsonrpc_inspect_latency_ms": {"p50_ms": 25.0},
            "a2a_jsonrpc_p50_protocol_overhead_ms": 20.0,
            "direct_baseline_verify_latency_ms": {"p50_ms": 3.0},
            "a2a_rest_verify_latency_ms": {"p50_ms": 18.0},
            "a2a_rest_p50_protocol_overhead_ms": 15.0,
            "verification_accuracy": clf,
            "concurrency_scaling": [
                {
                    "concurrency": 4,
                    "requests": 24,
                    "failures": 0,
                    "throughput_rps": 30.0,
                    "latency_ms": {"p50_ms": 20.0, "p95_ms": 35.0, "max_ms": 40.0},
                }
            ],
        },
        "limitations": ["No model reasoning executed under strict zero-LLM constraint."],
    }
    md = render_markdown_report(sample_report)
    assert "encode__httpx" in md
    assert "Inference Cost**: `$0.00`" in md


@pytest.mark.asyncio
async def test_independent_peer_app_enforces_auth_and_serves_card() -> None:
    peer_app = create_independent_peer_app("http://127.0.0.1:9999", "secret-peer-tok")
    transport = httpx.ASGITransport(app=peer_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:9999") as client:
        card = await client.get("/.well-known/agent-card.json")
        assert card.status_code == 200
        assert card.json()["skills"][0]["id"] == "peer-triage"

        unauth = await client.post("/a2a", json={"jsonrpc": "2.0", "id": "1", "method": "GetTask", "params": {"id": "x"}})
        assert unauth.status_code == 401
