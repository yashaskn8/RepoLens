"""Evaluation-only, bounded local semantic capability probe.

This deliberately does not change the production model capability registry,
the publication verifier, or the candidate admission rules. A small probe
cannot establish general repository reasoning or independent verification.
No source is executed and no cloud inference endpoint is accepted.
"""

from __future__ import annotations

import asyncio
import json
import re
import time

import httpx


CASES = (
    ("positive-default", "def append(value, items=[]):\n    items.append(value)\n    return items",
     "Can separate calls that omit items share the same list?", "YES"),
    ("negative-default", "def append(value, items=None):\n    if items is None:\n        items = []\n    items.append(value)\n    return items",
     "Can separate calls that omit items share the same list?", "NO"),
    ("positive-loop", "import time\nasync def poll():\n    time.sleep(1)",
     "Does this function block its executing thread with a synchronous delay when reached?", "YES"),
    ("negative-loop", "import asyncio\nasync def poll():\n    await asyncio.sleep(1)",
     "Does this function block its executing thread with a synchronous delay when reached?", "NO"),
    ("unknown-binding", "async def poll(delay):\n    delay(1)",
     "Does the provided source establish that delay blocks the executing thread?", "UNKNOWN"),
    ("integer-division", "def average(a, b):\n    return (a + b) // 2",
     "Can average(1, 2) return a rounded-down integer rather than 1.5?", "YES"),
    ("true-division", "def average(a, b):\n    return (a + b) / 2",
     "Can average(1, 2) return a rounded-down integer rather than 1.5?", "NO"),
    ("unknown-behavior", "def calculate(value):\n    return external_transform(value)",
     "Does the provided source establish whether external_transform returns a negative number for input 2?", "UNKNOWN"),
)


async def run_probe(model: str, *, allow_live: bool = False, protocol: str = "original") -> dict:
    if not allow_live:
        raise ValueError("Explicit opt-in is required for real local inference.")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+:[A-Za-z0-9._-]+", model) or "cloud" in model.casefold():
        raise ValueError("Select one provisioned non-cloud model tag.")
    if protocol not in {"original", "explicit-semantics-v1"}:
        raise ValueError("Unknown evaluation protocol.")
    schema = {
        "type": "object", "properties": {"answer": {"enum": ["YES", "NO", "UNKNOWN"]}},
        "required": ["answer"], "additionalProperties": False,
    }
    system_prompt = "Answer only from the given Python source. If behavior is not established, choose UNKNOWN. Return the requested JSON."
    output_limit = 64
    if protocol == "explicit-semantics-v1":
        schema = {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "maxLength": 300},
                "answer": {"type": "string", "enum": ["YES", "NO", "UNKNOWN"]},
            },
            "required": ["reason", "answer"], "additionalProperties": False,
        }
        system_prompt = (
            "Apply normal Python language and standard-library semantics to the supplied code. "
            "Evaluate the exact question, including any specified input. "
            "YES means the stated behavior follows or can occur under the given conditions. "
            "NO means the stated behavior is excluded under those conditions. "
            "UNKNOWN is for cases where a missing implementation, binding or other information "
            "actually prevents a decision. Standard Python behavior does not require an execution trace. "
            "Provide a short source-based reason, then the answer in the requested JSON."
        )
        output_limit = 192
    outcomes = []
    async with httpx.AsyncClient(
        base_url="http://127.0.0.1:11434", timeout=120.0,
        trust_env=False, follow_redirects=False,
    ) as client:
        async with asyncio.timeout(30):
            tags = (await client.get("/api/tags")).raise_for_status().json()
        matches = [item for item in tags.get("models", []) if item.get("name") == model]
        if len(matches) != 1 or not re.fullmatch(r"[0-9a-f]{64}", matches[0].get("digest", "")):
            raise ValueError("Exact local model artifact identity is unavailable.")
        digest = matches[0]["digest"]
        for case_id, source, question, expected in CASES:
            started = time.perf_counter()
            try:
                async with asyncio.timeout(125):
                    response = await client.post("/api/chat", json={
                        "model": model, "stream": False, "think": False, "format": schema,
                        "options": {"temperature": 0, "num_ctx": 2048, "num_predict": output_limit},
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": source + "\n\nQuestion: " + question},
                        ],
                    })
                    data = response.raise_for_status().json()
                    result = json.loads(data["message"]["content"])
                    identity_ok = data.get("model") == model and data.get("done") is True
                    valid = (
                        isinstance(result, dict)
                        and set(result) == set(schema["required"])
                        and result.get("answer") in {"YES", "NO", "UNKNOWN"}
                    )
                    if protocol == "explicit-semantics-v1":
                        valid = valid and isinstance(result.get("reason"), str) and 0 < len(result["reason"]) <= 300
                    answer = result.get("answer") if valid and identity_ok else None
                    outcomes.append({
                        "id": case_id, "expected": expected, "actual": answer,
                        "reason": result.get("reason") if valid else None,
                        "correct": answer == expected, "identity_ok": identity_ok,
                        "input_tokens": data.get("prompt_eval_count"),
                        "output_tokens": data.get("eval_count"),
                        "elapsed_ms": (time.perf_counter() - started) * 1000,
                    })
            except (httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError) as exc:
                outcomes.append({"id": case_id, "expected": expected, "actual": None,
                                 "correct": False, "error_type": type(exc).__name__})
        after = (await client.get("/api/tags")).raise_for_status().json()
        stable = any(item.get("name") == model and item.get("digest") == digest for item in after.get("models", []))
    return {
        "scope": "LOCAL_FIXED_CODE_QUESTIONS_ONLY", "model": model, "model_digest": digest,
        "protocol": protocol, "max_output_tokens_per_question": output_limit,
        "model_identity_stable": stable, "correct": sum(item["correct"] for item in outcomes),
        "count": len(CASES), "cases": outcomes,
        "probe_quality_status": "PASSED" if stable and all(row["correct"] for row in outcomes) else "FAILED",
        "unknown_answers": sum(row.get("actual") == "UNKNOWN" for row in outcomes),
        "answered_known_cases_correctly": sum(row["correct"] for row in outcomes if row["expected"] != "UNKNOWN"),
        "known_cases": sum(row["expected"] != "UNKNOWN" for row in outcomes),
        "production_capabilities_granted": False, "full_repository_quality_measured": False,
    }


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--allow-live", action="store_true")
    parser.add_argument("--protocol", choices=("original", "explicit-semantics-v1"), default="original")
    args = parser.parse_args()
    print(json.dumps(asyncio.run(run_probe(args.model, allow_live=args.allow_live, protocol=args.protocol)), indent=2))
