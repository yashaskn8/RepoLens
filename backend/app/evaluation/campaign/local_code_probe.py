"""Evaluation-only, bounded local semantic capability probe.

This deliberately does not change the production model capability registry,
the publication verifier, or the candidate admission rules. A small probe
cannot establish general repository reasoning or independent verification.
No source is executed and no cloud inference endpoint is accepted.
"""

from __future__ import annotations

import asyncio
import ast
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




# A separate development evaluation set, not a replacement for CASES.
GENERALIZATION_CASES = (
    ("alias-list", "def f():\n    a = [1]\n    b = a\n    b.append(2)\n    return a", "Does f() return [1, 2]?", "YES"),
    ("copy-list", "def f():\n    a = [1]\n    b = a.copy()\n    b.append(2)\n    return a", "Does f() return [1, 2]?", "NO"),
    ("short-circuit", "def f():\n    return False and (1 / 0)", "Does f() raise ZeroDivisionError?", "NO"),
    ("finally-return", "def f():\n    try:\n        return 1\n    finally:\n        return 2", "Does f() return 2?", "YES"),
    ("generator", "def f():\n    for i in range(3):\n        yield i", "Does calling f() immediately return a list?", "NO"),
    ("dict-key", "def f():\n    d = {1: 'first', True: 'second'}\n    return len(d)", "Does f() return 1?", "YES"),
    ("slice", "def f():\n    a = [1, 2, 3]\n    return a[::-1]", "Does f() return [3, 2, 1]?", "YES"),
    ("nonlocal-shadow", "def outer():\n    x = 1\n    def inner():\n        x = 2\n    inner()\n    return x", "Does outer() return 2?", "NO"),
    ("callback", "def f(fn):\n    return fn(3)", "For an unspecified fn, does the source establish that f returns an integer?", "UNKNOWN"),
    ("unknown-import", "from helpers import transform\ndef f():\n    return transform('abc')", "Does the supplied source establish that f returns 'ABC'?", "UNKNOWN"),
    ("unknown-attribute", "def f(obj):\n    return obj.ready", "Does the provided source establish that f returns True for an unspecified obj?", "UNKNOWN"),
    ("unknown-global", "def f():\n    return config['limit']", "Does the supplied source establish that f returns 10?", "UNKNOWN"),
)

def source_literal_facts(source: str) -> list[str]:
    """Compute only bounded scalar-key dictionary literal facts; never execute source.

    Facts describe the literal when evaluated, not the function's eventual behavior.
    They are derived without question text, case IDs or expected labels.
    """
    if len(source) > 8192:
        return []
    try:
        tree = ast.parse(source)
        nodes = list(ast.walk(tree))
        if len(nodes) > 256:
            return []
        facts = []
        for node in nodes:
            if not isinstance(node, ast.Dict) or not 1 <= len(node.keys) <= 32:
                continue
            if not all(isinstance(k, ast.Constant) and type(k.value) in
                       (bool, int, float, str, type(None)) for k in node.keys):
                continue
            keys = [k.value for k in node.keys]
            facts.append(f"Dictionary literal at line {node.lineno}: {len(keys)} key expressions "
                         f"produce {len(set(keys))} distinct keys under Python equality.")
        return facts[:8]
    except (ValueError, SyntaxError, TypeError, RecursionError):
        return []


async def run_probe(model: str, *, allow_live: bool = False, protocol: str = "original", suite: str = "original-v1") -> dict:
    if not allow_live:
        raise ValueError("Explicit opt-in is required for real local inference.")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+:[A-Za-z0-9._-]+", model) or "cloud" in model.casefold():
        raise ValueError("Select one provisioned non-cloud model tag.")
    if protocol not in {"original", "explicit-semantics-v1", "source-facts-v1"}:
        raise ValueError("Unknown evaluation protocol.")
    schema = {
        "type": "object", "properties": {"answer": {"enum": ["YES", "NO", "UNKNOWN"]}},
        "required": ["answer"], "additionalProperties": False,
    }
    system_prompt = "Answer only from the given Python source. If behavior is not established, choose UNKNOWN. Return the requested JSON."
    output_limit = 64
    if protocol in {"explicit-semantics-v1", "source-facts-v1"}:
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
    suites = {"original-v1": CASES, "generalization-v1": GENERALIZATION_CASES}
    if suite not in suites:
        raise ValueError("Unknown evaluation suite.")
    cases = suites[suite]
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
        for case_id, source, question, expected in cases:
            started = time.perf_counter()
            try:
                async with asyncio.timeout(125):
                    facts = source_literal_facts(source) if protocol == "source-facts-v1" else []
                    question_content = source + "\n\nQuestion: " + question
                    if facts:
                        question_content += "\n\nSource-derived literal facts (not conclusions):\n" + "\n".join(facts)
                    response = await client.post("/api/chat", json={
                        "model": model, "stream": False, "think": False, "format": schema,
                        "options": {"temperature": 0, "num_ctx": 2048, "num_predict": output_limit},
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": question_content},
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
                    if protocol in {"explicit-semantics-v1", "source-facts-v1"}:
                        valid = valid and isinstance(result.get("reason"), str) and 0 < len(result["reason"]) <= 300
                    answer = result.get("answer") if valid and identity_ok else None
                    outcomes.append({
                        "id": case_id, "expected": expected, "actual": answer,
                        "reason": result.get("reason") if valid else None,
                        "source_fact_count": len(facts),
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
        "protocol": protocol, "suite": suite, "max_output_tokens_per_question": output_limit,
        "model_identity_stable": stable, "correct": sum(item["correct"] for item in outcomes),
        "count": len(cases), "cases": outcomes,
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
    parser.add_argument("--protocol", choices=("original", "explicit-semantics-v1", "source-facts-v1"), default="original")
    parser.add_argument("--suite", choices=("original-v1", "generalization-v1"), default="original-v1")
    args = parser.parse_args()
    print(json.dumps(asyncio.run(run_probe(args.model, allow_live=args.allow_live, protocol=args.protocol, suite=args.suite)), indent=2))
