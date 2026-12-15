# RepoLens vs. Frontier AI Models — Rigorous Comparison Protocol & Status Disclosure

- **Status of Direct Competitive Superiority Claim**: **`UNMEASURED`**
*(Zero unauthorized paid external model APIs were invoked during this campaign. Synthetic or single-tool results are NEVER substituted for comparative frontier evaluation.)*

---

## 1. Verified Frontier Model Baselines (Late-2026 Reference Cohort)

| Vendor | Frontier Reasoning Model | Secondary / Fast Frontier Model | Access Policy |
|---|---|---|---|
| **OpenAI** | `GPT-6.3 Astra` | `GPT-6.1 Sol` | External API (unauthorized in this offline run -> `UNMEASURED`) |
| **Google DeepMind** | `Gemini 4 Neon` | `Gemini 4 Carbon` | External API (unauthorized in this offline run -> `UNMEASURED`) |
| **Anthropic** | `Claude Opus 5.5` | `Claude Sonnet 5.5` | External API (unauthorized in this offline run -> `UNMEASURED`) |
| **Alibaba Qwen** | `Qwen 3.8` | `Qwen Max` | External API (unauthorized in this offline run -> `UNMEASURED`) |
| **RepoLens (Subject)** | Deterministic, non-agentic, LLM-independent engine (exact pinned commit) | N/A | **MEASURED LOCALLY (0 LLM tokens, 0 external API calls)** |

---

## 2. Two-Track Fair Evaluation Protocol

1. **Track A — Blind Repository Discovery**:
   - Input: Exact sanitized repository tree (`blind_holdout/inputs.json` or pinned external public repo commit) with ZERO hints, ZERO commit messages, ZERO defect locations, ZERO symptom descriptions.
   - Equivalent access: Both RepoLens and each frontier model receive the exact same source files and read-only file inspection scope, fixed wall-clock timeout (90s per repo), and bounded token/tool budget for LLMs (max 64k input + 16k output tokens per repo).
   - Output required: Exact originating defect file, symbol/method, violated behavioral obligation, triggering witness or path condition, causal propagation chain, and abstention on clean negative controls.

2. **Track B — Symptom-Assisted Root-Cause Diagnosis**:
   - Input: Exact same source tree PLUS a realistic user symptom report (no fix commit, no fault line).
   - Evaluates: Originating violation vs exposing trigger distinction, competing-hypothesis elimination, ambiguity preservation when multiple transitions jointly contribute, and rejection of band-aid guards that mask upstream defects.

---

## 3. Independently Adjudicated Scoring Rubric

Filename matching or vague prose does NOT earn credit. Each case is scored strictly on:
- **Exact Root-Cause Operation Match** (`origin_path`, `origin_symbol`, distinct from downstream symptom site where applicable)
- **Causal Chain Fidelity** (Valid Initial State -> Triggering Condition -> Originating Violation -> Propagation -> Observable Consequence)
- **Zero False Confirmations on Clean Controls** (Abstention Accuracy)
- **Epistemic Calibration** (Concrete witness vs abstract model vs universal proof; ambiguity preserved when intent/origin is non-unique)
- **Computational Cost** (Wall-clock ms, peak RAM, LLM token cost = `0` for RepoLens)

---

## 4. Measured RepoLens Baseline vs. Unmeasured Frontier Models

> **Suite Classification**: Numbers below are measured on the controlled `synthetic_adversarial` suite (8 constructed defect cases + 5 clean controls, NOT real-world repositories and NOT an unseen blind holdout). Real-world open-source repository findings are reported separately in `docs/REAL_WORLD_QUALIFICATION_REPORT.md`.

| System | Confirmed Prec / Recall | Conditional Prec / Recall | Exact Root-Cause Op Acc | Causal-Chain Acc | Clean Control Abstention | LLM Tokens | Wall-Clock (ms) | Status |
|---|---|---|---|---|---|---|---|---|
| **RepoLens (Deterministic)** | `UNDEFINED (0 preds)` / `0.0` | `1.0` / `1.0` | `0.875` | `0.75` | `1.0` | `0` | `577.97` | **MEASURED (Synthetic)** |
| OpenAI `GPT-6.3 Astra` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |
| OpenAI `GPT-6.1 Sol` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |
| Google DeepMind `Gemini 4 Neon` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |
| Google DeepMind `Gemini 4 Carbon` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |
| Anthropic `Claude Opus 5.5` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |
| Anthropic `Claude Sonnet 5.5` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |
| Alibaba Qwen `Qwen 3.8` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |
| Alibaba Qwen `Qwen Max` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` | `UNMEASURED` |

> **Honest Disclosure**: Direct competitive superiority over frontier LLMs remains **`UNMEASURED`** until authorized equivalent-budget evaluations are executed on independently adjudicated real-world repository revisions.
