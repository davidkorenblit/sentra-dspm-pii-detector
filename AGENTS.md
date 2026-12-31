# AGENTS.md — Sentra DSPM PII Detector

Guidelines for AI coding agents and engineers working in this repository.

## 1. Mission
Build a Python DSPM tool that detects 6 PII types in CSV files (`PERSON_NAME`, `EMAIL`, `CREDIT_CARD`, `DATE_OF_BIRTH`, `PHONE_NUMBER`, `US_SSN`) with **zero-mistake rigor** (0 False Positives, 0 False Negatives), high speed, minimal cost, and strong security guardrails.

## 2. Architecture Rules
- **Follow the 3-Tier Funnel** defined in `PLAN.md`:
  1. **Tier 1 (Deterministic)**: Fast, zero-cost format + algorithmic validation (Luhn, BIN, SSA rules, `phonenumbers`, date parsing).
  2. **Tier 2 (Local Context & NLP)**: Header semantics, cross-column reasoning, local NER for names, free-text cell scanning.
  3. **Tier 3 (Guardrailed LLM Escalation)**: Invoked *only* on ambiguous gray-zone cases when enabled. Never send every row to an LLM.
- **Offline-First**: The core tool and full `pytest` suite MUST pass 100% offline with zero external API keys required.
- **Streaming-Friendly**: Avoid loading huge CSVs unnecessarily into memory where chunked/streaming processing is practical.

## 3. Non-Negotiable Security & Guardrails Rules
Any code interacting with untrusted CSV content or LLM APIs MUST enforce:
1. **Prompt Injection Isolation**: Never interpolate raw CSV headers or cell values directly into prompt instructions. Always serialize untrusted content into escaped JSON inside explicit `<untrusted_data>` delimiters, truncated to safe lengths, with control/zero-width characters stripped.
2. **Deterministic Veto**: An LLM response MUST NEVER downgrade or suppress a high-confidence Tier 1 deterministic finding (e.g., valid Luhn+BIN credit card, valid formatted SSN, valid email).
3. **Zero Raw PII Leakage & Strict API Key Scoping**: Confirmed raw PII from Tier 1 must never be transmitted to external LLM APIs. When escalating ambiguous columns, prefer metadata/shape summaries and minimal/masked samples. Environment API keys (`.env`: `GEMINI_API_KEY` / `OPENAI_API_KEY`) MUST ONLY be loaded and used inside Tier 3 (`src/sentra_dspm/ai/llm_client.py`) — never in Tier 0/1/2, and never committed to git.
4. **Stateless & Tool-less LLM Calls**: Classification LLM calls must have zero tool access and enforce strict structured output (Pydantic Enum schema).
5. **Fail-Safe Default**: On LLM timeout, malformed output, or schema violation, fall back cleanly to the local Tier 1/2 classification and log a warning — never silently drop detections.

## 4. Milestone 1 Success Criteria
- Code runs end-to-end (CLI + Python API) across all 6 PII types.
- **≥ 90%** of automated tests passing (targeting 100% before final submission).
- **≥ 85%** of security & guardrail requirements implemented and verified by tests.
- Produce a clear **Evaluation & Security Scorecard** (per-entity Precision/Recall/F1, security check pass rate, throughput, and Tier 3 escalation cost) to present results cleanly.
- Keep productionization (cloud connectors, distributed workers, observability) documented in `PLAN.md` as design-only until Milestone 1 is verified.

## 5. Live LLM Test Selection Policy (Auto-LLM Judge)
To balance zero-cost CI speed with honest live AI Red-Team verification:
- **Offline CI (default, \$0)**: Run `pytest` and `python scripts/run_eval_harness.py --offline` on Tier 1, CLI, docs, or test-only changes.
- **Live Gemini Red-Team (`--auto-llm` / `--live-llm`)**: Automatically triggered when `git diff` touches `src/sentra_dspm/ai/`, `src/sentra_dspm/config.py`, or `src/sentra_dspm/pipeline.py`, or before any Release/Submission.
- **Hard Budget Cap**: Automated live runs MUST enforce `--max-llm-calls 4` (fractions of a cent) via `BudgetCappedLLMProxy`.

## 6. Coding & Testing Standards
- **Python**: 3.11+ with full type annotations.
- **Validation**: Use Pydantic v2 models for all findings, reports, and LLM schemas.
- **Testing (`pytest`)**:
  - Every detector MUST have dedicated **True Positive**, **False Positive (trap)**, and **False Negative (edge case)** tests.
  - Every change to `ai/` or `pipeline.py` MUST include prompt-injection & deterministic-veto tests.
  - Run `pytest` and `ruff check` before concluding any implementation milestone.
- **Modularity**: Keep detectors decoupled so each PII type can be tested, benchmarked, and tuned independently.

## 7. Project Skills
Check `.agents/skills/` for project-specific workflows:
- `pii-eval-benchmark`: Evaluate Precision/Recall/F1 and inspect FP/FN errors.
- `dspm-security-guardrails`: Audit prompt-injection defenses and data minimization.
