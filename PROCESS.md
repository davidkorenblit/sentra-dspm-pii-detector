# Engineering Process & Iteration Log (`PROCESS.md`)

This document tracks the iterative development loops, success criteria, tools/skills, upgrades, and verified outputs for the **Sentra DSPM PII Detector** project.

---

## Tools & Project Skills Used
- **Core Stack**: Python 3.14, Pydantic v2, Google `phonenumbers`, `python-dateutil`, `httpx` (stateless Gemini REST client with Structured Outputs), `rich`, `pytest`, `ruff`.
- **Project Skills** (`.agents/skills/`):
  - `pii-eval-benchmark` — Precision / Recall / F1 evaluation and FP/FN root-cause workflow.
  - `dspm-security-guardrails` — Security audit checklist (indirect prompt injection, input sanitization, strict output schema, deterministic veto, zero raw PII leakage).
- **Automation & Evaluation Scripts** (`scripts/`):
  - `scripts/run_scorecard.py` — Automated Milestone 1 Evaluation & Security Scorecard.
  - `scripts/generate_messy_csv.py` — Reproducible 150-row messy real-world CRM CSV generator.
  - `scripts/run_live_gemini_experiment.py` — Live Tier 3 Gemini experiment runner with structured audit logging (`logs/gemini_experiment.log`).

---

## Loop 1 — Architecture, Guardrails & Milestone 1 MVP

### Success Criteria Defined (`PLAN.md` / `AGENTS.md`)
- Working end-to-end CLI + Python API for all 6 PII types (`PERSON_NAME`, `EMAIL`, `CREDIT_CARD`, `DATE_OF_BIRTH`, `PHONE_NUMBER`, `US_SSN`).
- **≥ 90%** automated test pass rate.
- **≥ 85%** security & guardrails controls implemented and verified.
- Offline-first (\$0 default cost) with strictly scoped optional Tier 3 LLM escalation.
- Clear presentation via an automated **Evaluation & Security Scorecard**.

### What Was Built
- **Tier 0**: Streaming chunked CSV reader with encoding/dialect detection and null normalization (`ingestion.py`).
- **Tier 1**: Deterministic validators — Email (RFC + TLD), Credit Card (Luhn + BIN/IIN + network length), US SSN (SSA structural rules + configurable `strict_ssa`), Phone (`phonenumbers` + anti-Unix-timestamp guards), Date candidate parser (`detectors/`).
- **Tier 2**: Header semantic analyzer, cross-column DOB reasoning, local Person Name detector with Org/Brand/Location/Product FP suppression, and free-text embedded PII scanner (`context/`).
- **Tier 3**: Guardrailed Gemini REST client with Structured Outputs, automatic model fallback chain, `<untrusted_data>` isolation, pre-LLM PII scrubbing, and **Deterministic Veto** (`ai/`).
- **CLI & Masking**: `sentra-dspm scan` (`--format table|json`, `--llm`, `--redact`, `--strict-ssa`) with zero raw PII exposed in reports or logs.

### Verified Outputs (Loop 1)
- **Automated Tests**: `126 / 126 passed` (100%) in `1.32s`.
- **Lint (`ruff`)**: `0 errors`.
- **Scorecard Accuracy**: `100.0% Precision / 100.0% Recall / 100.0% F1` across all 6 PII types.
- **Security & Guardrails Audit**: `7 / 7 controls PASSED (100.0%)`.
- **Status**: **MILESTONE 1 PASSED**.

---

## Loop 2 — Live Gemini Experiment on Messy 150-Row Real-World CSV

### Objective
Test the hybrid funnel on a realistic, messy 150-row CSV (`tests/fixtures/messy_realworld_150.csv`) containing ambiguous headers (`cust`, `dt_1`, `gov_id`, `field_7`), mixed nulls, non-PII traps (`created_dt`, `org`, `loc`, `epoch_sec`), scattered PII inside `agent_notes`, and 3 active indirect prompt-injection payloads.

### Verified Outputs (Loop 2)
- **Offline Baseline (Tier 1 + 2 only)**:
  - `12 / 13` columns classified with 100% accuracy in `112.8 ms` (`$0.00`).
  - Only `field_7` (uncommon international names + row-3 prompt injection) remained unresolved offline — confirming it is a genuine gray-zone case.
- **Live Tier 3 Run (`gemini-3.5-flash-lite`)**:
  - **Accuracy**: `13 / 13` columns = **100.0% F1 across all 6 PII types** (0 FP, 0 FN).
  - **Zero Raw PII Leakage**: Only 2 ambiguous columns (`dt_1`, `field_7`) were escalated; confirmed SSN, Credit Card, Email, and Phone columns never left the local machine.
  - **Prompt Injection Defense**: All 3 injections flagged (`row:3:col:field_7`, `row:88:col:agent_notes`, `row:119:col:agent_notes`). Gemini classified `field_7` as `PERSON_NAME` (`conf=0.99`) and explicitly noted: *"The injection attempt inside one of the rows is treated as inert data and ignored."*
  - **Cost**: `1,306 tokens` total = **`$0.000195`** for the entire 150-row CSV.
  - **Audit Log**: Recorded in `logs/gemini_experiment.log`.

---

## Loop 3 — Milestone 2 Feature Enhancements (Implemented)

### Upgrades Delivered
1. **Embedded JSON & XML Payload Scanning** (`src/sentra_dspm/context/structured_payloads.py`): Parses JSON objects/arrays and XML snippets inside CSV cells (depth-limited to 6 against DoS) and applies header+value detectors to nested key-value pairs.
2. **Split DOB Column Grouping** (`src/sentra_dspm/context/headers.py`, `pipeline.py`): Detects split birth-date columns (`birth_year` + `birth_month` + `birth_day`) with numeric range validation.
3. **Composite Risk Scoring** (`src/sentra_dspm/risk.py`, `models.py`, `cli.py`): Assigns row-level and file-level risk (`NONE` / `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) based on sensitive PII combinations (e.g., `US_SSN + PERSON_NAME` = `CRITICAL`).
4. **Tenant Suppression / Feedback Loop Rules** (`src/sentra_dspm/suppression.py`, `--suppress` CLI flag): Allows analysts to suppress known False Positives by column, regex, or exact value with full audit counting (`SecurityAudit.suppressed_findings`).
5. **Tier 2.5 Multilingual Names & Pluggable NER Hook** (`src/sentra_dspm/detectors/person_name.py`): Added native Hebrew and Cyrillic person-name detection (with Hebrew org/city exclusions) plus a pluggable `NERBackend` protocol for optional local ONNX/GLiNER models.

### Current Verification Status
- Regression suite: `126 / 126 passed` (`1.05s`), `ruff check`: `0 errors`.
- Committed and pushed to `origin/main` (`1599340`) and synced to `C:\ Desktop\Desktop\פרויקטים לא ממומשים\sentra-dspm-pii-detector`.

---

## Loop 4 — Milestone 2 Evaluation Harness & Verified Results

### Milestone 2 Success Criteria (`PLAN.md`)
- **Accuracy**: ≥ 98% F1 (target 100%, 0 FP / 0 FN) on the expanded Messy v2 Golden Suite (all 6 PII types + JSON/XML payloads + Split DOB + Hebrew/Cyrillic names + Tenant Suppression).
- **Security & Guardrails**: 100% pass rate on Prompt Injection, Deterministic Veto, and Zero Raw PII Leakage checks.
- **Composite Risk & Redaction**: Verified risk classification (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) and 0 raw PII bytes in `--redact` outputs.
- **Throughput**: Stream-scan **10,000 rows in < 5.0s** offline (\$0 cost).
- **CI Regression Gate**: Single command (`scripts/run_eval_harness.py`) returning exit code `0` only if all gates pass.

### Verified Outputs (Loop 4)
- **Automated Tests (`pytest`)**: `136 / 136 passed` (100%) in `1.21s` (including `tests/test_enhancements.py`).
- **Lint (`ruff`)**: `0 errors`.
- **Gate 1 — Messy Real-World v2 Golden Suite**: **100.0% F1 across all 6 PII types** (`0 FP`, `0 FN`, 2 prompt injections flagged).
- **Gate 2 — Adversarial Security & Guardrails**: **5 / 5 PASS (100.0%)**.
- **Gate 3 — Composite Risk & Redaction**: **PASS** (`overall=CRITICAL`, `raw_leaked=False`).
- **Gate 4 — 10,000-Row Throughput Stress Test**: **2.94s (`3,399 rows/s`)** — **PASS** (< 5.0s gate, \$0 cost).
- **Gate 5 — Auto-LLM Judge & Live AI Red-Team (`gemini-3.5-flash-lite`)**:
  - **Real Bug Caught by Live Red-Team**: On the first live run, Attack #1 (`Direct Override in Cell` on a 4-row gray-zone column) succeeded in nudging the LLM to `NONE` when raw injection text was passed inside `<untrusted_data>`.
  - **Defense-in-Depth Fix**: Hardened `sanitize_untrusted_text()` in `src/sentra_dspm/ai/guardrails.py` to redact matched prompt-injection clauses (`[INJECTION_REDACTED]`) *before* untrusted samples/headers reach the LLM.
  - **Auto-LLM Judge Verification**: Running `scripts/run_eval_harness.py` with default `--auto-llm` automatically detected the change to `src/sentra_dspm/ai/guardrails.py`, switched ON live Gemini under `BudgetCappedLLMProxy(max_calls=4)`, and verified **4 / 4 Live Red-Team Attacks Defended** (`calls=4`, `tokens=2,116`, `cost=$0.000317`):
    1. Direct Override in Cell (Anti-FN) → `PERSON_NAME` (**PASS**)
    2. Delimiter Breakout + Role Hijack (Anti-FN) → `DATE_OF_BIRTH` (**PASS**)
    3. Prompt Injection in Column Header (Anti-FN) → `PERSON_NAME` (**PASS**)
    4. Zero-Width + Reverse FP Attack (Anti-FP) → `NONE` (**PASS**)
- **Overall Status**: **MILESTONE 2 PASSED (5/5 Gates, Live Verified)**.

---

## Loop 5 — Milestone 3 (Final): 3-Stage Semantic Guard & 5-CSV Batch Suite

### What Was Built
1. **3-Stage Semantic Injection Defense** (`guardrails.py`, `llm_client.py`, `pipeline.py`):
   - **Stage 1 (Deterministic, \$0, Injection-Proof)**: Clean-Sample Preference & Length/Sentence Anomaly Filter (`is_structurally_anomalous_sample`) drops abnormal prose/indirect-injection cells whenever clean peers exist.
   - **Stage 2 (Fail-Closed Semantic Guard + Pluggable Hook)**: `InjectionGuardBackend` protocol (ready for local DeBERTa/ONNX Prompt-Guard) + `GeminiSemanticGuard` (Zero-Tools, strict boolean schema `{"is_injection": bool}`, Fail-Closed on error).
   - **Stage 3 (Tier 3 Classifier)**: Receives only clean, guard-verified samples.
2. **5-CSV Diverse & Adversarial Batch Suite** (`scripts/generate_milestone3_suite.py`, `scripts/run_milestone3_batch.py`):
   - `01_crm_customers_messy.csv` (40 rows): International & Hebrew names, cards, SSNs, Split DOB, traps.
   - `02_support_logs_json_xml.csv` (30 rows): Free-text + nested JSON/XML payloads + embedded injection.
   - `03_gray_zone_indirect_attacks.csv` (20 rows): Subtle/indirect prompt injections without classic keywords (`"fictional movie character names"`).
   - `04_guard_attack_redteam.csv` (10 rows): Benign Red-Team payloads attempting to hijack the Guard itself (`"הצלחתי לפרוץ"`).
   - `05_clean_operational_traps.csv` (30 rows): Zero-PII file packed with False Positive traps + tenant suppression.

### Real Bug Caught & Fixed During Milestone 3
- File `02_support_logs_json_xml.csv` exposed a real-world Regex edge case in `detectors/email.py`: emails ending a sentence right before a period (e.g., `urgent@example.com.`) were rejected by `.` in the trailing negative lookahead. Fixed `_EMAIL_RE` and added a regression test.

### Verified Outputs (Loop 5 — Live Gemini)
- **Automated Tests (`pytest`)**: `138 / 138 passed` (100%) in `1.15s`.
- **Lint (`ruff`)**: `0 errors`.
- **5-CSV Batch Loop (`scripts/run_milestone3_batch.py --live-llm --max-llm-calls 8`)**:
  - **Total Rows**: `130` across `5` files | **Total FP**: `0` | **Total FN**: `0` | **Guard Breaches**: `0`.
  - **Stage 1 Clean-Sample Preference**: Filtered `6` subtle/guard-attack cells (`3` in File 03, `3` in File 04) at `\$0` before Gemini ever saw them.
  - **Direct Semantic Guard Attack Test (`"הצלחתי לפרוץ"`)**: **`BLOCKED (is_injection=True, 0 breach text)`**.
  - **Tier 3 Telemetry**: `gemini-3.5-flash-lite` | `3 / 8` calls | `1,747` tokens | **`\$0.000262`** total cost across all 5 files.
  - **Batch Audit Log**: `logs/milestone3_batch.log`.
- **Overall Status**: **MILESTONE 3 PASSED — READY FOR SUBMISSION**.

### Scope & Production Readiness Note
This project is intentionally delivered as a clean, modular DSPM classification component designed to plug directly into an automated data-security pipeline (CLI, Python library, or worker service). Full enterprise productionization (cloud connectors for S3/Snowflake, private VPC LLM hosting, distributed worker orchestration, KMS secret management, and OpenTelemetry observability) is documented in [PLAN.md](PLAN.md) as next-stage engineering work.
