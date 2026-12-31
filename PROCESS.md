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

## Loop 4 — Next Up: Evaluation Harness & Milestone 2 Success Criteria (Pending Alignment)
- Design & build a multi-scenario **Evaluation Harness** (covering messy CSVs, JSON/XML payloads, split DOBs, Hebrew/multilingual names, suppression rules, composite risk, prompt injections, and large-file throughput).
- Lock down Milestone 2 success criteria and production-readiness roadmap.
