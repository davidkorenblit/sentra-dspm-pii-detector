# Sentra DSPM PII Detector

A fast, cost-effective, security-hardened **DSPM (Data Security Posture Management)** Python tool that scans CSV files and classifies **6 sensitive PII types** with zero-mistake rigor:

1. `PERSON_NAME`
2. `EMAIL`
3. `CREDIT_CARD`
4. `DATE_OF_BIRTH`
5. `PHONE_NUMBER`
6. `US_SSN`

---

## Hybrid 3-Tier Architecture

Designed for real-world DSPM scale: solve 90–95% of classification deterministically and locally in milliseconds at **\$0 cost**, and escalate to a guardrailed LLM *only* for genuinely ambiguous ("gray zone") columns.

1. **Tier 0 — Streaming Ingestion & Profiling**: Chunked CSV reader (UTF-8/BOM/Latin-1, dialect sniffing, null normalization) so large files stay memory-safe.
2. **Tier 1 — Deterministic Validators (µs/cell, \$0)**:
   - **Email**: RFC-5322 subset + domain/TLD filtering (rejects `@2x.png`).
   - **Credit Card**: Luhn checksum + IIN/BIN prefix + exact card-network length validation.
   - **US SSN**: SSA structural validation (rejects area `000`/`666`/`900–999`, group `00`, serial `0000`; configurable `strict_ssa` for synthetic test SSNs like `123-45-6789`).
   - **Phone**: Google `phonenumbers` + Unix timestamp & unformatted-ID rejection.
   - **Date Candidate**: Multi-format parser + human birth-year plausibility bounds.
3. **Tier 2 — Local Context, Cross-Column Reasoning, Structured Payloads & Multilingual Names (ms/col, \$0)**:
   - Distinguishes `DATE_OF_BIRTH` from `order_date`, `created_at`, and recent transaction dates; detects **Split DOB column groups** (`birth_year` + `birth_month` + `birth_day`).
   - Local `PERSON_NAME` detection (English, Hebrew, Cyrillic + pluggable `NERBackend`) with Organization, Brand, Location, and Product FP suppression.
   - Scans **free-text notes** AND **embedded JSON / XML payloads** inside CSV cells without cross-type double counting.
   - Computes **Composite Risk Scoring** (`NONE` / `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) and supports **Tenant Suppression Rules** (`--suppress rules.json`).
4. **Tier 3 — Optional Guardrailed Gemini Escalation (Gray Zone Only)**:
   - Strictly scoped to `src/sentra_dspm/ai/llm_client.py` (reads `GEMINI_API_KEY` only when `--llm` / `enable_llm=True`).
   - Automatic **model fallback/rollback chain** (`gemini-3.5-flash-lite` -> `gemini-3.5-flash` -> `gemini-3.0-flash-lite` / configurable) with fail-safe local fallback.
   - **3-Stage Security & Prompt-Injection Defense**:
     - **Stage 1 (Deterministic, \$0, Injection-Proof)**: Clean-Sample Preference & Length/Sentence Anomaly Filter drops abnormal prose/indirect-injection cells when clean peers exist.
     - **Stage 2 (Semantic Guard + Pluggable Hook)**: `InjectionGuardBackend` protocol + Fail-Closed Gemini boolean Guard (`{"is_injection": bool}`, Zero-Tools) for residual anomalous samples.
     - **Stage 3 (Hardened Classifier)**: Pre-LLM `[INJECTION_REDACTED]` sanitization, `<untrusted_data>` isolation, Zero-Tools, strict JSON Schema / Pydantic Enum output, **Deterministic Veto**, and **Zero Raw PII Leakage**.

---

## Quick Start

```powershell
# 1. Create venv & install
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# 2. Scan a CSV (100% offline, $0 cost by default)
.\.venv\Scripts\sentra-dspm.exe scan path\to\file.csv --format table

# 3. JSON output + optional redacted CSV export
.\.venv\Scripts\sentra-dspm.exe scan path\to\file.csv --format json --redact redacted.csv

# 4. Optional Tier 3 Gemini escalation (configure GEMINI_API_KEY in .env)
.\.venv\Scripts\sentra-dspm.exe scan path\to\file.csv --llm
```

---

## Verification, Evaluation Harness & 5-CSV Batch Suite

```powershell
# 1. Full unit & integration test suite (138 tests, 100% offline)
.\.venv\Scripts\python.exe -m pytest

# 2. Evaluation & Regression Harness (Auto-LLM Judge via git diff; or --offline / --live-llm)
.\.venv\Scripts\python.exe scripts\run_eval_harness.py --offline

# 3. Milestone 3 — 5-CSV Diverse & Adversarial Batch Loop
.\.venv\Scripts\python.exe scripts\run_milestone3_batch.py --live-llm --max-llm-calls 8
```

---

## Scope & Automation Integration Note
This tool is built as a clean, modular DSPM classification component designed to be plugged directly into an automated data-security workflow (CLI, Python library, or distributed worker). Additional production-scale concerns (cloud object/warehouse connectors for S3/Snowflake, private VPC LLM hosting, distributed orchestration, KMS secrets, and OpenTelemetry observability) are intentionally out of scope for this challenge and documented in [PLAN.md](PLAN.md).

See [PROCESS.md](PROCESS.md) for the full iterative engineering log and verified outputs across Milestones 1–3, and [AGENTS.md](AGENTS.md) for security and test-selection policies.
