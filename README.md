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
3. **Tier 2 — Local Context, Cross-Column Reasoning & Free-Text Scanning (ms/col, \$0)**:
   - Distinguishes `DATE_OF_BIRTH` from `order_date`, `created_at`, and recent transaction dates using header semantics, year distributions, and cross-column person priors.
   - Local `PERSON_NAME` detection with Organization, Brand, Location, and Product FP suppression.
   - Free-text scanner extracts embedded PII from `notes`/`comments` without cross-type double counting.
4. **Tier 3 — Optional Guardrailed Gemini Escalation (Gray Zone Only)**:
   - Strictly scoped to `src/sentra_dspm/ai/llm_client.py` (reads `GEMINI_API_KEY` only when `--llm` / `enable_llm=True`).
   - Automatic **model fallback/rollback chain** (`gemini-2.5-flash-lite` -> `gemini-2.5-flash` -> `gemini-2.0-flash-lite`) with fail-safe local fallback.
   - **Security Guardrails**:
     - Indirect prompt-injection detection & logging (`SecurityAudit`).
     - Input sanitization (truncation, zero-width/control char stripping, `</untrusted_data>` tag neutralization).
     - Strict `<untrusted_data>` prompt isolation, zero tools, and strict JSON Schema / Pydantic Enum output.
     - **Deterministic Veto**: LLM responses can *never* override a high-confidence Tier 1 detection.
     - **Zero Raw PII Leakage**: Confirmed Tier 1 PII is never sent to external APIs, and samples are scrubbed before escalation.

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

## Verification & Milestone 1 Scorecard

Run the automated test suite and the Evaluation & Security Scorecard:

```powershell
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe scripts\run_scorecard.py
```

See [PLAN.md](PLAN.md) for the full architecture & production-readiness blueprint, and [AGENTS.md](AGENTS.md) for engineering & security guidelines.
