# Sentra DSPM PII Detector

A fast, cost-effective, security-hardened **DSPM (Data Security Posture Management)** Python tool that scans CSV files and detects **6 sensitive PII types** with zero-mistake rigor:

1. `PERSON_NAME`
2. `EMAIL`
3. `CREDIT_CARD`
4. `DATE_OF_BIRTH`
5. `PHONE_NUMBER`
6. `US_SSN`

---

## Hybrid 3-Tier Architecture

Solves 90–95% of classification deterministically and locally in milliseconds at **\$0 cost**, escalating to a guardrailed LLM *only* for genuinely ambiguous ("gray zone") columns.

1. **Tier 0 — Streaming Ingestion (`ingestion.py`)**: Chunked CSV reader (UTF-8/BOM/Latin-1, dialect sniffing, null normalization) for memory-safe scanning.
2. **Tier 1 — Deterministic Validators (µs/cell, \$0)**:
   - **Email**: RFC-5322 subset + domain/TLD filtering (handles sentence-ending periods, rejects `@2x.png`).
   - **Credit Card**: Luhn checksum + IIN/BIN prefix + card-network length validation.
   - **US SSN**: SSA structural rules (rejects area `000`/`666`/`900–999`, group `00`, serial `0000`; configurable `strict_ssa`).
   - **Phone**: Google `phonenumbers` + Unix timestamp & unformatted-ID rejection.
   - **Date Candidate**: Multi-format parser + human birth-year plausibility bounds.
3. **Tier 2 — Local Context, Structured Payloads & Multilingual Names (ms/col, \$0)**:
   - Distinguishes `DATE_OF_BIRTH` from `order_date`/`created_at`; detects **Split DOB groups** (`birth_year` + `birth_month` + `birth_day`).
   - Local `PERSON_NAME` detection (English, Hebrew, Cyrillic) with Org/Brand/Location/Product FP suppression.
   - Scans **free-text notes** and **embedded JSON/XML payloads** without cross-type double counting.
   - **Composite Risk Scoring** (`NONE`–`CRITICAL`) + **Tenant Suppression Rules** (`--suppress rules.json`).
4. **Tier 3 — Optional Guardrailed Gemini Escalation (Gray Zone Only)**:
   - API key (`GEMINI_API_KEY`) is strictly scoped to `src/sentra_dspm/ai/llm_client.py` with automatic model fallback chain.
   - **3-Stage Prompt-Injection Defense**:
     1. **Deterministic Clean-Sample Preference (\$0, injection-proof)**: Drops length/sentence anomalies when clean peers exist.
     2. **Fail-Closed Semantic Guard**: Boolean-only `GeminiSemanticGuard` (`{"is_injection": bool}`, Zero-Tools) on residual anomalies.
     3. **Hardened Classifier**: Pre-LLM `[INJECTION_REDACTED]` sanitization, `<untrusted_data>` boundary, Zero-Tools, strict Pydantic Enum output, **Deterministic Veto**, and **Zero Raw PII Leakage**.

---

## Quick Start

```powershell
# 1. Create venv & install
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# 2. Scan a CSV (100% offline, $0 cost by default)
.\.venv\Scripts\sentra-dspm.exe scan path\to\file.csv --format table

# 3. JSON output + redacted CSV + optional tenant suppression rules
.\.venv\Scripts\sentra-dspm.exe scan path\to\file.csv --format json --redact redacted.csv --suppress rules.json

# 4. Optional Tier 3 Gemini escalation (configure GEMINI_API_KEY in .env)
.\.venv\Scripts\sentra-dspm.exe scan path\to\file.csv --llm
```

---

## Verification & Evaluation Harness

```powershell
# Unit & integration suite (138 tests, 100% offline)
.\.venv\Scripts\python.exe -m pytest

# Evaluation & Regression Harness (Auto-LLM Judge via git diff; or --offline / --live-llm)
.\.venv\Scripts\python.exe scripts\run_eval_harness.py

# 5-CSV Diverse & Adversarial Batch Loop
.\.venv\Scripts\python.exe scripts\run_milestone3_batch.py --live-llm --max-llm-calls 8
```

---

## Extension Points & Production Adaptation Options

This tool is built as a modular component ready to plug into an automated DSPM pipeline. Two intentional architectural extension points keep local setup fast and lightweight while staying production-ready:

- **Local ML Injection Classifier (`InjectionGuardBackend`) & NER (`NERBackend`)**: Heavyweight models (~400MB–1GB, e.g., DeBERTa / Prompt-Guard or ONNX GLiNER) are not bundled to keep installation fast and Python 3.14-friendly. Both interfaces are already wired into `DSPMScanner` — in production, inject `DSPMScanner(semantic_guard=LocalDebertaGuard(), ner_backend=LocalGLiNER())` with zero pipeline changes.
- **Enterprise Production Connectors & Infrastructure**: Cloud connectors (S3/GCS/Snowflake), distributed workers, private VPC LLM endpoints, KMS secret management, and OpenTelemetry metrics are intentionally out of scope for this CLI challenge. Because ingestion is already **chunked/streaming**, scanning is **stateless**, and Tier 3 uses a **pluggable `BaseLLMClassifier` protocol**, each layer swaps cleanly into production infrastructure.

---

## Documentation
- **[PROCESS.md](PROCESS.md)** — Full iterative engineering log, bugs caught, and verified outputs across Milestones 1–3.
- **[PLAN.md](PLAN.md)** — Detailed architecture, milestone definitions, and production-readiness blueprint.
- **[AGENTS.md](AGENTS.md)** — Security guardrails, coding standards, and Auto-LLM test-selection policy.
