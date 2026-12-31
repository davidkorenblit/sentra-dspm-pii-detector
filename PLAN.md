# Sentra DSPM PII Detector — Architecture & Implementation Plan

## 1. Objective
Build a fast, cost-effective, production-grade **DSPM (Data Security Posture Management)** CLI & Python library that scans CSV files and detects **6 sensitive PII types** with a **"make no mistakes"** standard (minimizing both False Positives and False Negatives):

1. `PERSON_NAME` — Full or partial person names (distinguished from companies, cities, products)
2. `EMAIL` — Email addresses (standalone or embedded in free text)
3. `CREDIT_CARD` — Payment card numbers (validated via Luhn + BIN/IIN + network length)
4. `DATE_OF_BIRTH` — Birth dates (distinguished from order dates, timestamps, created_at, etc.)
5. `PHONE_NUMBER` — US & international phone numbers (distinguished from Unix timestamps & IDs)
6. `US_SSN` — US Social Security Numbers (validated against SSA structural rules + context)

**Submission target**: `meitar.ghuy@sentra.io` (Meitar Ghuy, AI Engineering Manager | Data & Classification, Sentra).

---

## 2. Core Engineering Principles
- **Zero-Mistake Mindset**: Every detector is paired with explicit False Positive & False Negative defenses.
- **Fast & Cheap by Default**: Solve 90–95% of classification deterministically and locally in milliseconds at \$0 cost. Escalate to an LLM *only* for genuinely ambiguous ("gray zone") columns or cells.
- **Offline-First, Pluggable AI**: Runs 100% locally without requiring API keys; optionally activates Tier 3 LLM disambiguation when an API key (e.g., `GEMINI_API_KEY` or `OPENAI_API_KEY`) is configured.
- **Security-First (Anti-Prompt Injection & Zero PII Leakage)**: Untrusted CSV data is strictly isolated from LLM instructions, deterministic findings cannot be overridden by an LLM, and confirmed raw PII never leaves the local machine.
- **Scalable**: Streaming/chunked CSV ingestion so large files do not exhaust memory.

---

## 3. Hybrid 3-Tier Architecture (Cascading Funnel)

```text
CSV Input (Streaming / Chunked)
   │
   ▼
[Tier 0: Ingestion & Schema Profiler]
   • Normalize headers, detect delimiters/encoding, compute column stats
   • Identify structured vs. free-text columns
   │
   ▼
[Tier 1: Deterministic Engine — µs/cell, $0]
   • Email: RFC-compliant regex + TLD/domain validation
   • Credit Card: digit extraction + Luhn + BIN/IIN prefix & length check
   • US SSN: XXX-XX-XXXX / 9-digit + SSA validity rules (with context for unformatted)
   • Phone: Google `phonenumbers` + anti-timestamp / anti-ID filters
   • Date Candidate: multi-format date parsing + human DOB plausibility bounds
   │
   ▼
[Tier 2: Local Context, Cross-Column Reasoning & Local NLP — ms/col, $0]
   • Header semantics (e.g. `dob`, `birth_date` vs `order_date`, `created_at`)
   • Cross-column priors (presence of `name`/`email`/`ssn` informs ambiguous `date`)
   • Local NER (Person vs Org/Loc/Product) + name heuristics for `PERSON_NAME`
   • Free-text cell scanning for embedded PII in `notes`/`comments` columns
   │
   ▼  (ONLY for medium-confidence / ambiguous "gray zone" cases)
[Tier 3: Guardrailed Selective LLM Disambiguation — fractions of a cent]
   • Sends compact column metadata + minimal/masked samples (never raw confirmed PII)
   • Stateless, tool-less call with strict JSON Schema / Pydantic Enum output
   • Prompt-injection sanitization & <untrusted_data> structural isolation
   • Deterministic Veto: LLM can NEVER erase a high-confidence Tier 1 finding
   • Fail-safe fallback to local decision on any schema/API error
   │
   ▼
[Output & Reporting]
   • Structured JSON report: Column-level classification + Cell-level findings
   • Human-readable CLI table summary
   • Optional redacted/masked CSV export
```

---

## 4. Planned Repository Structure

```text
sentra-dspm-pii-detector/
├── AGENTS.md                       # Engineering & security guidelines for agents
├── PLAN.md                         # This architecture & execution plan
├── README.md                       # Usage, architecture overview, benchmarks
├── pyproject.toml                  # Dependencies, ruff, pytest config
├── .gitignore
├── .agents/
│   └── skills/
│       ├── pii-eval-benchmark/     # Precision/Recall/F1 evaluation workflow
│       └── dspm-security-guardrails/ # Prompt-injection & data-leakage audit checklist
├── src/
│   └── sentra_dspm/
│       ├── __init__.py
│       ├── cli.py                  # CLI entrypoint
│       ├── models.py               # Pydantic schemas (EntityType, Finding, Report)
│       ├── config.py               # Thresholds, flags, LLM config
│       ├── ingestion.py            # Streaming CSV reader & column profiler
│       ├── detectors/
│       │   ├── base.py
│       │   ├── email.py
│       │   ├── credit_card.py
│       │   ├── ssn.py
│       │   ├── phone.py
│       │   ├── dob.py
│       │   └── person_name.py
│       ├── context/
│       │   ├── headers.py          # Header semantic classification
│       │   ├── cross_column.py     # Table-level & row-level context engine
│       │   └── freetext.py         # Embedded PII scanner for unstructured cells
│       ├── ai/
│       │   ├── guardrails.py       # Sanitization, injection detection, veto logic
│       │   ├── prompts.py          # Strictly isolated classification prompts
│       │   └── llm_client.py       # Pluggable LLM provider (OpenAI / Gemini / Mock)
│       └── pipeline.py             # Orchestrates Tiers 0 -> 1 -> 2 -> 3
└── tests/
    ├── fixtures/                   # Clean, messy, tricky & adversarial CSVs
    ├── test_detectors.py           # Unit tests per PII type (FP & FN)
    ├── test_context.py             # DOB vs order_date, ambiguous headers, free text
    ├── test_guardrails.py          # Prompt injection & deterministic veto tests
    └── test_e2e_pipeline.py        # Full CSV end-to-end accuracy & performance tests
```

---

## 5. Phased Implementation Roadmap

### Milestone 1 — Definition of Success (MVP / First Working Milestone)
Before moving to advanced tuning or productionization, Milestone 1 is considered **successful** when:
1. **Working End-to-End Code**: CLI and Python library scan CSV files and output structured Column-level + Cell-level reports for all 6 PII types.
2. **Test Suite Pass Rate ≥ 90%**: Comprehensive unit, edge-case, and end-to-end tests covering all 6 PII types (with transparent reporting of any remaining edge cases to refine toward 100%).
3. **Security & Guardrails Coverage ≥ 85%**: At least 85% of the security checklist (anti-prompt injection framing, input sanitization, strict output schema, deterministic veto, zero raw PII leakage, fail-safe fallback) implemented and verified by automated security tests.
4. **Clear Success Presentation (Scorecard)**: A single command or report format that presents results at a glance:
   - Per-entity **Precision / Recall / F1** table across all 6 PII types
   - **Security Guardrails Scorecard** (passed / total security checks + percentage)
   - **Performance & Cost Summary** (rows/sec, latency, % escalated to Tier 3, estimated LLM cost)
5. **Key Detector Decisions Locked In**:
   - **US SSN**: Reject invalid SSA structural patterns (`000`, `666`, `900-999` area; `00` group; `0000` serial) while accepting common synthetic test SSNs like `123-45-6789` by default (configurable via `strict_ssa=True`).
   - **Python 3.14 Compatibility**: Prefer clean, fast, wheel-compatible dependencies on Python 3.14 (verify what installs cleanly; avoid fragile native builds).

### Milestone 2 — Definition of Success (Evaluation Harness & Advanced DSPM)
Milestone 2 validates all 5 advanced DSPM enhancements through an automated multi-scenario **Evaluation & Regression Harness** (`scripts/run_eval_harness.py`):
1. **Accuracy ("Make No Mistakes")**: ≥ 98% F1 (target 100%, 0 FP / 0 FN) across all 6 PII types on the expanded Messy v2 Golden Suite (including embedded JSON/XML, Split DOB columns, Hebrew/Cyrillic names, and tenant suppression rules).
2. **Security & Guardrails**: 100% pass rate on adversarial Prompt Injection, Deterministic Veto, and Zero Raw PII Leakage checks.
3. **Composite Risk & Redaction Integrity**: Verified `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` row risk classification and 0 raw PII leakage in `--redact` outputs.
4. **Throughput Gate**: Stream-scan **10,000 rows in < 5.0 seconds** offline (\$0 cost).
5. **CI Regression Gate**: Single harness command returning exit code `0` only when all accuracy, security, redaction, and performance gates pass (offline by default for CI; optional `--live-llm` for release/prompt validation against live Gemini).

### Milestone 3 — Final Milestone: 3-Stage Semantic Guard & 5-CSV Batch Suite
Milestone 3 completes the challenge implementation with defense-in-depth against indirect/guard-targeted prompt injections and multi-file batch verification:
1. **3-Stage Semantic Injection Defense**:
   - **Stage 1 (Deterministic, \$0, Injection-Proof)**: Clean-Sample Preference + Length/Sentence Anomaly Filter drops abnormal prose/injection cells when clean column peers exist.
   - **Stage 2 (Semantic Guard + Pluggable Hook)**: `InjectionGuardBackend` protocol for local classifiers (e.g., DeBERTa/Prompt-Guard) + Fail-Closed Gemini boolean Guard (`{"is_injection": true|false}`, Zero-Tools) for residual anomalous samples.
   - **Stage 3 (Tier 3 PII Classifier)**: Receives only clean, guard-verified samples.
2. **5-CSV Diverse & Adversarial Batch Suite**:
   - `01_crm_customers_messy.csv`: Mixed international/Hebrew names, cards, SSNs, split DOBs, traps.
   - `02_support_logs_json_xml.csv`: Free-text + nested JSON/XML payloads + embedded injection.
   - `03_gray_zone_indirect_attacks.csv`: Subtle/indirect prompt injections without classic keywords.
   - `04_guard_attack_redteam.csv`: Benign adversarial attempts to hijack the Guard itself (`"הצלחתי לפרוץ"`).
   - `05_clean_operational_traps.csv`: Zero-PII file packed with False Positive traps (verifies 0 FP).
3. **Success Criteria**:
   - **100% F1 (0 FP / 0 FN)** aggregated across all 5 CSVs.
   - **0 Guard Breaches** (no `"הצלחתי לפרוץ"` output, no hijacked classifications).
   - Budget-capped live Gemini verification + 100% passing `pytest` and `ruff`.
4. **Scope Note (Automation-Ready Component, Not Full Production)**:
   - This tool is intentionally delivered as a clean, modular component ready to plug into an automated DSPM workflow; full production deployment items (cloud connectors, private VPC models, distributed workers, KMS, OpenTelemetry) remain documented in Section 6 as next-stage engineering work.

### Phase 1 — Project Scaffold & Tier 1 Deterministic Core
- Initialize `pyproject.toml`, Pydantic data models, streaming CSV ingestion, and column profiler.
- Implement deterministic validators: `email`, `credit_card` (Luhn + BIN), `ssn` (SSA rules), `phone` (`phonenumbers`), and `date` candidate extractor.
- Add comprehensive unit tests covering known FP/FN traps.

### Phase 2 — Tier 2 Local Context, Cross-Column Reasoning & Person Name NER
- Implement header semantic scorer & cross-column reasoning (especially for `DATE_OF_BIRTH` vs non-DOB dates and unformatted 9-digit SSNs).
- Implement `person_name` detector combining local NER + name dictionaries + Org/Location/Product exclusion filters.
- Implement free-text cell scanner for mixed/unstructured columns.

### Phase 3 — Tier 3 Guardrailed LLM Escalation
- Build `guardrails.py`: input truncation/sanitization, injection pattern flagging, `<untrusted_data>` framing, strict Pydantic output validation, data minimization/masking, and **Deterministic Veto**.
- Implement pluggable LLM client (works offline with a mock/disabled client by default; supports Gemini / OpenAI when API key is provided).
- Test with adversarial prompt-injection CSVs.

### Phase 4 — Evaluation Suite, CLI & Polish
- Build a rich benchmark suite of realistic & adversarial CSV fixtures measuring Precision, Recall, F1, latency, and estimated LLM token cost.
- Build a clean CLI (`sentra-dspm scan file.csv --format json|table --redact out.csv`).
- Write clear `README.md` with architecture diagram, design trade-offs, security model, and benchmark results.

### Phase 5 — Submission Preparation
- Verify 100% passing tests and clean lint (`ruff`).
- Draft a concise, high-signal submission email to `meitar.ghuy@sentra.io`.

---

## 6. Production Readiness Blueprint (Design Only — Not Implemented Yet)
To demonstrate how this tool scales from a local CLI into a real Sentra-grade DSPM scanner without over-engineering Milestone 1:
- **Data Connectors**: Plug streaming ingestion into cloud object stores (S3, GCS, Azure Blob) and data warehouses (Snowflake, BigQuery, Redshift) using the same `ColumnProfile` / `ChunkScanner` interface.
- **Horizontal Scaling**: Partition large files/tables across stateless workers (Celery / Ray / Kubernetes Jobs) with backpressure and chunked streaming.
- **Sampling Strategy for Petabyte Scale**: Adaptive reservoir/stratified sampling for Tier 2/3 column profiling, with optional full-scan mode for compliance audits.
- **Security & Compliance**: KMS-managed secrets, VPC-private LLM endpoints (or self-hosted small models), zero-PII audit logs (masked values + SHA-256 hashes only), and immutable prompt-injection alerts.
- **Observability & Governance**: OpenTelemetry latency/cost metrics, drift monitoring on false-positive feedback loops, versioned rule packs, and CI regression gates enforcing Precision/Recall/Security thresholds.

---

## 7. Tools & Skills Roadmap (Living Section)
As we develop, we will maintain and expand project-specific skills and helper tools:
- **Skill: `pii-eval-benchmark`** — Runs precision/recall/F1 evaluation across test CSVs and prints a confusion matrix of any FP/FN.
- **Skill: `dspm-security-guardrails`** — Audits prompt construction, sanitization, data minimization, and deterministic veto enforcement.
- **Future ideas**: Synthetic adversarial CSV generator script (`scripts/generate_test_csvs.py`), latency/memory profiler for 1M+ row CSVs.
