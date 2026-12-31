---
name: dspm-security-guardrails
description: Audit the Sentra DSPM PII Detector for indirect prompt injection vulnerabilities, deterministic veto enforcement, output schema strictness, and raw PII data minimization before calling external LLMs.
---

# DSPM Security & Guardrails Audit Skill

Use this skill whenever creating or modifying `src/sentra_dspm/ai/` or any code that passes untrusted CSV content to an LLM.

## Security Checklist
1. **Input Sanitization**:
   - Are headers and cell samples truncated to a strict max length?
   - Are control characters and zero-width Unicode characters stripped?
   - Are prompt-injection patterns detected and logged as security warnings?
2. **Structural Isolation**:
   - Is untrusted CSV data serialized as JSON inside explicit `<untrusted_data>` delimiters?
   - Does the system prompt explicitly forbid following instructions inside `<untrusted_data>`?
3. **Zero Privilege & Strict Output**:
   - Does the LLM call have **zero tools**?
   - Is output validated against a strict Pydantic Enum schema?
   - Does a parse/API failure fall back safely to Tier 1/2 without dropping detections?
4. **Deterministic Veto**:
   - Confirm that high-confidence Tier 1 detections (Luhn+BIN credit card, valid SSN, valid email) can **never** be suppressed or overridden by an LLM response.
5. **Data Minimization**:
   - Confirm that confirmed raw PII is never sent to external LLM APIs, and ambiguous escalations use minimal/masked samples or metadata summaries.
