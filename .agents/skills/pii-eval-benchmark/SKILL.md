---
name: pii-eval-benchmark
description: Run precision, recall, F1, and latency benchmarks for the Sentra DSPM PII Detector across test and adversarial CSV datasets, and diagnose any False Positives or False Negatives.
---

# PII Evaluation & Benchmark Skill

Use this skill whenever you add or modify a PII detector, context rule, or LLM prompt to verify the **"make no mistakes"** requirement.

## Workflow
1. **Run unit & integration tests**:
   ```powershell
   pytest -v
   ```
2. **Check per-entity metrics**:
   Verify Precision, Recall, and F1 for all 6 PII types:
   - `PERSON_NAME`
   - `EMAIL`
   - `CREDIT_CARD`
   - `DATE_OF_BIRTH`
   - `PHONE_NUMBER`
   - `US_SSN`
3. **Inspect every FP and FN**:
   - Never tune a threshold blindly to pass one fixture if it breaks another.
   - Classify each failure as:
     - **Tier 1 gap** (regex/validator edge case)
     - **Tier 2 gap** (header/cross-column context or NER confusion)
     - **Tier 3 gap** (ambiguous case not escalated or prompt ambiguity)
4. **Verify performance**:
   - Ensure deterministic scanning stays fast (milliseconds per thousand rows) and Tier 3 escalation rate stays minimal.
