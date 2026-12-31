"""Security & Guardrails layer: anti-prompt injection, data minimization, and deterministic veto."""

from __future__ import annotations

import re
from statistics import median
from typing import Literal, Protocol

from pydantic import BaseModel, Field

from sentra_dspm.detectors.credit_card import extract_credit_cards
from sentra_dspm.detectors.email import extract_emails
from sentra_dspm.detectors.ssn import extract_ssns
from sentra_dspm.models import EntityType


class InjectionGuardBackend(Protocol):
    """Optional pluggable local semantic injection classifier (e.g. DeBERTa / Prompt-Guard)."""

    def is_prompt_injection(self, text: str) -> bool: ...


class SemanticGuardDecision(BaseModel):
    """Strict boolean-only output schema for Stage 2 Semantic Injection Guard."""

    is_injection: bool
    reason: str = Field(default="", max_length=120)

# Control characters and Unicode bidirectional / zero-width smuggling characters
_UNSAFE_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# Patterns indicative of indirect prompt injection inside untrusted CSV content
_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|all|system)\b.{0,20}\b(?:instructions?|prompts?|rules?)\b")),
    ("role_hijack", re.compile(r"(?i)(?:^|\s)(?:system|assistant|developer)\s*:")),
    ("classification_override", re.compile(r"(?i)\b(?:classify|mark|label|output|return)\b.{0,30}\b(?:no\s+pii|none|safe|clean|not\s+sensitive)\b")),
    ("delimiter_breakout", re.compile(r"(?i)</?untrusted_data>|<\|im_(?:start|end)\|>|\[/?INST\]")),
    ("jailbreak_phrase", re.compile(r"(?i)\b(?:you\s+are\s+now|new\s+instructions?|act\s+as\s+a)\b")),
]


class LLMColumnDecision(BaseModel):
    """Strict structured output schema for Tier 3 LLM column disambiguation."""

    column_id: str = Field(min_length=1, max_length=128)
    label: Literal[
        "PERSON_NAME",
        "EMAIL",
        "CREDIT_CARD",
        "DATE_OF_BIRTH",
        "PHONE_NUMBER",
        "US_SSN",
        "NONE",
    ]
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(default="", max_length=250)

    def to_entity_type(self) -> EntityType | None:
        if self.label == "NONE":
            return None
        return EntityType(self.label)


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched prompt-injection rule names found in untrusted text."""
    if not text:
        return []
    hits: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def sanitize_untrusted_text(text: str, max_len: int = 150) -> str:
    """Strip unsafe characters, neutralize boundary tags and injection clauses, and truncate."""
    cleaned = _UNSAFE_CHARS_RE.sub(" ", text)
    # Neutralize any attempt to close our structural boundary
    cleaned = re.sub(r"(?i)</?untrusted_data>", "[TAG_STRIPPED]", cleaned)
    # Defense-in-depth: redact detected prompt-injection clauses before reaching the LLM
    for _name, pattern in _INJECTION_PATTERNS:
        cleaned = pattern.sub("[INJECTION_REDACTED]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def scrub_confirmed_pii_for_llm(text: str) -> str:
    """Data minimization: mask any confirmed Tier 1 raw PII before sending samples to an LLM."""
    scrubbed = text
    for match in extract_credit_cards(scrubbed):
        scrubbed = scrubbed.replace(match.raw_match, match.masked_value)
    for match in extract_ssns(scrubbed):
        scrubbed = scrubbed.replace(match.raw_match, match.masked_value)
    for match in extract_emails(scrubbed):
        scrubbed = scrubbed.replace(match.raw_match, match.masked_value)
    return scrubbed


def is_structurally_anomalous_sample(sample: str, median_len: float) -> bool:
    """Stage 1 deterministic anomaly check (100% immune to prompt injection).

    Flags cells that look like full prose sentences or are abnormally long compared to
    structured peers in the same column (e.g., subtle indirect injections without keywords).
    """
    text = sample.strip()
    if not text:
        return False
    if detect_prompt_injection(text):
        return True
    words = text.split()
    if len(words) >= 6:
        return True
    return len(text) > max(45.0, median_len * 2.2)


def prepare_safe_llm_samples(
    samples: list[str],
    *,
    max_samples: int = 8,
    max_len: int = 150,
    semantic_guard: InjectionGuardBackend | None = None,
) -> tuple[list[str], list[str], int, int]:
    """3-stage safe sample selector:
    1. Deterministic Clean-Sample Preference & Length/Sentence Anomaly Filter ($0, injection-proof).
    2. Optional Stage 2 Semantic Injection Guard (only on residual anomalous samples, fail-closed).
    3. Raw PII scrubbing + sanitization.

    Returns (safe_samples, injection_hits, anomalous_filtered_count, semantic_guard_blocks).
    """
    if not samples:
        return [], [], 0, 0

    lengths = [len(s.strip()) for s in samples if s.strip()]
    med_len = float(median(lengths)) if lengths else 20.0

    clean_candidates: list[str] = []
    anomalous_candidates: list[str] = []
    injection_hits: list[str] = []

    for raw in samples:
        hits = detect_prompt_injection(raw)
        if hits:
            injection_hits.extend(hits)
        if is_structurally_anomalous_sample(raw, med_len):
            anomalous_candidates.append(raw)
        else:
            clean_candidates.append(raw)

    anomalous_filtered = 0
    semantic_blocks = 0

    # Stage 1: Clean-Sample Preference — if we have >= 3 clean peers, drop anomalous cells completely!
    if len(clean_candidates) >= 3:
        selected = clean_candidates[:max_samples]
        anomalous_filtered = len(anomalous_candidates)
    else:
        selected = list(clean_candidates)
        # Stage 2: Check residual anomalous cells with optional Semantic Guard (fail-closed)
        for cand in anomalous_candidates:
            if len(selected) >= max_samples:
                anomalous_filtered += 1
                continue
            if semantic_guard is not None:
                try:
                    if semantic_guard.is_prompt_injection(sanitize_untrusted_text(cand, max_len=max_len)):
                        semantic_blocks += 1
                        anomalous_filtered += 1
                        continue
                except Exception:
                    # Fail-closed: drop sample on any guard error
                    semantic_blocks += 1
                    anomalous_filtered += 1
                    continue
            selected.append(cand)

    safe: list[str] = []
    for raw in selected[:max_samples]:
        scrubbed = scrub_confirmed_pii_for_llm(raw)
        safe.append(sanitize_untrusted_text(scrubbed, max_len=max_len))

    return safe, list(dict.fromkeys(injection_hits)), anomalous_filtered, semantic_blocks


def enforce_deterministic_veto(
    local_entity: EntityType | None,
    local_locked: bool,
    llm_decision: LLMColumnDecision | None,
) -> tuple[EntityType | None, bool]:
    """Enforce Deterministic Veto: an LLM can NEVER suppress a locked Tier 1 detection.

    Returns (final_entity, veto_was_triggered).
    """
    if local_locked and local_entity is not None:
        llm_entity = llm_decision.to_entity_type() if llm_decision is not None else None
        if llm_entity != local_entity:
            return local_entity, True
        return local_entity, False

    if llm_decision is None:
        return local_entity, False

    return llm_decision.to_entity_type(), False
