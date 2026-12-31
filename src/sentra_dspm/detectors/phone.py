"""Tier 1 deterministic Phone Number detector using Google's libphonenumber + FP guards."""

from __future__ import annotations

import re

import phonenumbers
from phonenumbers import NumberParseException

from sentra_dspm.masking import mask_value
from sentra_dspm.models import DetectionMatch, DetectionTier, EntityType

# Explicit US phone formats (including fictional 555 test numbers common in datasets)
_FORMATTED_US_PHONE_RE = re.compile(
    r"^(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?:\s*(?:x|ext\.?)\s*\d{1,5})?$",
    re.IGNORECASE,
)

# Explicit international format starting with +
_INTL_PHONE_RE = re.compile(r"^\+\d{1,3}[-.\s]?(?:\(?\d{1,4}\)?[-.\s]?){2,4}\d{2,4}$")

# Free-text phone pattern (requires formatting delimiters to avoid matching random IDs/timestamps)
_EMBEDDED_PHONE_RE = re.compile(
    r"(?<!\d)(?:"
    r"\+\d{1,3}[-.\s]\(?\d{1,4}\)?[-.\s]\d{2,4}[-.\s]\d{2,4}(?:[-.\s]\d{2,4})?"
    r"|"
    r"(?:\+?1[-.\s])?\(\d{3}\)[-.\s]?\d{3}[-.\s]\d{4}"
    r"|"
    r"(?:\+?1[-.\s])?\d{3}[-.]\d{3}[-.]\d{4}"
    r")(?!\d)"
)

# Patterns that look numeric with separators but are NOT phone numbers
_SSN_RE = re.compile(r"^\d{3}-\d{2}-\d{4}$")
_DATE_RE = re.compile(r"^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$|^\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}$")


def _looks_like_unix_timestamp(text: str) -> bool:
    """Reject unformatted 10-digit Unix timestamps (e.g. 1700000000, 1609459200)."""
    if not text.isdigit():
        return False
    if len(text) == 10 and text[:2] in ("12", "13", "14", "15", "16", "17", "18", "19"):
        return True
    return len(text) == 13 and text[:2] in ("15", "16", "17", "18")


def detect_phone(
    value: str,
    *,
    default_region: str = "US",
    allow_unformatted: bool = False,
) -> DetectionMatch | None:
    """Validate whether an entire cell value is a phone number."""
    text = value.strip()
    if not text or len(text) < 7 or len(text) > 25:
        return None

    # Exclude obvious non-phone formats
    if _SSN_RE.fullmatch(text) or _DATE_RE.fullmatch(text):
        return None

    digits = re.sub(r"\D", "", text)
    if len(digits) < 7 or len(digits) > 15:
        return None

    # Reject repeated digits (e.g., 000-000-0000)
    if len(set(digits)) == 1:
        return None

    has_phone_formatting = any(ch in text for ch in ("(", ")", "-", ".", " ", "+"))

    # Pure digits without formatting: reject timestamps and require header context
    if not has_phone_formatting:
        if _looks_like_unix_timestamp(text):
            return None
        if not allow_unformatted:
            return None

    # Parse with libphonenumber
    try:
        parsed = phonenumbers.parse(text, None if text.startswith("+") else default_region)
    except NumberParseException:
        return None

    is_valid = phonenumbers.is_valid_number(parsed)
    is_possible = phonenumbers.is_possible_number(parsed)

    if is_valid:
        confidence = 0.97 if has_phone_formatting else 0.88
        reasons = ["libphonenumber_valid"]
        if has_phone_formatting:
            reasons.append("phone_formatted")
        return DetectionMatch(
            entity_type=EntityType.PHONE_NUMBER,
            confidence=confidence,
            raw_match=text,
            masked_value=mask_value(text, EntityType.PHONE_NUMBER),
            tier=DetectionTier.TIER_1_DETERMINISTIC,
            reasons=reasons,
            deterministic_lock=has_phone_formatting,
        )

    # Allow explicitly formatted US numbers (e.g. (555) 123-4567 used in synthetic datasets)
    if is_possible and _FORMATTED_US_PHONE_RE.fullmatch(text):
        return DetectionMatch(
            entity_type=EntityType.PHONE_NUMBER,
            confidence=0.92,
            raw_match=text,
            masked_value=mask_value(text, EntityType.PHONE_NUMBER),
            tier=DetectionTier.TIER_1_DETERMINISTIC,
            reasons=["formatted_us_phone", "libphonenumber_possible"],
            deterministic_lock=True,
        )

    # Allow explicitly formatted international +CC numbers that are structurally possible
    if is_possible and _INTL_PHONE_RE.fullmatch(text):
        return DetectionMatch(
            entity_type=EntityType.PHONE_NUMBER,
            confidence=0.90,
            raw_match=text,
            masked_value=mask_value(text, EntityType.PHONE_NUMBER),
            tier=DetectionTier.TIER_1_DETERMINISTIC,
            reasons=["formatted_intl_phone", "libphonenumber_possible"],
            deterministic_lock=True,
        )

    return None


def extract_phones(text: str, *, default_region: str = "US") -> list[DetectionMatch]:
    """Extract formatted phone numbers embedded in free-text cells."""
    if not text or len(text) < 10:
        return []

    matches: list[DetectionMatch] = []
    seen: set[str] = set()
    for m in _EMBEDDED_PHONE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if digits in seen:
            continue
        match = detect_phone(raw, default_region=default_region, allow_unformatted=False)
        if match is not None:
            seen.add(digits)
            match.reasons.append("embedded_in_text")
            matches.append(match)
    return matches
