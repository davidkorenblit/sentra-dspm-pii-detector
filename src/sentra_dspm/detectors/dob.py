"""Tier 1 Date-of-Birth candidate parser.

NOTE: A date alone is NOT automatically a Date of Birth (it could be order_date or created_at).
Tier 1 parses and validates human-plausible birth dates; Tier 2/3 context determines whether
the date actually represents DATE_OF_BIRTH.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from dateutil import parser as dateutil_parser

from sentra_dspm.masking import mask_value
from sentra_dspm.models import DetectionMatch, DetectionTier, EntityType

# Matches structured date strings (ISO, US/EU numeric, or written month dates)
_DATE_LIKE_RE = re.compile(
    r"^(?:"
    r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}"
    r"|"
    r"\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}"
    r"|"
    r"[A-Za-z]{3,9}\.?\s+\d{1,2},?\s+\d{4}"
    r"|"
    r"\d{1,2}\s+[A-Za-z]{3,9}\.?,?\s+\d{4}"
    r")$"
)

# Embedded DOB pattern in free text requires an explicit DOB cue word nearby
_EMBEDDED_DOB_RE = re.compile(
    r"(?i)\b(?:dob|date\s+of\s+birth|birth\s*date|born(?:\s+on)?)\s*[:=-]?\s*"
    r"(\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}|"
    r"[A-Za-z]{3,9}\.?\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+[A-Za-z]{3,9}\.?,?\s+\d{4})"
)

# Reject ISO timestamps with time component (almost always created_at / updated_at, not DOB)
_TIMESTAMP_TIME_RE = re.compile(r"[T ]\d{2}:\d{2}")


@dataclass
class DateParseResult:
    """Result of parsing a date cell for DOB plausibility."""

    parsed_date: date
    raw_value: str
    is_plausible_dob: bool
    has_time_component: bool = False


def parse_dob_candidate(
    value: str,
    *,
    min_birth_year: int = 1900,
    max_birth_year: int | None = None,
) -> DateParseResult | None:
    """Parse a standalone date cell and check if it falls in a plausible human birth range."""
    text = value.strip()
    if not text or len(text) < 6 or len(text) > 35:
        return None

    # Full timestamps with HH:MM are almost never dates of birth
    if _TIMESTAMP_TIME_RE.search(text):
        return None

    if not _DATE_LIKE_RE.fullmatch(text):
        return None

    today = date.today()
    upper_year = max_birth_year if max_birth_year is not None else today.year

    try:
        dt = dateutil_parser.parse(text, fuzzy=False)
    except (ValueError, OverflowError):
        return None

    parsed = dt.date()
    is_plausible = (min_birth_year <= parsed.year <= upper_year) and (parsed <= today)
    return DateParseResult(
        parsed_date=parsed,
        raw_value=text,
        is_plausible_dob=is_plausible,
        has_time_component=False,
    )


def extract_embedded_dobs(
    text: str,
    *,
    min_birth_year: int = 1900,
    max_birth_year: int | None = None,
) -> list[DetectionMatch]:
    """Extract dates of birth embedded in free text when accompanied by explicit DOB cues."""
    if not text or len(text) < 10:
        return []

    matches: list[DetectionMatch] = []
    seen: set[str] = set()
    for m in _EMBEDDED_DOB_RE.finditer(text):
        date_str = m.group(1).strip()
        parsed = parse_dob_candidate(
            date_str,
            min_birth_year=min_birth_year,
            max_birth_year=max_birth_year,
        )
        if parsed is None or not parsed.is_plausible_dob:
            continue
        key = parsed.parsed_date.isoformat()
        if key in seen:
            continue
        seen.add(key)
        matches.append(
            DetectionMatch(
                entity_type=EntityType.DATE_OF_BIRTH,
                confidence=0.95,
                raw_match=date_str,
                masked_value=mask_value(date_str, EntityType.DATE_OF_BIRTH),
                tier=DetectionTier.TIER_2_CONTEXT_NLP,
                reasons=["embedded_dob_cue", "plausible_birth_year"],
                deterministic_lock=False,
            )
        )
    return matches
