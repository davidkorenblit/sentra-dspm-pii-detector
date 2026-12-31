"""Tier 1 deterministic US Social Security Number (SSN) detector."""

from __future__ import annotations

import re

from sentra_dspm.masking import mask_value
from sentra_dspm.models import DetectionMatch, DetectionTier, EntityType

# Formatted SSN: XXX-XX-XXXX or XXX XX XXXX
_FORMATTED_SSN_RE = re.compile(r"(?<!\d)(\d{3})([- ])(\d{2})\2(\d{4})(?!\d)")
# Unformatted 9-digit SSN (only used when header/context indicates SSN)
_UNFORMATTED_SSN_RE = re.compile(r"(?<!\d)(\d{3})(\d{2})(\d{4})(?!\d)")

# Well-known advertising / dummy SSNs (rejected only when strict_ssa=True)
_KNOWN_DUMMY_SSNS: frozenset[str] = frozenset(
    {
        "123456789",
        "987654321",
        "078051120",  # Woolworth wallet ad
        "219099999",
        "457555462",
    }
)


def is_valid_ssa_structure(area: str, group: str, serial: str, strict_ssa: bool = False) -> bool:
    """Validate US SSN against SSA structural rules.

    Always rejects:
    - Area 000, 666, or 900-999
    - Group 00
    - Serial 0000
    - All-identical digits (e.g. 111-11-1111)

    When strict_ssa=True, also rejects known advertising/test SSNs like 123-45-6789.
    """
    area_num = int(area)
    group_num = int(group)
    serial_num = int(serial)

    if area_num == 0 or area_num == 666 or area_num >= 900:
        return False
    if group_num == 0 or serial_num == 0:
        return False

    digits = f"{area}{group}{serial}"
    if len(set(digits)) == 1:
        return False

    return not (strict_ssa and digits in _KNOWN_DUMMY_SSNS)


def detect_ssn(
    value: str,
    *,
    strict_ssa: bool = False,
    allow_unformatted: bool = False,
) -> DetectionMatch | None:
    """Validate whether an entire cell value is a US Social Security Number."""
    text = value.strip()
    if not text or len(text) < 9 or len(text) > 15:
        return None

    m = _FORMATTED_SSN_RE.fullmatch(text)
    if m:
        area, _sep, group, serial = m.groups()
        if not is_valid_ssa_structure(area, group, serial, strict_ssa=strict_ssa):
            return None
        return DetectionMatch(
            entity_type=EntityType.US_SSN,
            confidence=0.98,
            raw_match=text,
            masked_value=mask_value(text, EntityType.US_SSN),
            tier=DetectionTier.TIER_1_DETERMINISTIC,
            reasons=["formatted_ssn", "ssa_rules_valid"],
            deterministic_lock=True,
        )

    if allow_unformatted:
        m_raw = _UNFORMATTED_SSN_RE.fullmatch(text)
        if m_raw:
            area, group, serial = m_raw.groups()
            if not is_valid_ssa_structure(area, group, serial, strict_ssa=strict_ssa):
                return None
            return DetectionMatch(
                entity_type=EntityType.US_SSN,
                confidence=0.88,
                raw_match=text,
                masked_value=mask_value(text, EntityType.US_SSN),
                tier=DetectionTier.TIER_1_DETERMINISTIC,
                reasons=["unformatted_9digit_ssn", "ssa_rules_valid", "context_supported"],
                deterministic_lock=False,
            )

    return None


def extract_ssns(text: str, *, strict_ssa: bool = False) -> list[DetectionMatch]:
    """Extract formatted US SSNs embedded in free-text cells."""
    if not text or len(text) < 11:
        return []

    matches: list[DetectionMatch] = []
    seen: set[str] = set()
    for m in _FORMATTED_SSN_RE.finditer(text):
        area, _sep, group, serial = m.groups()
        if not is_valid_ssa_structure(area, group, serial, strict_ssa=strict_ssa):
            continue
        digits = f"{area}{group}{serial}"
        if digits in seen:
            continue
        seen.add(digits)
        raw = m.group(0)
        matches.append(
            DetectionMatch(
                entity_type=EntityType.US_SSN,
                confidence=0.97,
                raw_match=raw,
                masked_value=mask_value(raw, EntityType.US_SSN),
                tier=DetectionTier.TIER_1_DETERMINISTIC,
                reasons=["embedded_formatted_ssn", "ssa_rules_valid"],
                deterministic_lock=True,
            )
        )
    return matches
