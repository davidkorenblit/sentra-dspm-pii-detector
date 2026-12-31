"""Tier 1 deterministic Credit Card detector (Luhn + IIN/BIN prefix + network length)."""

from __future__ import annotations

import re

from sentra_dspm.masking import mask_value
from sentra_dspm.models import DetectionMatch, DetectionTier, EntityType

# Matches 13-19 digits optionally separated by single spaces or hyphens
_CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def luhn_check(digits: str) -> bool:
    """Return True if the digit string passes the Luhn checksum."""
    if not digits.isdigit() or len(digits) < 13 or len(digits) > 19:
        return False
    # Reject trivial repeated digits (e.g., 0000000000000000)
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def identify_card_network(digits: str) -> str | None:
    """Validate BIN/IIN prefix and exact network length. Returns network name or None."""
    length = len(digits)

    # Visa: starts with 4; lengths 13, 16, 19
    if digits.startswith("4") and length in (13, 16, 19):
        return "visa"

    # Mastercard: 51-55 or 2221-2720; length 16
    if length == 16:
        prefix2 = int(digits[:2])
        prefix4 = int(digits[:4])
        if 51 <= prefix2 <= 55 or 2221 <= prefix4 <= 2720:
            return "mastercard"

    # American Express: 34 or 37; length 15
    if length == 15 and digits[:2] in ("34", "37"):
        return "amex"

    # Discover: 6011, 65, 644-649, 622126-622925; lengths 16 or 19
    if length in (16, 19):
        if digits.startswith("6011") or digits.startswith("65"):
            return "discover"
        if 644 <= int(digits[:3]) <= 649:
            return "discover"
        if 622126 <= int(digits[:6]) <= 622925:
            return "discover"

    # Diners Club: 300-305, 36, 38-39; lengths 14 or 16
    if length in (14, 16) and (300 <= int(digits[:3]) <= 305 or digits[:2] in ("36", "38", "39")):
        return "diners_club"

    # JCB: 3528-3589; lengths 16-19
    if 16 <= length <= 19 and 3528 <= int(digits[:4]) <= 3589:
        return "jcb"

    # UnionPay: starts with 62; lengths 16-19
    if 16 <= length <= 19 and digits.startswith("62"):
        return "unionpay"

    return None


def _validate_candidate(raw: str, embedded: bool = False) -> DetectionMatch | None:
    digits = re.sub(r"[ -]", "", raw)
    if not (13 <= len(digits) <= 19):
        return None
    if not luhn_check(digits):
        return None

    network = identify_card_network(digits)
    if network is None:
        return None

    has_separators = ("-" in raw) or (" " in raw)
    confidence = 0.99 if has_separators else 0.96
    reasons = ["luhn_valid", f"bin_{network}"]
    if has_separators:
        reasons.append("card_grouped_format")
    if embedded:
        reasons.append("embedded_in_text")

    return DetectionMatch(
        entity_type=EntityType.CREDIT_CARD,
        confidence=confidence,
        raw_match=raw,
        masked_value=mask_value(digits, EntityType.CREDIT_CARD),
        tier=DetectionTier.TIER_1_DETERMINISTIC,
        reasons=reasons,
        deterministic_lock=True,
    )


def detect_credit_card(value: str) -> DetectionMatch | None:
    """Validate whether an entire cell value is a valid credit card number."""
    text = value.strip()
    if not text or len(text) < 13 or len(text) > 25:
        return None
    if not _CC_CANDIDATE_RE.fullmatch(text):
        return None
    return _validate_candidate(text, embedded=False)


def extract_credit_cards(text: str) -> list[DetectionMatch]:
    """Extract all valid credit card numbers embedded in a free-text cell."""
    if not text or len(text) < 13:
        return []

    matches: list[DetectionMatch] = []
    seen: set[str] = set()
    for m in _CC_CANDIDATE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = re.sub(r"[ -]", "", raw)
        if digits in seen:
            continue
        match = _validate_candidate(raw, embedded=True)
        if match is not None:
            seen.add(digits)
            matches.append(match)
    return matches
