"""Tier 2 free-text cell scanner for embedded PII in unstructured columns (notes, comments, etc.)."""

from __future__ import annotations

import re

from sentra_dspm.config import ScanConfig
from sentra_dspm.detectors.credit_card import extract_credit_cards
from sentra_dspm.detectors.dob import extract_embedded_dobs
from sentra_dspm.detectors.email import extract_emails
from sentra_dspm.detectors.person_name import extract_person_names
from sentra_dspm.detectors.phone import extract_phones
from sentra_dspm.detectors.ssn import extract_ssns
from sentra_dspm.models import DetectionMatch


def scan_free_text_cell(text: str, config: ScanConfig) -> list[DetectionMatch]:
    """Scan a free-text cell for all 6 PII types, suppressing cross-type overlaps."""
    if not text or not text.strip():
        return []

    findings: list[DetectionMatch] = []

    # Priority order: Email, Credit Card, SSN first (highest structural specificity)
    emails = extract_emails(text)
    cards = extract_credit_cards(text)
    ssns = extract_ssns(text, strict_ssa=config.strict_ssa)

    findings.extend(emails)
    findings.extend(cards)
    findings.extend(ssns)

    # Track digits already claimed by credit cards or SSNs so phone extractor doesn't double-count
    claimed_digit_strings = {
        re.sub(r"\D", "", m.raw_match) for m in (cards + ssns)
    }

    for phone in extract_phones(text, default_region=config.default_phone_region):
        phone_digits = re.sub(r"\D", "", phone.raw_match)
        if any(phone_digits in claimed for claimed in claimed_digit_strings):
            continue
        findings.append(phone)

    findings.extend(
        extract_embedded_dobs(
            text,
            min_birth_year=config.min_birth_year,
            max_birth_year=config.max_birth_year,
        )
    )
    findings.extend(extract_person_names(text))

    return findings
