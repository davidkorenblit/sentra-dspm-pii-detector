"""Safe PII masking utilities so reports and logs never expose raw sensitive data."""

from __future__ import annotations

import re

from sentra_dspm.models import EntityType


def mask_value(value: str, entity_type: EntityType) -> str:
    """Return a privacy-preserving masked representation of a detected PII value."""
    text = value.strip()
    if not text:
        return "***"

    if entity_type == EntityType.EMAIL:
        parts = text.split("@", 1)
        if len(parts) == 2:
            local, domain = parts
            prefix = local[:1] if local else "*"
            return f"{prefix}***@{domain}"
        return "***@***"

    if entity_type == EntityType.CREDIT_CARD:
        digits = re.sub(r"\D", "", text)
        if len(digits) >= 4:
            return f"****-****-****-{digits[-4:]}"
        return "****-****-****-****"

    if entity_type == EntityType.US_SSN:
        digits = re.sub(r"\D", "", text)
        if len(digits) == 9:
            return f"***-**-{digits[-4:]}"
        return "***-**-****"

    if entity_type == EntityType.PHONE_NUMBER:
        digits = re.sub(r"\D", "", text)
        if len(digits) >= 4:
            return f"***-***-{digits[-4:]}"
        return "***-***-****"

    if entity_type == EntityType.DATE_OF_BIRTH:
        # Preserve only the year if 4-digit year is present, mask month/day
        year_match = re.search(r"\b(19\d{2}|20\d{2})\b", text)
        if year_match:
            return f"{year_match.group(1)}-**-**"
        return "****-**-**"

    if entity_type == EntityType.PERSON_NAME:
        tokens = text.split()
        masked_tokens = [f"{tok[0]}***" if len(tok) > 1 else "*" for tok in tokens]
        return " ".join(masked_tokens)

    return "***"
