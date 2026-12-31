"""Tier 1 deterministic Email detector (RFC-compliant regex + domain/TLD checks)."""

from __future__ import annotations

import re

from sentra_dspm.masking import mask_value
from sentra_dspm.models import DetectionMatch, DetectionTier, EntityType

# Strict practical RFC-5322 subset: handles sentence-ending periods (e.g. "email a@b.com.")
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"([A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?)"
    r"@"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"
)

# Common file extensions that can look like "@file.png" or "user@v1.2"
_NON_EMAIL_TLDS: frozenset[str] = frozenset(
    {"png", "jpg", "jpeg", "gif", "svg", "webp", "pdf", "csv", "json", "xml", "exe", "zip"}
)


def _is_valid_email_parts(local: str, domain: str) -> bool:
    if len(local) > 64 or len(domain) > 253:
        return False
    if ".." in local or ".." in domain:
        return False
    tld = domain.rsplit(".", 1)[-1].lower()
    return tld not in _NON_EMAIL_TLDS


def detect_email(value: str) -> DetectionMatch | None:
    """Validate whether an entire cell value is an email address."""
    text = value.strip()
    if not text or "@" not in text or len(text) > 320:
        return None

    m = _EMAIL_RE.fullmatch(text)
    if not m:
        return None

    local, domain = m.group(1), m.group(2)
    if not _is_valid_email_parts(local, domain):
        return None

    return DetectionMatch(
        entity_type=EntityType.EMAIL,
        confidence=0.99,
        raw_match=text,
        masked_value=mask_value(text, EntityType.EMAIL),
        tier=DetectionTier.TIER_1_DETERMINISTIC,
        reasons=["rfc_email_format", "valid_domain_tld"],
        deterministic_lock=True,
    )


def extract_emails(text: str) -> list[DetectionMatch]:
    """Extract all valid email addresses embedded in a free-text cell."""
    if not text or "@" not in text:
        return []

    matches: list[DetectionMatch] = []
    seen: set[str] = set()
    for m in _EMAIL_RE.finditer(text):
        local, domain = m.group(1), m.group(2)
        if not _is_valid_email_parts(local, domain):
            continue
        raw = m.group(0)
        key = raw.lower()
        if key in seen:
            continue
        seen.add(key)
        matches.append(
            DetectionMatch(
                entity_type=EntityType.EMAIL,
                confidence=0.98,
                raw_match=raw,
                masked_value=mask_value(raw, EntityType.EMAIL),
                tier=DetectionTier.TIER_1_DETERMINISTIC,
                reasons=["embedded_rfc_email", "valid_domain_tld"],
                deterministic_lock=True,
            )
        )
    return matches
