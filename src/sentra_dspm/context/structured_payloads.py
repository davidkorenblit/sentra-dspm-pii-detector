"""Tier 2 scanner for embedded JSON and XML payloads inside CSV cells."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any

from sentra_dspm.config import ScanConfig
from sentra_dspm.context.headers import analyze_header
from sentra_dspm.detectors.credit_card import detect_credit_card
from sentra_dspm.detectors.dob import parse_dob_candidate
from sentra_dspm.detectors.email import detect_email
from sentra_dspm.detectors.person_name import detect_person_name
from sentra_dspm.detectors.phone import detect_phone
from sentra_dspm.detectors.ssn import detect_ssn
from sentra_dspm.masking import mask_value
from sentra_dspm.models import DetectionMatch, DetectionTier, EntityType

_MAX_DEPTH = 6
_XML_TAG_RE = re.compile(r"^\s*<[A-Za-z_][\w:.-]*[\s>]")


def _inspect_kv_pair(
    key: str,
    val: str,
    config: ScanConfig,
    source_tag: str,
) -> DetectionMatch | None:
    text = val.strip()
    if not text:
        return None

    sig = analyze_header(key)

    # 1. Email
    m = detect_email(text)
    if m is not None:
        m.reasons.append(source_tag)
        return m

    # 2. Credit Card
    m = detect_credit_card(text)
    if m is not None:
        m.reasons.append(source_tag)
        return m

    # 3. SSN (allow unformatted if JSON/XML key says ssn)
    m = detect_ssn(
        text,
        strict_ssa=config.strict_ssa,
        allow_unformatted=(sig.likely_entity == EntityType.US_SSN),
    )
    if m is not None:
        m.reasons.append(source_tag)
        return m

    # 4. Phone (allow unformatted if key says phone)
    m = detect_phone(
        text,
        default_region=config.default_phone_region,
        allow_unformatted=(sig.likely_entity == EntityType.PHONE_NUMBER),
    )
    if m is not None:
        m.reasons.append(source_tag)
        return m

    # 5. Date of Birth (only when key indicates DOB and not negative)
    if sig.likely_entity == EntityType.DATE_OF_BIRTH and not sig.is_negative_for_dob:
        dob = parse_dob_candidate(
            text,
            min_birth_year=config.min_birth_year,
            max_birth_year=config.max_birth_year,
        )
        if dob is not None and dob.is_plausible_dob:
            return DetectionMatch(
                entity_type=EntityType.DATE_OF_BIRTH,
                confidence=0.95,
                raw_match=text,
                masked_value=mask_value(text, EntityType.DATE_OF_BIRTH),
                tier=DetectionTier.TIER_2_CONTEXT_NLP,
                reasons=[source_tag, sig.reason, "plausible_birth_year"],
                deterministic_lock=False,
            )

    # 6. Person Name (when key supports name or high-confidence full name, never on negative keys)
    if not sig.is_negative_for_person:
        m = detect_person_name(
            text,
            allow_single_token=sig.is_single_name_part,
            header_supports_name=(sig.likely_entity == EntityType.PERSON_NAME),
            header_negates_name=sig.is_negative_for_person,
        )
        if m is not None and m.confidence >= 0.82:
            m.reasons.append(source_tag)
            return m

    return None


def _walk_json(
    obj: Any,
    config: ScanConfig,
    findings: list[DetectionMatch],
    parent_key: str = "",
    depth: int = 0,
) -> None:
    if depth > _MAX_DEPTH:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            if isinstance(v, (str, int)):
                match = _inspect_kv_pair(key_str, str(v), config, "embedded_json_payload")
                if match is not None:
                    findings.append(match)
            elif isinstance(v, (dict, list)):
                _walk_json(v, config, findings, parent_key=key_str, depth=depth + 1)
    elif isinstance(obj, list):
        for item in obj[:50]:
            if isinstance(item, (str, int)):
                match = _inspect_kv_pair(parent_key, str(item), config, "embedded_json_payload")
                if match is not None:
                    findings.append(match)
            elif isinstance(item, (dict, list)):
                _walk_json(item, config, findings, parent_key=parent_key, depth=depth + 1)


def _walk_xml(
    elem: ET.Element,
    config: ScanConfig,
    findings: list[DetectionMatch],
    depth: int = 0,
) -> None:
    if depth > _MAX_DEPTH:
        return
    tag = elem.tag.split("}", 1)[-1]  # strip optional XML namespace
    if elem.text and elem.text.strip():
        match = _inspect_kv_pair(tag, elem.text.strip(), config, "embedded_xml_payload")
        if match is not None:
            findings.append(match)
    for attr_k, attr_v in elem.attrib.items():
        match = _inspect_kv_pair(attr_k, attr_v, config, "embedded_xml_payload")
        if match is not None:
            findings.append(match)
    for child in list(elem)[:50]:
        _walk_xml(child, config, findings, depth=depth + 1)


def scan_structured_payload(cell_text: str, config: ScanConfig) -> list[DetectionMatch]:
    """If a CSV cell contains a JSON or XML payload, parse and scan its key-value pairs."""
    text = cell_text.strip()
    if len(text) < 5:
        return []

    findings: list[DetectionMatch] = []

    # JSON object or array
    if (text.startswith("{") and text.endswith("}")) or (text.startswith("[") and text.endswith("]")):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                _walk_json(parsed, config, findings)
                return findings
        except json.JSONDecodeError:
            pass

    # XML snippet
    if _XML_TAG_RE.match(text) and text.endswith(">"):
        try:
            root = ET.fromstring(text)
            _walk_xml(root, config, findings)
            return findings
        except ET.ParseError:
            pass

    return []
