"""Tests for Tier 2 context engine: header semantics, Person Name NER, and free-text scanning."""

from __future__ import annotations

import pytest

from sentra_dspm.config import ScanConfig
from sentra_dspm.context.freetext import scan_free_text_cell
from sentra_dspm.context.headers import analyze_header
from sentra_dspm.detectors.person_name import detect_person_name
from sentra_dspm.models import EntityType


class TestHeaderSemantics:
    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            ("email", EntityType.EMAIL),
            ("contactEmail", EntityType.EMAIL),
            ("credit_card_number", EntityType.CREDIT_CARD),
            ("cc_num", EntityType.CREDIT_CARD),
            ("ssn", EntityType.US_SSN),
            ("social_security_number", EntityType.US_SSN),
            ("phone_number", EntityType.PHONE_NUMBER),
            ("mobile", EntityType.PHONE_NUMBER),
            ("dob", EntityType.DATE_OF_BIRTH),
            ("dateOfBirth", EntityType.DATE_OF_BIRTH),
            ("birth_date", EntityType.DATE_OF_BIRTH),
            ("full_name", EntityType.PERSON_NAME),
            ("first_name", EntityType.PERSON_NAME),
        ],
    )
    def test_positive_headers(self, header: str, expected: EntityType) -> None:
        sig = analyze_header(header)
        assert sig.likely_entity == expected
        assert sig.strength >= 0.70

    @pytest.mark.parametrize(
        "header",
        ["order_date", "created_at", "updated_at", "invoice_date", "signup_date", "ship_date"],
    )
    def test_negative_dob_headers(self, header: str) -> None:
        sig = analyze_header(header)
        assert sig.is_negative_for_dob is True
        assert sig.likely_entity != EntityType.DATE_OF_BIRTH

    @pytest.mark.parametrize(
        "header",
        ["company", "company_name", "city", "product_name", "username", "organization"],
    )
    def test_negative_person_headers(self, header: str) -> None:
        sig = analyze_header(header)
        assert sig.is_negative_for_person is True
        assert sig.likely_entity != EntityType.PERSON_NAME


class TestPersonNameDetector:
    @pytest.mark.parametrize(
        "name",
        [
            "John Smith",
            "Meitar Ghuy",
            "Sarah O'Connor",
            "Dr. David Cohen",
            "Maya Levi",
            "Carlos Garcia",
            "Emily Johnson Jr.",
        ],
    )
    def test_valid_person_names(self, name: str) -> None:
        match = detect_person_name(name)
        assert match is not None
        assert match.entity_type == EntityType.PERSON_NAME
        assert match.confidence >= 0.80

    @pytest.mark.parametrize(
        "non_name",
        [
            "Apple Inc.",
            "Sentra Security",
            "Acme Solutions LLC",
            "New York",
            "San Francisco",
            "Tel Aviv",
            "Blue Widget",
            "Active",
            "Enterprise Plan",
            "ORD-98231",
            "john.doe@example.com",
        ],
    )
    def test_non_person_names_no_fp(self, non_name: str) -> None:
        assert detect_person_name(non_name) is None

    def test_single_name_requires_part_header(self) -> None:
        assert detect_person_name("David", allow_single_token=False) is None
        match = detect_person_name("David", allow_single_token=True, header_supports_name=True)
        assert match is not None
        assert match.confidence >= 0.90


class TestFreeTextScanner:
    def test_extracts_multiple_embedded_pii_without_overlap(self) -> None:
        note = (
            "Customer: John Smith (DOB: 1988-07-14) called from (415) 867-5309. "
            "Email: john.smith@example.com, SSN 234-56-7890, paid via 4532-0151-1283-0366."
        )
        matches = scan_free_text_cell(note, ScanConfig())
        found_types = {m.entity_type for m in matches}
        assert found_types == {
            EntityType.PERSON_NAME,
            EntityType.DATE_OF_BIRTH,
            EntityType.PHONE_NUMBER,
            EntityType.EMAIL,
            EntityType.US_SSN,
            EntityType.CREDIT_CARD,
        }
        # Ensure CC and SSN were not double-counted as phones
        phone_matches = [m for m in matches if m.entity_type == EntityType.PHONE_NUMBER]
        assert len(phone_matches) == 1
