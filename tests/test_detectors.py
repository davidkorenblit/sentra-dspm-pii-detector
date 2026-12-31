"""Unit tests for Tier 1 deterministic detectors (TP, FP traps, FN edge cases)."""

from __future__ import annotations

import pytest

from sentra_dspm.detectors.credit_card import detect_credit_card, extract_credit_cards, luhn_check
from sentra_dspm.detectors.dob import extract_embedded_dobs, parse_dob_candidate
from sentra_dspm.detectors.email import detect_email, extract_emails
from sentra_dspm.detectors.phone import detect_phone, extract_phones
from sentra_dspm.detectors.ssn import detect_ssn, extract_ssns
from sentra_dspm.masking import mask_value
from sentra_dspm.models import EntityType


class TestEmailDetector:
    @pytest.mark.parametrize(
        "value",
        [
            "john.doe@example.com",
            "alice+billing@sub.company.co.il",
            "meitar.ghuy@sentra.io",
            "USER_123@gmail.com",
        ],
    )
    def test_valid_emails(self, value: str) -> None:
        match = detect_email(value)
        assert match is not None
        assert match.entity_type == EntityType.EMAIL
        assert match.deterministic_lock is True
        assert match.confidence >= 0.95

    @pytest.mark.parametrize(
        "value",
        [
            "not-an-email",
            "@example.com",
            "user@",
            "user@localhost",
            "user..name@example.com",
            "banner@2x.png",
            "icon@3x.jpg",
            "12345",
        ],
    )
    def test_invalid_emails_no_fp(self, value: str) -> None:
        assert detect_email(value) is None

    def test_extract_embedded_emails(self) -> None:
        text = "Please reach out to jane.smith@acme.org or backup: ops@sentra.io ASAP."
        matches = extract_emails(text)
        assert len(matches) == 2
        assert {m.raw_match for m in matches} == {"jane.smith@acme.org", "ops@sentra.io"}


class TestCreditCardDetector:
    @pytest.mark.parametrize(
        "card",
        [
            "4532-0151-1283-0366",  # Visa 16
            "4532 0151 1283 0366",  # Visa 16 spaces
            "4532015112830366",  # Visa 16 unformatted
            "5425-2334-3010-9903",  # Mastercard 16
            "3782-822463-10005",  # Amex 15
            "6011-1111-1111-1117",  # Discover 16
        ],
    )
    def test_valid_credit_cards(self, card: str) -> None:
        match = detect_credit_card(card)
        assert match is not None
        assert match.entity_type == EntityType.CREDIT_CARD
        assert match.deterministic_lock is True
        assert "****" in match.masked_value

    @pytest.mark.parametrize(
        "non_card",
        [
            "4532-0151-1283-0367",  # Fails Luhn
            "9999-9999-9999-9999",  # Invalid BIN + repeated
            "0000-0000-0000-0000",  # All zeros
            "1234-5678-9012-3452",  # Fails BIN (starts with 1) even if Luhn passed
            "123456789012",  # Too short (12 digits)
            "ORD-4532015112830366",  # Not standalone card
        ],
    )
    def test_invalid_credit_cards_no_fp(self, non_card: str) -> None:
        assert detect_credit_card(non_card) is None

    def test_luhn_check(self) -> None:
        assert luhn_check("4532015112830366") is True
        assert luhn_check("4532015112830365") is False

    def test_extract_embedded_card(self) -> None:
        text = "Customer paid with card 4532-0151-1283-0366 at checkout."
        matches = extract_credit_cards(text)
        assert len(matches) == 1
        assert matches[0].masked_value == "****-****-****-0366"


class TestSSNDetector:
    @pytest.mark.parametrize(
        "ssn",
        [
            "123-45-6789",  # Accepted when strict_ssa=False (synthetic test datasets)
            "234-56-7890",
            "542 18 9034",
        ],
    )
    def test_valid_formatted_ssns(self, ssn: str) -> None:
        match = detect_ssn(ssn, strict_ssa=False)
        assert match is not None
        assert match.entity_type == EntityType.US_SSN
        assert match.deterministic_lock is True

    def test_strict_ssa_rejects_dummy(self) -> None:
        assert detect_ssn("123-45-6789", strict_ssa=True) is None
        assert detect_ssn("234-56-7890", strict_ssa=True) is not None

    @pytest.mark.parametrize(
        "invalid_ssn",
        [
            "000-12-3456",  # Invalid area 000
            "666-12-3456",  # Invalid area 666
            "900-12-3456",  # Invalid area 900+
            "123-00-3456",  # Invalid group 00
            "123-45-0000",  # Invalid serial 0000
            "111-11-1111",  # Repeated digits
            "123456789",  # Unformatted rejected without context
        ],
    )
    def test_invalid_ssns_no_fp(self, invalid_ssn: str) -> None:
        assert detect_ssn(invalid_ssn, strict_ssa=False, allow_unformatted=False) is None

    def test_unformatted_ssn_with_context(self) -> None:
        match = detect_ssn("234567890", allow_unformatted=True)
        assert match is not None
        assert match.masked_value == "***-**-7890"

    def test_extract_embedded_ssn(self) -> None:
        text = "Applicant SSN is 234-56-7890 (verified)."
        matches = extract_ssns(text)
        assert len(matches) == 1
        assert matches[0].masked_value == "***-**-7890"


class TestPhoneDetector:
    @pytest.mark.parametrize(
        "phone",
        [
            "(212) 555-0199",
            "415-867-5309",
            "+1-650-253-0000",
            "+972-50-123-4567",
            "(555) 123-4567",  # Common synthetic test phone
        ],
    )
    def test_valid_phones(self, phone: str) -> None:
        match = detect_phone(phone)
        assert match is not None
        assert match.entity_type == EntityType.PHONE_NUMBER

    @pytest.mark.parametrize(
        "non_phone",
        [
            "1700000000",  # Unix timestamp!
            "1609459200",  # Unix timestamp!
            "2023-05-12",  # Date
            "123-45-6789",  # SSN
            "000-000-0000",  # Repeated zeros
            "9876543210",  # Unformatted without header context
        ],
    )
    def test_non_phones_no_fp(self, non_phone: str) -> None:
        assert detect_phone(non_phone, allow_unformatted=False) is None

    def test_unformatted_phone_with_context(self) -> None:
        match = detect_phone("6502530000", allow_unformatted=True)
        assert match is not None
        assert match.entity_type == EntityType.PHONE_NUMBER

    def test_extract_embedded_phones(self) -> None:
        text = "Call me at (415) 867-5309 or +972-50-123-4567 tomorrow."
        matches = extract_phones(text)
        assert len(matches) == 2


class TestDOBCandidateDetector:
    @pytest.mark.parametrize(
        "date_str",
        [
            "1985-04-10",
            "04/10/1985",
            "Jan 15, 1992",
            "15 May 1978",
        ],
    )
    def test_plausible_dob_candidates(self, date_str: str) -> None:
        res = parse_dob_candidate(date_str)
        assert res is not None
        assert res.is_plausible_dob is True

    @pytest.mark.parametrize(
        "non_dob",
        [
            "2023-05-12T14:30:00Z",  # Full timestamp -> created_at
            "2099-01-01",  # Future date
            "1850-01-01",  # Too old
            "not a date",
            "1700000000",
        ],
    )
    def test_implausible_or_non_dates(self, non_dob: str) -> None:
        res = parse_dob_candidate(non_dob)
        assert res is None or res.is_plausible_dob is False

    def test_extract_embedded_dob(self) -> None:
        text = "Patient DOB: 1988-11-23, admitted yesterday."
        matches = extract_embedded_dobs(text)
        assert len(matches) == 1
        assert matches[0].masked_value == "1988-**-**"


def test_masking_never_leaks_full_value() -> None:
    assert mask_value("4532-0151-1283-0366", EntityType.CREDIT_CARD) == "****-****-****-0366"
    assert mask_value("234-56-7890", EntityType.US_SSN) == "***-**-7890"
    assert mask_value("meitar.ghuy@sentra.io", EntityType.EMAIL) == "m***@sentra.io"
    assert mask_value("John Smith", EntityType.PERSON_NAME) == "J*** S***"
