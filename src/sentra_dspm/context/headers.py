"""Tier 2 header semantic analyzer: classifies positive and negative column-name signals."""

from __future__ import annotations

import re
from dataclasses import dataclass

from sentra_dspm.models import EntityType


@dataclass(frozen=True)
class HeaderSignal:
    """Semantic hints extracted from a CSV column header."""

    likely_entity: EntityType | None = None
    strength: float = 0.0  # 0.0 = neutral, 0.5 = moderate, 0.9+ = strong
    is_negative_for_dob: bool = False
    is_negative_for_person: bool = False
    is_single_name_part: bool = False  # e.g., first_name or last_name
    dob_part: str | None = None  # "year" | "month" | "day" for split DOB columns
    is_free_text_header: bool = False
    is_generic_header: bool = False
    reason: str = ""


_GENERIC_HEADER_RE = re.compile(
    r"^(?:col|column|field|var|val|value|data|attr|attribute|f|c)_?\d*$"
)

_FREE_TEXT_HEADERS: frozenset[str] = frozenset(
    {
        "notes",
        "note",
        "comment",
        "comments",
        "description",
        "desc",
        "message",
        "msg",
        "body",
        "text",
        "details",
        "summary",
        "bio",
        "remarks",
        "feedback",
        "log",
        "raw_log",
        "transcript",
    }
)

_NEGATIVE_DOB_TOKENS: frozenset[str] = frozenset(
    {
        "order",
        "created",
        "updated",
        "modified",
        "deleted",
        "signup",
        "sign_up",
        "registered",
        "registration",
        "joined",
        "invoice",
        "ship",
        "shipped",
        "shipping",
        "delivery",
        "delivered",
        "transaction",
        "tx",
        "payment",
        "paid",
        "timestamp",
        "event",
        "start",
        "end",
        "expire",
        "expiry",
        "expiration",
        "exp",
        "login",
        "last_seen",
        "hire",
        "hired",
        "termination",
        "due",
        "posted",
        "published",
        "visit",
        "appointment",
        "checkin",
        "checkout",
    }
)

_NEGATIVE_PERSON_HEADERS: frozenset[str] = frozenset(
    {
        "company",
        "company_name",
        "organization",
        "org",
        "org_name",
        "employer",
        "business",
        "business_name",
        "vendor",
        "vendor_name",
        "merchant",
        "merchant_name",
        "brand",
        "city",
        "state",
        "country",
        "region",
        "province",
        "address",
        "street",
        "zip",
        "zipcode",
        "postal_code",
        "product",
        "product_name",
        "item",
        "item_name",
        "sku",
        "category",
        "department",
        "dept",
        "job_title",
        "title",
        "role",
        "status",
        "username",
        "user_name_handle",
        "handle",
        "account_id",
        "user_id",
        "customer_id",
        "order_id",
        "id",
        "uuid",
        "ip",
        "ip_address",
        "url",
        "website",
        "domain",
    }
)

_SINGLE_NAME_PART_HEADERS: frozenset[str] = frozenset(
    {
        "first_name",
        "firstname",
        "fname",
        "given_name",
        "first",
        "last_name",
        "lastname",
        "lname",
        "surname",
        "family_name",
        "last",
        "middle_name",
        "mname",
    }
)

_POSITIVE_EXACT: dict[str, tuple[EntityType, float]] = {
    # Email
    "email": (EntityType.EMAIL, 0.95),
    "e_mail": (EntityType.EMAIL, 0.95),
    "email_address": (EntityType.EMAIL, 0.98),
    "mail": (EntityType.EMAIL, 0.80),
    "work_email": (EntityType.EMAIL, 0.95),
    "personal_email": (EntityType.EMAIL, 0.95),
    "contact_email": (EntityType.EMAIL, 0.95),
    # Credit Card
    "credit_card": (EntityType.CREDIT_CARD, 0.98),
    "credit_card_number": (EntityType.CREDIT_CARD, 0.99),
    "card_number": (EntityType.CREDIT_CARD, 0.95),
    "card_no": (EntityType.CREDIT_CARD, 0.92),
    "cc": (EntityType.CREDIT_CARD, 0.85),
    "cc_num": (EntityType.CREDIT_CARD, 0.95),
    "cc_number": (EntityType.CREDIT_CARD, 0.98),
    "pan": (EntityType.CREDIT_CARD, 0.85),
    "payment_card": (EntityType.CREDIT_CARD, 0.95),
    # SSN
    "ssn": (EntityType.US_SSN, 0.99),
    "social_security": (EntityType.US_SSN, 0.99),
    "social_security_number": (EntityType.US_SSN, 0.99),
    "ssn_number": (EntityType.US_SSN, 0.99),
    "ss_num": (EntityType.US_SSN, 0.95),
    "us_ssn": (EntityType.US_SSN, 0.99),
    # Phone
    "phone": (EntityType.PHONE_NUMBER, 0.95),
    "phone_number": (EntityType.PHONE_NUMBER, 0.98),
    "phone_no": (EntityType.PHONE_NUMBER, 0.95),
    "mobile": (EntityType.PHONE_NUMBER, 0.92),
    "mobile_phone": (EntityType.PHONE_NUMBER, 0.96),
    "cell": (EntityType.PHONE_NUMBER, 0.85),
    "cell_phone": (EntityType.PHONE_NUMBER, 0.96),
    "telephone": (EntityType.PHONE_NUMBER, 0.96),
    "tel": (EntityType.PHONE_NUMBER, 0.90),
    "contact_phone": (EntityType.PHONE_NUMBER, 0.96),
    "home_phone": (EntityType.PHONE_NUMBER, 0.96),
    "work_phone": (EntityType.PHONE_NUMBER, 0.96),
    # Date of Birth
    "dob": (EntityType.DATE_OF_BIRTH, 0.99),
    "date_of_birth": (EntityType.DATE_OF_BIRTH, 0.99),
    "birth_date": (EntityType.DATE_OF_BIRTH, 0.99),
    "birthdate": (EntityType.DATE_OF_BIRTH, 0.99),
    "birth_dt": (EntityType.DATE_OF_BIRTH, 0.97),
    "bday": (EntityType.DATE_OF_BIRTH, 0.95),
    "birthday": (EntityType.DATE_OF_BIRTH, 0.95),
    "born": (EntityType.DATE_OF_BIRTH, 0.90),
    "born_on": (EntityType.DATE_OF_BIRTH, 0.92),
    # Person Name
    "name": (EntityType.PERSON_NAME, 0.72),  # Moderate: could be product/company!
    "full_name": (EntityType.PERSON_NAME, 0.96),
    "fullname": (EntityType.PERSON_NAME, 0.96),
    "person_name": (EntityType.PERSON_NAME, 0.98),
    "customer_name": (EntityType.PERSON_NAME, 0.90),
    "employee_name": (EntityType.PERSON_NAME, 0.95),
    "patient_name": (EntityType.PERSON_NAME, 0.96),
    "contact_name": (EntityType.PERSON_NAME, 0.92),
    "applicant_name": (EntityType.PERSON_NAME, 0.95),
    "cardholder": (EntityType.PERSON_NAME, 0.95),
    "cardholder_name": (EntityType.PERSON_NAME, 0.96),
    "first_name": (EntityType.PERSON_NAME, 0.98),
    "firstname": (EntityType.PERSON_NAME, 0.98),
    "fname": (EntityType.PERSON_NAME, 0.95),
    "given_name": (EntityType.PERSON_NAME, 0.96),
    "last_name": (EntityType.PERSON_NAME, 0.98),
    "lastname": (EntityType.PERSON_NAME, 0.98),
    "lname": (EntityType.PERSON_NAME, 0.95),
    "surname": (EntityType.PERSON_NAME, 0.96),
    "family_name": (EntityType.PERSON_NAME, 0.96),
}


def normalize_header(header: str) -> str:
    """Normalize camelCase, spaces, and punctuation to lowercase snake_case."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", header.strip())
    s = re.sub(r"[^a-zA-Z0-9]+", "_", s).strip("_").lower()
    return s


def analyze_header(header: str) -> HeaderSignal:
    """Return semantic signals derived from a column header name."""
    norm = normalize_header(header)
    tokens = set(norm.split("_")) if norm else set()

    if not norm or _GENERIC_HEADER_RE.fullmatch(norm):
        return HeaderSignal(is_generic_header=True, reason="generic_header")

    if norm in _FREE_TEXT_HEADERS or bool(tokens & {"notes", "comments", "description", "transcript"}):
        return HeaderSignal(
            is_free_text_header=True,
            is_negative_for_dob=True,
            is_negative_for_person=True,
            reason="free_text_header",
        )

    is_neg_dob = bool(tokens & _NEGATIVE_DOB_TOKENS) or norm.endswith("_at")
    is_neg_person = norm in _NEGATIVE_PERSON_HEADERS or bool(
        tokens & {"company", "org", "organization", "product", "item", "city", "country", "vendor", "merchant"}
    )

    # Check exact positive matches first
    if norm in _POSITIVE_EXACT:
        entity, strength = _POSITIVE_EXACT[norm]
        return HeaderSignal(
            likely_entity=entity,
            strength=strength,
            is_negative_for_dob=is_neg_dob and entity != EntityType.DATE_OF_BIRTH,
            is_negative_for_person=is_neg_person and entity != EntityType.PERSON_NAME,
            is_single_name_part=norm in _SINGLE_NAME_PART_HEADERS,
            reason=f"header_exact_{norm}",
        )

    # Substring / token-based matches
    if "email" in tokens or norm.endswith("_mail"):
        return HeaderSignal(likely_entity=EntityType.EMAIL, strength=0.90, reason="header_token_email")

    if "ssn" in tokens or ("social" in tokens and "security" in tokens):
        return HeaderSignal(likely_entity=EntityType.US_SSN, strength=0.95, reason="header_token_ssn")

    if ("credit" in tokens and "card" in tokens) or ("card" in tokens and ("num" in tokens or "number" in tokens or "no" in tokens)):
        return HeaderSignal(
            likely_entity=EntityType.CREDIT_CARD, strength=0.92, reason="header_token_credit_card"
        )

    if tokens & {"phone", "mobile", "telephone", "tel", "cellphone"}:
        return HeaderSignal(
            likely_entity=EntityType.PHONE_NUMBER, strength=0.90, reason="header_token_phone"
        )

    if ("dob" in tokens) or ("birth" in tokens and (tokens & {"date", "dt", "day", "month", "year"} or len(tokens) == 1)) or "birthday" in tokens:
        dob_part: str | None = None
        if "year" in tokens or "yr" in tokens:
            dob_part = "year"
        elif "month" in tokens or "mo" in tokens:
            dob_part = "month"
        elif "day" in tokens and "birthday" not in tokens:
            dob_part = "day"
        return HeaderSignal(
            likely_entity=EntityType.DATE_OF_BIRTH,
            strength=0.95,
            dob_part=dob_part,
            reason=f"header_token_dob_{dob_part}" if dob_part else "header_token_dob",
        )

    if not is_neg_person and ("name" in tokens and not (tokens & {"user", "file", "host", "domain", "server", "app", "table", "column", "db"})):
        return HeaderSignal(
            likely_entity=EntityType.PERSON_NAME,
            strength=0.80,
            is_single_name_part=bool(tokens & {"first", "last", "middle", "given", "surname"}),
            reason="header_token_person_name",
        )

    return HeaderSignal(
        is_negative_for_dob=is_neg_dob,
        is_negative_for_person=is_neg_person,
        reason="header_neutral",
    )
