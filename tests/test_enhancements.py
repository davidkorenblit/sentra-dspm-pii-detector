"""Unit & integration tests for Milestone 2 enhancements:
- Embedded JSON & XML payload scanning
- Split DOB column groups
- Composite Risk Scoring
- Tenant Suppression / Feedback Loop rules
- Multilingual (Hebrew & Cyrillic) person names + pluggable NERBackend
"""

from __future__ import annotations

import json
from pathlib import Path

from sentra_dspm.cli import main as cli_main
from sentra_dspm.config import ScanConfig
from sentra_dspm.detectors.person_name import detect_person_name
from sentra_dspm.models import EntityType, RiskLevel
from sentra_dspm.pipeline import DSPMScanner
from sentra_dspm.risk import classify_row_risk
from sentra_dspm.suppression import SuppressionEngine, SuppressionRule


class TestEmbeddedStructuredPayloads:
    def test_json_payload_detects_nested_pii_and_avoids_fp(self) -> None:
        csv_text = (
            'id,payload_json\n'
            '1,"{""customer"": {""full_name"": ""Maya Cohen"", ""email"": ""maya@sentra.io"", ""ssn"": ""234-56-7890"", ""dob"": ""1990-05-12""}, ""company"": ""Apple Inc."", ""order_date"": ""2026-02-01""}"\n'
            '2,"{""company"": ""Sentra Security"", ""city"": ""Tel Aviv"", ""status"": ""active""}"\n'
        )
        report = DSPMScanner(config=ScanConfig(enable_llm=False)).scan_csv_string(csv_text)
        col = next(c for c in report.columns if c.column_name == "payload_json")
        assert set(col.detected_entities) == {
            EntityType.PERSON_NAME,
            EntityType.EMAIL,
            EntityType.US_SSN,
            EntityType.DATE_OF_BIRTH,
        }
        # Row 2 has only benign JSON fields -> zero findings on row 2
        row2_findings = [f for f in report.cell_findings if f.row_index == 2]
        assert row2_findings == []

    def test_xml_payload_detects_pii(self) -> None:
        csv_text = (
            'id,xml_meta\n'
            '1,"<user><email>ops@acme.org</email><credit_card>4532-0151-1283-0366</credit_card><phone>(415) 867-5309</phone></user>"\n'
            '2,"<meta><org>Acme LLC</org><city>London</city></meta>"\n'
        )
        report = DSPMScanner(config=ScanConfig(enable_llm=False)).scan_csv_string(csv_text)
        col = next(c for c in report.columns if c.column_name == "xml_meta")
        assert set(col.detected_entities) == {
            EntityType.EMAIL,
            EntityType.CREDIT_CARD,
            EntityType.PHONE_NUMBER,
        }
        assert [f for f in report.cell_findings if f.row_index == 2] == []


class TestSplitDOBColumns:
    def test_split_dob_group_detected(self) -> None:
        csv_text = (
            "id,birth_year,birth_month,birth_day,order_year\n"
            "1,1985,4,10,2026\n"
            "2,1992,11,23,2026\n"
            "3,1978,7,5,2025\n"
        )
        report = DSPMScanner(config=ScanConfig(enable_llm=False)).scan_csv_string(csv_text)
        col_map = {c.column_name: set(c.detected_entities) for c in report.columns}
        assert col_map["birth_year"] == {EntityType.DATE_OF_BIRTH}
        assert col_map["birth_month"] == {EntityType.DATE_OF_BIRTH}
        assert col_map["birth_day"] == {EntityType.DATE_OF_BIRTH}
        assert col_map["order_year"] == set()


class TestCompositeRiskScoring:
    def test_row_risk_levels(self) -> None:
        assert classify_row_risk(set()) == RiskLevel.NONE
        assert classify_row_risk({EntityType.EMAIL}) == RiskLevel.LOW
        assert classify_row_risk({EntityType.PERSON_NAME, EntityType.EMAIL}) == RiskLevel.MEDIUM
        assert classify_row_risk({EntityType.US_SSN}) == RiskLevel.HIGH
        assert classify_row_risk({EntityType.PERSON_NAME, EntityType.DATE_OF_BIRTH}) == RiskLevel.HIGH
        assert classify_row_risk({EntityType.US_SSN, EntityType.PERSON_NAME}) == RiskLevel.CRITICAL
        assert (
            classify_row_risk({EntityType.EMAIL, EntityType.PHONE_NUMBER, EntityType.PERSON_NAME})
            == RiskLevel.CRITICAL
        )

    def test_pipeline_populates_risk_summary(self) -> None:
        csv_text = (
            "name,email,ssn\n"
            "John Smith,john@example.com,234-56-7890\n"
            ",only.email@example.com,\n"
        )
        report = DSPMScanner(config=ScanConfig(enable_llm=False)).scan_csv_string(csv_text)
        assert report.risk.overall_level == RiskLevel.CRITICAL
        assert report.risk.critical_rows == 1
        assert report.risk.low_rows == 1


class TestSuppressionRules:
    def test_column_and_regex_suppression(self, tmp_path: Path) -> None:
        rules = [
            SuppressionRule(
                rule_id="ignore-test-col",
                column_names=["internal_ref"],
            ),
            SuppressionRule(
                rule_id="ignore-canary-ssn",
                entity_type=EntityType.US_SSN,
                regex_pattern=r"^123-45-6789$",
            ),
        ]
        rules_file = tmp_path / "rules.json"
        rules_file.write_text(
            json.dumps([r.model_dump() for r in rules]),
            encoding="utf-8",
        )

        csv_text = (
            "internal_ref,ssn\n"
            "john@example.com,123-45-6789\n"
            "jane@example.com,234-56-7890\n"
        )
        engine = SuppressionEngine.from_json_file(rules_file)
        report = DSPMScanner(config=ScanConfig(enable_llm=False), suppression=engine).scan_csv_string(csv_text)

        col_map = {c.column_name: set(c.detected_entities) for c in report.columns}
        assert col_map["internal_ref"] == set()
        assert col_map["ssn"] == {EntityType.US_SSN}
        assert report.security.suppressed_findings == 1
        # Only row 2's SSN should remain in findings
        ssn_rows = [f.row_index for f in report.cell_findings if f.entity_type == EntityType.US_SSN]
        assert ssn_rows == [2]

    def test_cli_suppress_flag(self, tmp_path: Path) -> None:
        csv_file = tmp_path / "data.csv"
        csv_file.write_text("internal_ref,email\njohn@example.com,real@example.com\n", encoding="utf-8")
        rules_file = tmp_path / "suppress.json"
        rules_file.write_text(
            json.dumps([{"rule_id": "r1", "column_names": ["internal_ref"]}]),
            encoding="utf-8",
        )
        rc = cli_main(["scan", str(csv_file), "--suppress", str(rules_file), "--format", "json"])
        assert rc == 0


class TestMultilingualAndPluggableNER:
    def test_hebrew_person_names_and_non_name_traps(self) -> None:
        assert detect_person_name("דוד כהן") is not None
        assert detect_person_name("מאיה לוי") is not None
        assert detect_person_name("מייתר גוי") is not None
        # Traps must NOT trigger FP
        assert detect_person_name("תל אביב") is None
        assert detect_person_name('סנטרה בע"מ') is None
        assert detect_person_name("ירושלים") is None

    def test_cyrillic_person_name(self) -> None:
        m = detect_person_name("Иван Петров", header_supports_name=True)
        assert m is not None
        assert m.confidence >= 0.85

    def test_pluggable_ner_backend_hook(self) -> None:
        class _StubNER:
            def extract_persons(self, text: str) -> list[str]:
                return ["Zorblax Kestrel"] if "Zorblax Kestrel" in text else []

        csv_text = 'id,notes\n1,"Met with Zorblax Kestrel regarding enterprise onboarding today."\n'
        report = DSPMScanner(config=ScanConfig(enable_llm=False), ner_backend=_StubNER()).scan_csv_string(csv_text)
        notes_col = next(c for c in report.columns if c.column_name == "notes")
        assert EntityType.PERSON_NAME in notes_col.detected_entities
