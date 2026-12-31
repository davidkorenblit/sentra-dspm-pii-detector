"""Pydantic data models for DSPM findings, column profiles, reports, and security audits."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class EntityType(StrEnum):
    """The 6 sensitive PII types targeted by the DSPM scanner."""

    PERSON_NAME = "PERSON_NAME"
    EMAIL = "EMAIL"
    CREDIT_CARD = "CREDIT_CARD"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    PHONE_NUMBER = "PHONE_NUMBER"
    US_SSN = "US_SSN"


class DetectionTier(StrEnum):
    """Which layer of the 3-tier hybrid funnel produced the decision."""

    TIER_1_DETERMINISTIC = "TIER_1_DETERMINISTIC"
    TIER_2_CONTEXT_NLP = "TIER_2_CONTEXT_NLP"
    TIER_3_LLM_ESCALATION = "TIER_3_LLM_ESCALATION"


class RiskLevel(StrEnum):
    """Composite row/file sensitivity risk level."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskSummary(BaseModel):
    """Composite risk assessment based on co-occurring PII combinations per row."""

    overall_level: RiskLevel = RiskLevel.NONE
    critical_rows: int = 0
    high_rows: int = 0
    medium_rows: int = 0
    low_rows: int = 0
    top_risk_combinations: list[str] = Field(default_factory=list)


class DetectionMatch(BaseModel):
    """A single detector hit inside a cell value (before report aggregation)."""

    entity_type: EntityType
    confidence: float = Field(ge=0.0, le=1.0)
    raw_match: str
    masked_value: str
    tier: DetectionTier
    reasons: list[str] = Field(default_factory=list)
    deterministic_lock: bool = False


class CellFinding(BaseModel):
    """A single cell-level PII finding in the final report (always masked)."""

    row_index: int = Field(ge=1, description="1-based data row index (excluding header)")
    column_name: str
    entity_type: EntityType
    confidence: float = Field(ge=0.0, le=1.0)
    masked_value: str
    tier: DetectionTier
    reasons: list[str] = Field(default_factory=list)
    deterministic_lock: bool = False


class ColumnSummary(BaseModel):
    """Column-level classification summary."""

    column_name: str
    column_index: int = Field(ge=0)
    detected_entities: list[EntityType] = Field(default_factory=list)
    primary_entity: EntityType | None = None
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    match_count: int = Field(default=0, ge=0)
    non_empty_count: int = Field(default=0, ge=0)
    match_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    tier: DetectionTier | None = None
    is_free_text: bool = False
    reasons: list[str] = Field(default_factory=list)
    escalated_to_llm: bool = False
    prompt_injection_suspected: bool = False


class SecurityAudit(BaseModel):
    """Security & guardrails telemetry for the scan."""

    prompt_injection_flags: int = 0
    anomalous_samples_filtered: int = 0
    semantic_guard_blocks: int = 0
    deterministic_vetoes: int = 0
    llm_calls_made: int = 0
    llm_fallbacks_triggered: int = 0
    suppressed_findings: int = 0
    raw_pii_sent_to_llm: bool = False
    flagged_locations: list[str] = Field(default_factory=list)


class ScanMetrics(BaseModel):
    """Performance and estimated cost metrics for the scan."""

    total_rows: int = 0
    total_columns: int = 0
    elapsed_ms: float = 0.0
    rows_per_second: float = 0.0
    estimated_llm_tokens: int = 0
    estimated_llm_cost_usd: float = 0.0


class ScanReport(BaseModel):
    """Complete structured DSPM scan report."""

    file_path: str
    pii_types_found: list[EntityType] = Field(default_factory=list)
    risk: RiskSummary = Field(default_factory=RiskSummary)
    columns: list[ColumnSummary] = Field(default_factory=list)
    cell_findings: list[CellFinding] = Field(default_factory=list)
    security: SecurityAudit = Field(default_factory=SecurityAudit)
    metrics: ScanMetrics = Field(default_factory=ScanMetrics)
