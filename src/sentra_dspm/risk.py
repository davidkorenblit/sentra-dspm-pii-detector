"""Composite Risk Scoring engine for DSPM row-level and file-level prioritization."""

from __future__ import annotations

from collections import Counter, defaultdict

from sentra_dspm.models import CellFinding, EntityType, RiskLevel, RiskSummary

_HIGH_SENSITIVITY: frozenset[EntityType] = frozenset(
    {EntityType.US_SSN, EntityType.CREDIT_CARD}
)
_IDENTITY_ANCHORS: frozenset[EntityType] = frozenset(
    {EntityType.PERSON_NAME, EntityType.DATE_OF_BIRTH, EntityType.EMAIL}
)


def classify_row_risk(entities_in_row: set[EntityType]) -> RiskLevel:
    """Assign a composite risk level based on co-occurring PII types in a single row."""
    if not entities_in_row:
        return RiskLevel.NONE

    has_high = bool(entities_in_row & _HIGH_SENSITIVITY)
    has_anchor = bool(entities_in_row & _IDENTITY_ANCHORS)

    # CRITICAL: High-sensitivity financial/gov ID paired with identity anchor, or 3+ PII types
    if (has_high and has_anchor) or len(entities_in_row) >= 3:
        return RiskLevel.CRITICAL

    # HIGH: Standalone SSN/Credit Card, or Person Name + DOB
    if has_high or (
        EntityType.PERSON_NAME in entities_in_row and EntityType.DATE_OF_BIRTH in entities_in_row
    ):
        return RiskLevel.HIGH

    # MEDIUM: Person Name + Contact (Email/Phone), or standalone DOB
    if (
        EntityType.PERSON_NAME in entities_in_row
        and bool(entities_in_row & {EntityType.EMAIL, EntityType.PHONE_NUMBER})
    ) or EntityType.DATE_OF_BIRTH in entities_in_row:
        return RiskLevel.MEDIUM

    # LOW: Standalone contact info or single name
    return RiskLevel.LOW


def compute_risk_summary(cell_findings: list[CellFinding]) -> RiskSummary:
    """Aggregate row-level composite risk scores into a file-level RiskSummary."""
    if not cell_findings:
        return RiskSummary()

    row_entities: dict[int, set[EntityType]] = defaultdict(set)
    for finding in cell_findings:
        row_entities[finding.row_index].add(finding.entity_type)

    counts: Counter[RiskLevel] = Counter()
    combo_counts: Counter[str] = Counter()

    for entities in row_entities.values():
        level = classify_row_risk(entities)
        counts[level] += 1
        if len(entities) >= 2:
            combo_key = " + ".join(sorted(e.value for e in entities))
            combo_counts[combo_key] += 1

    if counts[RiskLevel.CRITICAL] > 0:
        overall = RiskLevel.CRITICAL
    elif counts[RiskLevel.HIGH] > 0:
        overall = RiskLevel.HIGH
    elif counts[RiskLevel.MEDIUM] > 0:
        overall = RiskLevel.MEDIUM
    elif counts[RiskLevel.LOW] > 0:
        overall = RiskLevel.LOW
    else:
        overall = RiskLevel.NONE

    top_combos = [f"{combo} ({cnt} rows)" for combo, cnt in combo_counts.most_common(5)]

    return RiskSummary(
        overall_level=overall,
        critical_rows=counts[RiskLevel.CRITICAL],
        high_rows=counts[RiskLevel.HIGH],
        medium_rows=counts[RiskLevel.MEDIUM],
        low_rows=counts[RiskLevel.LOW],
        top_risk_combinations=top_combos,
    )
