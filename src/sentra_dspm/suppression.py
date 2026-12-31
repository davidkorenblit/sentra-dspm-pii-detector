"""Custom Suppression & Feedback Loop rules for tenant-specific False Positive control."""

from __future__ import annotations

import json
import re
from pathlib import Path

from pydantic import BaseModel, Field

from sentra_dspm.context.headers import normalize_header
from sentra_dspm.models import EntityType


class SuppressionRule(BaseModel):
    """A single tenant/analyst suppression rule to silence known False Positives."""

    rule_id: str = Field(min_length=1, max_length=80)
    entity_type: EntityType | None = Field(
        default=None,
        description="Target entity type, or None to apply to all entity types.",
    )
    column_names: list[str] = Field(
        default_factory=list,
        description="Normalized column names to suppress.",
    )
    regex_pattern: str | None = Field(
        default=None,
        description="Optional regex matched against raw detected value.",
    )
    exact_values: list[str] = Field(
        default_factory=list,
        description="Optional exact values (case-insensitive) to suppress.",
    )
    reason: str = "tenant_suppression_rule"


class SuppressionEngine:
    """Evaluates whether a column or cell finding is suppressed by analyst rules."""

    def __init__(self, rules: list[SuppressionRule] | None = None) -> None:
        self.rules = rules or []
        self._compiled: list[tuple[SuppressionRule, set[str], re.Pattern[str] | None, set[str]]] = []
        for rule in self.rules:
            norm_cols = {normalize_header(c) for c in rule.column_names}
            compiled_re = re.compile(rule.regex_pattern) if rule.regex_pattern else None
            exact_set = {v.strip().lower() for v in rule.exact_values}
            self._compiled.append((rule, norm_cols, compiled_re, exact_set))

    @classmethod
    def from_json_file(cls, path: str | Path) -> SuppressionEngine:
        """Load suppression rules from a JSON file (list of SuppressionRule objects)."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        rules_data = raw.get("rules", raw) if isinstance(raw, dict) else raw
        rules = [SuppressionRule.model_validate(item) for item in rules_data]
        return cls(rules)

    def is_column_ignored(self, column_name: str) -> bool:
        """Return True if an entire column is suppressed for all entity types."""
        norm = normalize_header(column_name)
        for rule, norm_cols, compiled_re, exact_set in self._compiled:
            if (
                rule.entity_type is None
                and compiled_re is None
                and not exact_set
                and norm in norm_cols
            ):
                return True
        return False

    def is_match_suppressed(
        self,
        column_name: str,
        entity_type: EntityType,
        raw_value: str,
    ) -> bool:
        """Return True if a specific finding matches any configured suppression rule."""
        if not self._compiled:
            return False

        norm_col = normalize_header(column_name)
        val_lower = raw_value.strip().lower()

        for rule, norm_cols, compiled_re, exact_set in self._compiled:
            if rule.entity_type is not None and rule.entity_type != entity_type:
                continue
            if norm_cols and norm_col not in norm_cols:
                continue
            # If rule only specifies entity_type + column_names (no value filter), it matches
            if compiled_re is None and not exact_set:
                if norm_cols:
                    return True
                continue
            if exact_set and val_lower in exact_set:
                return True
            if compiled_re is not None and compiled_re.search(raw_value):
                return True

        return False
