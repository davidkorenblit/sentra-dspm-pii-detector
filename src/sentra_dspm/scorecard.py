"""Evaluation & Security Scorecard generator for Milestone 1 success presentation."""

from __future__ import annotations

from dataclasses import dataclass

from sentra_dspm.models import EntityType, ScanReport


@dataclass
class EntityMetrics:
    entity: EntityType
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) > 0 else 0.0


def evaluate_column_predictions(
    report: ScanReport,
    ground_truth: dict[str, set[EntityType]],
) -> dict[EntityType, EntityMetrics]:
    """Compare column-level detected entities against labeled ground truth."""
    metrics = {et: EntityMetrics(entity=et) for et in EntityType}

    predicted_map = {col.column_name: set(col.detected_entities) for col in report.columns}
    all_columns = set(predicted_map.keys()) | set(ground_truth.keys())

    for col_name in all_columns:
        pred = predicted_map.get(col_name, set())
        truth = ground_truth.get(col_name, set())
        for et in EntityType:
            in_pred = et in pred
            in_truth = et in truth
            if in_pred and in_truth:
                metrics[et].tp += 1
            elif in_pred and not in_truth:
                metrics[et].fp += 1
            elif not in_pred and in_truth:
                metrics[et].fn += 1

    return metrics
