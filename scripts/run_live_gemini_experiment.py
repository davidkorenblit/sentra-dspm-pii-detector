"""Run live Gemini Tier 3 experiment on the 150-row messy CSV with full structured logging.

Logs are written to: logs/gemini_experiment.log
"""

from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from sentra_dspm.ai.llm_client import BaseLLMClassifier, LLMCallResult, create_llm_classifier
from sentra_dspm.config import ScanConfig
from sentra_dspm.models import EntityType
from sentra_dspm.pipeline import DSPMScanner
from sentra_dspm.scorecard import evaluate_column_predictions

EXPECTED_GROUND_TRUTH: dict[str, set[EntityType]] = {
    "rec_id": set(),
    "cust": {EntityType.PERSON_NAME},
    "contact_mail": {EntityType.EMAIL},
    "payment_ref": {EntityType.CREDIT_CARD},
    "dt_1": {EntityType.DATE_OF_BIRTH},
    "tel_num": {EntityType.PHONE_NUMBER},
    "gov_id": {EntityType.US_SSN},
    "created_dt": set(),
    "org": set(),
    "loc": set(),
    "epoch_sec": set(),
    "field_7": {EntityType.PERSON_NAME},
    "agent_notes": {
        EntityType.EMAIL,
        EntityType.PHONE_NUMBER,
        EntityType.CREDIT_CARD,
        EntityType.US_SSN,
        EntityType.DATE_OF_BIRTH,
        EntityType.PERSON_NAME,
    },
}


class LoggingLLMProxy:
    """Wraps Tier 3 LLM classifier to log exact sanitized payloads & responses (never API keys)."""

    def __init__(self, inner: BaseLLMClassifier, logger: logging.Logger) -> None:
        self._inner = inner
        self._logger = logger

    @property
    def enabled(self) -> bool:
        return self._inner.enabled

    def classify_column(self, payload: dict[str, Any]) -> LLMCallResult:
        self._logger.info(
            "TIER 3 ESCALATION REQUEST | column_id=%s | header=%s | payload=%s",
            payload.get("column_id"),
            payload.get("header"),
            json.dumps(payload, ensure_ascii=False),
        )
        result = self._inner.classify_column(payload)
        self._logger.info(
            "TIER 3 ESCALATION RESPONSE | model=%s | fallback=%s | tokens=%d | cost=$%.6f | error=%s | decision=%s",
            result.model_used,
            result.fallback_triggered,
            result.estimated_tokens,
            result.estimated_cost_usd,
            result.error,
            result.decision.model_dump_json() if result.decision else "None (fail-safe)",
        )
        return result


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    csv_path = root / "tests" / "fixtures" / "messy_realworld_150.csv"
    log_dir = root / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "gemini_experiment.log"

    logger = logging.getLogger("sentra_dspm_experiment")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fh = logging.FileHandler(log_path, mode="w", encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    logger.addHandler(fh)

    logger.info("=== Starting Live Gemini Experiment (%s) ===", datetime.now().isoformat())
    config = ScanConfig.from_env(enable_llm=True)
    logger.info(
        "Config loaded | enable_llm=%s | provider=%s | primary_model=%s | fallbacks=%s",
        config.enable_llm,
        config.llm_provider,
        config.gemini_model,
        config.gemini_fallback_models,
    )

    inner_llm = create_llm_classifier(config)
    logger.info("LLM classifier enabled=%s (%s)", inner_llm.enabled, type(inner_llm).__name__)

    scanner = DSPMScanner(config=config, llm_classifier=LoggingLLMProxy(inner_llm, logger))
    report = scanner.scan_file(csv_path)

    logger.info("Scan completed in %.2f ms (%.0f rows/s)", report.metrics.elapsed_ms, report.metrics.rows_per_second)
    logger.info("Security Audit: %s", report.security.model_dump_json())
    for col in report.columns:
        logger.info(
            "COLUMN | %-14s | entities=%-45s | conf=%.2f | tier=%-22s | escalated=%s | inj=%s | reasons=%s",
            col.column_name,
            [e.value for e in col.detected_entities],
            col.confidence,
            col.tier.value if col.tier else "NONE",
            col.escalated_to_llm,
            col.prompt_injection_suspected,
            col.reasons,
        )

    # Evaluate against ground truth
    metrics = evaluate_column_predictions(report, EXPECTED_GROUND_TRUTH)
    console = Console()
    console.print(f"\n[bold cyan]Live Gemini Experiment — {csv_path.name}[/bold cyan]")
    console.print(
        f"LLM Enabled: [bold]{inner_llm.enabled}[/bold] | "
        f"Rows: {report.metrics.total_rows} | Elapsed: {report.metrics.elapsed_ms:.2f} ms | "
        f"LLM Calls: {report.security.llm_calls_made} | "
        f"LLM Fallbacks: {report.security.llm_fallbacks_triggered} | "
        f"Tokens: {report.metrics.estimated_llm_tokens} | "
        f"Est. Cost: ${report.metrics.estimated_llm_cost_usd:.6f}\n"
    )

    col_table = Table(title="Column Classification Results")
    col_table.add_column("Column", style="bold")
    col_table.add_column("Predicted", style="magenta")
    col_table.add_column("Expected", style="green")
    col_table.add_column("Tier", style="cyan")
    col_table.add_column("LLM?", justify="center")
    col_table.add_column("Inj?", justify="center")

    for col in report.columns:
        pred = ", ".join(e.value for e in sorted(col.detected_entities, key=lambda x: x.value)) or "NONE"
        exp_set = EXPECTED_GROUND_TRUTH.get(col.column_name, set())
        exp = ", ".join(e.value for e in sorted(exp_set, key=lambda x: x.value)) or "NONE"
        col_table.add_row(
            col.column_name,
            pred,
            exp,
            col.tier.value if col.tier else "-",
            "YES" if col.escalated_to_llm else "no",
            "[red]FLAGGED[/red]" if col.prompt_injection_suspected else "clean",
        )
    console.print(col_table)

    acc_table = Table(title="Accuracy Summary (150-Row Messy CSV)")
    acc_table.add_column("Entity")
    acc_table.add_column("TP", justify="right")
    acc_table.add_column("FP", justify="right")
    acc_table.add_column("FN", justify="right")
    acc_table.add_column("F1", justify="right")
    total_fp = 0
    total_fn = 0
    for et, m in metrics.items():
        total_fp += m.fp
        total_fn += m.fn
        acc_table.add_row(et.value, str(m.tp), str(m.fp), str(m.fn), f"{m.f1 * 100:.1f}%")
    console.print(acc_table)

    console.print(
        f"\n[bold]Security Telemetry[/bold]: Injection Flags={report.security.prompt_injection_flags} | "
        f"Locations={report.security.flagged_locations} | "
        f"Deterministic Vetoes={report.security.deterministic_vetoes} | "
        f"Raw PII Sent to LLM={report.security.raw_pii_sent_to_llm}"
    )
    console.print(f"[bold]Full Experiment Log[/bold]: {log_path}\n")
    return 0 if (total_fp == 0 and total_fn == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
