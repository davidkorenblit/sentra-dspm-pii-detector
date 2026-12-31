"""CLI entrypoint for the Sentra DSPM PII Detector."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from sentra_dspm.config import ScanConfig
from sentra_dspm.models import ScanReport
from sentra_dspm.pipeline import DSPMScanner, redact_csv


def _print_table_report(report: ScanReport, console: Console) -> None:
    console.print(f"\n[bold cyan]Sentra DSPM Scan Report[/bold cyan] — {report.file_path}")
    console.print(
        f"Rows: [bold]{report.metrics.total_rows}[/bold] | "
        f"Columns: [bold]{report.metrics.total_columns}[/bold] | "
        f"Elapsed: [bold]{report.metrics.elapsed_ms:.2f} ms[/bold] "
        f"({report.metrics.rows_per_second:,.0f} rows/s)"
    )
    found_str = ", ".join(e.value for e in report.pii_types_found) or "None"
    console.print(f"PII Types Detected: [bold yellow]{found_str}[/bold yellow]")
    risk = report.risk
    console.print(
        f"Composite Risk Level: [bold red]{risk.overall_level.value}[/bold red] "
        f"(Critical={risk.critical_rows}, High={risk.high_rows}, "
        f"Medium={risk.medium_rows}, Low={risk.low_rows})\n"
    )

    table = Table(title="Column Classification Summary", show_lines=False)
    table.add_column("Column", style="bold")
    table.add_column("Detected PII", style="magenta")
    table.add_column("Confidence", justify="right")
    table.add_column("Matches", justify="right")
    table.add_column("Tier", style="cyan")
    table.add_column("Reasons", style="dim")

    for col in report.columns:
        entities = ", ".join(e.value for e in col.detected_entities) or "NONE"
        conf = f"{col.confidence:.2f}" if col.detected_entities else "-"
        matches = f"{col.match_count}/{col.non_empty_count}"
        tier = col.tier.value if col.tier else "-"
        reasons = ", ".join(col.reasons[:3])
        if col.prompt_injection_suspected:
            reasons = f"[red]INJECTION_FLAGGED[/red] {reasons}".strip()
        table.add_row(col.column_name, entities, conf, matches, tier, reasons)

    console.print(table)

    sec = report.security
    console.print(
        f"\n[bold green]Security & Guardrails Telemetry[/bold green]: "
        f"Injection Flags={sec.prompt_injection_flags} | "
        f"Deterministic Vetoes={sec.deterministic_vetoes} | "
        f"LLM Calls={sec.llm_calls_made} | "
        f"LLM Fallbacks={sec.llm_fallbacks_triggered} | "
        f"Raw PII Sent to LLM={sec.raw_pii_sent_to_llm}"
    )
    if report.metrics.estimated_llm_tokens > 0:
        console.print(
            f"Tier 3 Cost Estimate: {report.metrics.estimated_llm_tokens} tokens "
            f"(${report.metrics.estimated_llm_cost_usd:.6f})"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentra-dspm",
        description="Hybrid 3-tier DSPM PII detector for CSV files.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a CSV file for 6 PII types")
    scan_cmd.add_argument("csv_file", type=Path, help="Path to CSV file to scan")
    scan_cmd.add_argument(
        "--format",
        choices=["table", "json"],
        default="table",
        help="Output format (default: table)",
    )
    scan_cmd.add_argument(
        "--llm",
        action="store_true",
        help="Enable optional Tier 3 Gemini escalation for ambiguous gray-zone columns",
    )
    scan_cmd.add_argument(
        "--strict-ssa",
        action="store_true",
        help="Also reject known dummy/advertising SSNs like 123-45-6789",
    )
    scan_cmd.add_argument(
        "--redact",
        type=Path,
        default=None,
        help="Optional output path to write a redacted copy of the CSV",
    )
    scan_cmd.add_argument(
        "--suppress",
        type=Path,
        default=None,
        help="Optional path to a JSON file containing tenant suppression rules",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if not args.csv_file.exists():
            print(f"Error: file not found: {args.csv_file}", file=sys.stderr)
            return 2

        config = ScanConfig.from_env(enable_llm=args.llm)
        config.strict_ssa = args.strict_ssa

        from sentra_dspm.suppression import SuppressionEngine

        suppression = (
            SuppressionEngine.from_json_file(args.suppress)
            if args.suppress is not None
            else SuppressionEngine()
        )
        scanner = DSPMScanner(config=config, suppression=suppression)
        report = scanner.scan_file(args.csv_file)

        if args.redact is not None:
            redact_csv(args.csv_file, args.redact, report)

        if args.format == "json":
            print(report.model_dump_json(indent=2))
        else:
            _print_table_report(report, Console())
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
