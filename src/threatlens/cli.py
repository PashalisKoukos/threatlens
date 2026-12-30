"""Command-line interface for analyzing logs and listing detection rules."""

import argparse
import sys
from pathlib import Path

from threatlens.analyzer import analyze, load_events
from threatlens.assessment import assess_risk
from threatlens.config import load_config
from threatlens.models import Severity
from threatlens.registry import list_rules
from threatlens.reporter import format_csv, format_json, format_text

SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser shared by the CLI and its tests."""
    parser = argparse.ArgumentParser(
        prog="threatlens",
        description="THREATLENS - Behavioral Security Log Analyzer",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze a JSONL security log file",
    )

    analyze_parser.add_argument(
        "file",
        type=Path,
        help="Path to the JSONL log file",
    )

    analyze_parser.add_argument(
        "--format",
        choices=["text", "json", "csv"],
        default="text",
        help="Output format (default: text)",
    )

    analyze_parser.add_argument(
        "--output",
        type=Path,
        help="Save the report to a file",
    )

    analyze_parser.add_argument(
        "--config",
        type=Path,
        default=Path("threatlens.toml"),
        help="Path to the TOML configuration file",
    )

    analyze_parser.add_argument(
        "--severity",
        choices=[severity.value for severity in Severity],
        help="Filter findings by severity",
    )

    analyze_parser.add_argument(
        "--ip",
        help="Filter findings by source IP address",
    )

    analyze_parser.add_argument(
        "--summary",
        action="store_true",
        help="Display a summary instead of detailed findings",
    )

    analyze_parser.add_argument(
        "--fail-on",
        choices=[
            severity.value
            for severity in Severity
            if severity != Severity.INFO
        ],
        help="Return exit code 1 when findings meet or exceed this severity",
    )

    subparsers.add_parser(
        "rules",
        help="List all available detection rules",
    )

    return parser


def format_rules() -> str:
    """Render the registered built-in detections and ATT&CK metadata."""
    rules = list_rules()

    if not rules:
        return "No detection rules available."

    lines = [
        "THREATLENS DETECTION RULES",
        "=" * 60,
        f"Total rules: {len(rules)}",
    ]

    for rule in rules:
        lines.extend([
            "",
            f"[{rule.rule_id}] {rule.name}",
            f"Category:    {rule.category}",
            f"Severity:    {rule.default_severity.value.upper()}",
            f"Description: {rule.description}",
        ])

        if rule.mitre:
            lines.extend([
                f"MITRE ID:    {rule.mitre.technique_id}",
                f"Technique:   {rule.mitre.name}",
                f"Tactic:      {rule.mitre.tactic}",
                f"MITRE URL:   {rule.mitre.url}",
            ])
        else:
            lines.append("MITRE:       No mapping available")

        lines.append("-" * 60)

    return "\n".join(lines)


def format_summary(findings: list) -> str:
    """Render a compact aggregate view of the selected findings."""
    assessment = assess_risk(findings)

    lines = [
        "THREATLENS SECURITY SUMMARY",
        "=" * 60,
        f"Total findings: {len(findings)}",
        f"Overall risk:   {assessment.level.value.upper()}",
        f"Risk score:     {assessment.score}/100",
        "",
        "FINDINGS BY SEVERITY",
        "-" * 60,
    ]

    for severity in Severity:
        count = assessment.findings_by_severity[severity.value]
        lines.append(
            f"{severity.value.upper():<10} {count}"
        )

    unique_ips = {
        finding.source_ip
        for finding in findings
    }

    lines.extend([
        "",
        f"Unique source IPs: {len(unique_ips)}",
        "=" * 60,
    ])

    return "\n".join(lines)


def should_fail(
    findings: list,
    fail_on: str | None,
) -> bool:
    """Return whether any finding reaches the requested severity threshold."""
    if fail_on is None:
        return False

    threshold = SEVERITY_ORDER[Severity(fail_on)]

    return any(
        SEVERITY_ORDER[finding.severity] >= threshold
        for finding in findings
    )


def main(argv: list[str] | None = None) -> int:
    """Run the CLI command and return its documented process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        print(format_rules())
        return 0

    if args.command == "analyze":
        try:
            events = load_events(args.file)
            config = load_config(args.config)
            findings = analyze(events, config)

            if args.severity:
                findings = [
                    finding
                    for finding in findings
                    if finding.severity == Severity(args.severity)
                ]

            if args.ip:
                findings = [
                    finding
                    for finding in findings
                    if finding.source_ip == args.ip
                ]

            if args.summary:
                report = format_summary(findings)
            elif args.format == "json":
                report = format_json(findings)
            elif args.format == "csv":
                report = format_csv(findings)
            else:
                report = format_text(findings)

            if args.output:
                args.output.parent.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                args.output.write_text(
                    report + "\n",
                    encoding="utf-8",
                )

                print(f"Report saved to: {args.output}")
            else:
                print(report)

            return 1 if should_fail(findings, args.fail_on) else 0

        except (OSError, ValueError) as exc:
            print(f"THREATLENS error: {exc}", file=sys.stderr)
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
