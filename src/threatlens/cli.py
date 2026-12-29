
import argparse
import sys
from pathlib import Path

from threatlens.analyzer import analyze, load_events
from threatlens.config import load_config
from threatlens.registry import list_rules
from threatlens.reporter import format_csv, format_json, format_text


def build_parser() -> argparse.ArgumentParser:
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

    subparsers.add_parser(
        "rules",
        help="List all available detection rules",
    )

    return parser


def format_rules() -> str:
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


def main(argv: list[str] | None = None) -> int:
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

            if args.format == "json":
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

            return 0

        except (OSError, ValueError) as exc:
            print(f"THREATLENS error: {exc}", file=sys.stderr)
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
