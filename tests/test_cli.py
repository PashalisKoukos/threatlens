
import json

from threatlens.cli import main


def test_cli_text_output(capsys):
    result = main(["analyze", "samples/security.jsonl"])

    captured = capsys.readouterr()

    assert result == 0
    assert "THREATLENS SECURITY REPORT" in captured.out
    assert "AUTH-001" in captured.out


def test_cli_json_output(capsys):
    result = main(
        ["analyze", "samples/security.jsonl", "--format", "json"]
    )

    captured = capsys.readouterr()
    data = json.loads(captured.out)

    assert result == 0
    assert data["tool"] == "THREATLENS"
    assert data["threats_detected"] == 5


def test_cli_missing_file(capsys):
    result = main(["analyze", "samples/does-not-exist.jsonl"])

    captured = capsys.readouterr()

    assert result == 2
    assert "THREATLENS error:" in captured.err

def test_cli_save_report(tmp_path, capsys):
    output_file = tmp_path / "reports" / "nested" / "report.json"

    result = main(
        [
            "analyze",
            "samples/security.jsonl",
            "--format",
            "json",
            "--output",
            str(output_file),
        ]
    )

    captured = capsys.readouterr()

    assert result == 0
    assert output_file.exists()
    assert "Report saved to:" in captured.out

    data = json.loads(output_file.read_text(encoding="utf-8"))

    assert data["tool"] == "THREATLENS"
    assert data["threats_detected"] == 5
    assert data["overall_assessment"]["risk_level"] == "critical"
def test_cli_csv_output(capsys):
    result = main(
        ["analyze", "samples/security.jsonl", "--format", "csv"]
    )

    captured = capsys.readouterr()
    lines = captured.out.strip().splitlines()

    assert result == 0
    assert lines[0].startswith("rule_id,title,description")
    assert len(lines) == 6
    assert "INTEL-001" in captured.out

def test_cli_rules_output(capsys):
    from threatlens.cli import main

    exit_code = main(["rules"])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert "THREATLENS DETECTION RULES" in captured.out
    assert "AUTH-001" in captured.out
    assert "AUTH-002" in captured.out
    assert "NET-001" in captured.out
    assert "INTEL-001" in captured.out
    assert "MITRE ID:" in captured.out


def test_cli_rules_shows_missing_mitre_mapping(capsys):
    from threatlens.cli import main

    main(["rules"])

    captured = capsys.readouterr()

    assert "No mapping available" in captured.out
import pytest

from threatlens.cli import build_parser


def test_analyze_parser_accepts_severity():
    parser = build_parser()

    args = parser.parse_args([
        "analyze",
        "samples/security.jsonl",
        "--severity",
        "critical",
    ])

    assert args.severity == "critical"


def test_analyze_parser_rejects_invalid_severity():
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args([
            "analyze",
            "samples/security.jsonl",
            "--severity",
            "unknown",
        ])
def test_analyze_parser_accepts_ip():
    parser = build_parser()

    args = parser.parse_args([
        "analyze",
        "samples/security.jsonl",
        "--ip",
        "192.168.1.50",
    ])

    assert args.ip == "192.168.1.50"
def test_analyze_parser_accepts_severity_and_ip():
    parser = build_parser()

    args = parser.parse_args([
        "analyze",
        "samples/security.jsonl",
        "--severity",
        "high",
        "--ip",
        "192.168.1.50",
    ])

    assert args.severity == "high"
    assert args.ip == "192.168.1.50"
from threatlens.cli import should_fail


def test_should_fail_when_critical_finding_exists():
    from threatlens.models import Finding, Severity

    finding = Finding(
        rule_id="AUTH-002",
        title="Suspicious login",
        description="Test finding",
        source_ip="192.168.1.50",
        severity=Severity.CRITICAL,
        risk_score=95,
    )

    assert should_fail([finding], "high") is True


def test_should_not_fail_below_threshold():
    from threatlens.models import Finding, Severity

    finding = Finding(
        rule_id="NET-001",
        title="Port scan",
        description="Test finding",
        source_ip="192.168.1.50",
        severity=Severity.MEDIUM,
        risk_score=50,
    )

    assert should_fail([finding], "high") is False


def test_should_not_fail_without_threshold():
    assert should_fail([], None) is False


def test_should_fail_when_severity_matches_threshold():
    from threatlens.models import Finding, Severity

    finding = Finding(
        rule_id="AUTH-001",
        title="Brute force",
        description="Test finding",
        source_ip="192.168.1.50",
        severity=Severity.HIGH,
        risk_score=75,
    )

    assert should_fail([finding], "high") is True