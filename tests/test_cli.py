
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
