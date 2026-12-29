
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from threatlens.analyzer import analyze, load_events
from threatlens.config import default_config
from threatlens.engine import DetectionEngine
from threatlens.engine_factory import create_engine
from threatlens.models import Event


def create_test_events():
    timestamp = datetime(
        2026,
        12,
        30,
        10,
        0,
        tzinfo=UTC,
    )

    return [
        Event(
            timestamp=timestamp,
            event_type="login_failed",
            source_ip="192.168.1.50",
            username="admin",
        )
        for _ in range(5)
    ]


def test_load_events(tmp_path: Path):
    log_file = tmp_path / "events.jsonl"

    event_data = {
        "timestamp": "2026-12-30T10:00:00+00:00",
        "event_type": "login_failed",
        "source_ip": "192.168.1.50",
        "username": "admin",
    }

    log_file.write_text(
        json.dumps(event_data) + "\n",
        encoding="utf-8",
    )

    events = load_events(log_file)

    assert len(events) == 1
    assert events[0].event_type == "login_failed"
    assert events[0].source_ip == "192.168.1.50"
    assert events[0].username == "admin"


def test_load_events_skips_empty_lines(tmp_path: Path):
    log_file = tmp_path / "events.jsonl"

    event_data = {
        "timestamp": "2026-12-30T10:00:00+00:00",
        "event_type": "login_failed",
        "source_ip": "192.168.1.50",
    }

    log_file.write_text(
        "\n" + json.dumps(event_data) + "\n\n",
        encoding="utf-8",
    )

    events = load_events(log_file)

    assert len(events) == 1


def test_load_events_rejects_invalid_json(tmp_path: Path):
    log_file = tmp_path / "invalid.jsonl"
    log_file.write_text(
        '{"timestamp": invalid}\n',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="line 1"):
        load_events(log_file)


def test_load_events_rejects_missing_timezone(tmp_path: Path):
    log_file = tmp_path / "events.jsonl"

    event_data = {
        "timestamp": "2026-12-30T10:00:00",
        "event_type": "login_failed",
        "source_ip": "192.168.1.50",
    }

    log_file.write_text(
        json.dumps(event_data) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="timezone"):
        load_events(log_file)


def test_load_events_rejects_invalid_ip(tmp_path: Path):
    log_file = tmp_path / "events.jsonl"

    event_data = {
        "timestamp": "2026-12-30T10:00:00+00:00",
        "event_type": "login_failed",
        "source_ip": "invalid-ip",
    }

    log_file.write_text(
        json.dumps(event_data) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="line 1"):
        load_events(log_file)


def test_load_events_rejects_invalid_port(tmp_path: Path):
    log_file = tmp_path / "events.jsonl"

    event_data = {
        "timestamp": "2026-12-30T10:00:00+00:00",
        "event_type": "connection",
        "source_ip": "192.168.1.50",
        "destination_port": 70000,
    }

    log_file.write_text(
        json.dumps(event_data) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Port must be between"):
        load_events(log_file)


def test_analyze_returns_findings():
    events = create_test_events()

    findings = analyze(events)

    assert isinstance(findings, list)
    assert len(findings) > 0


def test_analyze_returns_sorted_findings():
    events = create_test_events()

    findings = analyze(events)

    scores = [finding.risk_score for finding in findings]

    assert scores == sorted(scores, reverse=True)


def test_analyze_respects_disabled_rules():
    events = create_test_events()
    config = default_config()

    config = replace(
        config,
        brute_force=replace(
            config.brute_force,
            enabled=False,
        ),
    )

    findings = analyze(events, config)

    assert all(
        finding.rule_id != "AUTH-001"
        for finding in findings
    )


def test_analyzer_uses_detection_engine():
    config = default_config()

    engine = create_engine(config)

    assert isinstance(engine, DetectionEngine)


def test_analyze_uses_default_config():
    events = create_test_events()

    findings = analyze(events)

    assert isinstance(findings, list)

from threatlens.plugins import DetectionPlugin, PluginManager


def test_analyzer_executes_custom_plugins():
    from threatlens.models import Finding, Severity

    class CustomPlugin(DetectionPlugin):
        @property
        def rule_id(self) -> str:
            return "CUSTOM-100"

        @property
        def name(self) -> str:
            return "Custom Test Rule"

        def detect(self, events):
            return [
                Finding(
                    rule_id=self.rule_id,
                    title="Custom Finding",
                    description="Detected by custom plugin",
                    source_ip="192.168.1.100",
                    severity=Severity.HIGH,
                    risk_score=75,
                )
            ]

    manager = PluginManager()
    manager.register(CustomPlugin())

    findings = analyze(
        create_test_events(),
        plugin_manager=manager,
    )

    assert any(
        finding.rule_id == "CUSTOM-100"
        for finding in findings
    )
