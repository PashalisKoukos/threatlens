
from datetime import UTC, datetime, timedelta

import pytest

from threatlens.detectors import (
    detect_brute_force,
    detect_port_scan,
    detect_suspicious_login,
    detect_threat_intelligence,
)
from threatlens.intel import ThreatIntelligence
from threatlens.models import Event, Severity


def test_brute_force_detection():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(seconds=i * 10),
            event_type="login_failed",
            source_ip="192.168.1.50",
        )
        for i in range(5)
    ]

    findings = detect_brute_force(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-001"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].risk_score == 85
    assert findings[0].evidence["failed_attempts"] == 5


def test_brute_force_not_detected_below_threshold():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now,
            event_type="login_failed",
            source_ip="192.168.1.50",
        )
        for _ in range(4)
    ]

    assert detect_brute_force(events) == []


def test_brute_force_ignores_attempts_outside_window():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(minutes=i * 10),
            event_type="login_failed",
            source_ip="192.168.1.50",
        )
        for i in range(5)
    ]

    assert detect_brute_force(events) == []


def test_brute_force_detects_events_within_window():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(seconds=i * 30),
            event_type="login_failed",
            source_ip="192.168.1.50",
        )
        for i in range(5)
    ]

    findings = detect_brute_force(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-001"


def test_brute_force_rejects_invalid_threshold():
    with pytest.raises(ValueError):
        detect_brute_force([], threshold=0)


def test_brute_force_rejects_invalid_window():
    with pytest.raises(ValueError):
        detect_brute_force([], window_minutes=0)


def test_port_scan_detection():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(seconds=i * 10),
            event_type="connection",
            source_ip="10.0.0.5",
            destination_port=port,
        )
        for i, port in enumerate(range(1, 11))
    ]

    findings = detect_port_scan(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "NET-001"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].risk_score == 65
    assert findings[0].evidence["unique_ports"] == 10
    assert findings[0].evidence["window_minutes"] == 5


def test_port_scan_ignores_connections_outside_time_window():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(minutes=i * 10),
            event_type="connection",
            source_ip="10.0.0.5",
            destination_port=port,
        )
        for i, port in enumerate(range(1, 11))
    ]

    assert detect_port_scan(events) == []


def test_port_scan_does_not_count_duplicate_ports():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(seconds=i),
            event_type="connection",
            source_ip="10.0.0.5",
            destination_port=22,
        )
        for i in range(20)
    ]

    assert detect_port_scan(events, threshold=10) == []


def test_port_scan_rejects_invalid_threshold():
    with pytest.raises(ValueError):
        detect_port_scan([], threshold=0)


def test_port_scan_rejects_invalid_window():
    with pytest.raises(ValueError):
        detect_port_scan([], window_minutes=0)


def test_port_scan_ignores_non_connection_events():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now,
            event_type="login_failed",
            source_ip="10.0.0.5",
            destination_port=port,
        )
        for port in range(1, 11)
    ]

    assert detect_port_scan(events) == []

def test_suspicious_login_detection():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(seconds=i * 20),
            event_type="login_failed",
            source_ip="192.168.1.50",
        )
        for i in range(5)
    ]

    events.append(
        Event(
            timestamp=now + timedelta(minutes=3),
            event_type="login_success",
            source_ip="192.168.1.50",
        )
    )

    findings = detect_suspicious_login(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-002"
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].risk_score == 95
    assert findings[0].evidence["failed_attempts"] == 5


def test_suspicious_login_ignores_success_without_failures():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now,
            event_type="login_success",
            source_ip="192.168.1.50",
        )
    ]

    assert detect_suspicious_login(events) == []


def test_suspicious_login_requires_threshold():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(seconds=i * 10),
            event_type="login_failed",
            source_ip="192.168.1.50",
        )
        for i in range(4)
    ]

    events.append(
        Event(
            timestamp=now + timedelta(minutes=1),
            event_type="login_success",
            source_ip="192.168.1.50",
        )
    )

    assert detect_suspicious_login(events) == []


def test_suspicious_login_ignores_old_failures():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now + timedelta(minutes=i * 3),
            event_type="login_failed",
            source_ip="192.168.1.50",
        )
        for i in range(5)
    ]

    events.append(
        Event(
            timestamp=now + timedelta(minutes=16),
            event_type="login_success",
            source_ip="192.168.1.50",
        )
    )

    assert detect_suspicious_login(events) == []


def test_suspicious_login_rejects_invalid_threshold():
    with pytest.raises(ValueError):
        detect_suspicious_login([], threshold=0)


def test_suspicious_login_rejects_invalid_window():
    with pytest.raises(ValueError):
        detect_suspicious_login([], window_minutes=0)

def test_threat_intelligence_detection():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now,
            event_type="connection",
            source_ip="203.0.113.50",
            destination_port=443,
        )
    ]

    intel = ThreatIntelligence(["203.0.113.0/24"])

    findings = detect_threat_intelligence(events, intel)

    assert len(findings) == 1
    assert findings[0].rule_id == "INTEL-001"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].risk_score == 85


def test_threat_intelligence_ignores_unknown_ip():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now,
            event_type="connection",
            source_ip="192.0.2.10",
            destination_port=443,
        )
    ]

    intel = ThreatIntelligence(["203.0.113.0/24"])

    assert detect_threat_intelligence(events, intel) == []


def test_threat_intelligence_deduplicates_ips():
    now = datetime.now(UTC)

    events = [
        Event(
            timestamp=now,
            event_type="connection",
            source_ip="203.0.113.50",
            destination_port=443,
        )
        for _ in range(5)
    ]

    intel = ThreatIntelligence(["203.0.113.0/24"])

    findings = detect_threat_intelligence(events, intel)

    assert len(findings) == 1


def test_threat_intelligence_rejects_invalid_risk_score():
    intel = ThreatIntelligence(["203.0.113.0/24"])

    with pytest.raises(ValueError):
        detect_threat_intelligence([], intel, risk_score=101)
