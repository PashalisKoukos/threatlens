
import pytest

from threatlens.engine import DetectionEngine
from threatlens.models import Finding, Severity


def create_finding(
    rule_id: str,
    risk_score: int,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="Test finding",
        description="Test detection",
        source_ip="192.168.1.10",
        severity=Severity.HIGH,
        risk_score=risk_score,
    )


def test_register_detector():
    engine = DetectionEngine()

    engine.register("TEST-001", lambda events: [])

    assert engine.registered_rules == ("TEST-001",)


def test_duplicate_registration_is_rejected():
    engine = DetectionEngine()

    engine.register("TEST-001", lambda events: [])

    with pytest.raises(ValueError):
        engine.register("TEST-001", lambda events: [])


def test_empty_rule_id_is_rejected():
    engine = DetectionEngine()

    with pytest.raises(ValueError):
        engine.register("", lambda events: [])


def test_unregister_detector():
    engine = DetectionEngine()

    engine.register("TEST-001", lambda events: [])
    engine.unregister("TEST-001")

    assert engine.registered_rules == ()


def test_unregister_unknown_detector():
    engine = DetectionEngine()

    with pytest.raises(KeyError):
        engine.unregister("UNKNOWN")


def test_engine_runs_registered_detectors():
    engine = DetectionEngine()

    engine.register(
        "TEST-001",
        lambda events: [create_finding("TEST-001", 80)],
    )

    results = engine.run([])

    assert len(results) == 1
    assert results[0].rule_id == "TEST-001"


def test_engine_sorts_findings_by_risk():
    engine = DetectionEngine()

    engine.register(
        "TEST-001",
        lambda events: [
            create_finding("TEST-001", 40),
            create_finding("TEST-002", 90),
            create_finding("TEST-003", 60),
        ],
    )

    results = engine.run([])

    assert [finding.risk_score for finding in results] == [
        90,
        60,
        40,
    ]


def test_engine_rejects_invalid_detector_result():
    engine = DetectionEngine()

    engine.register(
        "TEST-001",
        lambda events: None,
    )

    with pytest.raises(TypeError):
        engine.run([])
