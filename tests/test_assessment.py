

from threatlens.assessment import assess_risk
from threatlens.models import Finding, Severity


def create_finding(
    risk_score: int,
    severity: Severity,
) -> Finding:
    return Finding(
        rule_id="TEST-001",
        title="Test finding",
        description="Test description",
        source_ip="192.0.2.1",
        severity=severity,
        risk_score=risk_score,
        evidence={},
    )


def test_assess_risk_uses_highest_score():
    findings = [
        create_finding(65, Severity.MEDIUM),
        create_finding(85, Severity.HIGH),
        create_finding(95, Severity.CRITICAL),
    ]

    assessment = assess_risk(findings)

    assert assessment.score == 95
    assert assessment.level == Severity.CRITICAL


def test_assess_risk_counts_severities():
    findings = [
        create_finding(95, Severity.CRITICAL),
        create_finding(85, Severity.HIGH),
        create_finding(80, Severity.HIGH),
        create_finding(65, Severity.MEDIUM),
    ]

    assessment = assess_risk(findings)

    assert assessment.findings_by_severity == {
        "info": 0,
        "low": 0,
        "medium": 1,
        "high": 2,
        "critical": 1,
    }


def test_assess_risk_with_no_findings():
    assessment = assess_risk([])

    assert assessment.score == 0
    assert assessment.level == Severity.INFO
    assert sum(assessment.findings_by_severity.values()) == 0


def test_assess_risk_high_level():
    findings = [create_finding(85, Severity.HIGH)]

    assessment = assess_risk(findings)

    assert assessment.score == 85
    assert assessment.level == Severity.HIGH
