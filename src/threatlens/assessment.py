"""Summarize finding risk and counts by severity."""

from dataclasses import dataclass

from threatlens.models import Finding, Severity


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: int
    level: Severity
    findings_by_severity: dict[str, int]


def assess_risk(findings: list[Finding]) -> RiskAssessment:
    """Return the highest finding score and the matching overall risk level."""
    counts = {
        severity.value: 0
        for severity in Severity
    }

    for finding in findings:
        counts[finding.severity.value] += 1

    score = max(
        (finding.risk_score for finding in findings),
        default=0,
    )

    if score >= 90:
        level = Severity.CRITICAL
    elif score >= 70:
        level = Severity.HIGH
    elif score >= 40:
        level = Severity.MEDIUM
    elif score > 0:
        level = Severity.LOW
    else:
        level = Severity.INFO

    return RiskAssessment(
        score=score,
        level=level,
        findings_by_severity=counts,
    )
