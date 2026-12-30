"""Serialize detection findings as readable text, JSON, or CSV."""

import csv
import json
from collections import Counter
from io import StringIO

from threatlens.assessment import assess_risk
from threatlens.mitre import get_mitre_technique
from threatlens.models import Finding


def format_text(findings: list[Finding]) -> str:
    """Format findings and an overall risk assessment for terminal reading."""
    if not findings:
        return (
            "THREATLENS SECURITY REPORT\n"
            "========================================\n"
            "No threats detected.\n"
            "Overall Risk Score: 0/100\n"
            "Overall Risk Level: INFO"
        )

    assessment = assess_risk(findings)

    severity_counts = Counter(
        finding.severity.value.upper()
        for finding in findings
    )

    lines = [
        "",
        "THREATLENS SECURITY REPORT",
        "=" * 40,
        f"Threats detected: {len(findings)}",
        "",
        "OVERALL SECURITY ASSESSMENT",
        "=" * 40,
        f"Risk Score:       {assessment.score}/100",
        f"Risk Level:       {assessment.level.value.upper()}",
        "",
        "SEVERITY SUMMARY",
        "-" * 40,
    ]

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        count = severity_counts.get(severity, 0)
        if count:
            lines.append(f"{severity:<10} {count}")

    if assessment.level == assessment.level.CRITICAL:
        recommendation = "Immediate investigation required."
    elif assessment.level == assessment.level.HIGH:
        recommendation = "Investigate high-risk findings promptly."
    elif assessment.level == assessment.level.MEDIUM:
        recommendation = "Review findings and monitor activity."
    elif assessment.level == assessment.level.LOW:
        recommendation = "Review findings during routine monitoring."
    else:
        recommendation = "No immediate action required."

    lines.extend([
        "",
        "RECOMMENDED ACTION",
        "-" * 40,
        recommendation,
        "",
        "DETECTION DETAILS",
        "=" * 40,
    ])

    for finding in findings:
        technique = get_mitre_technique(finding.rule_id)

        lines.extend([
            "",
            f"[{finding.severity.value.upper()}] {finding.title}",
            f"Rule:       {finding.rule_id}",
            f"Source IP:  {finding.source_ip}",
            f"Risk score: {finding.risk_score}/100",
            f"Details:    {finding.description}",
        ])

        if technique:
            lines.extend([
                f"MITRE ID:   {technique.technique_id}",
                f"Technique:  {technique.name}",
                f"Tactic:     {technique.tactic}",
                f"MITRE URL:  {technique.url}",
            ])

        lines.extend([
            "Evidence:",
            json.dumps(finding.evidence, indent=4),
            "-" * 40,
        ])

    return "\n".join(lines)


def format_json(findings: list[Finding]) -> str:
    """Serialize findings and aggregate assessment as indented JSON."""
    assessment = assess_risk(findings)

    results = []

    for finding in findings:
        technique = get_mitre_technique(finding.rule_id)

        mitre_data = None

        if technique is not None:
            mitre_data = {
                "technique_id": technique.technique_id,
                "technique_name": technique.name,
                "tactic": technique.tactic,
                "url": technique.url,
            }

        results.append({
            "rule_id": finding.rule_id,
            "title": finding.title,
            "description": finding.description,
            "source_ip": finding.source_ip,
            "severity": finding.severity.value,
            "risk_score": finding.risk_score,
            "evidence": finding.evidence,
            "mitre_attack": mitre_data,
        })

    return json.dumps(
        {
            "tool": "THREATLENS",
            "threats_detected": len(results),
            "overall_assessment": {
                "risk_score": assessment.score,
                "risk_level": assessment.level.value,
                "findings_by_severity": assessment.findings_by_severity,
            },
            "findings": results,
        },
        indent=2,
    )


def format_csv(findings: list[Finding]) -> str:
    """Serialize one finding per row with evidence encoded as JSON."""
    output = StringIO()

    fieldnames = [
        "rule_id",
        "title",
        "description",
        "source_ip",
        "severity",
        "risk_score",
        "evidence",
        "mitre_technique_id",
        "mitre_technique_name",
        "mitre_tactic",
        "mitre_url",
    ]

    writer = csv.DictWriter(
        output,
        fieldnames=fieldnames,
    )

    writer.writeheader()

    for finding in findings:
        technique = get_mitre_technique(finding.rule_id)

        writer.writerow({
            "rule_id": finding.rule_id,
            "title": finding.title,
            "description": finding.description,
            "source_ip": finding.source_ip,
            "severity": finding.severity.value,
            "risk_score": finding.risk_score,
            "evidence": json.dumps(finding.evidence),
            "mitre_technique_id": (
                technique.technique_id if technique else ""
            ),
            "mitre_technique_name": (
                technique.name if technique else ""
            ),
            "mitre_tactic": (
                technique.tactic if technique else ""
            ),
            "mitre_url": (
                technique.url if technique else ""
            ),
        })

    return output.getvalue()
