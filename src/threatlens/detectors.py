"""Built-in behavioral and threat intelligence detection rules."""

from collections import defaultdict
from datetime import timedelta

from threatlens.intel import ThreatIntelligence
from threatlens.models import Event, Finding, Severity


def detect_brute_force(
    events: list[Event],
    threshold: int = 5,
    window_minutes: int = 5,
    risk_score: int = 85,
) -> list[Finding]:
    """Find source IPs with repeated failed logins inside a time window."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    if not 0 <= risk_score <= 100:
        raise ValueError("risk_score must be between 0 and 100")

    failures = defaultdict(list)

    for event in events:
        if event.event_type == "login_failed":
            failures[event.source_ip].append(event.timestamp)

    findings = []

    for ip, timestamps in failures.items():
        timestamps.sort()
        left = 0

        for right, current in enumerate(timestamps):
            while current - timestamps[left] > timedelta(
                minutes=window_minutes
            ):
                left += 1

            attempts = right - left + 1

            if attempts >= threshold:
                findings.append(
                    Finding(
                        rule_id="AUTH-001",
                        title="Possible brute-force attack",
                        description=(
                            f"{attempts} failed login attempts "
                            f"within {window_minutes} minutes."
                        ),
                        source_ip=ip,
                        severity=Severity.HIGH,
                        risk_score=risk_score,
                        evidence={
                            "failed_attempts": attempts,
                            "window_minutes": window_minutes,
                        },
                    )
                )
                break

    return findings


def detect_port_scan(
    events: list[Event],
    threshold: int = 10,
    window_minutes: int = 5,
    risk_score: int = 65,
) -> list[Finding]:
    """Find source IPs contacting many distinct ports within a time window."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    if not 0 <= risk_score <= 100:
        raise ValueError("risk_score must be between 0 and 100")

    connections = defaultdict(list)

    for event in events:
        if (
            event.event_type == "connection"
            and event.destination_port is not None
        ):
            connections[event.source_ip].append(
                (event.timestamp, event.destination_port)
            )

    findings = []
    window = timedelta(minutes=window_minutes)

    for ip, records in connections.items():
        records.sort(key=lambda record: record[0])

        left = 0
        port_counts = defaultdict(int)

        for right, (current_time, current_port) in enumerate(records):
            port_counts[current_port] += 1

            while current_time - records[left][0] > window:
                old_port = records[left][1]
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

                left += 1

            if len(port_counts) >= threshold:
                ports = sorted(port_counts)

                findings.append(
                    Finding(
                        rule_id="NET-001",
                        title="Possible port scan",
                        description=(
                            f"Connections to {len(ports)} distinct "
                            f"destination ports within "
                            f"{window_minutes} minutes."
                        ),
                        source_ip=ip,
                        severity=Severity.MEDIUM,
                        risk_score=risk_score,
                        evidence={
                            "unique_ports": len(ports),
                            "ports": ports,
                            "window_minutes": window_minutes,
                        },
                    )
                )
                break

    return findings

def detect_suspicious_login(
    events: list[Event],
    threshold: int = 5,
    window_minutes: int = 10,
    risk_score: int = 95,
) -> list[Finding]:
    """Find successful logins preceded by enough failures from one IP."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    if not 0 <= risk_score <= 100:
        raise ValueError("risk_score must be between 0 and 100")

    events_by_ip = defaultdict(list)

    for event in events:
        if event.event_type in {"login_failed", "login_success"}:
            events_by_ip[event.source_ip].append(event)

    findings = []
    window = timedelta(minutes=window_minutes)

    for ip, ip_events in events_by_ip.items():
        ip_events.sort(key=lambda event: event.timestamp)
        failures = []
        finding_created = False

        for event in ip_events:
            if event.event_type == "login_failed":
                failures.append(event.timestamp)
                continue

            while failures and event.timestamp - failures[0] > window:
                failures.pop(0)

            if len(failures) >= threshold:
                findings.append(
                    Finding(
                        rule_id="AUTH-002",
                        title="Suspicious successful login",
                        description=(
                            f"Successful login preceded by "
                            f"{len(failures)} failed attempts "
                            f"within {window_minutes} minutes."
                        ),
                        source_ip=ip,
                        severity=Severity.CRITICAL,
                        risk_score=risk_score,
                        evidence={
                            "failed_attempts": len(failures),
                            "window_minutes": window_minutes,
                            "successful_login": True,
                        },
                    )
                )
                finding_created = True
                break

        if finding_created:
            continue

    return findings

def detect_threat_intelligence(
    events: list[Event],
    intel: ThreatIntelligence,
    risk_score: int = 85,
    threshold: int = 1,
    window_minutes: int = 5,
) -> list[Finding]:
    """Flag intel-listed IPs with enough events inside a time window."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    if not 0 <= risk_score <= 100:
        raise ValueError("risk_score must be between 0 and 100")

    findings = []
    events_by_ip = defaultdict(list)

    for event in events:
        if intel.is_suspicious(event.source_ip):
            events_by_ip[event.source_ip].append(event.timestamp)

    window = timedelta(minutes=window_minutes)

    for ip, timestamps in events_by_ip.items():
        timestamps.sort()
        left = 0

        for right, current in enumerate(timestamps):
            while current - timestamps[left] > window:
                left += 1

            matching_events = right - left + 1
            if matching_events < threshold:
                continue

            findings.append(
                Finding(
                    rule_id="INTEL-001",
                    title="Threat intelligence match",
                    description=(
                        f"Observed {matching_events} events from {ip} "
                        f"within {window_minutes} minutes; the address "
                        "matches a configured threat intelligence network."
                    ),
                    source_ip=ip,
                    severity=Severity.HIGH,
                    risk_score=risk_score,
                    evidence={
                        "matched_ip": ip,
                        "matching_events": matching_events,
                        "threshold": threshold,
                        "window_minutes": window_minutes,
                        "threat_intelligence_match": True,
                    },
                )
            )
            break

    return findings
