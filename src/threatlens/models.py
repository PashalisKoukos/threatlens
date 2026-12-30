"""Immutable event and finding data structures used across the package."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Event:
    """One validated security event normalized from an input log record."""

    timestamp: datetime
    event_type: str
    source_ip: str
    username: str | None = None
    destination_port: int | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """A detector result with context, severity, score, and supporting data."""

    rule_id: str
    title: str
    description: str
    source_ip: str
    severity: Severity
    risk_score: int
    evidence: dict = field(default_factory=dict)
