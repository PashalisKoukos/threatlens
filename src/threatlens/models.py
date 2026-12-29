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
    timestamp: datetime
    event_type: str
    source_ip: str
    username: str | None = None
    destination_port: int | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    description: str
    source_ip: str
    severity: Severity
    risk_score: int
    evidence: dict = field(default_factory=dict)