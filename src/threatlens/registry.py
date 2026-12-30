"""Metadata catalog for built-in detection rules."""

from dataclasses import dataclass

from threatlens.mitre import MitreTechnique, get_mitre_technique
from threatlens.models import Severity


@dataclass(frozen=True, slots=True)
class RuleDefinition:
    """User-facing metadata describing a built-in detection rule."""

    rule_id: str
    name: str
    description: str
    category: str
    default_severity: Severity
    mitre: MitreTechnique | None


RULE_REGISTRY: dict[str, RuleDefinition] = {
    "AUTH-001": RuleDefinition(
        rule_id="AUTH-001",
        name="Brute Force Detection",
        description="Detects repeated failed login attempts from one IP.",
        category="Authentication",
        default_severity=Severity.HIGH,
        mitre=get_mitre_technique("AUTH-001"),
    ),
    "AUTH-002": RuleDefinition(
        rule_id="AUTH-002",
        name="Suspicious Successful Login",
        description=(
            "Detects successful logins preceded by repeated failures."
        ),
        category="Authentication",
        default_severity=Severity.CRITICAL,
        mitre=get_mitre_technique("AUTH-002"),
    ),
    "NET-001": RuleDefinition(
        rule_id="NET-001",
        name="Port Scan Detection",
        description=(
            "Detects connections to multiple destination ports "
            "from one source IP."
        ),
        category="Network",
        default_severity=Severity.MEDIUM,
        mitre=get_mitre_technique("NET-001"),
    ),
    "INTEL-001": RuleDefinition(
        rule_id="INTEL-001",
        name="Threat Intelligence Match",
        description=(
            "Detects events originating from configured "
            "threat intelligence networks."
        ),
        category="Threat Intelligence",
        default_severity=Severity.HIGH,
        mitre=get_mitre_technique("INTEL-001"),
    ),
}


def get_rule(rule_id: str) -> RuleDefinition | None:
    """Look up one rule by ID, returning ``None`` when it is unknown."""
    return RULE_REGISTRY.get(rule_id)


def list_rules() -> list[RuleDefinition]:
    """Return built-in rule metadata sorted by rule ID."""
    return sorted(
        RULE_REGISTRY.values(),
        key=lambda rule: rule.rule_id,
    )
