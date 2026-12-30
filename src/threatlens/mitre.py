"""MITRE ATT&CK metadata for built-in detection rules."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class MitreTechnique:
    """Small immutable description of one mapped ATT&CK technique."""

    technique_id: str
    name: str
    tactic: str
    url: str


MITRE_MAPPINGS: dict[str, MitreTechnique] = {
    "AUTH-001": MitreTechnique(
        technique_id="T1110",
        name="Brute Force",
        tactic="Credential Access",
        url="https://attack.mitre.org/techniques/T1110/",
    ),
    "AUTH-002": MitreTechnique(
        technique_id="T1110",
        name="Brute Force",
        tactic="Credential Access",
        url="https://attack.mitre.org/techniques/T1110/",
    ),
    "NET-001": MitreTechnique(
        technique_id="T1046",
        name="Network Service Discovery",
        tactic="Discovery",
        url="https://attack.mitre.org/techniques/T1046/",
    ),
}


def get_mitre_technique(
    rule_id: str,
) -> MitreTechnique | None:
    """Return the technique mapped to a rule, or ``None`` if unmapped."""
    return MITRE_MAPPINGS.get(rule_id)
