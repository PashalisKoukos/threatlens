from threatlens.mitre import (
    MITRE_MAPPINGS,
    MitreTechnique,
    get_mitre_technique,
)


def test_auth001_mitre_mapping():
    technique = get_mitre_technique("AUTH-001")

    assert technique is not None
    assert technique.technique_id == "T1110"
    assert technique.name == "Brute Force"
    assert technique.tactic == "Credential Access"


def test_auth002_mitre_mapping():
    technique = get_mitre_technique("AUTH-002")

    assert technique is not None
    assert technique.technique_id == "T1110"


def test_net001_mitre_mapping():
    technique = get_mitre_technique("NET-001")

    assert technique is not None
    assert technique.technique_id == "T1046"
    assert technique.tactic == "Discovery"


def test_unknown_rule_has_no_mapping():
    assert get_mitre_technique("UNKNOWN-999") is None


def test_all_mappings_are_valid():
    for technique in MITRE_MAPPINGS.values():
        assert isinstance(technique, MitreTechnique)
        assert technique.technique_id.startswith("T")
        assert technique.url.startswith("https://attack.mitre.org/")