from threatlens.models import Severity
from threatlens.registry import (
    RULE_REGISTRY,
    RuleDefinition,
    get_rule,
    list_rules,
)


def test_registry_contains_all_detection_rules():
    assert set(RULE_REGISTRY) == {
        "AUTH-001",
        "AUTH-002",
        "NET-001",
        "INTEL-001",
    }


def test_get_existing_rule():
    rule = get_rule("AUTH-001")

    assert rule is not None
    assert rule.name == "Brute Force Detection"
    assert rule.category == "Authentication"
    assert rule.default_severity == Severity.HIGH


def test_get_unknown_rule():
    assert get_rule("UNKNOWN-999") is None


def test_list_rules_returns_sorted_rules():
    rules = list_rules()

    assert len(rules) == 4
    assert [rule.rule_id for rule in rules] == [
        "AUTH-001",
        "AUTH-002",
        "INTEL-001",
        "NET-001",
    ]


def test_registry_rules_have_valid_metadata():
    for rule in list_rules():
        assert isinstance(rule, RuleDefinition)
        assert rule.rule_id
        assert rule.name
        assert rule.description
        assert rule.category
        assert isinstance(rule.default_severity, Severity)


def test_registry_contains_mitre_mappings():
    assert get_rule("AUTH-001").mitre.technique_id == "T1110"
    assert get_rule("AUTH-002").mitre.technique_id == "T1110"
    assert get_rule("NET-001").mitre.technique_id == "T1046"
    assert get_rule("INTEL-001").mitre is None