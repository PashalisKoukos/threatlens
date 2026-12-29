
import pytest

from threatlens.intel import ThreatIntelligence


def test_detects_ip_in_blocked_network():
    intel = ThreatIntelligence(["203.0.113.0/24"])

    assert intel.is_suspicious("203.0.113.50") is True


def test_ignores_ip_outside_blocked_network():
    intel = ThreatIntelligence(["203.0.113.0/24"])

    assert intel.is_suspicious("192.0.2.10") is False


def test_supports_single_ip():
    intel = ThreatIntelligence(["203.0.113.50"])

    assert intel.is_suspicious("203.0.113.50") is True


def test_rejects_invalid_network():
    with pytest.raises(ValueError):
        ThreatIntelligence(["invalid-network"])


def test_rejects_invalid_ip():
    intel = ThreatIntelligence(["203.0.113.0/24"])

    with pytest.raises(ValueError):
        intel.is_suspicious("not-an-ip")
