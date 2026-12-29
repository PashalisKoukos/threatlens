

import pytest

from threatlens.config import load_config

VALID_CONFIG = """
[detection.brute_force]
enabled = true
threshold = 5
window_minutes = 5
risk_score = 85

[detection.port_scan]
enabled = true
threshold = 10
window_minutes = 5
risk_score = 65

[detection.suspicious_login]
enabled = true
threshold = 5
window_minutes = 10
risk_score = 95

[detection.threat_intelligence]
enabled = true
threshold = 1
window_minutes = 5
risk_score = 85

[threat_intelligence]
blocked_networks = ["203.0.113.0/24"]
"""



def test_load_valid_config(tmp_path):
    config_file = tmp_path / "threatlens.toml"
    config_file.write_text(VALID_CONFIG, encoding="utf-8")

    config = load_config(config_file)

    assert config.brute_force.enabled is True
    assert config.brute_force.threshold == 5
    assert config.brute_force.window_minutes == 5
    assert config.brute_force.risk_score == 85

    assert config.port_scan.enabled is True
    assert config.port_scan.threshold == 10
    assert config.port_scan.window_minutes == 5
    assert config.port_scan.risk_score == 65
    assert config.threat_intelligence.enabled is True
    assert config.threat_intelligence.risk_score == 85
    assert config.blocked_networks == ("203.0.113.0/24",)


def test_load_config_rejects_missing_file(tmp_path):
    config_file = tmp_path / "missing.toml"

    with pytest.raises(ValueError, match="Configuration file not found"):
        load_config(config_file)


def test_load_config_rejects_invalid_toml(tmp_path):
    config_file = tmp_path / "invalid.toml"
    config_file.write_text(
        "[detection.brute_force\nthreshold = 5",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Invalid TOML"):
        load_config(config_file)


def test_load_config_rejects_missing_section(tmp_path):
    config_file = tmp_path / "incomplete.toml"
    config_file.write_text(
        """
[detection.brute_force]
enabled = true
threshold = 5
window_minutes = 5
risk_score = 85
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="port_scan"):
        load_config(config_file)


def test_load_config_rejects_invalid_threshold(tmp_path):
    config_file = tmp_path / "invalid_threshold.toml"
    config_file.write_text(
        VALID_CONFIG.replace("threshold = 5", "threshold = 0"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="threshold must be at least 1"):
        load_config(config_file)


def test_load_config_rejects_invalid_risk_score(tmp_path):
    config_file = tmp_path / "invalid_risk.toml"
    config_file.write_text(
        VALID_CONFIG.replace("risk_score = 85", "risk_score = 150"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="risk_score must be between 0 and 100"):
        load_config(config_file)


def test_load_config_rejects_boolean_threshold(tmp_path):
    config_file = tmp_path / "boolean_threshold.toml"
    config_file.write_text(
        VALID_CONFIG.replace("threshold = 5", "threshold = true"),
        encoding="utf-8",
    )

    with pytest.raises(TypeError, match="threshold must be an integer"):
        load_config(config_file)
