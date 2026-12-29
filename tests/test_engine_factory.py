
from threatlens.config import default_config
from threatlens.engine_factory import create_engine


def test_factory_registers_all_enabled_rules():
    config = default_config()

    engine = create_engine(config)

    assert set(engine.registered_rules) == {
        "AUTH-001",
        "AUTH-002",
        "NET-001",
        "INTEL-001",
    }


def test_factory_skips_disabled_rules():
    config = default_config()

    config = config.__class__(
        brute_force=config.brute_force,
        port_scan=config.port_scan,
        suspicious_login=config.suspicious_login,
        threat_intelligence=config.threat_intelligence,
        blocked_networks=config.blocked_networks,
    )

    from dataclasses import replace

    config = replace(
        config,
        brute_force=replace(
            config.brute_force,
            enabled=False,
        ),
    )

    engine = create_engine(config)

    assert "AUTH-001" not in engine.registered_rules
    assert "AUTH-002" in engine.registered_rules
    assert "NET-001" in engine.registered_rules
    assert "INTEL-001" in engine.registered_rules


def test_factory_returns_detection_engine():
    from threatlens.engine import DetectionEngine

    engine = create_engine(default_config())

    assert isinstance(engine, DetectionEngine)
