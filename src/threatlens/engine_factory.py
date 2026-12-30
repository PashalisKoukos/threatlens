"""Build a detection engine from validated settings and optional plugins."""

from threatlens.config import ThreatLensConfig
from threatlens.detectors import (
    detect_brute_force,
    detect_port_scan,
    detect_suspicious_login,
    detect_threat_intelligence,
)
from threatlens.engine import DetectionEngine
from threatlens.intel import ThreatIntelligence
from threatlens.plugins import PluginManager


def create_engine(
    config: ThreatLensConfig,
    plugin_manager: PluginManager | None = None,
) -> DetectionEngine:
    """Create an engine with enabled built-ins and registered plugins."""
    engine = DetectionEngine()

    if config.brute_force.enabled:
        engine.register(
            "AUTH-001",
            lambda events: detect_brute_force(
                events,
                threshold=config.brute_force.threshold,
                window_minutes=config.brute_force.window_minutes,
                risk_score=config.brute_force.risk_score,
            ),
        )

    if config.port_scan.enabled:
        engine.register(
            "NET-001",
            lambda events: detect_port_scan(
                events,
                threshold=config.port_scan.threshold,
                window_minutes=config.port_scan.window_minutes,
                risk_score=config.port_scan.risk_score,
            ),
        )

    if config.suspicious_login.enabled:
        engine.register(
            "AUTH-002",
            lambda events: detect_suspicious_login(
                events,
                threshold=config.suspicious_login.threshold,
                window_minutes=config.suspicious_login.window_minutes,
                risk_score=config.suspicious_login.risk_score,
            ),
        )

    if config.threat_intelligence.enabled:
        intel = ThreatIntelligence(
            list(config.blocked_networks)
        )

        engine.register(
            "INTEL-001",
            lambda events: detect_threat_intelligence(
                events,
                intel,
                threshold=config.threat_intelligence.threshold,
                window_minutes=config.threat_intelligence.window_minutes,
                risk_score=config.threat_intelligence.risk_score,
            ),
        )

    if plugin_manager is not None:
        plugin_manager.register_with_engine(engine)

    return engine
