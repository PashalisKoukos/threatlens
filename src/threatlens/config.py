"""Load and validate TOML-backed detection settings."""

import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    """Settings shared by a single built-in detector."""

    enabled: bool
    threshold: int
    window_minutes: int
    risk_score: int


@dataclass(frozen=True, slots=True)
class ThreatLensConfig:
    """Validated settings needed to construct the detection engine."""

    brute_force: DetectorConfig
    port_scan: DetectorConfig
    suspicious_login: DetectorConfig
    threat_intelligence: DetectorConfig
    blocked_networks: tuple[str, ...]


def _load_detector_config(
    data: dict,
    name: str,
) -> DetectorConfig:
    try:
        section = data["detection"][name]

        enabled = section["enabled"]
        threshold = section["threshold"]
        window_minutes = section["window_minutes"]
        risk_score = section["risk_score"]

    except (KeyError, TypeError) as exc:
        raise ValueError(
            f"Missing or invalid configuration section: detection.{name}"
        ) from exc

    if not isinstance(enabled, bool):
        raise TypeError(f"{name}.enabled must be a boolean")

    for field_name, value in (
        ("threshold", threshold),
        ("window_minutes", window_minutes),
        ("risk_score", risk_score),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name}.{field_name} must be an integer")

    if threshold < 1:
        raise ValueError(f"{name}.threshold must be at least 1")

    if window_minutes < 1:
        raise ValueError(f"{name}.window_minutes must be at least 1")

    if not 0 <= risk_score <= 100:
        raise ValueError(f"{name}.risk_score must be between 0 and 100")

    return DetectorConfig(
        enabled=enabled,
        threshold=threshold,
        window_minutes=window_minutes,
        risk_score=risk_score,
    )


def load_config(path: Path) -> ThreatLensConfig:
    """Read a TOML file and reject missing or invalid detector settings."""
    try:
        with path.open("rb") as file:
            data = tomllib.load(file)

    except FileNotFoundError as exc:
        raise ValueError(f"Configuration file not found: {path}") from exc

    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid TOML configuration: {exc}") from exc

    return ThreatLensConfig(
        brute_force=_load_detector_config(data, "brute_force"),
        port_scan=_load_detector_config(data, "port_scan"),
        suspicious_login=_load_detector_config(data, "suspicious_login"),
        threat_intelligence=_load_detector_config(
            data,
            "threat_intelligence",
        ),
        blocked_networks=_load_blocked_networks(data),
    )


def default_config() -> ThreatLensConfig:
    """Return the built-in defaults with threat intelligence networks empty."""
    return ThreatLensConfig(
        brute_force=DetectorConfig(True, 5, 5, 85),
        port_scan=DetectorConfig(True, 10, 5, 65),
        suspicious_login=DetectorConfig(True, 5, 10, 95),
        threat_intelligence=DetectorConfig(True, 1, 5, 85),
        blocked_networks=(),
    )
def _load_blocked_networks(data: dict) -> tuple[str, ...]:
    import ipaddress

    try:
        networks = data["threat_intelligence"]["blocked_networks"]
    except (KeyError, TypeError) as exc:
        raise ValueError(
            "Missing threat_intelligence.blocked_networks"
        ) from exc

    if not isinstance(networks, list):
        raise TypeError("blocked_networks must be a list")

    validated = []

    for network in networks:
        if not isinstance(network, str):
            raise TypeError("Each blocked network must be a string")

        try:
            ipaddress.ip_network(network, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Invalid blocked network: {network}"
            ) from exc

        validated.append(network)

    return tuple(validated)
