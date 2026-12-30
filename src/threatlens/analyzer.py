"""Load JSONL events and run the configured detection engine."""

import ipaddress
import json
from datetime import datetime
from pathlib import Path

from threatlens.config import ThreatLensConfig, default_config
from threatlens.engine_factory import create_engine
from threatlens.models import Event, Finding
from threatlens.plugins import PluginManager


def load_events(path: Path) -> list[Event]:
    """Parse and validate timezone-aware JSONL security events from *path*."""
    events = []

    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                data = json.loads(line)

                if not isinstance(data, dict):
                    raise TypeError("Event must be a JSON object")

                timestamp_value = data["timestamp"]

                if not isinstance(timestamp_value, str):
                    raise TypeError("Timestamp must be a string")

                timestamp = datetime.fromisoformat(timestamp_value)

                if timestamp.tzinfo is None:
                    raise ValueError("Timestamp must include timezone")

                source_ip = str(
                    ipaddress.ip_address(data["source_ip"])
                )

                event_type = data["event_type"]

                if not isinstance(event_type, str) or not event_type:
                    raise ValueError("Invalid event_type")

                username = data.get("username")

                if username is not None and not isinstance(username, str):
                    raise ValueError("Invalid username")

                port = data.get("destination_port")

                if port is not None:
                    if isinstance(port, bool) or not isinstance(port, int):
                        raise TypeError("Port must be an integer")

                    if not 1 <= port <= 65535:
                        raise ValueError(
                            "Port must be between 1 and 65535"
                        )

                events.append(
                    Event(
                        timestamp=timestamp,
                        event_type=event_type,
                        source_ip=source_ip,
                        username=username,
                        destination_port=port,
                    )
                )

            except (
                json.JSONDecodeError,
                KeyError,
                ValueError,
                TypeError,
                AttributeError,
            ) as exc:
                raise ValueError(
                    f"Invalid event at line {line_number}: {exc}"
                ) from exc

    return events



def analyze(
    events: list[Event],
    config: ThreatLensConfig | None = None,
    plugin_manager: PluginManager | None = None,
) -> list[Finding]:
    """Run built-in and optional plugin detections against validated events."""
    if config is None:
        config = default_config()

    engine = create_engine(
        config,
        plugin_manager=plugin_manager,
    )

    return engine.run(events)
