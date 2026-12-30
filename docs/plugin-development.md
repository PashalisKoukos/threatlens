# Plugin development

THREATLENS plugins implement `DetectionPlugin` and return a list of `Finding` objects for a list of `Event` objects. `PluginManager` checks plugin types, prevents duplicate rule IDs, and validates returned findings.

## Implement a plugin

```python
from threatlens.models import Event, Finding, Severity
from threatlens.plugins import DetectionPlugin, PluginManager


class RepeatedEventPlugin(DetectionPlugin):
    @property
    def rule_id(self) -> str:
        return "CUSTOM-001"

    @property
    def name(self) -> str:
        return "Repeated event example"

    def detect(self, events: list[Event]) -> list[Finding]:
        failed_logins = [event for event in events if event.event_type == "login_failed"]
        if len(failed_logins) < 3:
            return []

        source_ip = failed_logins[0].source_ip
        return [
            Finding(
                rule_id=self.rule_id,
                title="Repeated failed login events",
                description=f"Observed {len(failed_logins)} failed logins.",
                source_ip=source_ip,
                severity=Severity.MEDIUM,
                risk_score=55,
                evidence={"failed_attempts": len(failed_logins)},
            )
        ]


manager = PluginManager()
manager.register(RepeatedEventPlugin())
```

The example is intentionally simple. Production rules should group events by the relevant fields, apply explicit time windows, and include enough evidence to review why a finding was created.

## Run plugins with built-in rules

Use the Python API to provide the manager to `analyze`:

```python
from pathlib import Path

from threatlens.analyzer import analyze, load_events
from threatlens.config import default_config

events = load_events(Path("samples/security.jsonl"))
findings = analyze(events, default_config(), plugin_manager=manager)
```

The CLI currently loads built-in detections from configuration and does not provide a plugin-loading option. A plugin must be explicitly instantiated and registered by Python code.

## Plugin contract

- `rule_id` must be a non-empty string and unique within a manager and engine.
- `name` should be a short human-readable label.
- `detect(events)` must return `list[Finding]`, including an empty list when there is no match.
- Findings should include a useful explanation, source IP, severity, risk score from 0 to 100, and supporting evidence.
- Keep detection logic deterministic and avoid network calls in the analysis path unless the caller knowingly accepts that dependency.

Custom plugin rules are not automatically added to the built-in rule registry or given MITRE ATT&CK mappings. Add and maintain such metadata in your integration if you need it in reports.
