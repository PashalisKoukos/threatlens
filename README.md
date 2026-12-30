# THREATLENS

**See the threat. Understand the signal.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![JSONL](https://img.shields.io/badge/Input-JSONL-4B8BBE)](#events)
[![TOML](https://img.shields.io/badge/Config-TOML-9C4121)](#configure)
[![pytest](https://img.shields.io/badge/Tests-pytest-0A9EDC?logo=pytest&logoColor=white)](https://pytest.org/)
[![Ruff](https://img.shields.io/badge/Lint-Ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![CI](https://github.com/PashalisKoukos/threatlens/actions/workflows/ci.yml/badge.svg)](https://github.com/PashalisKoukos/threatlens/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

THREATLENS is a lightweight, open-source Python tool for analyzing structured security logs. It finds behavioral signals across events, enriches findings with configurable IP and CIDR intelligence, and produces reports that are easy to review or automate.

> Built for defensive security analysis, learning, and experimentation. Detection results are leads for investigation, not proof of malicious activity.

![Animated THREATLENS demo showing JSONL analysis and detection findings](docs/images/threatlens-demo.gif)

## Why THREATLENS?

Security logs are useful when their signals are clear. THREATLENS applies small, configurable behavioral rules to JSON Lines (JSONL) events and explains each finding with evidence, severity, a risk score, and (where mapped) a MITRE ATT&CK technique.

### Features

- Behavioral detections for brute force, suspicious successful logins, and port scans.
- Configurable IP and CIDR threat intelligence matching.
- MITRE ATT&CK mappings for supported rules.
- Text, JSON, and CSV reports, plus severity and source IP filters.
- TOML configuration for detection thresholds, time windows, and risk scores, including the minimum event count for threat intelligence matches.
- A Python plugin interface for custom detection logic.
- Automation-friendly `--fail-on` exit behavior.
- No runtime dependencies; Python 3.12 or newer.

## Detection coverage

| Rule | Signal | MITRE ATT&CK |
| --- | --- | --- |
| `AUTH-001` | Repeated failed logins from one source IP | T1110 — Brute Force |
| `AUTH-002` | Successful login after repeated failures | T1110 — Brute Force |
| `NET-001` | Connections to many distinct destination ports | T1046 — Network Service Discovery |
| `INTEL-001` | Source IP inside a configured network | No mapping |

Mappings describe a possible technique and do not establish intent or attribution.

## Install

Requires Python 3.12+.

```bash
git clone https://github.com/PashalisKoukos/threatlens.git
cd threatlens
python -m venv .venv
```

Activate the environment, then install:

```powershell
# Windows PowerShell
.venv\Scripts\Activate.ps1
```

```bash
# Linux / macOS
source .venv/bin/activate
```

```bash
python -m pip install -e .
```

Install developer tools too with `python -m pip install -e ".[dev]"`.

## Quick start

Analyze the included example:

```bash
threatlens analyze samples/security.jsonl
```

List available rules:

```bash
threatlens rules
```

Write machine-readable reports:

```bash
threatlens analyze samples/security.jsonl --format json --output reports/findings.json
threatlens analyze samples/security.jsonl --format csv --output reports/findings.csv
```

Filter and summarize results:

```bash
threatlens analyze samples/security.jsonl --severity high
threatlens analyze samples/security.jsonl --ip 192.0.2.10
threatlens analyze samples/security.jsonl --summary
```

For CI and scripts, fail when a finding reaches a chosen severity:

```bash
threatlens analyze samples/security.jsonl --fail-on high
```

| Exit code | Meaning |
| --- | --- |
| `0` | Analysis completed; the configured failure threshold was not reached |
| `1` | At least one finding met or exceeded `--fail-on` |
| `2` | Input, configuration, or execution error |

With no `--fail-on` option, findings alone do not cause a non-zero exit code.

## Events

THREATLENS reads one JSON object per line. `timestamp`, `event_type`, and `source_ip` are required. Timestamps must include a timezone. `username` and `destination_port` are optional.

| Event type | Required fields | Used by |
| --- | --- | --- |
| `login_failed` | `timestamp`, `source_ip` | Brute force and suspicious login rules |
| `login_success` | `timestamp`, `source_ip` | Suspicious login rule |
| `connection` | `timestamp`, `source_ip`, `destination_port` | Port scan rule |

Authentication rules currently group events by source IP; they do not distinguish usernames. Tune and review detections with that behavior in mind.

```json
{"timestamp":"2026-12-30T10:00:00+00:00","event_type":"login_failed","source_ip":"192.0.2.10","username":"admin"}
{"timestamp":"2026-12-30T10:00:20+00:00","event_type":"login_failed","source_ip":"192.0.2.10","username":"admin"}
{"timestamp":"2026-12-30T10:00:40+00:00","event_type":"login_success","source_ip":"192.0.2.10","username":"admin"}
```

Invalid lines are reported with their line number. The example uses documentation-only IP space; replace it with appropriately sanitized data when adapting the sample.

## Configure

The CLI loads `threatlens.toml` from the current directory by default. Choose another file with `--config path/to/config.toml`.

```toml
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
```

`203.0.113.0/24` is reserved for documentation. Replace it with indicators from a source you trust. See [threatlens.toml](threatlens.toml) for the complete checked-in example.

For `INTEL-001`, `threshold` is the minimum number of events from a listed IP within `window_minutes`; a single finding is emitted per matching IP. Both settings apply only when threat intelligence detection is enabled.

## Extend with a plugin

Subclass `DetectionPlugin`, return `Finding` objects, and register it with a `PluginManager`:

```python
from threatlens.models import Event, Finding, Severity
from threatlens.plugins import DetectionPlugin, PluginManager


class ExamplePlugin(DetectionPlugin):
    @property
    def rule_id(self) -> str:
        return "CUSTOM-001"

    @property
    def name(self) -> str:
        return "Example signal"

    def detect(self, events: list[Event]) -> list[Finding]:
        # Replace this placeholder condition with your detection logic.
        return []


plugins = PluginManager()
plugins.register(ExamplePlugin())
```

To run registered plugins alongside built-in detections through the Python API, pass the manager to `analyze(events, config, plugin_manager=plugins)`. See [plugin development](docs/plugin-development.md) for a complete integration example and interface notes.

## Development

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest -q
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. CI runs linting and the test suite on pushes and pull requests to `main`.

## Project map

```text
src/threatlens/       Python package: CLI, analysis, rules, plugins, and reports
tests/                Automated test suite
samples/              Example JSONL input
docs/                 Contributor and plugin documentation, images
reports/              Example generated reports
.github/workflows/    Continuous integration
```

## Roadmap

- [ ] Add more high-signal behavioral detections with documented test cases.
- [ ] Improve coverage and release downloadable packages.
- [ ] Add more log source examples and safe data conversion guidance.
- [ ] Expand reporting and investigation context.
- [ ] Grow the plugin examples and contributor documentation.

Ideas and focused contributions are welcome. Open an issue to discuss a feature or report a bug.

## Security and responsible use

THREATLENS is a defensive analysis and educational project. Its heuristics can produce false positives and false negatives. Validate findings with surrounding context before taking action. Do not use it as a replacement for a SIEM, EDR, firewall, or incident response process. Please report suspected vulnerabilities privately using GitHub's security reporting feature when available.

## License

THREATLENS is available under the [MIT License](LICENSE).

---

<p align="center"><strong>THREATLENS</strong><br>See the threat. Understand the signal.</p>
