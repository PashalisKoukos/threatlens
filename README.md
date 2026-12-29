# THREATLENS

### See the threat. Understand the signal.

**THREATLENS** is an open-source Python security log analyzer designed to identify suspicious behavior, detect potential threats, and turn raw security events into actionable findings.

It combines behavioral detection rules, configurable threat intelligence, MITRE ATT&CK mapping, risk assessment, and an extensible plugin architecture in a lightweight command-line tool.

---

## Overview

Security logs contain valuable signals, but identifying suspicious activity across large volumes of events can be challenging.

THREATLENS helps security practitioners analyze structured JSONL logs and identify patterns that may indicate malicious activity.

Instead of simply matching isolated events, THREATLENS uses behavioral detection logic to identify suspicious activity across multiple events.

**Built for learning, experimentation, and Blue Team security analysis.**

## Features

- **Behavioral Threat Detection** — Identify suspicious activity through configurable detection rules.
- **Brute-Force Detection** — Detect repeated failed authentication attempts.
- **Suspicious Login Detection** — Identify successful logins preceded by repeated failures.
- **Port Scan Detection** — Detect connections to multiple destination ports from a source IP.
- **Threat Intelligence Integration** — Match source IP addresses against configured IP addresses and CIDR networks.
- **MITRE ATT&CK Mapping** — Associate supported detection rules with relevant MITRE ATT&CK techniques.
- **Risk Assessment** — Evaluate findings using severity levels and risk scores.
- **Multiple Report Formats** — Generate reports in text, JSON, and CSV.
- **Configurable Detection Rules** — Customize detection thresholds and behavior through TOML configuration.
- **Extensible Plugin Architecture** — Register custom detection plugins.
- **CLI Filtering** — Filter findings by severity and source IP.
- **Automation Support** — Use configurable exit codes with `--fail-on`.

## Detection Rules

| Rule ID | Detection | MITRE ATT&CK |
|---|---|---|
| `AUTH-001` | Brute Force Detection | T1110 |
| `AUTH-002` | Suspicious Successful Login | T1110 |
| `NET-001` | Port Scan Detection | T1046 |
| `INTEL-001` | Threat Intelligence Match | Configurable intelligence matching |

MITRE mappings are provided for supported rules. A mapping does not imply that every observed event conclusively represents the associated technique.

## Installation

### Requirements

- Python 3.12 or newer
- pip

### Clone the repository

```bash
git clone https://github.com/PashalisKoukos/threatlens.git
cd threatlens
```

### Create a virtual environment

**Windows PowerShell:**

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
```

### Install THREATLENS

```bash
python -m pip install -e .
```

To install development dependencies as well:

```bash
python -m pip install -e ".[dev]"
```

Verify the installation:

```bash
threatlens --help
```

## Quick Start

Analyze the included sample log:

```bash
threatlens analyze samples/security.jsonl
```

List available detection rules:

```bash
threatlens rules
```

### Output formats

Generate a JSON report:

```bash
threatlens analyze samples/security.jsonl --format json
```

Generate a CSV report:

```bash
threatlens analyze samples/security.jsonl --format csv
```

Save a report to a file:

```bash
threatlens analyze samples/security.jsonl --format json --output reports/security-report.json
```

### Filter findings

Filter by severity:

```bash
threatlens analyze samples/security.jsonl --severity high
```

Filter by source IP:

```bash
threatlens analyze samples/security.jsonl --ip 192.0.2.10
```

Combine filters:

```bash
threatlens analyze samples/security.jsonl --severity critical --ip 192.0.2.10
```

### Summary mode

Display a concise security summary:

```bash
threatlens analyze samples/security.jsonl --summary
```

### Automation and exit codes

Configure THREATLENS to return a non-zero exit code when findings reach a specified severity:

```bash
threatlens analyze samples/security.jsonl --fail-on high
```

| Exit code | Meaning |
|---|---|
| `0` | Analysis completed without meeting the configured failure threshold |
| `1` | At least one finding met or exceeded `--fail-on` |
| `2` | Input, configuration, or execution error |

Without `--fail-on`, a successful analysis returns `0`, even if findings are present.

## Demo

The following screenshot shows THREATLENS analyzing security events and generating a security report with risk assessment, detection details, and MITRE ATT&CK mapping.

![THREATLENS Security Report](docs/images/threatlens-report.png)

## Configuration

THREATLENS supports TOML configuration files.

By default, the CLI looks for:

```text
threatlens.toml
```

You can specify a different configuration file:

```bash
threatlens analyze samples/security.jsonl --config custom-config.toml
```

Example threat intelligence configuration:

```toml
[detection.threat_intelligence]
enabled = true
threshold = 1
window_minutes = 5
risk_score = 85

[threat_intelligence]
blocked_networks = [
    "203.0.113.0/24"
]
```

The network above is reserved for documentation and testing. Replace it with appropriate indicators from a trusted threat intelligence source before using this feature operationally.

Detection thresholds, time windows, and risk scores can be adjusted through the configuration file.

## Input Format

THREATLENS accepts JSON Lines (`.jsonl`) security event files.

Each line represents one event.

Example:

```json
{"timestamp":"2026-12-30T10:00:00+00:00","event_type":"login_failed","source_ip":"192.0.2.10","username":"admin"}
{"timestamp":"2026-12-30T10:00:20+00:00","event_type":"login_failed","source_ip":"192.0.2.10","username":"admin"}
{"timestamp":"2026-12-30T10:00:40+00:00","event_type":"login_success","source_ip":"192.0.2.10","username":"admin"}
```

Supported event fields:

| Field | Description |
|---|---|
| `timestamp` | Timezone-aware event timestamp |
| `event_type` | Event classification |
| `source_ip` | Source IP address |
| `username` | Optional username |
| `destination_port` | Optional destination port |

Invalid input data is rejected with an informative error.

## Architecture

```text
THREATLENS
│
├── Input
│   └── JSONL Security Events
│
├── Analysis
│   ├── Event Validation
│   ├── Detection Engine
│   ├── Built-in Detection Rules
│   └── Custom Plugins
│
├── Intelligence
│   ├── IP / CIDR Matching
│   └── MITRE ATT&CK Mapping
│
├── Assessment
│   └── Risk Scoring
│
└── Reporting
    ├── Text
    ├── JSON
    └── CSV
```

## Project Structure

```text
threatlens/
├── src/
│   └── threatlens/
│       ├── analyzer.py
│       ├── assessment.py
│       ├── cli.py
│       ├── config.py
│       ├── detectors.py
│       ├── engine.py
│       ├── engine_factory.py
│       ├── intel.py
│       ├── mitre.py
│       ├── models.py
│       ├── plugins.py
│       ├── registry.py
│       └── reporter.py
├── tests/
├── samples/
│   └── security.jsonl
├── .github/
│   └── workflows/
├── pyproject.toml
├── README.md
├── LICENSE
└── threatlens.toml
```

## Testing

THREATLENS uses `pytest` for automated testing and `ruff` for linting.

Install development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run the test suite:

```bash
pytest -q
```

Run lint checks:

```bash
ruff check .
```

## Extensibility

THREATLENS includes a plugin architecture that allows developers to extend the detection engine with custom detection logic.

Custom plugins implement the `DetectionPlugin` interface and can be registered through the `PluginManager`.

This makes it possible to introduce additional detection capabilities without modifying the built-in detection rules.

## Roadmap

Planned improvements include:

- [ ] Expanded behavioral detection capabilities
- [ ] Additional MITRE ATT&CK mappings
- [ ] Detection performance statistics
- [ ] More advanced threat intelligence integrations
- [ ] Additional log source support
- [ ] Improved reporting and investigation workflows
- [ ] Expanded plugin ecosystem

## Contributing

Contributions are welcome!

If you want to improve THREATLENS:

1. Fork the repository.
2. Create a feature branch.
3. Implement your changes.
4. Add or update tests.
5. Run `pytest -q` and `ruff check .`.
6. Open a pull request.

For major changes, consider opening an issue first to discuss the proposed implementation.

## Security Disclaimer

THREATLENS is an open-source security analysis project intended for educational, research, and defensive security purposes.

Its detection results are based on configurable rules and heuristics. Findings should be reviewed and validated by a security analyst before taking action.

THREATLENS is not a replacement for a SIEM, EDR, firewall, or professional incident response process.

## License

THREATLENS is released under the [MIT License](LICENSE).

---

<p align="center">
  <strong>THREATLENS</strong><br>
  See the threat. Understand the signal.
</p>