"""Register and execute finding-producing detection callables."""

from collections.abc import Callable

from threatlens.models import Event, Finding

Detector = Callable[[list[Event]], list[Finding]]


class DetectionEngine:
    """Manage detectors and return their findings sorted by risk score."""


    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}

    def register(
        self,
        rule_id: str,
        detector: Detector,
    ) -> None:
        """Register one detector under a unique, non-empty rule ID."""
        if not rule_id:
            raise ValueError("Rule ID cannot be empty")

        if rule_id in self._detectors:
            raise ValueError(
                f"Detector already registered: {rule_id}"
            )

        self._detectors[rule_id] = detector

    def unregister(self, rule_id: str) -> None:
        """Remove a registered detector or raise ``KeyError`` if absent."""
        if rule_id not in self._detectors:
            raise KeyError(f"Unknown detector: {rule_id}")

        del self._detectors[rule_id]

    def run(
        self,
        events: list[Event],
    ) -> list[Finding]:
        """Run every registered detector against the same event collection."""
        findings = []

        for detector in self._detectors.values():
            results = detector(events)

            if not isinstance(results, list):
                raise TypeError(
                    "Detector must return a list of findings"
                )

            if not all(
                isinstance(finding, Finding)
                for finding in results
            ):
                raise TypeError(
                    "Detector returned invalid findings"
                )

            findings.extend(results)

        return sorted(
            findings,
            key=lambda finding: finding.risk_score,
            reverse=True,
        )

    @property
    def registered_rules(self) -> tuple[str, ...]:
        return tuple(self._detectors.keys())
