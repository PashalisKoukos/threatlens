"""Plugin contracts and lifecycle management for custom detections."""

from abc import ABC, abstractmethod

from threatlens.engine import DetectionEngine
from threatlens.models import Event, Finding


class DetectionPlugin(ABC):
    """Base interface implemented by custom THREATLENS detection plugins."""

    @property
    @abstractmethod
    def rule_id(self) -> str:
        raise NotImplementedError

    @property
    @abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def detect(self, events: list[Event]) -> list[Finding]:
        raise NotImplementedError


class PluginManager:
    """Register, inspect, and execute plugin instances in stable rule order."""


    def __init__(self) -> None:
        self._plugins: dict[str, DetectionPlugin] = {}

    def register(self, plugin: DetectionPlugin) -> None:
        """Add a plugin after validating its type and unique rule ID."""
        if not isinstance(plugin, DetectionPlugin):
            raise TypeError(
                "Plugin must inherit from DetectionPlugin"
            )

        if not plugin.rule_id:
            raise ValueError("Plugin rule ID cannot be empty")

        if plugin.rule_id in self._plugins:
            raise ValueError(
                f"Plugin already registered: {plugin.rule_id}"
            )

        self._plugins[plugin.rule_id] = plugin

    def unregister(self, rule_id: str) -> None:
        if rule_id not in self._plugins:
            raise KeyError(f"Unknown plugin: {rule_id}")

        del self._plugins[rule_id]

    def get(self, rule_id: str) -> DetectionPlugin | None:
        return self._plugins.get(rule_id)

    def list_plugins(self) -> list[DetectionPlugin]:
        return sorted(
            self._plugins.values(),
            key=lambda plugin: plugin.rule_id,
        )

    def register_with_engine(
        self,
        engine: DetectionEngine,
    ) -> None:
        for plugin in self.list_plugins():
            engine.register(
                plugin.rule_id,
                plugin.detect,
            )

    def run(self, events: list[Event]) -> list[Finding]:
        """Run each plugin and return validated findings by descending risk."""
        findings = []

        for plugin in self.list_plugins():
            results = plugin.detect(events)

            if not isinstance(results, list):
                raise TypeError(
                    f"Plugin {plugin.rule_id} must return a list"
                )

            if not all(
                isinstance(finding, Finding)
                for finding in results
            ):
                raise TypeError(
                    f"Plugin {plugin.rule_id} returned invalid findings"
                )

            findings.extend(results)

        return sorted(
            findings,
            key=lambda finding: finding.risk_score,
            reverse=True,
        )
