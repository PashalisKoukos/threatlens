
import pytest

from threatlens.models import Event, Finding, Severity
from threatlens.plugins import DetectionPlugin, PluginManager


class TestPlugin(DetectionPlugin):
    @property
    def rule_id(self) -> str:
        return "CUSTOM-001"

    @property
    def name(self) -> str:
        return "Test Detection Plugin"

    def detect(self, events: list[Event]) -> list[Finding]:
        return [
            Finding(
                rule_id=self.rule_id,
                title="Custom Detection",
                description="Test plugin detection",
                source_ip="192.168.1.10",
                severity=Severity.HIGH,
                risk_score=80,
            )
        ]


def test_register_plugin():
    manager = PluginManager()
    plugin = TestPlugin()

    manager.register(plugin)

    assert manager.get("CUSTOM-001") is plugin


def test_reject_duplicate_plugin():
    manager = PluginManager()

    manager.register(TestPlugin())

    with pytest.raises(ValueError):
        manager.register(TestPlugin())


def test_reject_invalid_plugin():
    manager = PluginManager()

    with pytest.raises(TypeError):
        manager.register(object())


def test_unregister_plugin():
    manager = PluginManager()

    manager.register(TestPlugin())
    manager.unregister("CUSTOM-001")

    assert manager.get("CUSTOM-001") is None


def test_unregister_unknown_plugin():
    manager = PluginManager()

    with pytest.raises(KeyError):
        manager.unregister("UNKNOWN")


def test_list_plugins():
    manager = PluginManager()

    manager.register(TestPlugin())

    plugins = manager.list_plugins()

    assert len(plugins) == 1
    assert plugins[0].rule_id == "CUSTOM-001"


def test_run_plugins():
    manager = PluginManager()

    manager.register(TestPlugin())

    findings = manager.run([])

    assert len(findings) == 1
    assert findings[0].rule_id == "CUSTOM-001"
    assert findings[0].risk_score == 80


def test_plugin_findings_are_sorted():
    class MultipleFindingsPlugin(DetectionPlugin):
        @property
        def rule_id(self) -> str:
            return "CUSTOM-002"

        @property
        def name(self) -> str:
            return "Multiple Findings"

        def detect(self, events):
            return [
                Finding(
                    rule_id=self.rule_id,
                    title="Low Risk",
                    description="Low risk test",
                    source_ip="192.168.1.10",
                    severity=Severity.LOW,
                    risk_score=30,
                ),
                Finding(
                    rule_id=self.rule_id,
                    title="High Risk",
                    description="High risk test",
                    source_ip="192.168.1.20",
                    severity=Severity.CRITICAL,
                    risk_score=95,
                ),
            ]

    manager = PluginManager()
    manager.register(MultipleFindingsPlugin())

    findings = manager.run([])

    assert [finding.risk_score for finding in findings] == [95, 30]


def test_plugin_rejects_invalid_results():
    class InvalidPlugin(DetectionPlugin):
        @property
        def rule_id(self) -> str:
            return "CUSTOM-003"

        @property
        def name(self) -> str:
            return "Invalid Plugin"

        def detect(self, events):
            return ["invalid result"]

    manager = PluginManager()
    manager.register(InvalidPlugin())

    with pytest.raises(TypeError):
        manager.run([])

from threatlens.engine import DetectionEngine


def test_plugin_manager_registers_plugins_with_engine():
    manager = PluginManager()
    engine = DetectionEngine()

    manager.register(TestPlugin())
    manager.register_with_engine(engine)

    assert "CUSTOM-001" in engine.registered_rules


def test_engine_executes_registered_plugin():
    manager = PluginManager()
    engine = DetectionEngine()

    manager.register(TestPlugin())
    manager.register_with_engine(engine)

    findings = engine.run([])

    assert len(findings) == 1
    assert findings[0].rule_id == "CUSTOM-001"
    assert findings[0].risk_score == 80


def test_plugin_registration_rejects_duplicate_engine_rule():
    manager = PluginManager()
    engine = DetectionEngine()

    manager.register(TestPlugin())
    engine.register("CUSTOM-001", lambda events: [])

    with pytest.raises(ValueError):
        manager.register_with_engine(engine)
