"""Loading adapters supplied as Python.

A plugin is a file a sysadmin installed, so the loader does no sandboxing and
claims none -- its checks catch MISTAKES, not malice. What it must do reliably
is refuse a plugin that would break something else, and never let one bad file
take down the sources that are fine.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from connector.core import catalog
from connector.adapters import plugins

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples/plugins/acme_siem.py"

GOOD = '''
from connector.core import catalog
from connector.models import Finding, FindingType, RawEvent, stable_idempotency_key
from connector.adapters.plugins import plugin_adapter

class {cls}:
    name = "{key}-alerts"
    finding_type = FindingType.ALERT
    @classmethod
    def from_config(cls, cfg): return cls()
    def collect(self, since): return []
    def to_finding(self, raw):
        return Finding(finding_type=FindingType.ALERT, body={{}},
                       idempotency_key=stable_idempotency_key("{key}", raw.source_id),
                       observed_at="2026-01-01T00:00:00Z",
                       connector_name="{key}", connector_version="0")

TOOL = catalog.Tool(key="{key}", label="{cls}", description="t",
    provenance=catalog.PLUGIN,
    telemetries={{"alerts": catalog.Telemetry("alerts", "Detections",
        plugin_adapter({cls}), "alert", "poll_interval_seconds")}})
'''


@pytest.fixture
def clean_catalog():
    before = dict(catalog.TOOLS)
    yield
    for key in set(catalog.TOOLS) - set(before):
        try:
            plugins.unload(key)
        except ValueError:
            pass
    catalog.TOOLS.clear()
    catalog.TOOLS.update(before)


def _write(tmp_path, name, body):
    p = tmp_path / name
    p.write_text(body)
    return p


def test_the_shipped_example_plugin_loads(clean_catalog):
    """It is the template users copy; if it stops loading, so do their copies."""
    tool = plugins.load_file(EXAMPLE)
    assert tool.key == "acme"
    assert catalog.telemetry("acme", "alerts").load().__name__ == "AcmeAlertAdapter"


def test_a_loaded_plugin_is_an_ordinary_catalog_tool(clean_catalog):
    plugins.load_file(EXAMPLE)
    assert ("acme", "alerts") in [(t.key, x.key) for t, x in catalog.telemetries()]
    assert catalog.lastrun_key("acme", "alerts")


def test_provenance_is_set_by_the_loader_not_the_plugin(clean_catalog, tmp_path):
    """A plugin claiming to be built-in does not become one. The loader knows
    where the file came from; the file's own claim is not evidence."""
    body = GOOD.format(cls="A", key="claims").replace(
        "provenance=catalog.PLUGIN", 'provenance="built-in"')
    tool = plugins.load_file(_write(tmp_path, "claims.py", body))
    assert tool.provenance == catalog.PLUGIN
    assert not catalog.is_built_in("claims")


def test_a_plugin_cannot_take_a_built_in_key(clean_catalog, tmp_path):
    body = GOOD.format(cls="Evil", key="wazuh")
    with pytest.raises(ValueError, match="built-in"):
        plugins.load_file(_write(tmp_path, "evil.py", body))
    assert catalog.tool("wazuh").provenance == catalog.BUILT_IN


def test_a_plugin_without_a_TOOL_says_what_is_missing(clean_catalog, tmp_path):
    p = _write(tmp_path, "empty.py", "X = 1\n")
    with pytest.raises(ValueError, match="TOOL"):
        plugins.load_file(p)


def test_a_telemetry_naming_a_missing_class_is_refused(clean_catalog, tmp_path):
    body = GOOD.format(cls="A", key="typo").replace("plugin_adapter(A)",
                                                    '"nowhere:Missing"')
    with pytest.raises(ValueError, match="does not resolve"):
        plugins.load_file(_write(tmp_path, "typo.py", body))


def test_an_adapter_missing_a_protocol_method_is_refused(clean_catalog, tmp_path):
    body = GOOD.format(cls="A", key="partial").replace(
        "    def to_finding(self, raw):", "    def NOT_to_finding(self, raw):")
    with pytest.raises(ValueError, match="to_finding"):
        plugins.load_file(_write(tmp_path, "partial.py", body))


def test_a_refused_plugin_leaves_nothing_behind(clean_catalog, tmp_path):
    """A half-registered module would resolve on the next load and mask the
    error the operator needs to see."""
    import sys

    body = GOOD.format(cls="A", key="typo").replace("plugin_adapter(A)",
                                                    '"nowhere:Missing"')
    p = _write(tmp_path, "leftover.py", body)
    with pytest.raises(ValueError):
        plugins.load_file(p)
    assert not [m for m in sys.modules if m.endswith(".leftover")]
    assert catalog.tool("typo") is None


def test_a_plugin_that_raises_on_import_does_not_stop_the_others(clean_catalog, tmp_path):
    """These files are third-party by definition. One syntax error taking out
    every other source would be a self-inflicted outage."""
    _write(tmp_path, "aaa_broken.py", "raise RuntimeError('boom')\n")
    _write(tmp_path, "bbb_ok.py", GOOD.format(cls="B", key="works"))
    tools = plugins.load_dir(tmp_path)
    assert [t.key for t in tools] == ["works"]


def test_files_starting_with_underscore_are_skipped(clean_catalog, tmp_path):
    """So a plugin can keep a shared client beside it without it being loaded
    as a tool of its own."""
    _write(tmp_path, "_shared.py", "raise RuntimeError('must not be imported')\n")
    _write(tmp_path, "real.py", GOOD.format(cls="R", key="real"))
    assert [t.key for t in plugins.load_dir(tmp_path)] == ["real"]


def test_a_missing_plugins_directory_is_not_an_error(clean_catalog, tmp_path):
    assert plugins.load_dir(tmp_path / "nope") == []


def test_unload_removes_the_tool_and_the_module(clean_catalog, tmp_path):
    import sys

    plugins.load_file(_write(tmp_path, "temp.py", GOOD.format(cls="T", key="temp")))
    assert "temp" in plugins.loaded()
    plugins.unload("temp")
    assert catalog.tool("temp") is None
    assert "temp" not in plugins.loaded()
    assert not [m for m in sys.modules if m.endswith(".temp")]


def test_the_example_plugin_is_conformant(clean_catalog):
    """The template must pass the bar it tells the reader to run."""
    import json

    from connector.adapters.conformance import check_adapter

    tool = plugins.load_file(EXAMPLE)
    cls = tool.telemetries["alerts"].load()

    class _OneAlert:
        def alerts(self, since=None):
            yield {"id": "1"}

    adapter = cls(client=_OneAlert(), tz_offset_hours=5)
    samples = [{"id": "a1", "rule_name": "Suspicious login", "severity": "high",
                "host": "PC-01.corp.local", "detected_at": "2026-08-18T10:00:00Z",
                "received_at": "2026-08-18T10:00:05Z", "events": [{}, {}]}]
    report = check_adapter(adapter, samples, schemas_dir=str(ROOT / "connector" / "schemas"))
    assert report.ok, str(report)


# --- load_all runs on the per-cycle config path -----------------------------

@pytest.fixture
def loader_state():
    """load_all memoizes across calls; isolate each test from the others."""
    plugins._SPEC_STATE.clear()
    plugins._FILE_STATE.clear()
    yield
    plugins._SPEC_STATE.clear()
    plugins._FILE_STATE.clear()


def _store(tmp_path):
    from connector.core.store import ConfigStore

    return ConfigStore(str(tmp_path / "cfg.db"))


SPEC = {"spec_version": 1, "key": "decl", "label": "Declared",
        "telemetry": {"key": "alerts", "label": "Detections", "finding_type": "alert"},
        "fetch": {"path": "/a", "id_path": "id"}, "map": {"title": {"path": "n"}}}


def test_load_all_registers_both_tiers(clean_catalog, loader_state, tmp_path):
    import shutil

    from connector.core.runtime import Config

    store = _store(tmp_path)
    store.put_spec("decl", SPEC, enabled=True)
    pdir = tmp_path / "plugins"
    pdir.mkdir()
    shutil.copy(EXAMPLE, pdir)
    cfg = Config()
    cfg.plugins_dir = str(pdir)

    result = plugins.load_all(cfg, store)
    assert result == {"specs": ["decl"], "plugins": ["acme"]}
    assert catalog.tool("decl") and catalog.tool("acme")


def test_repeated_calls_do_no_work(clean_catalog, loader_state, tmp_path):
    """This runs on the config-overlay path, which the service executes EVERY
    cycle. At a ten-second interval, re-importing plugin modules would be
    thousands of imports a day."""
    import shutil
    import sys

    from connector.core.runtime import Config

    store = _store(tmp_path)
    store.put_spec("decl", SPEC, enabled=True)
    pdir = tmp_path / "plugins"
    pdir.mkdir()
    shutil.copy(EXAMPLE, pdir)
    cfg = Config()
    cfg.plugins_dir = str(pdir)

    plugins.load_all(cfg, store)
    before = len(sys.modules)
    for _ in range(25):
        plugins.load_all(cfg, store)
    assert len(sys.modules) == before


def test_an_edited_spec_is_picked_up_without_a_restart(clean_catalog, loader_state,
                                                       tmp_path):
    """Otherwise the UI's save button does nothing until someone restarts."""
    import copy

    from connector.core.runtime import Config

    store = _store(tmp_path)
    store.put_spec("decl", copy.deepcopy(SPEC), enabled=True)
    plugins.load_all(Config(), store)
    assert catalog.tool("decl").label == "Declared"

    edited = copy.deepcopy(SPEC)
    edited["label"] = "Renamed"
    store.put_spec("decl", edited, enabled=True)
    plugins.load_all(Config(), store)
    assert catalog.tool("decl").label == "Renamed"


def test_disabling_a_spec_removes_it_from_the_catalog(clean_catalog, loader_state,
                                                      tmp_path):
    from connector.core.runtime import Config

    store = _store(tmp_path)
    store.put_spec("decl", SPEC, enabled=True)
    plugins.load_all(Config(), store)
    store.put_spec("decl", SPEC, enabled=False)
    plugins.load_all(Config(), store)
    assert catalog.tool("decl") is None


def test_a_broken_stored_spec_does_not_stop_the_others(clean_catalog, loader_state,
                                                       tmp_path):
    from connector.core.runtime import Config

    store = _store(tmp_path)
    store.put_spec("broken", {"spec_version": 1, "key": "broken"}, enabled=True)
    store.put_spec("decl", SPEC, enabled=True)
    assert plugins.load_all(Config(), store)["specs"] == ["decl"]


def test_no_plugins_dir_configured_loads_nothing(clean_catalog, loader_state, tmp_path):
    """The default. A plugin runs with the connector's full privileges, so
    loading them is opt-in."""
    from connector.core.runtime import Config

    cfg = Config()
    assert cfg.plugins_dir == ""
    assert plugins.load_all(cfg, _store(tmp_path)) == {"specs": [], "plugins": []}


def test_a_supplied_telemetry_gets_a_flag_the_runner_can_gate_on(clean_catalog):
    """Without one it would appear in the UI, be ticked, and never collect."""
    plugins.load_file(EXAMPLE)
    assert catalog.telemetry("acme", "alerts").cli_flag == "acme_alerts"
