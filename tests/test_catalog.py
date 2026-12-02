"""The catalog is the contract between the UI, the store and the runner.

If it drifts from the adapters, the UI will cheerfully save a configuration that
explodes at collect time -- hours later, in a daemon, where nobody is watching.
These tests are the thing that stops that.
"""
from __future__ import annotations

import argparse
import inspect

import pytest

from connector.core import catalog
from connector.cli import main as cli_main  # noqa: F401  (ensures the module imports)
from connector.models import FindingType
from connector.core.runtime import Config, _SECRET_FIELDS


def _all_fields():
    for tool in catalog.TOOLS.values():
        for f in tool.fields:
            yield tool, f


def _all_telemetries():
    for tool in catalog.TOOLS.values():
        for tel in tool.telemetries.values():
            yield tool, tel


# ------------------------------------------------------------------ adapters
@pytest.mark.parametrize("tool,tel", list(_all_telemetries()),
                         ids=lambda x: getattr(x, "key", ""))
def test_every_telemetry_resolves_to_a_real_adapter(tool, tel):
    cls = tel.load()
    assert hasattr(cls, "collect") and hasattr(cls, "to_finding")
    assert hasattr(cls, "from_config"), f"{cls.__name__} must be constructible from Config"


@pytest.mark.parametrize("tool,tel", list(_all_telemetries()),
                         ids=lambda x: getattr(x, "key", ""))
def test_declared_finding_type_matches_the_adapter(tool, tel):
    """The UI shows the operator which telemetry a checkbox produces. If that
    label disagrees with what the adapter emits, the UI is lying."""
    cls = tel.load()
    assert cls.finding_type == FindingType(tel.finding_type)


# Adapters deliberately outside the catalog, with the reason. Anything else
# found under connector/adapters/<tool>/ must be listed there.
_UNCATALOGUED = {
    # takes a file path, not a stored connector, so there is nothing for the UI
    # to configure and no cadence to gate it on
    "FileIncidentReportAdapter",
    # built per spec at runtime; its catalog entry is created by register_spec
    "DeclarativeAdapter",
}


def _discovered_adapter_classes():
    """Every adapter class shipped under connector/adapters/<tool>/.

    Discovered rather than listed. The old version of this test hard-coded the
    seven built-ins, so the way it failed for a NEW adapter was by someone
    remembering to add it -- which is the same failure it exists to catch.
    """
    import importlib
    import inspect
    import pathlib as _pl

    root = _pl.Path(__file__).resolve().parent.parent / "connector" / "adapters"
    found = {}
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root)
        if len(rel.parts) < 2 or path.name == "__init__.py":
            continue                                # shared support modules
        mod = importlib.import_module(
            "connector.adapters." + ".".join(rel.with_suffix("").parts))
        for name, obj in vars(mod).items():
            if (inspect.isclass(obj) and obj.__module__ == mod.__name__
                    and all(hasattr(obj, a) for a in
                            ("name", "finding_type", "collect", "to_finding"))):
                found[name] = obj
    return found


def test_every_shipped_adapter_is_in_the_catalog():
    """An adapter nobody adds to the catalog is invisible to the UI, cannot be
    enabled, and has no cadence gate -- it looks like a silent no-op."""
    discovered = _discovered_adapter_classes()
    assert discovered, "no adapter classes discovered -- the walk is broken"
    listed = {tel.load() for _, tel in _all_telemetries()}
    missing = {n: c for n, c in discovered.items()
               if c not in listed and n not in _UNCATALOGUED}
    assert not missing, (
        f"shipped but not in the catalog: {sorted(missing)}. Add a Telemetry "
        f"for it, or name it in _UNCATALOGUED with the reason.")


def test_the_discovery_walk_finds_the_known_adapters():
    """Guards the guard: if the walk silently found nothing, the test above
    would pass for every possible mistake."""
    found = set(_discovered_adapter_classes())
    for expected in ("WazuhAlertAdapter", "SoarAlertAdapter", "CopilotAlertAdapter",
                     "WazuhAssetInventoryAdapter", "CopilotAssetInventoryAdapter",
                     "SoarIncidentAdapter", "CopilotIncidentAdapter"):
        assert expected in found, f"{expected} was not discovered"


# ------------------------------------------------------------------- fields
@pytest.mark.parametrize("tool,f", list(_all_fields()),
                         ids=lambda x: getattr(x, "key", ""))
def test_every_field_maps_to_a_real_config_attribute(tool, f):
    """A typo here writes a value nothing ever reads -- the operator configures
    something and it silently does nothing."""
    if not f.config_field:
        return
    assert f.config_field in Config.__dataclass_fields__, \
        f"{tool.key}.{f.key} -> unknown Config field {f.config_field!r}"


@pytest.mark.parametrize("tool,f", list(_all_fields()),
                         ids=lambda x: getattr(x, "key", ""))
def test_cadence_fields_exist(tool, f):
    for _, tel in _all_telemetries():
        assert tel.cadence_field in Config.__dataclass_fields__


def test_secret_fields_are_declared_as_password_inputs():
    """Anything the Config masks in its repr must not render as a plain text box."""
    for tool, f in _all_fields():
        if f.config_field in _SECRET_FIELDS:
            assert f.kind == catalog.PASSWORD, f"{tool.key}.{f.key} is a secret"


def test_required_fields_match_what_the_clients_actually_demand():
    """Each tool's required set must cover every field whose absence raises at
    construction. Under-declaring means the UI saves a config that dies later."""
    must_have = {
        "wazuh": {"url", "username", "password"},
        "soar": {"url", "api_key"},
        "copilot": {"url", "username", "password", "customer_code"},
    }
    for key, expected in must_have.items():
        declared = {f.key for f in catalog.TOOLS[key].fields if f.required}
        assert declared == expected, f"{key}: declared {declared}, expected {expected}"


def test_verify_tls_is_inverted_exactly_once_per_tool():
    """The UI asks 'verify TLS?'; Config stores '*_insecure'. Getting the
    polarity wrong fails OPEN -- it would disable verification while the box
    stays ticked."""
    for tool in catalog.TOOLS.values():
        inverted = [f for f in tool.fields if f.invert]
        assert len(inverted) == 1 and inverted[0].key == "verify_tls"
        assert inverted[0].config_field.endswith("_insecure")


def test_defaults_are_safe():
    for tool in catalog.TOOLS.values():
        verify = next(f for f in tool.fields if f.key == "verify_tls")
        assert verify.default is True, f"{tool.key} must verify TLS by default"


# --------------------------------------------------------------- CLI mapping
def _built_parser(suppress=False):
    """The real argparse parser the flags are generated into."""
    import argparse

    import connector.cli as cli

    parser = argparse.ArgumentParser()
    cli._add_telemetry_flags(parser, suppress=suppress)
    return parser


def test_every_telemetry_maps_to_a_real_cli_flag():
    """Enabling a telemetry in the UI switches on the corresponding flag, so the
    stored path and the flag path are the same code. A flag that does not exist
    would silently collect nothing.

    This inspects the BUILT parser rather than grepping `cli.main`'s source: a
    text search passes on a flag that appears in a comment or a help string and
    is never registered, and it cannot see flags that are generated.
    """
    dests = {a.dest for a in _built_parser()._actions}
    flags = set()
    for _, tel in _all_telemetries():
        assert tel.cli_flag, "every telemetry needs a cli_flag"
        assert tel.cli_flag in dests, f"{tel.cli_flag} has no argparse flag"
        flags.add(tel.cli_flag)
    assert len(flags) == len(list(_all_telemetries())), "cli_flags must be unique"


def test_a_supplied_tool_gets_a_flag_without_touching_the_cli():
    """The point of generating them: a tool registered at runtime is gated by
    the runner on `getattr(args, tel.cli_flag)`, so it needs a flag, and nobody
    can add one to argparse for a tool that did not exist at build time."""
    from connector.adapters import declarative

    declarative.register_spec({
        "spec_version": 1, "key": "flagtest", "label": "Flag Test",
        "telemetry": {"key": "alerts", "label": "A", "finding_type": "alert"},
        "fetch": {"path": "/a", "id_path": "id"}, "map": {"title": {"path": "n"}}})
    try:
        dests = {a.dest for a in _built_parser()._actions}
        assert "flagtest_alerts" in dests
    finally:
        declarative.unregister_spec("flagtest")


def test_generated_flags_carry_the_telemetry_help():
    """The help text describes the telemetry, so it belongs on the telemetry --
    not duplicated into argparse where it drifts."""
    by_dest = {a.dest: a.help for a in _built_parser()._actions}
    for _, tel in _all_telemetries():
        if tel.help:
            assert by_dest[tel.cli_flag] == tel.help


def test_catalog_is_json_serialisable_without_secrets():
    import json
    blob = json.dumps(catalog.to_json())
    assert "config_field" not in blob      # internal mapping stays server-side
    assert "adapter" not in blob           # no import paths leaked to the browser


# ------------------------------------------------- the runner is catalog-driven
# The catalog's own docstring promised "adding a tool means adding an entry here
# and nothing else". That was false: cli.py hardcoded 16 named-class call sites
# and never called Telemetry.load(). These tests hold the promise true.

def test_the_runner_names_no_adapter_class():
    """Only the file adapter, which is CLI-only (it takes a path, not a stored
    connector). Everything else must resolve through the catalog."""
    import inspect

    from connector import cli

    src = inspect.getsource(cli)
    named = [n for n in ("WazuhAlertAdapter", "WazuhAssetInventoryAdapter",
                         "SoarIncidentAdapter", "SoarAlertAdapter",
                         "CopilotIncidentAdapter", "CopilotAssetInventoryAdapter",
                         "CopilotAlertAdapter") if n in src]
    assert named == [], f"cli.py still names adapter classes: {named}"


def test_the_runner_resolves_adapters_through_the_catalog():
    import inspect

    from connector import cli

    assert "tel.load()" in inspect.getsource(cli)


@pytest.mark.parametrize("tool,tel", list(_all_telemetries()),
                         ids=lambda x: getattr(x, "key", ""))
def test_every_telemetry_declares_how_it_is_collected(tool, tel):
    """mode/lastrun_key/advance_watermark replace what used to be seven
    hand-written blocks. A user-supplied adapter has to declare them too."""
    assert tel.mode in ("incremental", "full_scan", "snapshot", "backfill")
    assert isinstance(tel.advance_watermark, bool)
    assert catalog.lastrun_key(tool.key, tel.key)


def test_lastrun_keys_match_the_ones_already_in_production_outboxes():
    """These strings are persisted watermark rows on live deployments. Deriving
    them must not rename them, or every source re-runs once on upgrade."""
    assert catalog.lastrun_key("soar", "cases") == "soar:lastrun"
    assert catalog.lastrun_key("soar", "alerts") == "soar-alerts:lastrun"
    assert catalog.lastrun_key("wazuh", "assets") == "wazuh-assets:lastrun"
    assert catalog.lastrun_key("copilot", "assets") == "copilot-assets:lastrun"
    for pair in (("wazuh", "alerts"), ("copilot", "cases"), ("copilot", "alerts")):
        assert catalog.lastrun_key(*pair) == catalog.FAST_LASTRUN_KEY


def test_an_unknown_telemetry_raises_rather_than_widening():
    """The old literal map fell through to clearing EVERY watermark, so one bad
    name force-ran every other source."""
    with pytest.raises(KeyError):
        catalog.lastrun_key("nosuchtool", "cases")


# --- registration of operator-supplied tools --------------------------------

@pytest.fixture
def clean_catalog():
    """Registration mutates module state; put it back."""
    before = dict(catalog.TOOLS)
    yield
    catalog.TOOLS.clear()
    catalog.TOOLS.update(before)


def _supplied(key="acme", provenance=catalog.DECLARATIVE):
    return catalog.Tool(key=key, label="ACME SIEM", description="supplied",
                        provenance=provenance)


def test_a_supplied_tool_joins_the_catalog(clean_catalog):
    catalog.register(_supplied())
    assert catalog.tool("acme") is not None
    assert [t for t in catalog.to_json() if t["key"] == "acme"][0]["provenance"] == "declarative"


def test_built_in_tools_report_their_provenance():
    assert all(t["provenance"] == "built-in" for t in catalog.to_json())


@pytest.mark.parametrize("key", ["wazuh", "soar", "copilot"])
def test_a_supplied_tool_cannot_shadow_a_built_in(clean_catalog, key):
    """Config fields map onto flat `Config` attributes BY NAME, so a spec that
    took a built-in's key would inherit that tool's stored URL and credentials
    and could aim them anywhere. This refusal is the whole defence."""
    with pytest.raises(ValueError, match="built-in"):
        catalog.register(_supplied(key=key))
    assert catalog.tool(key).provenance == catalog.BUILT_IN


def test_registration_requires_declared_provenance(clean_catalog):
    with pytest.raises(ValueError, match="provenance"):
        catalog.register(catalog.Tool(key="acme", label="x", description=""))


@pytest.mark.parametrize("key", ["", "../etc", "a b", "a/b", "a.b"])
def test_a_supplied_tool_key_must_be_a_plain_identifier(clean_catalog, key):
    """The key reaches file paths and store rows; keep it boring."""
    with pytest.raises(ValueError):
        catalog.register(_supplied(key=key))


def test_built_ins_cannot_be_unregistered(clean_catalog):
    with pytest.raises(ValueError):
        catalog.unregister("wazuh")
    assert catalog.tool("wazuh") is not None


def test_a_supplied_tool_can_be_removed(clean_catalog):
    catalog.register(_supplied())
    catalog.unregister("acme")
    assert catalog.tool("acme") is None
    assert catalog.tool("acme") is None


def test_no_module_uses_a_name_it_does_not_import():
    """Trimming imports has twice left a name behind that only a rarely-called
    branch reached: `cmd_serve` lost `Path`, and `connector status` lost
    `adapterlib` and raised NameError on any outbox holding an ISO watermark.
    Neither showed up as a test failure, because no test walked that line.

    pyflakes reads every branch, so it catches the whole class at once.
    """
    import subprocess
    import sys
    from pathlib import Path as _Path

    root = _Path(__file__).resolve().parent.parent
    try:
        proc = subprocess.run([sys.executable, "-m", "pyflakes", str(root / "connector")],
                              capture_output=True, text=True, timeout=120)
    except FileNotFoundError:                       # pragma: no cover
        pytest.skip("pyflakes not installed")
    if "No module named" in proc.stderr:
        pytest.skip("pyflakes not installed")

    undefined = [l for l in proc.stdout.splitlines() if "undefined name" in l]
    assert undefined == [], "undefined names:\n" + "\n".join(undefined)
