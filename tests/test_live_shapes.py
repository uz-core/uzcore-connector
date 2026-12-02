"""Names that already exist in a deployed database.

Everything here is a STRING that a running connector has written down: a
`tool_type` in the `connectors` table, a `telemetry` in
`connector_telemetries`, a `Field.key` inside `options_json`, a watermark row
in the outbox. None of them is checked at import, and renaming any one of them
fails OPEN INTO SILENCE -- there are three separate log-and-continue paths:

  * Config.overlay_store  "config store holds unknown tool_type %r; ignoring"
  * scheduler._apply_store "config store enables unknown telemetry %s/%s"
  * the per-Field skip when a stored value is missing

so a renamed key leaves the live connector with zero sources enabled and zero
source configuration, logging three warnings, reporting `sent=0` every cycle,
and looking entirely healthy. No other test catches it, because every other
test builds its own store from the current catalog and therefore agrees with
whatever the catalog now says.

The values below were read from the deployment on 2026-08-21.
"""
from __future__ import annotations

import pytest

from connector.core import catalog
from connector.core.store import ConfigStore, ConnectorRow

# Configured in the live `connectors` table.
LIVE_TOOLS = ("wazuh", "soar")
# Enabled in the live `connector_telemetries` table.
LIVE_TELEMETRIES = (("wazuh", "alerts"), ("wazuh", "assets"),
                    ("soar", "cases"), ("soar", "alerts"))
# Rows in the live outbox `watermark` table.
LIVE_WATERMARKS = ("soar", "soar-alerts", "soar-alerts:floor", "soar-alerts:lastrun",
                   "soar:lastrun", "wazuh-assets:lastrun", "fast-sources:lastrun",
                   "outbox:prune:lastrun")


@pytest.mark.parametrize("tool_key", LIVE_TOOLS)
def test_a_configured_tool_still_exists(tool_key):
    assert catalog.tool(tool_key) is not None, (
        f"{tool_key!r} has a row in the live connectors table; removing or "
        f"renaming it orphans that row and its stored credentials")


@pytest.mark.parametrize("tool_key,tel_key", LIVE_TELEMETRIES)
def test_an_enabled_telemetry_still_exists(tool_key, tel_key):
    assert catalog.telemetry(tool_key, tel_key) is not None, (
        f"{tool_key}/{tel_key} is enabled in the live store; renaming it turns "
        f"that source off with a warning and nothing else")


@pytest.mark.parametrize("key", LIVE_WATERMARKS)
def test_a_live_watermark_key_is_still_produced(key):
    """A cadence stamp or read position that changes name is not an error: the
    old row is simply never read again. For `soar-alerts:floor` that restarts a
    ~20k-alert backfill; for a `:lastrun` the watermark is gone, so
    resolve_since starts at *now* and new alerts stop being reported."""
    produced = {catalog.lastrun_key(t.key, x.key) for t, x in catalog.telemetries()}
    # adapter-name watermarks and the two loop-owned keys
    produced |= {"soar", "soar-alerts", "soar-alerts:floor", "outbox:prune:lastrun"}
    from connector.core import scheduler

    produced |= {scheduler._FAST_LASTRUN_KEY, scheduler._PRUNE_LASTRUN_KEY,
                 scheduler._SOAR_ALERT_FLOOR_KEY, scheduler._SOAR_ALERT_LASTRUN_KEY,
                 scheduler._SOAR_LASTRUN_KEY, scheduler._ASSET_LASTRUN_KEY}
    assert key in produced, f"nothing produces the live watermark key {key!r} any more"


def test_stored_option_keys_still_map_to_config(tmp_path):
    """`Field.key` is the key inside options_json on a live row. Renaming one
    orphans the stored value: overlay_store looks it up, finds nothing, and
    skips -- so the setting reverts to its default with no error."""
    store = ConfigStore(str(tmp_path / "cfg.db"))
    # the option keys a live wazuh row carries
    options = {"index": "wazuh-alerts-*", "inventory_index": "custom-inventory-*",
               "vuln_index": "custom-vulns-*", "tz_offset_hours": 5}
    store.upsert(ConnectorRow(tool_type="wazuh", name="W", url="https://w:9200",
                              username="u", password="p", configured=True,
                              enabled=True, options=options))
    tool = catalog.tool("wazuh")
    known = {f.key for f in tool.fields}
    orphaned = sorted(set(options) - known)
    assert not orphaned, f"stored option keys with no catalog Field: {orphaned}"

    from connector.config import Config

    cfg = Config().overlay_store(store)
    assert cfg.wazuh_inventory_index == "custom-inventory-*"
    assert cfg.wazuh_vuln_index == "custom-vulns-*"


def test_the_live_store_shape_switches_its_sources_on(tmp_path):
    """End to end: a store holding exactly what the deployment holds must
    enable exactly those four telemetries."""
    import types

    from connector.config import Config
    from connector.core import scheduler

    store = ConfigStore(str(tmp_path / "cfg.db"))
    store.upsert(ConnectorRow(tool_type="wazuh", name="W", url="https://w:9200",
                              username="u", password="p", configured=True, enabled=True))
    store.upsert(ConnectorRow(tool_type="soar", name="S",
                              url="http://s/api/organization/cases",
                              api_key="k", configured=True, enabled=True))
    for tool_key, tel_key in LIVE_TELEMETRIES:
        store.set_telemetry(tool_key, tel_key, True)

    args = types.SimpleNamespace(config=None, since=None, no_store=False, store=True,
                                 incidents=None)
    for _, tel in catalog.telemetries():
        setattr(args, tel.cli_flag, False)
    turned_on = scheduler._apply_store(Config(), args, store)

    assert sorted(turned_on) == sorted(f"{t}/{x}" for t, x in LIVE_TELEMETRIES)
    for tool_key, tel_key in LIVE_TELEMETRIES:
        flag = catalog.telemetry(tool_key, tel_key).cli_flag
        assert getattr(args, flag) is True, f"{tool_key}/{tel_key} did not switch on"
