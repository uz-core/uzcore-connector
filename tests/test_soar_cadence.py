"""The SOAR re-poll cadence: how often `--loop` re-reads the case list, and what
`since` it passes when it does.

Nothing tells the connector a SOAR case changed, so re-collecting on a timer IS
the update mechanism. Two things have to be right for that to work without
either missing an update or hammering the source:

  * cadence -- the SOAR API has no date filter, so every poll walks every page.
    It gets its own interval instead of riding the 60s alert loop.
  * `since` -- incremental most cycles, but None (full scan) periodically, and
    None on a cold start. A cold start that began at *now* would report zero
    cases, which is the right default for high-volume alerts and the wrong one
    for a few dozen cases.

No network: the CLI helpers are called directly against a temp outbox.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from connector.core.scheduler import resolve_instances
from connector.cli import (_FAST_LASTRUN_KEY, _PRUNE_LASTRUN_KEY,
                           _SOAR_ALERT_LASTRUN_KEY, _SOAR_LASTRUN_KEY,
                           _loop_schedule, _snapshot_due)
from connector.adapters.soar.client import iso_utc
from connector.core.runtime import Config, Runtime

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture()
def rt(tmp_path):
    cfg = Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key", schemas_dir=str(REPO / "connector" / "schemas"),
                 outbox_path=str(tmp_path / "outbox.db"))
    runtime = Runtime(cfg)
    yield runtime
    runtime.close()


# ------------------------------------------------------------------ cadence gate
def test_soar_is_due_on_a_cold_start(rt):
    assert _snapshot_due(rt, _SOAR_LASTRUN_KEY, 300) is True


def test_soar_is_not_due_again_inside_its_interval(rt):
    rt.outbox.set_watermark(_SOAR_LASTRUN_KEY, str(time.time()))
    assert _snapshot_due(rt, _SOAR_LASTRUN_KEY, 300) is False


def test_soar_is_due_again_after_its_interval(rt):
    rt.outbox.set_watermark(_SOAR_LASTRUN_KEY, str(time.time() - 301))
    assert _snapshot_due(rt, _SOAR_LASTRUN_KEY, 300) is True



def test_a_corrupt_lastrun_stamp_fails_open(rt):
    """Better a redundant poll (dedup absorbs it) than a source silently never
    read again."""
    rt.outbox.set_watermark(_SOAR_LASTRUN_KEY, "not-a-number")
    assert _snapshot_due(rt, _SOAR_LASTRUN_KEY, 300) is True


# ------------------------------------------------------------------ since selection





# ------------------------------------------------------------------ defaults

# ------------------------------------------------------------------ the loop tick
# A gate can only be evaluated once per tick, so the tick is the floor on every
# cadence. It has to be the fastest cadence in play or a short per-source
# interval is silently rounded up to the base one -- which is exactly the bug
# these tests exist to prevent regressing.

class _Args:
    def __init__(self, **kw):
        for name in ("soar", "soar_cases", "soar_alerts", "wazuh_assets",
                     "copilot_assets", "incidents", "wazuh", "copilot",
                     "wazuh_alerts", "copilot_alerts"):
            setattr(self, name, kw.get(name, False))


def _tick(args, cfg) -> int:
    return max(1, min(seconds for _, seconds in _loop_schedule(args, cfg)))






def test_base_sources_keep_their_own_cadence_when_the_tick_is_faster(rt):
    """Gating them is what stops a 10s SOAR poll from also polling Wazuh and the
    alert adapters every 10s."""
    assert _snapshot_due(rt, _FAST_LASTRUN_KEY, 60) is True
    rt.outbox.set_watermark(_FAST_LASTRUN_KEY, str(time.time()))
    assert _snapshot_due(rt, _FAST_LASTRUN_KEY, 60) is False    # next 10s tick
    rt.outbox.set_watermark(_FAST_LASTRUN_KEY, str(time.time() - 61))
    assert _snapshot_due(rt, _FAST_LASTRUN_KEY, 60) is True     # a minute later


# ------------------------------------------------------------------ --soar = both
# `--soar` collects BOTH SOAR telemetries; the split flags target one. Cases and
# alerts then run on different cadences, because only the alert endpoint has a
# server-side date filter.
#
# These assert through `resolve_instances`, which is what the runner actually
# calls. They used to assert two `_soar_*_on` helpers that NO production code
# called -- so `--soar` collected nothing while these tests stayed green.

def _telemetries(**flags):
    """What one invocation would collect, as {tool: {telemetry, ...}}."""
    out = {}
    for inst in resolve_instances(Config(), _Args(**flags), None):
        out[inst.tool_type] = set(inst.telemetries)
    return out


def test_soar_turns_on_both_telemetries():
    assert _telemetries(soar=True) == {"soar": {"cases", "alerts"}}


def test_split_flags_target_one_telemetry_each():
    assert _telemetries(soar_cases=True) == {"soar": {"cases"}}
    assert _telemetries(soar_alerts=True) == {"soar": {"alerts"}}


def test_no_soar_flag_turns_on_neither():
    assert _telemetries() == {}


def test_a_tool_key_that_is_a_telemetry_flag_is_not_an_umbrella():
    """`--copilot` is CoPilot's CASES flag, not a CoPilot umbrella. Reading it
    as one would silently start collecting assets and alerts nobody asked for --
    an asset snapshot is a full estate scan."""
    assert _telemetries(copilot=True) == {"copilot": {"cases"}}



# ------------------------------------------------------------------ created_after guard
# `created_after=garbage` answers HTTP 200 with zero items and total_estimate
# null -- so a malformed watermark reports nothing at all, silently, forever.

def test_a_usable_watermark_is_normalized_to_utc():
    assert iso_utc("2026-07-30T11:39:17Z").startswith("2026-07-30T11:39:17")
    assert iso_utc("2026-07-30T16:39:17+05:00").startswith("2026-07-30T11:39:17")


def test_an_unparseable_watermark_yields_no_filter_rather_than_an_empty_read():
    assert iso_utc("garbage") is None
    assert iso_utc("") is None
    assert iso_utc(None) is None


def test_a_naive_watermark_is_read_as_utc():
    """It filters created_at, which the SOAR reports in real UTC."""
    assert iso_utc("2026-07-30T11:39:17") == "2026-07-30T11:39:17.000000Z"


def test_filters_are_resent_on_every_cursor_page():
    """The cursor encodes position, not the predicate; dropping the filter on
    page 2 would silently widen the read back to the whole store."""
    import inspect

    from connector.adapters.soar.client import SoarClient
    src = inspect.getsource(SoarClient.iter_items)
    assert src.count("**extra") == 2      # initial params AND the cursor params


# ------------------------------------------------------------------ no --since
# The operator asked for one thing: run it, and it collects everything. Neither
# telemetry may require a --since.

def test_cases_are_always_read_in_full():
    """Never watermark-filtered: a dozen cases, and an edit moves no timestamp
    the server can filter on, so the only safe read is all of them.

    Asserted against the catalog rather than by grepping the runner's source:
    the collection mode is declared data now, which is both the real source of
    truth and something a user-supplied adapter has to declare too."""
    from connector.core import catalog

    assert catalog.telemetry("soar", "cases").mode == "full_scan"
    assert catalog.telemetry("copilot", "cases").mode == "full_scan", \
        "CoPilot cases carry no updated_at; a since filter would drop transitions"


def test_every_telemetry_declares_a_known_mode():
    from connector.core import catalog

    for tool, tel in catalog.telemetries():
        assert tel.mode in ("incremental", "full_scan", "snapshot", "backfill"), \
            f"{tool.key}/{tel.key} declares mode={tel.mode!r}"


def test_snapshots_do_not_advance_a_read_position():
    """An inventory is point-in-time state; there is no position to advance."""
    from connector.core import catalog

    for tool, tel in catalog.telemetries():
        if tel.mode == "snapshot":
            assert tel.advance_watermark is False, f"{tool.key}/{tel.key}"


def test_the_lastrun_map_is_derived_not_hand_written():
    """It used to be a literal dict in service.py duplicating cli.py constants,
    where an unknown pair cleared EVERY watermark."""
    import inspect

    from connector.core import catalog
    from connector import service

    from connector.core import instances as instancelib

    assert not hasattr(service, "_LASTRUN_BY_TELEMETRY")
    # Still derived, one hop further along: "collect now" addresses a CONNECTOR,
    # so it asks that instance for its gate and the instance asks the catalog.
    assert "lastrun_key" in inspect.getsource(service.CollectorService._execute)
    assert "catalog.lastrun_key" in inspect.getsource(instancelib.Instance.lastrun_key)
    # and the derived values still match the keys already in production outboxes
    assert catalog.lastrun_key("soar", "cases") == "soar:lastrun"
    assert catalog.lastrun_key("wazuh", "assets") == "wazuh-assets:lastrun"
    assert catalog.lastrun_key("wazuh", "alerts") == "fast-sources:lastrun"
    # An instance passes the persisted names through untouched...
    soar = instancelib.implicit(Config(), "soar")
    assert soar.lastrun_key("cases") == "soar:lastrun"
    # ...except the SHARED base-cadence gate, which has to be per connector or
    # the first instance to stamp it starves every other one for an interval.
    assert instancelib.implicit(Config(), "wazuh").lastrun_key("alerts") \
        != instancelib.implicit(Config(), "copilot").lastrun_key("alerts")



def test_alert_gate_is_independent_of_the_case_gate(rt):
    """They share an interval, not a stamp: one running must not skip the other."""
    rt.outbox.set_watermark(_SOAR_LASTRUN_KEY, str(time.time()))
    assert _snapshot_due(rt, _SOAR_ALERT_LASTRUN_KEY, 10) is True


def test_a_stale_backfill_flag_is_cleared_so_the_walk_resumes(rt, caplog):
    """Outboxes written by the latching version carry backfilled=1. Left alone,
    that connector re-reads only the boundary alerts forever. Startup must clear
    it rather than requiring the operator to know about a watermark row."""
    from connector.cli import (_SOAR_ALERT_DONE_KEY, _SOAR_ALERT_FLOOR_KEY,
                               _collect_soar_alerts)

    rt.outbox.set_watermark(_SOAR_ALERT_DONE_KEY, "1")
    rt.outbox.set_watermark(_SOAR_ALERT_FLOOR_KEY, "2026-06-10T04:19:25.133367Z")

    class _Adapter:
        name = "soar-alerts"
        finding_type = None
        backfill_floor = None
        backfill_next_floor = None
        backfill_done = False

        def collect(self, since=None):
            return iter(())

        def to_finding(self, raw):            # pragma: no cover - never reached
            raise AssertionError

    with caplog.at_level("WARNING"):
        _collect_soar_alerts(rt, None, _Adapter(), None)
    assert "stale" in caplog.text
    assert not rt.outbox.get_watermark(_SOAR_ALERT_DONE_KEY)
    # the floor survives, so the walk resumes where it left off
    assert rt.outbox.get_watermark(_SOAR_ALERT_FLOOR_KEY) == "2026-06-10T04:19:25.133367Z"


# ------------------------------------------------------- the collapsed cadences
# Three knobs now, not six: every event source shares poll_interval_seconds,
# both asset snapshots share asset_poll_interval_seconds, and the retention
# sweep has its own.

def test_event_sources_all_share_the_base_interval():
    cfg = Config(base_url="http://127.0.0.1:1", org_id="o", hmac_key="k",
                 poll_interval_seconds=30)
    labels = dict(_loop_schedule(_Args(soar=True, copilot=True, wazuh_alerts=True), cfg))
    assert labels == {"base": 30, "outbox-prune": cfg.outbox_prune_interval_seconds}, \
        "no source may contribute a cadence of its own any more"


def test_assets_contribute_their_own_interval():
    cfg = Config(base_url="http://127.0.0.1:1", org_id="o", hmac_key="k",
                 poll_interval_seconds=30, asset_poll_interval_seconds=86400)
    labels = dict(_loop_schedule(_Args(wazuh_assets=True), cfg))
    assert labels["assets"] == 86400
    assert dict(_loop_schedule(_Args(copilot_assets=True), cfg))["assets"] == 86400


def test_both_asset_sources_share_one_interval():
    """One knob covers Wazuh and CoPilot: the cost profile is the same and an
    operator thinks in 'how often do we snapshot the estate'."""
    cfg = Config(base_url="http://127.0.0.1:1", org_id="o", hmac_key="k")
    both = dict(_loop_schedule(_Args(wazuh_assets=True, copilot_assets=True), cfg))
    assert list(both) == ["base", "assets", "outbox-prune"]


def test_the_asset_interval_is_absent_when_no_asset_source_is_on():
    """A daily interval must not appear in the schedule and drag nothing."""
    cfg = Config(base_url="http://127.0.0.1:1", org_id="o", hmac_key="k")
    assert "assets" not in dict(_loop_schedule(_Args(soar=True), cfg))


def test_the_tick_is_the_fastest_cadence_in_play():
    """A gate is evaluated once per tick, so the tick must be the minimum or a
    short interval is silently floored."""
    cfg = Config(base_url="http://127.0.0.1:1", org_id="o", hmac_key="k",
                 poll_interval_seconds=10, asset_poll_interval_seconds=86400)
    schedule = _loop_schedule(_Args(soar=True, wazuh_assets=True), cfg)
    assert min(s for _, s in schedule) == 10


def test_the_retired_interval_fields_are_gone():
    """They were removed, not renamed: leaving them settable-but-ignored is how
    an operator configures something that silently does nothing."""
    for retired in ("soar_poll_interval_seconds", "soar_full_scan_interval_seconds",
                    "copilot_asset_poll_interval_seconds"):
        assert retired not in Config.__dataclass_fields__


def test_no_source_module_prints_to_stdout():
    """A stray `print(data)` in a client dumps whole API pages -- hostnames, IPs,
    usernames -- into stdout and the systemd journal. One did exactly that in
    soar_client.iter_items. The library must log, never print; the CLI is the
    only layer allowed to write to a terminal.
    """
    import pathlib
    import re

    library = pathlib.Path(__file__).resolve().parent.parent / "connector"
    allowed = {"cli.py", "webui.py"}          # operator-facing command output
    offenders = []
    for path in library.glob("*.py"):
        if path.name in allowed:
            continue
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if re.match(r"\s*print\(", line):
                offenders.append(f"{path.name}:{n}: {line.strip()}")
    assert offenders == [], offenders


# --- collection backpressure -------------------------------------------------

def test_collection_pauses_when_delivery_falls_behind(tmp_path):
    """The outbox is a delivery buffer, not a second copy of the source.

    Without this gate collection has no idea how far delivery is behind: two
    backfilling sources enqueued up to 1,000 alerts each per 60s cycle against a
    delivery ceiling of 1,000, and the queue reached 250,491 pending alerts --
    1.0 GiB -- in nineteen hours, every row with attempts=0.
    """
    from types import SimpleNamespace
    from connector.config import Config
    from connector.core.outbox import SqliteOutbox
    from connector.core.scheduler import _backpressured

    box = SqliteOutbox(str(tmp_path / "o.db"))
    rt = SimpleNamespace(outbox=box)
    inst = SimpleNamespace(instance_id="siem",
                           cfg=Config(outbox_max_pending_per_type=10))
    alerts = SimpleNamespace(key="alerts", finding_type="alert")
    incidents = SimpleNamespace(key="cases", finding_type="incident_report")

    assert _backpressured(rt, inst, alerts) is False

    for i in range(10):
        box.enqueue({"idempotency_key": f"a{i}", "finding_type": "alert",
                     "tier": "realtime", "body": {}}, adapter="siem-alerts",
                    instance_id="siem")
    assert _backpressured(rt, inst, alerts) is True
    # ...and an alert backlog must never stop incidents.
    assert _backpressured(rt, inst, incidents) is False


def test_backpressure_is_per_instance(tmp_path):
    """One organisation's backlog must not pause another's collection."""
    from types import SimpleNamespace
    from connector.config import Config
    from connector.core.outbox import SqliteOutbox
    from connector.core.scheduler import _backpressured

    box = SqliteOutbox(str(tmp_path / "o.db"))
    rt = SimpleNamespace(outbox=box)
    alerts = SimpleNamespace(key="alerts", finding_type="alert")
    for i in range(5):
        box.enqueue({"idempotency_key": f"a{i}", "finding_type": "alert",
                     "tier": "realtime", "body": {}}, adapter="x",
                    instance_id="org-a")
    cfg = Config(outbox_max_pending_per_type=5)
    assert _backpressured(rt, SimpleNamespace(instance_id="org-a", cfg=cfg), alerts) is True
    assert _backpressured(rt, SimpleNamespace(instance_id="org-b", cfg=cfg), alerts) is False


def test_backpressure_can_be_disabled(tmp_path):
    from types import SimpleNamespace
    from connector.config import Config
    from connector.core.outbox import SqliteOutbox
    from connector.core.scheduler import _backpressured

    box = SqliteOutbox(str(tmp_path / "o.db"))
    for i in range(20):
        box.enqueue({"idempotency_key": f"a{i}", "finding_type": "alert",
                     "tier": "realtime", "body": {}}, adapter="x", instance_id="s")
    rt = SimpleNamespace(outbox=box)
    inst = SimpleNamespace(instance_id="s", cfg=Config(outbox_max_pending_per_type=0))
    assert _backpressured(rt, inst, SimpleNamespace(key="alerts", finding_type="alert")) is False
