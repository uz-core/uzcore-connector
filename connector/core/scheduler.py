"""The collection loop: what to collect, when, and in what order.

Extracted from `cli.py`, which is an entry point and not the place a daemon
should be reaching into. `service.py` used to import three PRIVATE functions
from `cli` and synthesise argparse-shaped `args` to call them -- a real import
cycle, and it coupled the long-running service to the command line's argv
model. Both entry points now depend on this module and neither depends on the
other.

The cadence keys below are load-bearing NAMES, not just constants: they are
rows in the live outbox's watermark table. Renaming one resets whatever it
tracks -- for `soar-alerts:floor` that means re-walking ~20k alerts of history,
and for a `:lastrun` it means `resolve_since` starts at *now*, so the connector
silently stops reporting until the backfill wraps around.
"""
from __future__ import annotations

import logging
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from ..core import catalog, instances as instancelib
from ..core.runtime import Config, Runtime
from ..core.store import ConfigStore

log = logging.getLogger(__name__)


# Loop-mode cadence gates for the (daily) asset snapshots, stored in the outbox
# watermark table alongside the per-adapter `since` values. One key per source:
# the two snapshots run on independent cadences and must not gate each other.
_ASSET_LASTRUN_KEY = "wazuh-assets:lastrun"
_COPILOT_ASSET_LASTRUN_KEY = "copilot-assets:lastrun"
# The SOAR re-polls on its own (slower) cadence, and periodically ignores its
# watermark for a full re-scan. Same mechanism, two more keys.
_SOAR_LASTRUN_KEY = "soar:lastrun"
# How far back the alert backfill has walked. Persisted so a fresh install works
# its way through ~20k of history a chunk per cycle with no --since.
#
# ONLY the floor is stored. Completion is re-derived from the source every cycle
# instead: an earlier version latched a "backfilled" flag, and one empty pass
# then stopped the walk permanently -- 101 boundary alerts re-read forever while
# 19,584 were never reported. `_SOAR_ALERT_DONE_KEY` is retained solely so the
# stale flag can be cleared from outboxes written by that version.
_SOAR_ALERT_LASTRUN_KEY = "soar-alerts:lastrun"
_SOAR_ALERT_FLOOR_KEY = "soar-alerts:floor"
_SOAR_ALERT_DONE_KEY = "soar-alerts:backfilled"
_PRUNE_LASTRUN_KEY = "outbox:prune:lastrun"
# The sources that run on the base poll_interval_seconds share one gate: they
# have always run together on every cycle, and gating them keeps that true now
# that the loop can tick faster than they do.
_FAST_LASTRUN_KEY = "fast-sources:lastrun"


def _open_store(cfg: Config, args) -> "ConfigStore | None":
    """The config store, if this deployment uses one.

    Absent file and no --store means the pure flag/env deployment that existed
    before the admin UI, which must keep working untouched.
    """
    if getattr(args, "no_store", False):
        return None
    if not getattr(args, "store", False) and not Path(cfg.config_db_path).exists():
        return None
    return ConfigStore(cfg.config_db_path)


def _apply_store(cfg: Config, args, store) -> list:
    """Overlay stored connector config and switch on the flags it enables.

    Deliberately expressed as flags rather than a second collection path: a
    telemetry ticked in the UI sets exactly the flag the operator would have
    passed, so store-driven runs go through the same cadence gates, watermarks
    and backfill logic that are already tested and in production. Flags passed
    on the command line still win -- they can add, never be removed.
    """
    # Supplied adapters join the catalog BEFORE the overlay, or their saved
    # connection settings have nowhere to land.
    from ..adapters import plugins

    # ...but `load_all` reads cfg.plugins_dir, and the overlay is what applies
    # the operator's value. Applying that one setting first is why the UI's
    # "Plugins directory" does anything at all: every reload rebuilds cfg from
    # scratch, so before this the stored value was written after the only read
    # of it and the field had never once taken effect.
    plugins_dir = store.settings().get("plugins_dir", "")
    if plugins_dir:
        cfg.plugins_dir = plugins_dir
    plugins.load_all(cfg, store)
    cfg.overlay_store(store)
    turned_on = []
    for row in store.enabled_telemetries():
        tel = catalog.telemetry(row.tool_type, row.telemetry)
        if tel is None or not tel.cli_flag:
            log.warning("config store enables unknown telemetry %s/%s; ignoring",
                        row.tool_type, row.telemetry)
            continue
        if not getattr(args, tel.cli_flag, False):
            setattr(args, tel.cli_flag, True)
            turned_on.append(f"{row.tool_type}/{row.telemetry}")
    return turned_on


def resolve_instances(cfg: Config, args, store) -> list:
    """Which connectors this invocation collects from, and under whose org.

    Two shapes, and they must produce the same kind of answer:

    * with a config store, the operator's connectors -- possibly several of one
      tool, each with its own source credentials and its own platform org;
    * without one, the flag/env deployment that predates the admin UI, which
      implies exactly one instance per tool, the tool's own.

    A telemetry flag passed on the command line applies to EVERY configured
    instance of that tool. `--soar` on a two-org deployment means both Updive
    SOARs, because narrowing to one is what `--instance` is for.
    """
    wanted = getattr(args, "instance", "") or ""
    if store is None:
        by_tool: dict = {}
        for tool, tel in catalog.telemetries():
            if _telemetry_flagged(args, tool, tel):
                by_tool.setdefault(tool.key, []).append(tel.key)
        out = [instancelib.implicit(cfg, key, tuple(tels))
               for key, tels in by_tool.items()]
    else:
        # Flags add telemetries the store did not enable; they never remove one.
        out = []
        for inst in instancelib.from_store(cfg, store):
            tool = inst.tool
            extra = () if tool is None else tuple(
                k for k, tel in tool.telemetries.items()
                if _telemetry_flagged(args, tool, tel) and k not in inst.telemetries)
            out.append(replace(inst, telemetries=inst.telemetries + extra)
                       if extra else inst)
    if wanted:
        out = [i for i in out if i.instance_id == wanted]
        if not out:
            log.warning("no enabled connector with instance id %r", wanted)
    return [i for i in out if i.telemetries]


def _telemetry_flagged(args, tool, tel) -> bool:
    """Did the command line ask for this telemetry?

    Two ways. Its own generated flag (`--soar-cases`), or a tool-wide UMBRELLA
    flag named after the tool key (`--soar`), which means every telemetry the
    tool has.

    The umbrella is recognised only when the tool key is not itself some
    telemetry's flag -- `--copilot` is CoPilot's *cases* flag, not a CoPilot
    umbrella, and widening it would start collecting assets and alerts nobody
    asked for.

    This used to be two hand-written `_soar_*_on` helpers that PRODUCTION CODE
    NEVER CALLED: only the tests did, so `connector run --soar` quietly
    collected nothing while the tests went on asserting the rule it no longer
    implemented. Keeping the rule in the path that uses it is the fix.
    """
    if tel.cli_flag and getattr(args, tel.cli_flag, False):
        return True
    tel_flags = {t.cli_flag for t in tool.telemetries.values() if t.cli_flag}
    return tool.key not in tel_flags and bool(getattr(args, tool.key, False))


def _collect_soar_alerts(rt: Runtime, cfg, adapter, cli_since, instance=None) -> dict:
    """Run one SOAR-alert cycle and persist its backfill position.

    `--since` is never required: with no watermark the adapter reads the newest
    alerts and then walks backwards on later cycles until the history is
    exhausted. The floor/done pair lives in the watermark table because adapters
    must not touch the outbox themselves (invariant #2).
    """
    scope = instance.scope if instance is not None else (lambda name: name)
    done_key, floor_key = scope(_SOAR_ALERT_DONE_KEY), scope(_SOAR_ALERT_FLOOR_KEY)
    if rt.outbox.get_watermark(done_key):
        # Written by the version that latched completion. Clearing it lets a
        # connector that stopped early resume the walk on its next cycle.
        rt.outbox.set_watermark(done_key, "")
        log.warning("clearing a stale soar-alerts backfill flag; the walk through "
                    "older alerts resumes from %s", rt.outbox.get_watermark(floor_key))
    adapter.backfill_floor = rt.outbox.get_watermark(floor_key)

    since = rt.outbox.get_watermark(scope(adapter.name)) or cli_since
    ing = rt.ingest(adapter, since=since, instance=instance)
    rt.advance_watermark(scope(adapter.name), ing["max_observed_at"])
    if adapter.backfill_next_floor:
        rt.outbox.set_watermark(floor_key, adapter.backfill_next_floor)
    ing["since"] = since
    ing["backfill"] = "idle" if adapter.backfill_done else (
        adapter.backfill_next_floor or adapter.backfill_floor or "starting")
    return ing


def _backpressured(rt: Runtime, inst, tel) -> bool:
    """Skip a telemetry whose findings are already piling up undelivered.

    The outbox is a delivery buffer, not a second copy of the source. Without
    this, collection has no idea how far delivery is behind: two backfilling
    sources enqueued up to 1,000 alerts each per 60s cycle against a delivery
    ceiling of 1,000, and the queue grew to 250,491 pending alerts -- 1.0 GiB --
    in nineteen hours. Every one of those rows had `attempts=0`: they were never
    even reached.

    Pausing costs nothing. The watermark only advances over what was actually
    ingested, so the next cycle resumes from exactly the same place, and the
    source (a SIEM holding millions of alerts) is the durable copy either way.

    Checked per (instance, finding type) rather than globally: one organisation's
    alert backlog must not stop another's, and an alert backlog must never stop
    incidents -- which is also why `claim_due` delivers incidents first.
    """
    limit = int(getattr(inst.cfg, "outbox_max_pending_per_type", 0) or 0)
    if limit <= 0:
        return False
    queued = rt.outbox.pending_count(tel.finding_type, inst.instance_id)
    if queued < limit:
        return False
    log.warning(
        "collect[%s/%s] SKIPPED: %d %s findings already queued undelivered "
        "(limit %d). Delivery is behind collection; the read position is "
        "unchanged and collection resumes when the queue drains.",
        inst.instance_id, tel.key, queued, tel.finding_type, limit)
    return True


def _collect_one(rt: Runtime, cfg: Config, adapter, tel, args, instance=None) -> dict:
    """Collect one telemetry according to its declared mode.

    The four modes are not stylistic. `full_scan` exists because a `since`
    filter on a mutable record silently drops exactly the edits the lifecycle
    model reports (invariant #7); `snapshot` exists because an inventory is
    point-in-time state with no read position to advance; `backfill` carries
    cross-cycle state the core persists on the adapter's behalf.
    """
    if tel.mode == "backfill":
        # Advances its own watermark and carries the backfill floor.
        return _collect_soar_alerts(rt, cfg, adapter, args.since, instance)

    # The read position is per INSTANCE, not per adapter class: two orgs reading
    # two different Updive SOARs must not share one `since`, or whichever polled
    # first would advance the other past events it never saw.
    scoped = instance.scope(adapter.name) if instance is not None else adapter.name
    if tel.mode == "incremental":
        since = rt.resolve_since(scoped, args.since)
    else:                                   # full_scan | snapshot
        since = None
    ing = rt.ingest(adapter, since=since, instance=instance)
    if tel.advance_watermark:
        rt.advance_watermark(scoped, ing["max_observed_at"])
    ing["since"] = since
    return ing


def _run_loop_cycle(rt: Runtime, args, cfg: Config, cache: dict | None = None,
                    instances: list | None = None) -> None:
    """One collect(+watermark-advance)+flush pass. Each active adapter's `since`
    is resolved from its own persisted watermark, keyed by adapter name.

    `cache` (optional) memoizes adapters across cycles. Only the CoPilot adapters
    use it: every other adapter is rebuilt for free (static bearer / basic auth),
    but CoPilot's `from_config` performs a password login, so a 60s loop would
    otherwise mean ~1440 logins/day against its auth endpoint. Default None keeps
    every existing call site behaving exactly as before.
    """
    def _cached(key, factory):
        return factory() if cache is None else cache.setdefault(key, factory())

    @contextmanager
    def _source(name: str):
        """Isolate one source's failure from the rest of the cycle.

        Without this, a single misconfigured connector aborts the whole cycle and
        every OTHER source silently stops collecting -- one bad URL takes the
        estate down. Delivery stays durable either way: whatever earlier sources
        enqueued is still in the outbox and still gets flushed below.
        """
        try:
            yield
        except Exception as exc:                    # noqa: BLE001
            failures.append(f"{name}: {type(exc).__name__}: {exc}")
            log.error("collect[%s] failed: %s: %s -- other sources continue",
                      name, type(exc).__name__, exc)
            log.debug("collect[%s] traceback", name, exc_info=True)

    failures: list = []

    # The loop ticks at the FASTEST cadence any enabled source asked for, so the
    # base-cadence sources need their own gate -- otherwise a short
    # asset_poll_interval_seconds would silently speed up the event sources too.
    # No store and no explicit list still means one instance per tool -- the
    # tool's own, with the empty key prefix, so a flag/env deployment collects
    # under exactly the names it always did.
    if instances is None:
        instances = resolve_instances(cfg, args, None)

    # The file adapter is CLI-only and has no connector row, so it keeps the
    # original unscoped gate.
    fast_due = _snapshot_due(rt, _FAST_LASTRUN_KEY, cfg.poll_interval_seconds)
    if fast_due:
        rt.outbox.set_watermark(_FAST_LASTRUN_KEY, str(time.time()))

    if fast_due and args.incidents:
        # The file adapter is CLI-only: it takes a path, not a stored connector,
        # so it has no catalog entry to drive it. Imported HERE rather than at
        # module scope so `core` names no adapter statically -- the one rule
        # tests/test_layering.py enforces, and the reason the catalog reaches
        # adapters by dotted string.
        from ..adapters import FileIncidentReportAdapter

        with _source("file-incident"):
            adapter = FileIncidentReportAdapter.from_config(cfg, args.incidents)
            since = rt.resolve_since(adapter.name, args.since)
            ing = rt.ingest(adapter, since=since)
            rt.advance_watermark(adapter.name, ing["max_observed_at"])
            log.info("collect[%s] since=%s -> enqueued=%d duplicate=%d rejected=%d",
                      adapter.name, since, ing["enqueued"], ing["duplicate"], ing["rejected"])

    # Every other source is driven from the catalog. What used to be seven
    # hand-written blocks is one loop plus three declared properties per
    # telemetry (mode / lastrun_key / advance_watermark) -- the differences
    # between those blocks were real, so they are stated as data rather than
    # deleted.
    for inst in instances:
        tool = inst.tool
        if tool is None:
            continue
        # Each instance owns its base-cadence gate. Sharing one would let two
        # orgs stamp each other's: the first to run would satisfy the gate and
        # the second would be skipped every cycle, forever.
        inst_fast_key = inst.fast_gate_key
        inst_fast_due = _snapshot_due(rt, inst_fast_key,
                                      inst.cfg.poll_interval_seconds)
        # Stamped up front, as the single-org loop always did, and NOT after a
        # successful collect: a source that is down would otherwise be retried
        # on every tick instead of every interval, which on a 10s tick against a
        # 60s interval is six times the requests to something already failing.
        if inst_fast_due:
            rt.outbox.set_watermark(inst_fast_key, str(time.time()))

        for tel_key in inst.telemetries:
            tel = tool.telemetries.get(tel_key)
            if tel is None:
                continue
            gate = inst.lastrun_key(tel_key)
            if gate == inst_fast_key:
                if not inst_fast_due:
                    continue
            elif not _snapshot_due(rt, gate, getattr(inst.cfg, tel.cadence_field)):
                continue

            if _backpressured(rt, inst, tel):
                continue

            with _source(f"{inst.instance_id}/{tel.key}"):
                # Cached per INSTANCE: two CoPilots are two logins, and one
                # cached adapter serving both would talk to one tenant with the
                # other's credential.
                adapter = _cached(f"{inst.instance_id}:{tel.key}",
                                  lambda tel=tel, inst=inst:
                                  tel.load().from_config(inst.cfg))
                ing = _collect_one(rt, inst.cfg, adapter, tel, args, inst)
                # The shared fast gate was stamped above for all of its members;
                # a telemetry with its own cadence stamps its own.
                if gate != inst_fast_key:
                    rt.outbox.set_watermark(gate, str(time.time()))
                log.info("collect[%s/%s] (%s) since=%s -> enqueued=%d duplicate=%d "
                         "rejected=%d", inst.instance_id, adapter.name, tel.mode,
                         ing.get("since"), ing["enqueued"], ing["duplicate"],
                         ing["rejected"])

    # Deliver whatever the healthy sources produced, then report the sick ones.
    flushed = rt.flush()
    log.info("submit -> sent=%d retried=%d failed=%d",
              flushed["sent"], flushed["retried"], flushed["failed"])
    # Bound the outbox every cycle, not on the daily prune cadence: a busy alert
    # feed adds ~20k rows a day, so a once-a-day sweep would let the table reach
    # exactly the size this is meant to prevent. One indexed DELETE per
    # (connector, type), and only for types nothing re-scans.
    rt.cap_outbox()
    if failures:
        log.warning("%d source(s) failed this cycle: %s",
                    len(failures), "; ".join(failures))
    if _snapshot_due(rt, _PRUNE_LASTRUN_KEY, cfg.outbox_prune_interval_seconds):
        # Re-polling for lifecycle updates means a new outbox row per material
        # change, forever. Blank the old delivered payloads so the DB stops
        # growing; the rows (and their dedup keys) stay.
        #
        # Stamp FIRST, and swallow failures. prune runs VACUUM, which takes an
        # exclusive lock; if a concurrent reader makes it raise, stamping
        # afterwards would leave the cadence gate un-advanced and re-attempt a
        # VACUUM of a multi-gigabyte file on every single tick, forever.
        rt.outbox.set_watermark(_PRUNE_LASTRUN_KEY, str(time.time()))
        try:
            pruned = rt.prune()
            log.info("prune -> rows=%d reclaimed=%d bytes db=%d bytes",
                      pruned["pruned"], pruned["reclaimed_bytes"], pruned["db_bytes"])
        except sqlite3.OperationalError as exc:
            log.warning("prune skipped (%s); retrying on the next interval", exc)


def _snapshot_due(rt: Runtime, key: str, interval_seconds) -> bool:
    """True if no snapshot has run for `key` within `interval_seconds`. Lets a
    batch adapter fire on its own (daily) cadence inside the same --loop daemon
    that polls incidents every poll_interval_seconds."""
    last = rt.outbox.get_watermark(key)
    if not last:
        return True
    try:
        return (time.time() - float(last)) >= float(interval_seconds)
    except (TypeError, ValueError):
        return True


def _asset_snapshot_due(rt: Runtime, cfg: Config) -> bool:
    return _snapshot_due(rt, _ASSET_LASTRUN_KEY, cfg.asset_poll_interval_seconds)


def _loop_schedule(args, cfg, instances: list | None = None) -> list:
    """(label, seconds) for every cadence this invocation actually uses.

    Three knobs, not six: every event source shares `poll_interval_seconds`,
    both asset snapshots share `asset_poll_interval_seconds`, and the retention
    sweep has its own. Only enabled sources count, so a daily asset interval
    does not appear when no asset source is on.

    A connector may override either interval, so the tick has to be the FASTEST
    any of them asked for: the tick is the scheduler's resolution, and a gate
    can only be evaluated once per tick. One org polling every 30s would
    otherwise be silently floored at whatever the global says.
    """
    schedule = [("base", int(cfg.poll_interval_seconds))]
    assets = args.wazuh_assets or args.copilot_assets
    if instances:
        for inst in instances:
            tool = inst.tool
            if tool is None:
                continue
            for tel_key in inst.telemetries:
                tel = tool.telemetries.get(tel_key)
                if tel is None:
                    continue
                seconds = int(getattr(inst.cfg, tel.cadence_field))
                if tel.cadence_field == "asset_poll_interval_seconds":
                    assets = True
                    schedule.append((f"assets[{inst.instance_id}]", seconds))
                else:
                    schedule.append((f"base[{inst.instance_id}]", seconds))
    if assets:
        schedule.append(("assets", int(cfg.asset_poll_interval_seconds)))
    schedule.append(("outbox-prune", int(cfg.outbox_prune_interval_seconds)))
    return schedule
