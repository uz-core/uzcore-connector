"""Command-line entrypoint.

  connector run --incidents examples/incidents.sample.json
  connector status
  connector prune
  connector preflight
  connector version
"""
from __future__ import annotations

import argparse
import json
import logging
import shutil
import sqlite3
import signal
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adapters import FileIncidentReportAdapter
from .adapters import lib as adapterlib
from .models import SCHEMA_VERSION
from .core import catalog
from .core.runtime import Config, Runtime
from .core.store import ConfigStore
# The loop itself lives in scheduler.py; `connector serve` drives the same code
# without importing this entry point. Re-exported here because the cadence key
# names are part of the operational surface -- tests and scripts refer to them
# by these paths.
from .core.scheduler import (  # noqa: F401
    _ASSET_LASTRUN_KEY, _COPILOT_ASSET_LASTRUN_KEY, _FAST_LASTRUN_KEY,
    _PRUNE_LASTRUN_KEY, _SOAR_ALERT_DONE_KEY, _SOAR_ALERT_FLOOR_KEY,
    _SOAR_ALERT_LASTRUN_KEY, _SOAR_LASTRUN_KEY,
    _apply_store, _asset_snapshot_due, _collect_one, _collect_soar_alerts,
    _loop_schedule, _open_store, _run_loop_cycle, _snapshot_due, resolve_instances,
)


log = logging.getLogger(__name__)












def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def cmd_run(args) -> int:
    if getattr(args, "loop", False):
        return _cmd_run_loop(args)
    cfg = Config.load()
    store = _open_store(cfg, args)
    if store is not None:
        enabled = _apply_store(cfg, args, store)
        if enabled:
            print(f"store      -> {', '.join(enabled)}")
    instances = resolve_instances(cfg, args, store)
    rt = Runtime(cfg)
    rt.set_instances(instances)
    try:
        if args.incidents:
            # CLI-only: takes a path, not a stored connector.
            adapter = FileIncidentReportAdapter.from_config(cfg, args.incidents)
            since = rt.resolve_since(adapter.name, args.since)
            ing = rt.ingest(adapter, since=since)
            rt.advance_watermark(adapter.name, ing["max_observed_at"])
            print(f"file       -> enqueued={ing['enqueued']} duplicate={ing['duplicate']} rejected={ing['rejected']}")

        # No cadence gates here -- the caller's cron IS the cadence. Otherwise
        # identical to a --loop cycle, so a cron-driven and a daemon-driven
        # deployment collect the same way.
        for inst in instances:
            tool = inst.tool
            for tel_key in inst.telemetries:
                tel = tool.telemetries[tel_key]
                adapter = tel.load().from_config(inst.cfg)
                ing = _collect_one(rt, inst.cfg, adapter, tel, args, inst)
                extra = f" backfill={ing['backfill']}" if "backfill" in ing else ""
                label = (adapter.name if inst.instance_id == inst.tool_type
                         else f"{inst.instance_id}/{adapter.name}")
                print(f"{label:11s}-> enqueued={ing['enqueued']} "
                      f"duplicate={ing['duplicate']} rejected={ing['rejected']}{extra}")

        flushed = rt.flush()
        print(f"submitted  -> sent={flushed['sent']} retried={flushed['retried']} failed={flushed['failed']}")
        st = rt.status()
        print(f"outbox     -> pending={st['pending']} sent={st['sent']} failed={st['failed']}")
        return 0 if st["failed"] == 0 else 2
    finally:
        rt.close()












def _cmd_run_loop(args) -> int:
    cfg = Config.load()
    store = _open_store(cfg, args)
    if store is not None:
        enabled = _apply_store(cfg, args, store)
        log.info("config store %s -> %s", cfg.config_db_path,
                 ", ".join(enabled) if enabled else "no telemetries enabled")
    instances = resolve_instances(cfg, args, store)
    rt = Runtime(cfg)
    rt.set_instances(instances)
    # The tick is the scheduler resolution, NOT any one source's cadence: each
    # source is gated on its own interval inside the cycle. It has to be the
    # fastest cadence in play, because a gate can only be evaluated once per
    # tick -- a 60s tick silently floors a 10s poll_interval_seconds at 60.
    schedule = _loop_schedule(args, cfg, instances)
    interval = max(1, min(seconds for _, seconds in schedule))
    revision = store.revision() if store is not None else None
    stop = threading.Event()

    def _request_stop(signum, _frame):
        log.info("signal %s received; finishing current cycle then exiting",
                  signal.Signals(signum).name)
        stop.set()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    log.info("loop mode: tick=%ds; cadences: %s", interval,
             ", ".join(f"{label}={seconds}s" for label, seconds in schedule))
    adapters: dict = {}          # memoized across cycles; see _run_loop_cycle
    try:
        cycle = 0
        while True:
            cycle += 1
            log.info("cycle %d starting", cycle)
            if store is not None:
                current = store.revision()
                if current != revision:
                    # Someone saved a connector in the UI. Memoized adapters hold
                    # the OLD credentials for the process lifetime, so a change
                    # would otherwise take effect only on the next restart.
                    log.info("configuration changed; reloading connectors")
                    revision = current
                    adapters.clear()
                    cfg = Config.load()
                    _apply_store(cfg, args, store)
                    rt.cfg = cfg
                    # Rebuild the per-connector submitters, not just cfg: each
                    # captures its org_id and HMAC key at construction, so an
                    # edited credential would otherwise look saved while every
                    # request kept being signed with the old one.
                    instances = resolve_instances(cfg, args, store)
                    rt.set_instances(instances)
                    # The tick is the scheduler resolution; a newly enabled
                    # source may want a faster one than we started with.
                    schedule = _loop_schedule(args, cfg, instances)
                    interval = max(1, min(s for _, s in schedule))
            try:
                _run_loop_cycle(rt, args, cfg, cache=adapters, instances=instances)
            except Exception:
                # A single bad cycle (e.g. a transient source-side network error)
                # must not crash the whole "run forever" process -- log and retry
                # next cycle. Delivery is still durable in the outbox regardless.
                log.exception("cycle %d failed; will retry next cycle", cycle)
            if stop.is_set():
                break
            stop.wait(interval)   # interruptible: a signal wakes this immediately
            if stop.is_set():
                break
        log.info("graceful shutdown complete")
        return 0
    finally:
        rt.close()


# Telemetry key -> what an operator calls it. The wire name is what the schema
# says; this is what the person reading a terminal at 2am says.
_TELEMETRY_LABEL = {
    "incident_report": "Incidents",
    "alert": "Alerts",
    "asset_inventory": "Assets",
}
_TELEMETRY_ORDER = ["incident_report", "alert", "asset_inventory"]


def _human_bytes(n: Any) -> str:
    n = float(n or 0)
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        n /= 1024
        if n < 1024:
            return f"{n:.1f} {unit}" if n < 10 else f"{round(n)} {unit}"
    return f"{n:.1f} PB"


def _is_epoch(value: Any) -> bool:
    """True for the bare seconds-since-1970 the cadence stamps use."""
    try:
        float(value)
        return True
    except (TypeError, ValueError):
        return False


def _human_ago(ts: Any) -> str:
    """'4 minutes ago'. Accepts an epoch or an ISO string; returns the raw value
    unchanged when it is neither, rather than inventing a date."""
    if ts in (None, ""):
        return "never"
    try:
        # The watermark table stores everything as TEXT, so a cadence stamp
        # arrives as "1787744720.35" -- an epoch that is not an ISO string.
        moment = datetime.fromtimestamp(float(ts), tz=timezone.utc)
    except (TypeError, ValueError):
        # Not our own parser: `adapterlib.parse_dt` is the one implementation of
        # "source timestamp -> offset-aware datetime" in the tree, and
        # test_adapterlib guards against a second one appearing. Display code is
        # no more entitled to its own than an adapter is.
        moment = adapterlib.parse_dt(ts)
        if moment is None:
            return str(ts)
    secs = (datetime.now(timezone.utc) - moment).total_seconds()
    if secs < 0:
        return "in the future"
    if secs < 45:
        return "just now"
    for size, name in ((60, "second"), (60, "minute"), (24, "hour"),
                       (7, "day"), (4.35, "week"), (12, "month")):
        if secs < size:
            break
        secs /= size
    else:
        name = "year"
    n = round(secs)
    return f"{n} {name}{'' if n == 1 else 's'} ago"


def cmd_status(args) -> int:
    cfg = Config.load()
    rt = Runtime(cfg)
    try:
        st = rt.status()
        by_type = st.get("by_type") or {}
        keys = ([k for k in _TELEMETRY_ORDER if k in by_type]
                + sorted(k for k in by_type if k not in _TELEMETRY_ORDER))

        print("Delivery")
        if not keys:
            print("  nothing collected yet")
        else:
            print(f"  {'':<22}{'delivered':>10}{'waiting':>9}{'attention':>11}"
                  f"{'today':>8}   last delivered")
        for key in keys:
            d = by_type[key]
            print(f"  {_TELEMETRY_LABEL.get(key, key):<22}"
                  f"{d['sent']:>10,}{d['pending']:>9,}{d['failed']:>11,}"
                  f"{d['delivered_24h']:>8,}   {_human_ago(d['last_delivered_at'])}")
        undated = sum(d.get("sent_undated", 0) for d in by_type.values())
        if undated:
            print(f"  ({undated:,} earlier deliveries predate delivery-time tracking, "
                  f"so they count in 'delivered' but not in 'today')")

        print("\nOutbox")
        print(f"  waiting to send    {st['pending']:,}")
        print(f"  delivered          {st['sent']:,}")
        print(f"  needs attention    {st['failed']:,}")
        kept = st["with_payload"]
        print(f"  payloads retained  {kept:,} of {kept + st['pruned']:,} findings "
              f"({_human_bytes(st['payload_bytes'])}); pruned rows keep their key")
        print(f"  database           {_human_bytes(st['db_bytes'])}  {cfg.outbox_path}")

        per = rt.outbox.breakdown_by_instance()
        if len(per) > 1:
            # With one connector the totals above already say everything; with
            # several, "incidents are flowing" is not an answer about any one
            # organization.
            print("\nBy connector")
            for inst in sorted(per):
                d = per[inst]
                sent = sum(v["sent"] for v in d.values())
                pending = sum(v["pending"] for v in d.values())
                failed = sum(v["failed"] for v in d.values())
                today = sum(v["delivered_24h"] for v in d.values())
                name = inst or "(not attributed)"
                print(f"  {name:<22}{sent:>10,}{pending:>9,}{failed:>11,}{today:>8,}")

        marks = rt.outbox.watermarks()
        print("\nRead positions")
        if not marks:
            print("  no source has been read yet")
        for name, value in marks.items():
            ago = _human_ago(value)
            # The raw value only earns its place when it says something the
            # relative form does not -- an ISO position in the source's own
            # timeline. An epoch that we just rendered as "2 minutes ago" is
            # noise printed twice.
            raw = f"   {value}" if ago != str(value) and not _is_epoch(value) else ""
            print(f"  {name:<28}{ago}{raw}")
        return 0
    finally:
        rt.close()


def cmd_prune(args) -> int:
    """One-shot retention sweep, for deployments driven by cron rather than
    --loop (which runs this itself on outbox_prune_interval_seconds)."""
    cfg = Config.load()
    rt = Runtime(cfg)
    try:
        res = rt.prune()
        print(f"pruned     -> rows={res['pruned']} reclaimed={res['reclaimed_bytes']} bytes")
        print(f"db         -> {res['db_bytes']} bytes")
        return 0
    finally:
        rt.close()


def cmd_migrate_outbox(args) -> int:
    """The one-time UzCORE 1.0 outbox migration, on demand.

    `--dry-run` reports how many undelivered rows would be deleted, per
    telemetry, and changes nothing. It opens the outbox directly rather than
    through a Runtime, because building a Runtime runs the migration itself.
    """
    from .core.outbox import SqliteOutbox
    from .schema import SchemaValidator

    cfg = Config.load()
    outbox = SqliteOutbox(cfg.outbox_path)
    try:
        before = outbox.contract_version()
        counts = outbox.purge_pre_uzcore(SchemaValidator(cfg.schemas_dir).validate_body,
                                         dry_run=args.dry_run)
        verb = "would delete" if args.dry_run else "deleted"
        total = sum(counts.values())
        print(f"outbox     -> {cfg.outbox_path} (contract version {before})")
        print(f"{verb:<10} -> {total} undelivered pre-UzCORE row(s)")
        for ftype, n in sorted(counts.items()):
            print(f"  {ftype:<18}{n}")
        return 0
    finally:
        outbox.close()


def cmd_ui(args) -> int:
    """Serve the local connector-configuration UI."""
    from .webui import resolve_bind, serve

    cfg = Config.load()
    host, port = resolve_bind(args.host, args.port)
    serve(cfg, host=host, port=port)
    return 0


def cmd_serve(args) -> int:
    """Run the collector and the admin UI as one service.

    Signals are installed here, on the main thread: `signal.signal()` raises
    anywhere else, so the loop thread cannot own its own shutdown.
    """
    from .core import logbuffer
    from .service import CollectorService
    from .webui import bind_error, build_server, resolve_bind, resolve_token

    logbuffer.install()
    cfg = Config.load()
    # ONE store, created before either consumer. `_open_store` returns None when
    # the file is absent, so letting the loop open its own would leave a fresh
    # install collecting nothing and never noticing the UI.
    store = ConfigStore(cfg.config_db_path)
    # Supplied adapters register before either consumer starts, so the UI can
    # render them and the loop can collect from them in the same process.
    from .adapters import plugins

    loaded = plugins.load_all(cfg, store)
    for problem in catalog.check_adapters_resolve():
        log.error("adapter will never collect: %s", problem)
    if loaded["specs"] or loaded["plugins"]:
        log.info("supplied adapters: %d spec(s), %d plugin(s)",
                 len(loaded["specs"]), len(loaded["plugins"]))
    token = resolve_token(required=True)
    # Both bootstrap checks before the collector exists, so a mistyped address
    # fails immediately rather than after a first collection cycle.
    host, port = resolve_bind(args.host, args.port)

    service = CollectorService(cfg, store, args)
    try:
        srv = build_server(cfg, store, host, port, token, service=service)
    except OSError as exc:
        store.close()
        raise SystemExit(bind_error(exc, host, port))

    loop_thread = threading.Thread(target=service.run, name="collector", daemon=True)

    def _request_stop(signum, _frame):
        log.info("signal %s received; finishing the current cycle then exiting",
                 signal.Signals(signum).name)
        service.request_stop()
        # shutdown() blocks until serve_forever returns, and serve_forever is on
        # THIS thread -- calling it here would deadlock.
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    print(f"connector service  ->  http://{host}:{port}/")
    print(f"config store: {Path(cfg.config_db_path).resolve()}")
    loop_thread.start()
    try:
        srv.serve_forever()
    finally:
        service.request_stop()
        loop_thread.join(timeout=90)
        srv.server_close()
        store.close()
    log.info("graceful shutdown complete")
    return 0


def cmd_check_adapter(args) -> int:
    """Run the conformance harness against an adapter, before enabling it.

    The one documented "before you turn this on" step for a third-party
    adapter, and until now it did not exist -- `examples/plugins/acme_siem.py`
    has told authors to run this command since the plugin loader shipped.
    """
    from .adapters import plugins
    from .adapters.conformance import check_adapter
    from .core import catalog

    cfg = Config.load()
    store = _open_store(cfg, args)
    if store is not None:
        _apply_store(cfg, args, store)
    # An author checking a mapping has usually not configured the tool yet, and
    # should not have to: the harness only needs an adapter instance.
    for pair in args.set or []:
        key, _, value = pair.partition("=")
        setattr(cfg, key.strip(), value.strip())

    if args.plugin:
        try:
            tool = plugins.load_file(Path(args.plugin))
        except Exception as exc:                 # noqa: BLE001 - shown to the author
            print(f"could not load {args.plugin}: {exc}")
            return 2
        pairs = [(tool, tel) for tel in tool.telemetries.values()]
    else:
        pairs = [(t, tel) for t, tel in catalog.telemetries()
                 if not args.tool or t.key == args.tool]
    if not pairs:
        print(f"no telemetry matched {args.tool!r}")
        return 2

    samples = json.loads(Path(args.samples).read_text()) if args.samples else None
    if isinstance(samples, dict):
        samples = (samples.get("data") or samples.get("alerts")
                   or samples.get("hits", {}).get("hits") or [samples])

    failed = 0
    for tool, tel in pairs:
        label = f"{tool.key}/{tel.key}"
        try:
            adapter = tel.load().from_config(cfg)
        except Exception as exc:                 # noqa: BLE001
            print(f"{label}: cannot build the adapter: {exc}")
            failed += 1
            continue
        if not samples:
            print(f"{label}: no --samples given; pass a JSON file of source "
                  f"records to check the mapping")
            continue
        report = check_adapter(adapter, samples, schemas_dir=cfg.schemas_dir,
                               mutable=tel.mode == "full_scan")
        print(f"{label}:")
        print(report)
        failed += 0 if report.ok else 1
    return 1 if failed else 0


# Preflight NEVER delivers: it calls Runtime.ingest (collect -> validate ->
# enqueue) and never Runtime.flush. This sentinel is belt-and-braces, so a
# future edit that adds a flush still cannot reach production. Port 9 is
# discard: refused instantly, no DNS lookup.
PREFLIGHT_BASE_URL = "http://127.0.0.1:9"


def _preflight_copy(src: str, dst_dir: Path, name: str) -> str:
    """Copy a SQLite database and its WAL sidecars. Never touch the original."""
    out = dst_dir / name
    shutil.copy2(src, out)
    for suffix in ("-wal", "-shm"):
        side = Path(src + suffix)
        if side.exists():
            shutil.copy2(side, str(out) + suffix)
    return str(out)


def cmd_preflight(args) -> int:
    # `resolve_instances` reads it; preflight checks every connector.
    if not hasattr(args, "instance"):
        args.instance = ""
    """Prove a change did not move any idempotency key, against the REAL outbox.

    Run this before deploying. It answers one question, and it is the only thing
    that can:

        do the adapters still produce the keys that are already in the outbox?

    An idempotency key is sha256(adapter.name | source ids). Nothing verifies
    that the adapter's `name` -- a bare string literal -- is what it was last
    week. If it changed, every finding re-keys, the platform's dedup (which is
    on the same key) cannot see the duplicate, and it ingests the entire history
    again. With ~20k rows that is a bad afternoon and a corrupted national
    dataset. The unit suite cannot answer this: every test builds its own
    outbox.

    The check: run one collect cycle against a COPY of the production databases
    and require that everything already delivered comes back as a duplicate.

        connector preflight

        PASS  enqueued=0 duplicate=1423   every key matched what is already stored
        FAIL  enqueued=1423 duplicate=0   every key changed -- DO NOT DEPLOY

    Nothing is ever sent. `Runtime.ingest` stops at the outbox and `flush` is
    never called, which is why this needs no ingestion endpoint -- it used to be
    pointed at a mock server, but that server was only ever a placeholder.

    The originals are never opened: both files are copied first, because a live
    service holds them with a WAL and this must not perturb it.
    """
    cfg = Config.load()
    outbox_src = args.outbox or cfg.outbox_path
    config_db_src = args.config_db or cfg.config_db_path

    for path in (outbox_src, config_db_src):
        if not path or not Path(path).exists():
            print(f"missing {path}")
            return 2

    work = Path(tempfile.mkdtemp(prefix="preflight-"))
    outbox = _preflight_copy(outbox_src, work, "outbox.db")
    config_db = _preflight_copy(config_db_src, work, "config.db")
    print(f"working on copies in {work} (originals untouched)")

    before = sqlite3.connect(outbox).execute(
        "SELECT COUNT(*), SUM(status='sent') FROM outbox").fetchone()
    print(f"outbox copy: {before[0]} rows, {before[1] or 0} already delivered")

    store = ConfigStore(config_db)
    cfg.overlay_store(store)
    # Forced AFTER the overlay, not before. The store is the highest-precedence
    # layer and it HOLDS base_url, so assigning these first -- as this code did
    # while it lived in scripts/ -- let the production URL straight back in.
    cfg.base_url = PREFLIGHT_BASE_URL
    cfg.outbox_path = outbox
    cfg.config_db_path = config_db

    for problem in catalog.check_adapters_resolve():
        print(f"  ADAPTER BROKEN: {problem}")

    runtime = Runtime(cfg)
    # Collect through the SAME instance machinery production uses. Preflight
    # exists to prove no key moved, so it has to build its keys the way the
    # daemon will: per connector, with that connector's key_prefix and its own
    # resolved Config. Checking through a bare Config would prove nothing about
    # what `connector serve` is going to send.
    instances = resolve_instances(cfg, args, store)
    runtime.set_instances(instances)
    if not instances:
        print("no telemetries enabled in the config store; nothing to check")
        return 2

    # Snapshotted BEFORE collecting: the cycle advances the watermarks in the
    # copy, so reading them afterwards would always show them fresh and hide
    # the very staleness the diagnosis turns on.
    marks_before = dict(runtime.outbox.watermarks())

    total_new = total_dup = 0
    for inst in instances:
        tool = inst.tool
        for tel_key in inst.telemetries:
            tel = tool.telemetries[tel_key]
            label = (f"{tool.key}/{tel.key}" if inst.instance_id == inst.tool_type
                     else f"{inst.instance_id}/{tel.key}")
            try:
                adapter = tel.load().from_config(inst.cfg)
            except Exception as exc:                 # noqa: BLE001
                print(f"  {label}: cannot build adapter: {exc}")
                continue
            try:
                # Through `_collect_one`, the SAME entry point the scheduler
                # uses, so every collection mode behaves here as it will in
                # production. Calling `runtime.ingest` directly skipped the
                # backfill orchestration: `backfill_floor` stayed None, so a
                # backfill telemetry re-derived its floor from the newest page
                # and walked back over history it had already delivered. That
                # was invisible while every key ever seen was still in the
                # outbox, and became a permanent FAIL once retention began
                # bounding them -- turning the pre-deploy gate into noise
                # exactly when it was needed.
                result = _collect_one(runtime, inst.cfg, adapter, tel, args, inst)
            except Exception as exc:                 # noqa: BLE001
                print(f"  {label}: collect failed ({type(exc).__name__}: {exc}) -- "
                      f"source unreachable from here?")
                continue
            total_new += result["enqueued"]
            total_dup += result["duplicate"]
            print(f"  {label}: enqueued={result['enqueued']} "
                  f"duplicate={result['duplicate']} rejected={result['rejected']}")

    print()
    if total_dup and not total_new:
        print(f"PASS  enqueued=0 duplicate={total_dup} -- every collected finding "
              f"matched a key already in the outbox.")
        return 0
    if total_new:
        # Two very different causes produce this, and the check cannot tell them
        # apart on its own -- so it must not assert the alarming one. A stale
        # watermark means the connector simply has not run lately and those
        # findings are genuinely new; a moved key means history is about to be
        # re-sent. The watermark ages below are what distinguishes them.
        print(f"FAIL  enqueued={total_new} duplicate={total_dup}")
        print("      Findings came back that are not in the outbox. Either:")
        print("        (a) an idempotency key CHANGED, and deploying this re-sends "
              "history -- check adapter.name and the key parts; or")
        print("        (b) these are genuinely NEW findings because collection has "
              "not run recently. Read positions:")
        now = time.time()
        for name, value in sorted(marks_before.items()):
            if name.endswith((":lastrun", ":floor", ":backfilled")):
                continue
            print(f"          {name:24} {value}  ({_human_ago(value)})")
        print("      If a read position is old, run a collection cycle first and "
              "re-check; only then is (a) the remaining explanation.")
        return 1
    print("INCONCLUSIVE  nothing was collected -- sources unreachable, or the "
          "watermark is past everything the sources still hold.")
    return 2


def cmd_version(args) -> int:
    print(f"connector schema_version={SCHEMA_VERSION}")
    return 0


def _add_telemetry_flags(parser, suppress: bool = False) -> None:
    """Add one --tool-telemetry flag per catalog entry.

    The runner gates each telemetry on `getattr(args, tel.cli_flag)`, so the
    flags and the catalog have to agree exactly. Generating them is what makes
    "adding a tool is a catalog entry plus an adapter module" true for the CLI
    as well -- and a supplied tool, whose cli_flag is synthesised at
    registration, gets a flag for free.
    """
    for tool, tel in catalog.telemetries():
        if not tel.cli_flag:
            continue
        help_text = argparse.SUPPRESS if suppress else (
            tel.help or f"collect {tel.finding_type} from {tool.label}")
        parser.add_argument(f"--{tel.cli_flag.replace('_', '-')}",
                            dest=tel.cli_flag, action="store_true", help=help_text)


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    ap = argparse.ArgumentParser(prog="connector", description="National cyber reporting connector")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="collect from adapters and submit")
    r.add_argument("--incidents", help="path to a JSON/CSV incidents file (file adapter)")
    # One flag per telemetry, generated from the catalog. These used to be
    # hand-written here AND in a second list under `serve`, so adding a source
    # meant editing two places that could disagree -- and one stale entry
    # (`--wazuh`) survived on `serve` with no telemetry behind it at all.
    _add_telemetry_flags(r)
    r.add_argument("--soar", action="store_true",
                   help="both Updive SOAR telemetries: cases as incident_report AND "
                        "detections as OCSF alerts. --soar-cases / --soar-alerts "
                        "target one")
    r.add_argument("--instance", default="", metavar="ID",
                   help="collect only from the connector with this id (see "
                        "`connector status`). Without it a telemetry flag applies "
                        "to EVERY configured connector of that tool.")
    r.add_argument("--store", action="store_true",
                    help="read connector configuration from the config DB even if the "
                         "file does not exist yet (it is used automatically when it does)")
    r.add_argument("--no-store", action="store_true",
                    help="ignore the config DB entirely and use only flags/env")
    r.add_argument("--since", help="ISO timestamp; only collect events observed at/after this time")
    r.add_argument("--loop", action="store_true",
                    help="run forever: poll on an interval (config poll_interval_seconds, "
                         "default 60s) until SIGTERM/SIGINT. Batch and lifecycle sources run "
                         "on their own slower cadences inside the same loop, and the outbox is "
                         "pruned every outbox_prune_interval_seconds")
    r.set_defaults(func=cmd_run)

    s = sub.add_parser("status", help="show outbox stats")
    s.set_defaults(func=cmd_status)

    p = sub.add_parser("prune", help="blank payloads of long-delivered outbox rows")
    p.set_defaults(func=cmd_prune)

    mo = sub.add_parser("migrate-outbox",
                        help="delete undelivered rows queued in the pre-UzCORE shape")
    mo.add_argument("--dry-run", action="store_true",
                    help="report the per-telemetry counts; delete nothing")
    mo.set_defaults(func=cmd_migrate_outbox)

    sv = sub.add_parser("serve", help="run the collector and the admin UI as one service")
    # Default None, not the literal: an omitted flag must be distinguishable
    # from one given, so CONNECTOR_UI_HOST / CONNECTOR_UI_PORT can be what the
    # packaged systemd unit relies on (its ExecStart carries no flags).
    sv.add_argument("--host", default=None,
                     help="bind address (default CONNECTOR_UI_HOST, else 127.0.0.1); "
                          "keep it on loopback (invariant #8) and reach it with an "
                          "SSH tunnel")
    sv.add_argument("--port", type=int, default=None,
                     help="listen port (default CONNECTOR_UI_PORT, else 8770)")
    sv.add_argument("--since", default=None,
                     help="ISO timestamp for a first-run backfill point")
    sv.add_argument("--incidents", default=None)
    # The store normally decides what `serve` collects; these exist so a flag
    # can force a source on. Same generated set as `run`, so the two cannot
    # drift apart.
    _add_telemetry_flags(sv, suppress=True)
    sv.add_argument("--soar", action="store_true", help=argparse.SUPPRESS)
    sv.add_argument("--instance", default="", help=argparse.SUPPRESS)
    sv.add_argument("--store", action="store_true", default=True,
                     help=argparse.SUPPRESS)
    sv.add_argument("--no-store", action="store_true", help=argparse.SUPPRESS)
    sv.set_defaults(func=cmd_serve)

    u = sub.add_parser("ui", help="serve the local connector-configuration UI")
    u.add_argument("--host", default=None,
                    help="bind address (default CONNECTOR_UI_HOST, else 127.0.0.1); "
                         "keep it on loopback (invariant #8) and use an SSH tunnel "
                         "for remote access")
    u.add_argument("--port", type=int, default=None,
                    help="listen port (default CONNECTOR_UI_PORT, else 8770)")
    u.set_defaults(func=cmd_ui)

    ca = sub.add_parser("check-adapter",
                        help="run the conformance harness against an adapter")
    ca.add_argument("--plugin", help="path to a plugin .py to load and check")
    ca.add_argument("--tool", help="check only this catalog tool key")
    ca.add_argument("--samples", help="JSON file of sample SOURCE records")
    ca.add_argument("--set", action="append", metavar="KEY=VALUE",
                    help="set a config value for this run, e.g. --set acme_url=http://x")
    ca.add_argument("--store", action="store_true", help=argparse.SUPPRESS)
    ca.add_argument("--no-store", action="store_true", help=argparse.SUPPRESS)
    ca.set_defaults(func=cmd_check_adapter)

    pf = sub.add_parser("preflight",
                        help="prove no idempotency key moved, before deploying")
    pf.add_argument("--outbox", help="outbox DB to copy (default: the configured one)")
    pf.add_argument("--config-db", dest="config_db",
                    help="config DB to copy (default: the configured one)")
    pf.add_argument("--since", default=None)
    pf.set_defaults(func=cmd_preflight)

    v = sub.add_parser("version", help="print schema version")
    v.set_defaults(func=cmd_version)

    args = ap.parse_args(argv)
    _setup_logging(getattr(args, "verbose", False))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
