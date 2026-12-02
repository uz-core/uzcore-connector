"""`connector serve`: the collection loop and the admin UI in one process.

    main thread    ThreadingHTTPServer  (and the signal handlers)
    loop thread    CollectorService.run  -- the existing _run_loop_cycle

Signals are installed on the MAIN thread on purpose: `signal.signal()` raises
"signal only works in main thread of the main interpreter" anywhere else, so
lifting the old `_cmd_run_loop` wholesale into a thread would kill the loop
before its first cycle.

THE CONCURRENCY RULE, and the reason this class exists rather than the UI
calling Runtime directly:

    every outbox WRITE happens on the loop thread.

UI actions (prune, re-drive, collect-now) are pushed onto a queue and executed
at a cycle boundary. That is not ceremony -- `SqliteOutbox.claim_due` does not
actually claim (no in-flight state), so two threads draining concurrently would
both POST the same rows; and `Runtime.prune` runs VACUUM, which takes an
exclusive lock on a file that is already tens of megabytes. Serialising through
one thread makes both problems structurally impossible instead of unlikely.

Reads are safe from any thread: SqliteOutbox now uses check_same_thread=False
behind its own lock, with a busy timeout.
"""
from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .core import catalog, instances as instancelib
from .core.runtime import Config, Runtime
from .core.store import ConfigStore

log = logging.getLogger(__name__)

# "Collect now" works by clearing the cadence stamp the loop gates on, reusing
# the existing gate rather than adding a second trigger path. The mapping is
# DERIVED from the catalog: it used to be a literal dict duplicating constants in
# cli.py, and an unknown (tool, telemetry) pair fell through to clearing EVERY
# watermark -- so a newly added tool's button would force-run every other source.


@dataclass
class Command:
    kind: str                       # prune | redrive | collect | reload
    payload: Dict[str, Any] = field(default_factory=dict)


class CollectorService:
    """Owns the Runtime and runs the collection loop on its own thread."""

    def __init__(self, cfg: Config, store: ConfigStore, args,
                 stop: Optional[threading.Event] = None):
        self.cfg = cfg
        self.store = store
        self.args = args
        self.stop = stop or threading.Event()
        self.paused = threading.Event()
        self._wake = threading.Event()
        self._commands: "queue.Queue[Command]" = queue.Queue()
        self._adapters: dict = {}
        self._lock = threading.Lock()
        # The flags the operator passed on the command line. Store-driven flags
        # are recomputed every reload; these always survive, so `serve --wazuh`
        # still works alongside a UI-managed set.
        self._cli_flags = frozenset(self._enabled_flags())
        self.runtime: Optional[Runtime] = None
        # Configured connectors, rebuilt on every reload. Empty until the first
        # `_apply_config`, which `reload()` always runs before the loop starts.
        self.instances: List[Any] = []
        self.revision: Optional[str] = None
        # So "waiting to be configured" is said once, not every tick.
        self._warned_unconfigured = False
        self.cycle = 0
        self.started_at = time.time()
        self.last_cycle: Dict[str, Any] = {}
        self.last_error: Optional[str] = None

    # ------------------------------------------------------------- helpers
    def _enabled_flags(self) -> List[str]:
        flags = []
        for tool in catalog.TOOLS.values():
            for tel in tool.telemetries.values():
                if tel.cli_flag and getattr(self.args, tel.cli_flag, False):
                    flags.append(tel.cli_flag)
        return flags

    def _apply_config(self) -> List[str]:
        """Rebuild cfg from disk + store and recompute which sources are on.

        Recomputed, not merely added to: `_apply_store` alone only ever switches
        flags ON, so un-ticking a telemetry in the UI would do nothing until the
        next restart -- fine when a restart was assumed, wrong now that the UI is
        the control surface.
        """
        from .core.scheduler import _apply_store, resolve_instances

        cfg = Config.load()
        for tool in catalog.TOOLS.values():
            for tel in tool.telemetries.values():
                if tel.cli_flag:
                    setattr(self.args, tel.cli_flag, tel.cli_flag in self._cli_flags)
        enabled = _apply_store(cfg, self.args, self.store)
        cfg.validate()
        self.cfg = cfg
        # One entry per configured connector, each with its own resolved Config
        # and its own org credential. Recomputed here because a UI edit can add,
        # remove or re-credential a connector.
        self.instances = resolve_instances(cfg, self.args, self.store)
        return enabled

    def _rebuild_runtime(self) -> None:
        """Close and recreate the Runtime.

        Not `rt.cfg = cfg`: the Submitter captures base_url and the HMAC
        credentials at construction, so mutating cfg in place leaves an edited
        platform key apparently saved while every request is still signed with
        the old one.
        """
        if self.runtime is not None:
            self.runtime.close()
        self.runtime = Runtime(self.cfg)
        # Same reason, per connector: each instance's Submitter captures ITS
        # org_id and HMAC key at construction, so a re-credentialled connector
        # needs a new Submitter, not a mutated Config.
        self.runtime.set_instances(self.instances)
        self._adapters.clear()
        # A reload is when a platform credential can have been fixed, and rows
        # refused under the old one would otherwise never be sent again.
        n = self.runtime.outbox.redrive_auth_failures(catalog.rescan_adapter_names())
        if n:
            log.info("re-drive (credentials reloaded) -> %d row(s) refused with "
                     "401/403 re-queued", n)

    def tick_interval(self) -> int:
        from .core.scheduler import _loop_schedule

        schedule = _loop_schedule(self.args, self.cfg)
        return max(1, min(seconds for _, seconds in schedule))

    # -------------------------------------------------------------- control
    def submit(self, kind: str, **payload) -> None:
        """Queue an action for the loop thread and wake it."""
        self._commands.put(Command(kind, payload))
        self._wake.set()

    def pause(self) -> None:
        self.paused.set()
        log.info("collection paused by operator")

    def resume(self) -> None:
        self.paused.clear()
        self._wake.set()
        log.info("collection resumed by operator")

    def collect_now(self, tool_type: Optional[str] = None,
                    telemetry: Optional[str] = None) -> None:
        self.submit("collect", tool_type=tool_type, telemetry=telemetry)

    def state(self) -> Dict[str, Any]:
        return {
            "running": self.runtime is not None and not self.stop.is_set(),
            "paused": self.paused.is_set(),
            "cycle": self.cycle,
            "uptime_seconds": int(time.time() - self.started_at),
            "tick_seconds": self.tick_interval() if self.cfg else None,
            "last_cycle": self.last_cycle,
            "last_error": self.last_error,
            "enabled": sorted(self._enabled_flags()),
        }

    # ----------------------------------------------------------- the loop
    def _drain_commands(self) -> None:
        while True:
            try:
                cmd = self._commands.get_nowait()
            except queue.Empty:
                return
            try:
                self._execute(cmd)
            except Exception as exc:            # noqa: BLE001
                self.last_error = f"{cmd.kind}: {type(exc).__name__}: {exc}"
                log.exception("command %s failed", cmd.kind)

    def _execute(self, cmd: Command) -> None:
        rt = self.runtime
        assert rt is not None
        if cmd.kind == "prune":
            result = rt.prune()
            rt.outbox.set_watermark("outbox:prune:lastrun", str(time.time()))
            log.info("prune (operator) -> rows=%d reclaimed=%d bytes",
                     result["pruned"], result["reclaimed_bytes"])
        elif cmd.kind == "redrive":
            n = rt.outbox.redrive(cmd.payload.get("ids") or None,
                                  rescan_adapters=catalog.rescan_adapter_names())
            log.info("re-drive (operator) -> %d row(s) re-queued", n)
        elif cmd.kind == "collect":
            # `tool_type` carries an INSTANCE id: the UI addresses connectors by
            # instance, and clearing the catalog's gate would force-run every
            # other org's copy of the same tool.
            wanted = cmd.payload.get("instance_id") or cmd.payload.get("tool_type")
            tel = cmd.payload.get("telemetry")
            targets = [i for i in self.instances
                       if not wanted or i.instance_id == wanted]
            if wanted and not targets:
                # Not configured (or not enabled) yet. If the name is a catalog
                # tool, that tool's own instance is what the operator means, and
                # its gate is the unscoped one -- so clearing it still does what
                # they asked once the connector is switched on.
                if catalog.tool(wanted) is not None:
                    targets = [instancelib.implicit(self.cfg, wanted)]
                else:
                    # Never silently widen to "everything": that would force-run
                    # every other source because one name was wrong.
                    log.warning("collect now: unknown connector %r; ignoring", wanted)
                    return
            keys = set()
            for inst in targets:
                tool = inst.tool
                if tool is None:
                    continue
                for key in (tool.telemetries if not tel else [tel]):
                    if key not in tool.telemetries:
                        log.warning("collect now: %r has no telemetry %r; ignoring",
                                    inst.instance_id, key)
                        return
                    keys.add(inst.lastrun_key(key))
            for key in keys:
                rt.outbox.set_watermark(key, "0")
            log.info("collect now (operator) -> %s due immediately",
                     f"{wanted}/{tel or 'all'}" if wanted else "all connectors")
        elif cmd.kind == "reload":
            self.reload()

    def reload(self) -> bool:
        """Re-read configuration. False means "not usable yet", not "broken".

        A fresh install has no platform credentials until someone fills them in
        on the General page, and the documented first run is `serve` FIRST, then
        configure. So an unconfigured platform is the expected initial state,
        not an error: it is reported once, as a plain instruction, and the loop
        keeps turning so that saving the settings starts collection with no
        restart. Letting `validate()` escape here killed the collector thread on
        the very first start, and it stayed dead after the operator configured
        everything correctly.
        """
        try:
            enabled = self._apply_config()
        except ValueError as exc:
            self.runtime = None
            self.revision = self.store.revision()
            if not self._warned_unconfigured:
                log.warning("waiting to be configured: %s", exc)
                self._warned_unconfigured = True
            return False
        self._warned_unconfigured = False
        self._rebuild_runtime()
        self.revision = self.store.revision()
        log.info("configuration reloaded -> %s",
                 ", ".join(enabled) if enabled else "no telemetries enabled")
        return True

    def run(self) -> None:
        """The loop. Runs on its own thread; never installs a signal handler."""
        from .core.scheduler import _run_loop_cycle

        ready = self.reload()
        log.info("collector started: tick=%ds%s", self.tick_interval(),
                 "" if ready else " (idle until the platform is configured)")
        try:
            while not self.stop.is_set():
                current = self.store.revision()
                if current != self.revision:
                    log.info("configuration changed; reloading connectors")
                    self.reload()

                self._drain_commands()
                if self.stop.is_set():
                    break

                if self.runtime is None:
                    # Not configured yet. Wait for a store change rather than
                    # spinning; `reload()` above picks it up on the next tick.
                    self._wake.wait(min(5.0, self.tick_interval()))
                    self._wake.clear()
                    continue

                if self.paused.is_set():
                    self._wake.wait(1.0)
                    self._wake.clear()
                    continue

                self.cycle += 1
                started = time.time()
                try:
                    _run_loop_cycle(self.runtime, self.args, self.cfg,
                                    cache=self._adapters,
                                    instances=self.instances)
                    self.last_error = None
                except Exception as exc:        # noqa: BLE001
                    # One bad cycle must not kill the service. Delivery stays
                    # durable in the outbox either way.
                    self.last_error = f"{type(exc).__name__}: {exc}"
                    log.exception("cycle %d failed; will retry next cycle", self.cycle)
                self.last_cycle = {"number": self.cycle, "at": started,
                                   "duration_seconds": round(time.time() - started, 3)}

                if self.stop.is_set():
                    break
                self._wake.wait(self.tick_interval())
                self._wake.clear()
        finally:
            if self.runtime is not None:
                self.runtime.close()
            log.info("collector stopped after %d cycle(s)", self.cycle)

    def request_stop(self) -> None:
        self.stop.set()
        self._wake.set()
