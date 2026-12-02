"""`connector serve`: the collector loop and the admin API in one process.

The two things worth testing here are the ones that only break when they share a
process: the control surface actually affecting the loop, and SQLite surviving a
loop thread writing while request threads read.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from connector.core.outbox import SqliteOutbox
from connector.core.runtime import Config
from connector.service import CollectorService
from connector.core.store import ConfigStore, ConnectorRow
from connector.webui import build_server, resolve_token

TOKEN = "service-test-token"


def _args():
    """What `serve` synthesises instead of parsing flags."""
    return SimpleNamespace(
        incidents=None, wazuh=False, soar=False, instance="",
        soar_cases=False, soar_alerts=False, wazuh_assets=False, copilot=False,
        copilot_assets=False, wazuh_alerts=False, copilot_alerts=False,
        since=None, store=True, no_store=False, loop=True, verbose=False)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    # Through the ENVIRONMENT, because that is the only layer left and because
    # `CollectorService._apply_config` re-runs `Config.load()` on every reload:
    # a Config built once and handed in would be silently replaced by the
    # defaults on the first store change -- which is exactly how this fixture
    # once ended up writing to the developer's real outbox.
    for key, value in {
        "CONNECTOR_BASE_URL": "http://127.0.0.1:1",
        "CONNECTOR_ORG_ID": "11111111-1111-4111-8111-111111111111",
        "CONNECTOR_HMAC_KEY": "test-key",
        "CONNECTOR_OUTBOX_PATH": str(tmp_path / "outbox.db"),
        "CONNECTOR_CONFIG_DB_PATH": str(tmp_path / "config.db"),
        "CONNECTOR_POLL_INTERVAL_SECONDS": "1",
    }.items():
        monkeypatch.setenv(key, value)
    cfg = Config.load()
    assert cfg.outbox_path == str(tmp_path / "outbox.db")
    store = ConfigStore(cfg.config_db_path)
    service = CollectorService(cfg, store, _args())
    srv = build_server(cfg, store, "127.0.0.1", 0, TOKEN, service=service)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    http = threading.Thread(target=srv.serve_forever, daemon=True)
    http.start()
    loop = threading.Thread(target=service.run, daemon=True)
    loop.start()
    for _ in range(100):                    # wait for the first cycle
        if service.cycle >= 1:
            break
        time.sleep(0.05)
    yield SimpleNamespace(base=base, service=service, store=store, cfg=cfg)
    service.request_stop()
    srv.shutdown()
    loop.join(timeout=10)
    srv.server_close()
    store.close()


def call(base, path, method="GET", body=None, token=TOKEN):
    req = urllib.request.Request(base + path, method=method)
    if token is not None:
        req.add_header("X-Connector-Token", token)
    data = json.dumps(body or {}).encode() if method in ("POST", "PUT") else None
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data, timeout=15) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


# ------------------------------------------------------------------ liveness
def test_healthz_needs_no_token_and_no_database(env):
    """It must answer even while a VACUUM holds the outbox, so it cannot touch
    SQLite at all."""
    code, body = call(env.base, "/healthz", token=None)
    assert code == 200 and body["status"] == "ok"


def test_the_loop_is_actually_running(env):
    assert env.service.cycle >= 1
    _, body = call(env.base, "/api/status")
    assert body["service"]["running"] is True
    assert body["service"]["paused"] is False


# ------------------------------------------------------------------- control
def test_pause_stops_cycling_and_resume_restarts_it(env):
    assert call(env.base, "/api/control/pause", "POST")[0] == 200
    time.sleep(0.2)
    frozen = env.service.cycle
    time.sleep(2.5)                                   # several ticks at 1s
    assert env.service.cycle == frozen, "paused loop must not cycle"

    assert call(env.base, "/api/control/resume", "POST")[0] == 200
    for _ in range(100):
        if env.service.cycle > frozen:
            break
        time.sleep(0.05)
    assert env.service.cycle > frozen, "resumed loop must cycle again"


def test_collect_now_clears_the_cadence_stamp(env):
    """It reuses the existing `_snapshot_due` gate rather than adding a second
    trigger path, so the assertion is on the stamp."""
    outbox = env.service.runtime.outbox
    outbox.set_watermark("soar:lastrun", str(time.time()))
    assert call(env.base, "/api/control/collect", "POST",
                {"tool_type": "soar", "telemetry": "cases"})[0] == 200
    for _ in range(100):
        if outbox.get_watermark("soar:lastrun") == "0":
            break
        time.sleep(0.05)
    assert outbox.get_watermark("soar:lastrun") == "0"


def test_control_actions_are_audited(env):
    call(env.base, "/api/control/pause", "POST")
    call(env.base, "/api/control/resume", "POST")
    actions = [a["action"] for a in env.store.audit_log()]
    assert "control:pause" in actions and "control:resume" in actions


def test_an_unknown_control_action_is_404(env):
    assert call(env.base, "/api/control/selfdestruct", "POST")[0] == 404


def test_control_is_refused_when_there_is_no_collector(tmp_path):
    """`connector ui` offers the config surface without a loop; the control
    surface must say so rather than pretend it worked."""
    cfg = Config(base_url="http://127.0.0.1:1", org_id="11111111-1111-4111-8111-111111111111", hmac_key="test-key", outbox_path=str(tmp_path / "o.db"),
                 config_db_path=str(tmp_path / "c.db"))
    store = ConfigStore(cfg.config_db_path)
    srv = build_server(cfg, store, "127.0.0.1", 0, TOKEN, service=None)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        code, body = call(base, "/api/control/pause", "POST")
        assert code == 409 and "serve" in body["error"]
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()


# -------------------------------------------------------------- dead letters
def test_failed_rows_are_listed_and_can_be_redriven(env):
    outbox = env.service.runtime.outbox
    # A VALID alert body: re-driven, it must reach the (unreachable) network
    # and wait as pending -- an invalid one would be failed again at once by the
    # request validator, before this test could see it pending.
    outbox.enqueue({"idempotency_key": "dead-1", "finding_type": "alert",
                    "tier": "realtime", "body": {
                        "class_uid": 2004, "category_uid": 2, "activity_id": 1,
                        "type_uid": 200401, "time": 1, "severity_id": 1,
                        "metadata": {"version": "1.9.0", "product": {"name": "W"}},
                        "finding_info": {"uid": "u", "title": "t"},
                        "device": {"hostname": "h"}}})
    row = [r for r in outbox.claim_due(50) if r.idempotency_key == "dead-1"][0]
    outbox.mark_failed(row.id, "422: the platform said no")

    code, body = call(env.base, "/api/outbox/failed")
    assert code == 200
    listed = [r for r in body["failed"] if r["idempotency_key"] == "dead-1"]
    assert listed and listed[0]["has_payload"] is True

    # Re-drive puts the row back on the queue. Whether the next delivery
    # SUCCEEDS depends on the platform being reachable, which it deliberately is
    # not here -- so assert the queue transition, not the outcome.
    assert call(env.base, "/api/control/redrive", "POST", {"ids": [row.id]})[0] == 200
    seen_pending = False
    for _ in range(200):
        statuses = dict(outbox._conn.execute(
            "SELECT id, status FROM outbox WHERE id=?", (row.id,)).fetchall())
        if statuses.get(row.id) == "pending":
            seen_pending = True
            break
        time.sleep(0.05)
    assert seen_pending, "re-drive must return the dead letter to pending"


def test_a_credential_change_redrives_rows_the_old_one_got_refused(env):
    """Cases refused with 401 under a mistyped key stayed failed forever after
    the key was fixed: unchanged, they re-collect to the same key and dedup."""
    outbox = env.service.runtime.outbox
    outbox.enqueue({"idempotency_key": "case-401", "finding_type": "incident_report",
                    "tier": "realtime", "body": {"report_id": "r"}})
    row = [r for r in outbox.claim_due(50) if r.idempotency_key == "case-401"][0]
    outbox.mark_failed(row.id, "401: invalid signature")

    call(env.base, "/api/settings", "PUT", {"settings": {"hmac_key": "fixed-key"}})
    _next_cycles(env.service)
    conn = sqlite3.connect(env.cfg.outbox_path)
    try:
        status, error = conn.execute(
            "SELECT status, COALESCE(last_error, '') FROM outbox WHERE id=?",
            (row.id,)).fetchone()
    finally:
        conn.close()
    # Re-driven, then tried again against the unreachable test platform: it
    # must no longer carry the 401 that made it a dead letter.
    assert not error.startswith("401"), (status, error)


# ------------------------------------------------------------------ settings
def test_platform_settings_round_trip_and_bump_the_revision(env):
    before = env.store.revision()
    code, _ = call(env.base, "/api/settings", "PUT", {"settings": {
        "base_url": "http://127.0.0.1:1", "org_id": "22222222-2222-4222-8222-222222222222", "hmac_key": "K"}})
    assert code == 200
    assert env.store.revision() != before, \
        "the collector must notice, or it keeps signing with the old key"
    _, body = call(env.base, "/api/settings")
    assert body["settings"]["base_url"] == "http://127.0.0.1:1"


def test_an_unknown_setting_is_refused(env):
    code, body = call(env.base, "/api/settings", "PUT",
                      {"settings": {"totally_made_up": "x"}})
    assert code == 400 and "unknown setting" in body["error"]


def test_the_secret_setting_is_not_written_into_the_audit_log(env):
    call(env.base, "/api/settings", "PUT", {"settings": {"hmac_key": "TOPSECRET"}})
    assert "TOPSECRET" not in json.dumps(env.store.audit_log())


# ------------------------------------------------------------------ reload
def _next_cycles(service, n=2, timeout=60.0):
    """Wait for the loop to complete `n` more cycles.

    Config changes are picked up ONCE PER CYCLE, so waiting on the wall clock
    tests how long a cycle happens to take -- which here includes a real socket
    attempt against a closed port -- rather than whether the reload works. Two
    cycles because the change may land midway through one already in progress.
    """
    target = service.cycle + n
    deadline = time.time() + timeout
    while service.cycle < target and time.time() < deadline:
        time.sleep(0.02)
    assert service.cycle >= target, "the collector loop stopped cycling"


def _soar_on(env):
    env.store.upsert(ConnectorRow(tool_type="soar", name="S",
                                  url="http://127.0.0.1:1/api/cases",
                                  api_key="k", configured=True, enabled=True))
    env.store.set_telemetry("soar", "cases", True)
    _next_cycles(env.service)


def test_enabling_a_telemetry_turns_the_source_on(env):
    _soar_on(env)
    assert "soar_cases" in env.service.state()["enabled"]


def test_disabling_a_telemetry_turns_the_source_OFF(env):
    """The bug this guards: `_apply_store` only ever switched flags ON, so
    un-ticking a telemetry did nothing until the process restarted."""
    _soar_on(env)
    assert "soar_cases" in env.service.state()["enabled"], "precondition"

    env.store.set_telemetry("soar", "cases", False)
    _next_cycles(env.service)
    assert "soar_cases" not in env.service.state()["enabled"]


# --------------------------------------------------------------- concurrency
def test_reads_from_request_threads_while_the_loop_writes(env):
    """The whole reason the outbox got check_same_thread=False plus a lock and a
    busy timeout. A prune runs VACUUM, which takes an exclusive lock on the same
    file these readers are using."""
    errors = []
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            try:
                for path in ("/api/status", "/api/outbox/failed", "/api/logs"):
                    code, _ = call(env.base, path)
                    if code != 200:
                        errors.append(f"{path} -> {code}")
            except Exception as exc:                # noqa: BLE001
                errors.append(repr(exc))

    def writer():
        outbox = env.service.runtime.outbox
        for i in range(60):
            outbox.enqueue({"idempotency_key": f"conc-{i}", "finding_type": "alert",
                            "tier": "realtime", "body": {"n": i}})
            outbox.set_watermark("conc", str(i))

    readers = [threading.Thread(target=reader) for _ in range(4)]
    for t in readers:
        t.start()
    w = threading.Thread(target=writer)
    w.start()
    call(env.base, "/api/control/prune", "POST")     # VACUUM on the loop thread
    w.join(timeout=30)
    time.sleep(1.0)
    stop.set()
    for t in readers:
        t.join(timeout=15)
    assert errors == [], errors[:5]


def test_a_busy_database_becomes_a_503_not_a_dropped_socket(env, monkeypatch):
    """Without the handler-level barrier an OperationalError escapes as a stderr
    traceback and a closed connection, which a browser shows as a network error."""
    import connector.webui as webui

    def boom(self, limit=200):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(SqliteOutbox, "failed_rows", boom)
    code, body = call(env.base, "/api/outbox/failed")
    assert code == 503 and "busy" in body["error"]


def test_the_plugins_directory_setting_reaches_the_loader(tmp_path, monkeypatch):
    """It never used to. `_apply_store` calls `plugins.load_all(cfg, store)`
    BEFORE `cfg.overlay_store(store)`, and `load_all` reads `cfg.plugins_dir` --
    so the stored value was applied after the only read of it, and every reload
    rebuilt cfg from scratch. The UI field did nothing at all."""
    from types import SimpleNamespace

    from connector.adapters import plugins
    from connector.core.scheduler import _apply_store

    store = ConfigStore(str(tmp_path / "config.db"))
    store.set_settings({"plugins_dir": str(tmp_path / "adapters")})

    seen = []
    monkeypatch.setattr(plugins, "load_all",
                        lambda cfg, st=None: seen.append(cfg.plugins_dir) or {})
    cfg = Config()
    assert cfg.plugins_dir == "", "precondition: nothing set it from the environment"
    _apply_store(cfg, SimpleNamespace(), store)

    assert seen == [str(tmp_path / "adapters")]
    store.close()


def test_an_unconfigured_first_start_waits_instead_of_dying(tmp_path, monkeypatch, caplog):
    """The documented first run is `serve` FIRST, then configure in the UI. So
    an unconfigured platform is the expected initial state, not an error.

    It used to let `Config.validate()` escape out of the collector thread, which
    killed the thread on the very first start -- and it stayed dead after the
    operator filled the settings in, so the connector never collected anything
    and only a restart fixed it.
    """
    for key in ("CONNECTOR_BASE_URL", "CONNECTOR_ORG_ID", "CONNECTOR_HMAC_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("CONNECTOR_OUTBOX_PATH", str(tmp_path / "outbox.db"))
    monkeypatch.setenv("CONNECTOR_CONFIG_DB_PATH", str(tmp_path / "config.db"))

    cfg = Config.load()
    store = ConfigStore(cfg.config_db_path)
    service = CollectorService(cfg, store, _args())
    try:
        with caplog.at_level("WARNING", logger="connector.service"):
            ready = service.reload()

        assert ready is False
        assert service.runtime is None, "no Runtime without a credential to sign with"
        assert "waiting to be configured" in caplog.text

        # ...and once the platform is configured, the same loop recovers.
        store.set_settings({"base_url": "http://127.0.0.1:1", "org_id": "33333333-3333-4333-8333-333333333333",
                            "hmac_key": "key-x"})
        assert service.reload() is True
        assert service.runtime is not None
    finally:
        store.close()
