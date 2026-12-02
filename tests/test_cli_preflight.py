"""`connector preflight` -- the pre-deploy idempotency-key gate.

This check used to be `scripts/preflight.py`, a shell workflow that needed a
mock ingestion server running beside it. It never actually delivered anything
(it calls `Runtime.ingest`, never `Runtime.flush`), so the server was only ever
a placeholder for `base_url`. Moving it into the CLI made it packaged -- and,
for the first time, testable.

The property that matters most is `test_preflight_never_delivers`: this command
runs against COPIES of a production outbox on a machine configured to reach the
real national platform. If it ever gained a flush, it would re-send live
findings. That test is what stops a future edit from doing so.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from connector import cli
from connector.core import catalog
from connector.core.store import ConfigStore, ConnectorRow
from connector.core.runtime import Config, Runtime
from connector.adapters import FileIncidentReportAdapter

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "incidents.sample.json"
ORG = "11111111-1111-1111-1111-111111111111"


class _FileTelemetryAdapter(FileIncidentReportAdapter):
    """A catalog-shaped wrapper over the file adapter: real collect, real
    mapping, real validation, and no network -- which is what lets the verdicts
    be asserted end to end."""
    name = "preflight-test"

    @classmethod
    def from_config(cls, cfg):
        return cls(getattr(cfg, "preflight_test_path", str(SAMPLE)),
                   org_id=ORG)


@pytest.fixture
def tool(monkeypatch):
    """Register a test tool, and restore the catalog exactly as it was."""
    monkeypatch.setattr(_FileTelemetryAdapter, "name", "preflight-test")
    t = catalog.Tool(
        key="pftest", label="Preflight Test", description="test-only",
        provenance=catalog.PLUGIN,
        telemetries={"incidents": catalog.Telemetry(
            key="incidents", label="Incidents",
            adapter="tests.test_cli_preflight:_FileTelemetryAdapter",
            finding_type="incident_report",
            cadence_field="poll_interval_seconds", mode="full_scan")},
        fields=[])
    before = dict(catalog.TOOLS)
    catalog.register(t)
    yield t
    catalog.TOOLS.clear()
    catalog.TOOLS.update(before)


@pytest.fixture
def env(tmp_path, tool):
    """An outbox and a config store on disk, with the test tool enabled."""
    outbox = tmp_path / "outbox.db"
    config_db = tmp_path / "config.db"
    store = ConfigStore(str(config_db))
    store.upsert(ConnectorRow(tool_type="pftest", name="pf", enabled=True,
                              configured=True, verified=True))
    store.set_telemetry("pftest", "incidents", True)
    # A REAL-looking platform, exactly as a deployed box would have it. Every
    # test below runs with this in the store.
    store.set_settings({"base_url": "https://platform.example.gov",
                        "org_id": ORG,
                        "hmac_key": "not-a-real-key"})
    store.close()

    cfg = Config(outbox_path=str(outbox), base_url="https://platform.example.gov",
                 org_id=ORG,
                 hmac_key="not-a-real-key")
    return {"outbox": outbox, "config_db": config_db, "cfg": cfg}


def _args(env, **over):
    ns = type("A", (), {})()
    ns.config = "does-not-exist.json"
    ns.outbox = str(env["outbox"])
    ns.config_db = str(env["config_db"])
    ns.since = None
    for k, v in over.items():
        setattr(ns, k, v)
    return ns


def _seed(env):
    """Collect once into the REAL outbox, so those keys are already stored.
    This is the state preflight is asked about: findings already delivered."""
    rt = Runtime(env["cfg"])
    try:
        rt.ingest(_FileTelemetryAdapter.from_config(env["cfg"]))
    finally:
        rt.close()


# --------------------------------------------------------- the safety property
def test_preflight_never_delivers(env, monkeypatch):
    """THE one that matters. Preflight runs on a box pointed at the live
    platform; if it ever flushed, it would re-send real findings."""
    def boom(*a, **k):
        raise AssertionError("preflight must never deliver")
    monkeypatch.setattr(Runtime, "flush", boom)
    _seed(env)
    assert cli.cmd_preflight(_args(env)) == 0


def test_base_url_is_forced_away_from_the_configured_platform(env, monkeypatch):
    """The store holds base_url and is the highest-precedence layer, so the
    override has to happen AFTER overlay_store -- it did not, while this lived
    in scripts/, and the production URL came straight back."""
    seen = []
    real = Runtime.__init__

    def spy(self, cfg):
        seen.append(cfg.base_url)
        real(self, cfg)
    monkeypatch.setattr(Runtime, "__init__", spy)
    _seed(env)
    cli.cmd_preflight(_args(env))
    assert seen and all(u == cli.PREFLIGHT_BASE_URL for u in seen[1:]), seen
    assert "platform.example.gov" not in seen[-1]


def test_the_originals_are_never_written(env):
    """A live service holds these files with a WAL; preflight must not perturb
    them. It works on copies."""
    _seed(env)
    before = [(p.stat().st_size, p.stat().st_mtime_ns)
              for p in (env["outbox"], env["config_db"])]
    cli.cmd_preflight(_args(env))
    after = [(p.stat().st_size, p.stat().st_mtime_ns)
             for p in (env["outbox"], env["config_db"])]
    assert before == after


# ------------------------------------------------------------------- verdicts
def test_pass_when_every_key_already_exists(env, capsys):
    _seed(env)
    assert cli.cmd_preflight(_args(env)) == 0
    out = capsys.readouterr().out
    assert "PASS  enqueued=0" in out


def test_fail_when_an_adapter_name_moves(env, monkeypatch, capsys):
    """The exact disaster this gate exists for: rename the adapter, every key
    re-keys, and findings the platform already holds come back as NEW."""
    _seed(env)
    monkeypatch.setattr(_FileTelemetryAdapter, "name", "preflight-test-RENAMED")
    assert cli.cmd_preflight(_args(env)) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out
    # The message offers both causes, because the check genuinely cannot tell a
    # renamed adapter from a connector that has not run lately -- and asserting
    # the alarming one is how a routine backlog gets read as a key regression.
    assert "an idempotency key CHANGED" in out
    assert "genuinely NEW findings" in out
    assert "Read positions:" in out


def test_inconclusive_when_nothing_is_collected(env, tmp_path, monkeypatch, capsys):
    """Collecting nothing proves nothing. It must not be reported as a pass --
    an unreachable source would otherwise look like a clean bill of health."""
    _seed(env)
    empty = tmp_path / "empty.json"
    empty.write_text("[]")
    monkeypatch.setattr(_FileTelemetryAdapter, "from_config",
                        classmethod(lambda cls, cfg: cls(str(empty), org_id=ORG)))
    assert cli.cmd_preflight(_args(env)) == 2
    assert "INCONCLUSIVE" in capsys.readouterr().out


def test_no_telemetries_enabled_is_not_a_pass(env, capsys):
    """An empty run must never read as 'nothing moved'."""
    _seed(env)
    store = ConfigStore(str(env["config_db"]))
    store.set_telemetry("pftest", "incidents", False)
    store.close()
    assert cli.cmd_preflight(_args(env)) == 2
    assert "no telemetries enabled" in capsys.readouterr().out


def test_a_missing_database_is_reported_not_crashed(env, tmp_path, capsys):
    assert cli.cmd_preflight(_args(env, outbox=str(tmp_path / "nope.db"))) == 2
    assert "missing" in capsys.readouterr().out


# --------------------------------------------------------------- registration
def test_the_command_is_wired_into_the_cli():
    """`scripts/` is not packaged, which is why this moved into the CLI. If the
    parser does not know it, it is not reachable on a deployed box."""
    with pytest.raises(SystemExit) as e:
        cli.main(["preflight", "--help"])
    assert e.value.code == 0
