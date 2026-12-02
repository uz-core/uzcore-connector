"""Config store: persistence, the verification state machine, and the revision
fingerprint the runner uses to notice a credential change."""
from __future__ import annotations

import os
import threading

import pytest

from connector.core.runtime import Config
from connector.core.store import SCHEMA_VERSION, ConfigStore, ConnectorRow


@pytest.fixture()
def store(tmp_path):
    s = ConfigStore(str(tmp_path / "config.db"))
    yield s
    s.close()


def _soar(**kw):
    base = dict(tool_type="soar", name="SOAR", url="http://soar.example/api/cases",
                api_key="token-1", configured=True, enabled=True)
    base.update(kw)
    return ConnectorRow(**base)


# ------------------------------------------------------------------ basics
def test_the_file_is_created_private(tmp_path):
    """It holds credentials in cleartext, so the permission bits are the control."""
    path = tmp_path / "config.db"
    ConfigStore(str(path)).close()
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"


def test_schema_version_is_recorded_for_future_migrations(store):
    version = store._conn.execute("PRAGMA user_version").fetchone()[0]
    assert version == SCHEMA_VERSION


def test_reopening_an_existing_store_does_not_migrate_again(tmp_path):
    path = str(tmp_path / "config.db")
    first = ConfigStore(path)
    first.upsert(_soar())
    first.close()
    second = ConfigStore(path)
    try:
        assert second.get("soar").api_key == "token-1"
    finally:
        second.close()


def test_round_trip(store):
    store.upsert(_soar(options={"tz_offset_hours": 5, "page_size": 50}))
    row = store.get("soar")
    assert row.url == "http://soar.example/api/cases"
    assert row.api_key == "token-1"
    assert row.options["tz_offset_hours"] == 5
    assert row.verify_tls is True


def test_one_row_per_tool_type(store):
    """The deployment model: one connector process serves one org SOC. Two rows
    for one tool would share a watermark and dedup each other's findings."""
    store.upsert(_soar(url="http://a"))
    store.upsert(_soar(url="http://b"))
    assert len(store.list_connectors()) == 1
    assert store.get("soar").url == "http://b"


def test_created_at_survives_an_update(store):
    store.upsert(_soar())
    created = store.get("soar").created_at
    store.upsert(_soar(url="http://changed"))
    assert store.get("soar").created_at == created


# ---------------------------------------------------- verification lifecycle
def test_verification_is_cleared_when_a_credential_changes(store):
    """A green tick must never outlive the thing it was testing."""
    store.upsert(_soar())
    store.set_verified("soar", True)
    assert store.get("soar").verified is True

    store.upsert(_soar(api_key="token-2"))
    assert store.get("soar").verified is False


def test_verification_survives_an_unrelated_edit(store):
    """Re-saving the same connection with a different label must not force the
    operator to re-test."""
    store.upsert(_soar())
    store.set_verified("soar", True)
    store.upsert(_soar(name="Renamed", options={"tlp": "RED"}))
    assert store.get("soar").verified is True


def test_a_failed_test_records_why(store):
    store.upsert(_soar())
    store.set_verified("soar", False, "ConnectionError: refused")
    row = store.get("soar")
    assert row.verified is False and "refused" in row.last_error


# ------------------------------------------------------------- telemetries
def test_enabled_telemetries_needs_both_switches(store):
    """Disabling a tool turns everything under it off without losing which
    telemetries were ticked, so re-enabling restores the operator's selection."""
    store.upsert(_soar())
    store.set_telemetry("soar", "cases", True)
    store.set_telemetry("soar", "alerts", False)
    assert [t.telemetry for t in store.enabled_telemetries()] == ["cases"]

    store.set_enabled("soar", False)
    assert store.enabled_telemetries() == []

    store.set_enabled("soar", True)
    assert [t.telemetry for t in store.enabled_telemetries()] == ["cases"]


def test_deleting_a_connector_takes_its_telemetries(store):
    store.upsert(_soar())
    store.set_telemetry("soar", "cases", True)
    store.delete("soar")
    assert store.telemetries("soar") == []
    assert store.enabled_telemetries() == []


# ---------------------------------------------------------------- revision
def test_revision_changes_when_a_credential_is_saved(store):
    """The loop memoizes adapters for the process lifetime; without this the
    daemon keeps using the old credential until someone restarts it."""
    store.upsert(_soar())
    before = store.revision()
    store.upsert(_soar(api_key="token-2"))
    assert store.revision() != before


def test_revision_changes_when_a_telemetry_is_toggled(store):
    store.upsert(_soar())
    store.set_telemetry("soar", "cases", True)
    before = store.revision()
    store.set_telemetry("soar", "alerts", True)
    assert store.revision() != before


def test_revision_is_stable_when_nothing_changes(store):
    store.upsert(_soar())
    assert store.revision() == store.revision()


# ------------------------------------------------------------------ overlay
def test_overlay_maps_rows_onto_the_flat_config(store):
    store.upsert(_soar(options={"tz_offset_hours": 7, "source_system": "MySOAR"}))
    cfg = Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key").overlay_store(store)
    assert cfg.soar_url == "http://soar.example/api/cases"
    assert cfg.soar_key == "token-1"
    assert cfg.soar_tz_offset_hours == 7
    assert cfg.soar_source_system == "MySOAR"


def test_overlay_inverts_verify_tls_into_insecure(store):
    """The UI asks the safe-by-default question; Config stores the negative."""
    store.upsert(_soar(verify_tls=True))
    assert Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key").overlay_store(store).soar_insecure is False
    store.upsert(_soar(verify_tls=False))
    assert Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key").overlay_store(store).soar_insecure is True


def test_overlay_ignores_an_unknown_tool(store, caplog):
    """A row written by a newer version must not crash an older connector."""
    store._conn.execute(
        "INSERT INTO connectors(tool_type,name,url,created_at,updated_at)"
        " VALUES ('futuretool','X','http://x',0,0)")
    with caplog.at_level("WARNING"):
        Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key").overlay_store(store)
    assert "futuretool" in caplog.text


def test_overlay_leaves_unset_fields_alone(store):
    """An empty optional field must not clobber a value from config.json."""
    store.upsert(_soar(options={}))
    cfg = Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key", soar_source_system="FromFile").overlay_store(store)
    assert cfg.soar_source_system == "FromFile"


# ------------------------------------------------------------- concurrency
def test_the_store_is_usable_from_many_threads(tmp_path):
    """The admin UI is a ThreadingHTTPServer: every request is a new thread, and
    a SQLite connection is otherwise pinned to the thread that made it."""
    s = ConfigStore(str(tmp_path / "config.db"))
    s.upsert(_soar())
    errors = []

    def hammer(i):
        try:
            s.upsert(_soar(name=f"n{i}"))
            s.get("soar")
            s.revision()
            s.enabled_telemetries()
        except Exception as exc:            # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=hammer, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    s.close()
    assert errors == []
