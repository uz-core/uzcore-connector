"""The multi-org model: one process, several connectors, several orgs.

The property under test is the one `connector/core/store.py` used to enforce by
refusing to have two rows per tool: two instances of one source must not share a
read position, a cadence gate, or an idempotency key. Each of those has its own
test below, because each fails differently and only one of them is loud.

Nothing here asserts that the TOOL'S OWN instance is special-cased correctly by
accident -- `test_the_tools_own_instance_changes_no_name` pins it directly,
since that is the entire safety argument for upgrading a live deployment.
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Dict, Iterable, Optional

import pytest

from connector.config import Config
from connector.core import catalog
from connector.core import instances as instancelib
from connector.core.outbox import SqliteOutbox
from connector.core.runtime import Runtime
from connector.core.store import ConfigStore, ConnectorRow, derive_key_prefix
from connector.adapters import ocsf
from connector.models import Finding, FindingType, RawEvent, stable_idempotency_key

REPO = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO / "connector" / "schemas"


# --------------------------------------------------------------- doubles
class _Adapter:
    """Emits one finding whose key depends only on the source id -- exactly the
    shape that made two instances of a tool collide before key_prefix existed."""

    name = "soar"
    finding_type = FindingType.ALERT

    def __init__(self, source_id: str = "case-1"):
        self.source_id = source_id

    def collect(self, since: Optional[str]) -> Iterable[RawEvent]:
        return [RawEvent(source_id=self.source_id, data={})]

    def to_finding(self, raw: RawEvent) -> Finding:
        return Finding(
            finding_type=FindingType.ALERT,
            body=ocsf.detection_finding(
                time_ms=1788220800000, severity_id=ocsf.SEVERITY_HIGH,
                product={"name": "soar"}, finding_uid=raw.source_id,
                title="a detected intrusion"),
            idempotency_key=stable_idempotency_key(self.name, raw.source_id),
            observed_at="2026-09-01T00:00:00+00:00",
            connector_name=self.name, connector_version="0.1.0")


def _cfg(tmp_path: Path, **kw) -> Config:
    kw.setdefault("org_id", "org-a")
    kw.setdefault("hmac_key", "key-a")
    return Config(base_url="http://127.0.0.1:1",
                  outbox_path=str(tmp_path / "outbox.db"),
                  schemas_dir=str(SCHEMAS_DIR), **kw)


def _row(instance_id: str, tool: str = "soar", **kw) -> ConnectorRow:
    # The base form. Other suites still configure the pre-2026-09-03 full path,
    # deliberately: both shapes have to keep working.
    kw.setdefault("url", "http://x")
    return ConnectorRow(tool_type=tool, instance_id=instance_id, name=instance_id,
                        api_key="k", enabled=True, configured=True, **kw)


# ------------------------------------------------------- the naming rule
def test_the_tools_own_instance_changes_no_name():
    """The whole upgrade argument. An existing deployment's connector becomes
    the tool's own instance, and every derived name must come out identical --
    otherwise `connector preflight` fails and history re-sends."""
    cfg = Config()
    inst = instancelib.implicit(cfg, "soar")
    assert inst.key_prefix == ""
    assert inst.scope("soar") == "soar"
    assert inst.scope("soar-alerts:floor") == "soar-alerts:floor"
    assert inst.lastrun_key("cases") == catalog.lastrun_key("soar", "cases") == "soar:lastrun"


def test_a_second_instance_gets_its_own_namespace():
    assert derive_key_prefix("soar", "soar") == ""
    assert derive_key_prefix("soar", "org-b") == "org-b/"
    cfg = Config()
    inst = instancelib.Instance("org-b", "soar", "org-b/", "Org B", cfg, ("cases",))
    assert inst.scope("soar") == "org-b/soar"
    assert inst.lastrun_key("cases") == "org-b/soar:lastrun"


def test_two_default_instances_do_not_share_the_base_cadence_gate():
    """Wazuh and CoPilot both have the EMPTY prefix, so prefixing alone would
    leave them on one gate: the first to stamp it would skip the other for a
    whole interval, and the only symptom is a source that quietly stops."""
    cfg = Config()
    a = instancelib.implicit(cfg, "wazuh", ("alerts",))
    b = instancelib.implicit(cfg, "copilot", ("alerts",))
    assert catalog.lastrun_key("wazuh", "alerts") == catalog.FAST_LASTRUN_KEY
    assert a.lastrun_key("alerts") != b.lastrun_key("alerts")


# --------------------------------------------------- the three collisions
def test_two_instances_of_one_tool_do_not_dedup_each_other(tmp_path):
    """The failure the old schema comment described: same tool, same source id,
    two orgs -- one org's finding silently suppressed as a duplicate."""
    cfg = _cfg(tmp_path)
    rt = Runtime(cfg)
    try:
        a = instancelib.implicit(cfg, "soar", ("cases",))
        b = instancelib.Instance("org-b", "soar", "org-b/", "Org B", cfg, ("cases",))

        first = rt.ingest(_Adapter(), instance=a)
        second = rt.ingest(_Adapter(), instance=b)

        assert first["enqueued"] == 1
        assert second["enqueued"] == 1, "Org B's finding was swallowed as a duplicate"
        assert second["duplicate"] == 0
        keys = {r[0] for r in rt.outbox._conn.execute(
            "SELECT idempotency_key FROM outbox")}
        assert len(keys) == 2
        owners = {r[0] for r in rt.outbox._conn.execute(
            "SELECT instance_id FROM outbox")}
        assert owners == {"soar", "org-b"}
    finally:
        rt.close()


def test_re_collecting_the_same_instance_still_dedups(tmp_path):
    """The other half: prefixing must not break dedup WITHIN one connector."""
    cfg = _cfg(tmp_path)
    rt = Runtime(cfg)
    try:
        b = instancelib.Instance("org-b", "soar", "org-b/", "Org B", cfg, ("cases",))
        assert rt.ingest(_Adapter(), instance=b)["enqueued"] == 1
        again = rt.ingest(_Adapter(), instance=b)
        assert again["enqueued"] == 0 and again["duplicate"] == 1
    finally:
        rt.close()


def test_an_unprefixed_instance_produces_the_key_the_adapter_computed(tmp_path):
    """No prefix means the key is untouched -- byte for byte what a pre-multi-org
    connector already delivered and what the platform already dedups on."""
    cfg = _cfg(tmp_path)
    rt = Runtime(cfg)
    try:
        rt.ingest(_Adapter(), instance=instancelib.implicit(cfg, "soar", ("cases",)))
        stored = rt.outbox._conn.execute(
            "SELECT idempotency_key FROM outbox").fetchone()[0]
        assert stored == stable_idempotency_key("soar", "case-1")
    finally:
        rt.close()


def test_two_instances_keep_separate_read_positions(tmp_path):
    cfg = _cfg(tmp_path)
    rt = Runtime(cfg)
    try:
        a = instancelib.implicit(cfg, "soar", ("cases",))
        b = instancelib.Instance("org-b", "soar", "org-b/", "Org B", cfg, ("cases",))
        rt.advance_watermark(a.scope("soar"), "2026-09-01T00:00:00+00:00")
        rt.advance_watermark(b.scope("soar"), "2026-01-01T00:00:00+00:00")
        assert rt.outbox.get_watermark("soar") == "2026-09-01T00:00:00+00:00"
        assert rt.outbox.get_watermark("org-b/soar") == "2026-01-01T00:00:00+00:00"
    finally:
        rt.close()


# ------------------------------------------------------------- delivery
def test_each_instance_signs_with_its_own_credential(tmp_path):
    cfg = _cfg(tmp_path)
    rt = Runtime(cfg)
    try:
        a = instancelib.Instance("org-a", "soar", "", "A",
                                 _cfg(tmp_path, org_id="org-a", hmac_key="key-a"), ())
        b = instancelib.Instance("org-b", "soar", "org-b/", "B",
                                 _cfg(tmp_path, org_id="org-b", hmac_key="key-b"), ())
        rt.set_instances([a, b])
        assert rt.submitters["org-a"].hmac.org_id == "org-a"
        assert rt.submitters["org-b"].hmac.org_id == "org-b"
        # Separate breakers: one org's platform credential going stale must not
        # stop every other org in the process being delivered.
        assert rt.submitters["org-a"].breaker is not rt.submitters["org-b"].breaker
        rt.submitters["org-a"].breaker.record_failure()
        assert rt.submitters["org-a"].breaker._failures == 1
        assert rt.submitters["org-b"].breaker._failures == 0
    finally:
        rt.close()


def test_a_submitter_only_claims_its_own_rows(tmp_path):
    cfg = _cfg(tmp_path)
    rt = Runtime(cfg)
    try:
        a = instancelib.implicit(cfg, "soar", ("cases",))
        b = instancelib.Instance("org-b", "soar", "org-b/", "B", cfg, ("cases",))
        rt.ingest(_Adapter(), instance=a)
        rt.ingest(_Adapter(), instance=b)
        assert [r.instance_id for r in rt.outbox.claim_due(10, instance_id="soar")] \
            == ["soar"]
        assert [r.instance_id for r in rt.outbox.claim_due(10, instance_id="org-b")] \
            == ["org-b"]
        assert len(rt.outbox.claim_due(10)) == 2, "None must still mean every row"
    finally:
        rt.close()


def test_delivery_statistics_split_per_connector(tmp_path):
    cfg = _cfg(tmp_path)
    rt = Runtime(cfg)
    try:
        rt.ingest(_Adapter(), instance=instancelib.implicit(cfg, "soar", ("cases",)))
        rt.ingest(_Adapter(), instance=instancelib.Instance(
            "org-b", "soar", "org-b/", "B", cfg, ("cases",)))
        per = rt.outbox.breakdown_by_instance()
        assert set(per) == {"soar", "org-b"}
        assert per["soar"]["alert"]["pending"] == 1
        assert per["org-b"]["alert"]["pending"] == 1
        # and the aggregate still answers the old question
        assert rt.outbox.breakdown()["alert"]["pending"] == 2
    finally:
        rt.close()


# ------------------------------------------------------------ the Config
def test_for_instance_gives_each_connector_its_own_org(tmp_path):
    base = _cfg(tmp_path, org_id="global-org", hmac_key="global-key")
    a = base.for_instance(_row("soar"))
    b = base.for_instance(_row("org-b", org_id="org-b-uuid", hmac_key="org-b-key"))
    assert (a.org_id, a.hmac_key) == ("global-org", "global-key"), \
        "an empty per-connector credential must INHERIT, not clear"
    assert (b.org_id, b.hmac_key) == ("org-b-uuid", "org-b-key")
    assert b.subject_org_id == "org-b-uuid", "in-body identity must follow the org"
    assert base.org_id == "global-org", "for_instance must not mutate the base Config"


def test_for_instance_applies_that_rows_source_settings_only(tmp_path):
    base = _cfg(tmp_path)
    a = base.for_instance(_row("soar", url="http://a/api/organization/cases"))
    b = base.for_instance(_row("org-b", url="http://b/api/organization/cases"))
    assert a.soar_url == "http://a/api/organization/cases"
    assert b.soar_url == "http://b/api/organization/cases"


def test_a_connector_may_override_the_poll_interval(tmp_path):
    base = _cfg(tmp_path, poll_interval_seconds=60)
    assert base.for_instance(_row("soar")).poll_interval_seconds == 60
    fast = base.for_instance(_row("org-b", poll_interval_seconds="30"))
    assert fast.poll_interval_seconds == 30


def test_an_unusable_interval_override_falls_back_to_the_global(tmp_path):
    base = _cfg(tmp_path, poll_interval_seconds=60)
    assert base.for_instance(
        _row("org-b", poll_interval_seconds="soon")).poll_interval_seconds == 60


# -------------------------------------------------------------- the store
def test_a_tool_may_now_hold_several_connectors(tmp_path):
    store = ConfigStore(str(tmp_path / "config.db"))
    store.upsert(_row("soar"))
    store.upsert(_row("org-b"))
    store.set_telemetry("soar", "cases", True)
    store.set_telemetry("org-b", "cases", True)
    assert {r.instance_id for r in store.instances_of("soar")} == {"soar", "org-b"}
    assert {(t.instance_id, t.telemetry) for t in store.enabled_telemetries()} \
        == {("soar", "cases"), ("org-b", "cases")}
    # deleting one must not touch the other
    store.delete("org-b")
    assert [r.instance_id for r in store.instances_of("soar")] == ["soar"]
    assert {t.instance_id for t in store.enabled_telemetries()} == {"soar"}
    store.close()


def test_key_prefix_is_identity_and_cannot_be_edited(tmp_path):
    """Re-pointing a saved connector's namespace would orphan every watermark
    and idempotency key already written under it."""
    store = ConfigStore(str(tmp_path / "config.db"))
    store.upsert(_row("org-b"))
    tampered = _row("org-b")
    tampered.key_prefix = "somewhere-else/"
    tampered.tool_type = "wazuh"
    saved = store.upsert(tampered)
    assert saved.key_prefix == "org-b/"
    assert saved.tool_type == "soar"
    store.close()


def _v4_config_db(path: str) -> None:
    """A config DB exactly as schema v4 left it."""
    c = sqlite3.connect(path, isolation_level=None)
    c.executescript("""
        CREATE TABLE connectors (
            tool_type TEXT PRIMARY KEY, name TEXT NOT NULL,
            url TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT '',
            password TEXT NOT NULL DEFAULT '', api_key TEXT NOT NULL DEFAULT '',
            verify_tls INTEGER NOT NULL DEFAULT 1, ca_bundle TEXT NOT NULL DEFAULT '',
            options_json TEXT NOT NULL DEFAULT '{}', configured INTEGER NOT NULL DEFAULT 0,
            verified INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 0,
            last_verified_at REAL, last_error TEXT,
            created_at REAL NOT NULL, updated_at REAL NOT NULL);
        CREATE TABLE connector_telemetries (
            tool_type TEXT NOT NULL, telemetry TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (tool_type, telemetry));
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '',
            updated_at REAL NOT NULL);
        CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL,
            actor TEXT NOT NULL DEFAULT 'ui', action TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '');
        CREATE TABLE adapter_specs (tool_key TEXT PRIMARY KEY, spec_json TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL);
        INSERT INTO connectors(tool_type, name, url, api_key, enabled, configured,
                               verified, created_at, updated_at)
            VALUES ('soar', 'SOAR (case management)', 'http://x/api/organization/cases',
                    'k', 1, 1, 1, 1.0, 2.0);
        INSERT INTO connector_telemetries VALUES ('soar', 'cases', 1);
        INSERT INTO connector_telemetries VALUES ('soar', 'alerts', 0);
        PRAGMA user_version=4;
    """)
    c.close()


def test_migrating_v4_keeps_every_connector_and_moves_no_name(tmp_path):
    path = str(tmp_path / "config.db")
    _v4_config_db(path)
    store = ConfigStore(path)
    rows = store.list_connectors()
    assert [r.instance_id for r in rows] == ["soar"]
    row = rows[0]
    assert row.tool_type == "soar" and row.key_prefix == ""
    assert row.enabled and row.verified and row.api_key == "k"
    assert row.created_at == 1.0
    assert (row.org_id, row.hmac_key) == ("", ""), \
        "the migrated connector must inherit the global credential, not blank it"
    assert {(t.instance_id, t.telemetry) for t in store.enabled_telemetries()} \
        == {("soar", "cases")}
    # and the instance it produces derives exactly the names already on disk
    inst = instancelib.from_store(Config(), store)[0]
    assert inst.scope("soar") == "soar"
    assert inst.lastrun_key("cases") == "soar:lastrun"
    store.close()


def test_migration_refreshes_a_label_no_operator_chose(tmp_path):
    """`name` was force-set to the catalog label until v5 made it editable, so
    refreshing one that still matches an old built-in label is not data loss."""
    path = str(tmp_path / "config.db")
    _v4_config_db(path)
    store = ConfigStore(path)
    assert store.get("soar").name == "Updive SOAR (case management)"
    store.close()


def test_migration_keeps_a_name_the_operator_did_choose(tmp_path):
    path = str(tmp_path / "config.db")
    _v4_config_db(path)
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("UPDATE connectors SET name='Ministry of Health SOAR'")
    c.close()
    store = ConfigStore(path)
    assert store.get("soar").name == "Ministry of Health SOAR"
    store.close()


def _legacy_outbox(path: str) -> None:
    """An outbox from before `instance_id` existed, with delivered history."""
    c = sqlite3.connect(path, isolation_level=None)
    c.executescript("""
        CREATE TABLE outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            idempotency_key TEXT NOT NULL UNIQUE, finding_type TEXT NOT NULL,
            tier TEXT NOT NULL, payload_json TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at REAL NOT NULL DEFAULT 0, last_error TEXT,
            created_at REAL NOT NULL, adapter TEXT);
        CREATE TABLE watermark (adapter_name TEXT PRIMARY KEY,
            since_value TEXT NOT NULL, updated_at REAL NOT NULL);
        INSERT INTO outbox(idempotency_key, finding_type, tier, payload_json,
                           status, created_at, adapter)
            VALUES ('k1','incident_report','realtime','{}','sent',1.0,'soar'),
                   ('k2','alert','realtime','{}','sent',1.0,'soar-alerts'),
                   ('k3','asset_inventory','batch','{}','sent',1.0,'wazuh-assets'),
                   ('k4','incident','realtime','{}','pending',1.0,'file-incident');
        INSERT INTO watermark VALUES ('soar','2026-01-01T00:00:00+00:00',1.0);
    """)
    c.close()


def test_a_legacy_outbox_keeps_every_row_and_gains_owners(tmp_path):
    """The dedup keys ARE the delivered history: losing one re-sends a finding
    the platform already holds, and its own dedup cannot catch it."""
    path = str(tmp_path / "outbox.db")
    _legacy_outbox(path)
    ob = SqliteOutbox(path)
    rows = dict(ob._conn.execute("SELECT idempotency_key, instance_id FROM outbox"))
    assert set(rows) == {"k1", "k2", "k3", "k4"}, "no row may be lost"
    assert rows["k1"] == "soar" and rows["k2"] == "soar"
    assert rows["k3"] == "wazuh"
    assert rows["k4"] == "", "the file adapter has no connector to attribute it to"
    assert ob.get_watermark("soar") == "2026-01-01T00:00:00+00:00"
    # uniqueness still holds, so re-collecting delivered history stays a no-op
    assert ob.enqueue({"idempotency_key": "k1", "finding_type": "incident_report",
                       "tier": "realtime"}, adapter="soar", instance_id="soar") is False
    ob.close()


def test_unattributable_rows_are_reported_not_silently_stranded(tmp_path, caplog):
    """A pending row nobody claims would sit there forever -- invariant #7."""
    path = str(tmp_path / "outbox.db")
    _legacy_outbox(path)
    cfg = _cfg(tmp_path)
    cfg.outbox_path = path
    rt = Runtime(cfg)
    try:
        with caplog.at_level("ERROR"):
            rt.set_instances([instancelib.implicit(cfg, "soar", ("cases",))])
        assert "belong to no configured connector" in caplog.text
        assert "file-incident" in caplog.text
    finally:
        rt.close()
