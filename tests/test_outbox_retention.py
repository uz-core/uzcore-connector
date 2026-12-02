"""Outbox retention, and the dedup guarantee it must not break.

Re-polling a SOAR/CoPilot case list every few minutes means a new outbox row per
material change, forever, and `sent` rows are never deleted because `enqueue()`
dedups against *every* row regardless of status. Retention therefore blanks the
payload and keeps the row: the DB stops growing, and the key still suppresses a
re-collection of something already delivered.

The load-bearing assertion in this file is
`test_a_pruned_key_still_dedups` -- if that ever fails, the connector re-sends
its entire delivered history on the next poll.
"""
from __future__ import annotations

import time

import pytest

from connector.core.outbox import SqliteOutbox

DAY = 86400.0


def _payload(key: str, finding_type: str = "incident_report") -> dict:
    return {"idempotency_key": key, "finding_type": finding_type,
            "tier": "realtime", "body": {"report_id": key, "filler": "x" * 200}}


@pytest.fixture()
def outbox(tmp_path):
    box = SqliteOutbox(str(tmp_path / "outbox.db"))
    yield box
    box.close()


def _age(box: SqliteOutbox, key: str, seconds: float) -> None:
    """Backdate a row so a retention window can see past it."""
    box._conn.execute("UPDATE outbox SET created_at=? WHERE idempotency_key=?",
                      (time.time() - seconds, key))


# ------------------------------------------------------------------ enqueue dedup
def test_enqueue_dedups_on_idempotency_key(outbox):
    assert outbox.enqueue(_payload("k1")) is True
    assert outbox.enqueue(_payload("k1")) is False


def test_enqueue_dedups_against_already_sent_rows(outbox):
    """The whole re-poll design rests on this: a delivered row still blocks its
    own key, so an unchanged case collected again never leaves the machine."""
    outbox.enqueue(_payload("k1"))
    row = outbox.claim_due(10)[0]
    outbox.mark_sent(row.id)
    assert outbox.enqueue(_payload("k1")) is False


# ------------------------------------------------------------------ prune scope
def test_delivery_drops_the_payload_immediately(outbox):
    """Fetch, send, delete. The body is what makes this file grow, and once the
    platform has accepted a finding nothing here needs it again -- `redrive`
    only ever targets `failed` rows, which keep theirs."""
    for key in ("sent", "pending", "failed"):
        outbox.enqueue(_payload(key))
    rows = {r.idempotency_key: r.id for r in outbox.claim_due(10)}
    outbox.mark_sent(rows["sent"])
    outbox.mark_failed(rows["failed"], "permanent reject")

    kept = dict(outbox._conn.execute(
        "SELECT idempotency_key, payload_json<>'' FROM outbox"))
    assert kept == {"sent": 0, "pending": 1, "failed": 1}


def test_prune_still_reclaims_rows_delivered_by_an_older_version(outbox):
    """`prune_payloads` is now a backstop: nothing NEW reaches it with a payload,
    but an outbox upgraded mid-flight holds delivered rows that still do."""
    outbox.enqueue(_payload("legacy"))
    rid = outbox.claim_due(10)[0].id
    outbox.mark_sent(rid)
    # Put the payload back, as a pre-upgrade row would have it.
    outbox._conn.execute("UPDATE outbox SET payload_json='{\"body\":1}' WHERE id=?", (rid,))
    _age(outbox, "legacy", 40 * DAY)

    assert outbox.prune_payloads(30 * DAY) == 1
    assert outbox.prune_payloads(30 * DAY) == 0


def test_prune_keeps_the_row_and_its_status(outbox):
    outbox.enqueue(_payload("k1"))
    outbox.mark_sent(outbox.claim_due(10)[0].id)
    _age(outbox, "k1", 40 * DAY)
    outbox.prune_payloads(30 * DAY)
    assert outbox.stats()["sent"] == 1


# ------------------------------------------------------------------ the guarantee
def test_a_pruned_key_still_dedups(outbox):
    """Blanking the payload must not resurrect the key. If it does, every
    delivered finding is re-collected and re-sent the next time its source is
    polled."""
    outbox.enqueue(_payload("k1"))
    outbox.mark_sent(outbox.claim_due(10)[0].id)
    _age(outbox, "k1", 400 * DAY)
    outbox.prune_payloads(30 * DAY)

    assert outbox.enqueue(_payload("k1")) is False
    assert outbox.claim_due(10) == []          # and nothing became sendable again


def test_claim_due_never_returns_a_pruned_row(outbox):
    """claim_due filters on status='pending' and prune only touches 'sent', so a
    row with no payload can never be handed to the submitter (json.loads('')
    would raise)."""
    outbox.enqueue(_payload("sent-old"))
    outbox.enqueue(_payload("still-pending"))
    rows = {r.idempotency_key: r.id for r in outbox.claim_due(10)}
    outbox.mark_sent(rows["sent-old"])
    _age(outbox, "sent-old", 400 * DAY)
    outbox.prune_payloads(30 * DAY)

    due = outbox.claim_due(10)
    assert [r.idempotency_key for r in due] == ["still-pending"]
    assert due[0].payload["body"]["report_id"] == "still-pending"


# ------------------------------------------------------------------ reporting
def test_retention_stats_track_the_split(outbox):
    outbox.enqueue(_payload("k1"))
    outbox.enqueue(_payload("k2"))
    outbox.mark_sent(outbox.claim_due(10)[0].id)
    _age(outbox, "k1", 400 * DAY)
    outbox.prune_payloads(30 * DAY)

    st = outbox.retention_stats()
    assert st["pruned"] == 1
    assert st["with_payload"] == 1
    assert st["payload_bytes"] > 0
    assert st["db_bytes"] > 0


def test_vacuum_and_checkpoint_are_safe_on_an_empty_outbox(outbox):
    outbox.checkpoint()
    assert outbox.vacuum() >= 0


def test_prune_survives_a_reopen(tmp_path):
    path = str(tmp_path / "outbox.db")
    box = SqliteOutbox(path)
    box.enqueue(_payload("k1"))
    box.mark_sent(box.claim_due(10)[0].id)
    box._conn.execute("UPDATE outbox SET created_at=?", (time.time() - 400 * DAY,))
    box.prune_payloads(30 * DAY)
    box.close()

    reopened = SqliteOutbox(path)
    try:
        assert reopened.enqueue(_payload("k1")) is False
        assert reopened.retention_stats()["pruned"] == 1
    finally:
        reopened.close()


# ------------------------------------------------------------------ Runtime.prune
def test_runtime_prune_reports_what_it_reclaimed(tmp_path):
    """The operator-facing numbers: the WAL is folded in before and after, so
    `reclaimed_bytes` is a real steady-state saving and not WAL noise."""
    from pathlib import Path

    from connector.core.runtime import Config, Runtime

    cfg = Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key", schemas_dir=str(Path(__file__).resolve().parent.parent / "schemas"),
                 outbox_path=str(tmp_path / "outbox.db"),
                 outbox_retention_days=0, outbox_max_rows_per_type=50)
    rt = Runtime(cfg)
    try:
        for i in range(200):
            rt.outbox.enqueue(_payload(f"k{i}", "alert"))
        for row in rt.outbox.claim_due(500):
            rt.outbox.mark_sent(row.id)
        rt.outbox._conn.execute("UPDATE outbox SET created_at=?", (time.time() - DAY,))

        res = rt.prune()
        # `alert` is the cappable type, and 200 rows is over the cap of 50 set
        # on this Config, so prune deletes the excess and rewrites the file.
        assert res["capped"] == 150
        assert res["reclaimed_bytes"] > 0
        assert res["db_bytes"] > 0
        assert rt.outbox.enqueue(_payload("k199", "alert")) is False   # newest keys survived
        # The delivered TOTAL outlives the rows behind it.
        assert rt.outbox.breakdown()["alert"]["sent"] == 200

        assert rt.prune()["capped"] == 0                      # nothing left to do
    finally:
        rt.close()


def test_runtime_prune_can_skip_the_vacuum(tmp_path):
    """VACUUM rewrites the whole file; an operator with a very large outbox may
    want the blanking without the rewrite."""
    from pathlib import Path

    from connector.core.runtime import Config, Runtime

    cfg = Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key", schemas_dir=str(Path(__file__).resolve().parent.parent / "schemas"),
                 outbox_path=str(tmp_path / "outbox.db"), outbox_max_rows_per_type=2,
                 outbox_retention_days=0, outbox_vacuum=False)
    rt = Runtime(cfg)
    try:
        for i in range(5):
            rt.outbox.enqueue(_payload(f"k{i}", "alert"))
        for row in rt.outbox.claim_due(10):
            rt.outbox.mark_sent(row.id)
        rt.outbox._conn.execute("UPDATE outbox SET created_at=?", (time.time() - DAY,))
        assert rt.prune()["capped"] == 3          # cap is 2 on this Config
        assert rt.outbox.stats()["sent"] == 2
    finally:
        rt.close()


# ------------------------------------------------------------------ the row cap
# The outbox is bounded by DELETING delivered rows. That is only safe for a type
# whose every producer advances a read position; for a re-scanned source the key
# is the sole thing preventing a re-send, which is what these guard.

def test_the_cap_keeps_the_newest_rows_and_deletes_the_rest(outbox):
    for i in range(10):
        outbox.enqueue(_payload(f"k{i}", "alert"))
    for row in outbox.claim_due(20):
        outbox.mark_sent(row.id)

    assert outbox.cap_sent_rows({"alert"}, 3) == 7

    left = [r[0] for r in outbox._conn.execute(
        "SELECT idempotency_key FROM outbox ORDER BY id")]
    assert left == ["k7", "k8", "k9"], "the newest keys are the ones a source may re-offer"


def test_the_cap_never_touches_a_row_still_owed_to_the_platform(outbox):
    """A pending row still needs its payload to be sent and a failed one to be
    redriven -- the rule prune_payloads already follows."""
    for key in ("sent1", "sent2", "pending", "failed"):
        outbox.enqueue(_payload(key, "alert"))
    rows = {r.idempotency_key: r.id for r in outbox.claim_due(10)}
    outbox.mark_sent(rows["sent1"])
    outbox.mark_sent(rows["sent2"])
    outbox.mark_failed(rows["failed"], "permanent reject")

    outbox.cap_sent_rows({"alert"}, 0 + 1)      # keep one delivered row

    survivors = dict(outbox._conn.execute("SELECT idempotency_key, status FROM outbox"))
    assert survivors["pending"] == "pending"
    assert survivors["failed"] == "failed"
    assert "sent2" in survivors and "sent1" not in survivors


def test_a_re_scanned_type_is_never_capped(outbox):
    """THE load-bearing one. An unchanged case re-collects to the same key
    forever, so deleting it makes the connector re-send that incident on the
    very next cycle -- and go on doing so."""
    from connector.core import catalog

    assert "incident_report" not in catalog.cappable_finding_types()
    assert "asset_inventory" not in catalog.cappable_finding_types()

    for i in range(10):
        outbox.enqueue(_payload(f"case{i}", "incident_report"))
    for row in outbox.claim_due(20):
        outbox.mark_sent(row.id)

    # Even asked directly for a tiny cap, the caller passes only cappable types.
    assert outbox.cap_sent_rows(catalog.cappable_finding_types(), 1) == 0
    assert outbox.stats()["sent"] == 10
    # ...and the keys still suppress a re-collection, which is the point.
    assert outbox.enqueue(_payload("case0", "incident_report")) is False


def test_each_connector_keeps_its_own_budget(outbox):
    """One busy organization must not evict another's keys."""
    for i in range(6):
        outbox.enqueue(_payload(f"a{i}", "alert"), instance_id="org-a")
    for i in range(6):
        outbox.enqueue(_payload(f"b{i}", "alert"), instance_id="org-b")
    for row in outbox.claim_due(50):
        outbox.mark_sent(row.id)

    outbox.cap_sent_rows({"alert"}, 2)

    per = dict(outbox._conn.execute(
        "SELECT instance_id, COUNT(*) FROM outbox GROUP BY instance_id"))
    assert per == {"org-a": 2, "org-b": 2}


def test_the_delivered_total_outlives_the_rows(outbox):
    """Capping must not make a connector that delivered 10 report 2 -- that
    reads as an outage rather than as retention working."""
    for i in range(10):
        outbox.enqueue(_payload(f"k{i}", "alert"))
    for row in outbox.claim_due(20):
        outbox.mark_sent(row.id)
    outbox.cap_sent_rows({"alert"}, 2)

    b = outbox.breakdown()["alert"]
    assert b["sent"] == 10
    assert b["delivered_24h"] == 10
    assert outbox.stats()["sent"] == 2, "only two rows actually remain"


def test_cappable_types_are_derived_from_the_collection_mode(monkeypatch):
    """Adding a full_scan telemetry that emits an already-capped type must take
    that type out of the set by itself, rather than relying on someone editing
    a constant."""
    from connector.core import catalog

    assert "alert" in catalog.cappable_finding_types()

    tool = catalog.Tool(key="rescanner", label="Re-scanner", description="")
    tool.telemetries["all"] = catalog.Telemetry(
        "all", "All", "x:Y", "alert", "poll_interval_seconds", mode="full_scan")
    monkeypatch.setitem(catalog.TOOLS, "rescanner", tool)

    assert "alert" not in catalog.cappable_finding_types()
