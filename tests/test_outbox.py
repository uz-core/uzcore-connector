"""The outbox's dedup namespace.

`idempotency_key` is ONE global UNIQUE namespace shared by every adapter.
Retention and watermarks are covered in test_outbox_retention/_watermark.
"""
import logging
import sqlite3

from connector.core.outbox import SqliteOutbox


# --- cross-adapter idempotency-key collisions -------------------------------
# `idempotency_key` is ONE global UNIQUE namespace shared by every adapter. The
# convention that each key starts with the adapter's own name is enforced by
# nothing, so a user-supplied adapter that breaks it suppresses another tool's
# findings with no error anywhere -- enqueue just returns False and the runtime
# counts a duplicate. These tests pin the distinction between the two cases.

def _pay(key: str) -> dict:
    return {"idempotency_key": key, "finding_type": "alert",
            "tier": "realtime", "body": {}}


def test_reenqueue_from_the_same_adapter_is_a_quiet_dedup(tmp_path, caplog):
    box = SqliteOutbox(str(tmp_path / "o.db"))
    assert box.enqueue(_pay("K"), adapter="wazuh-alerts") is True
    with caplog.at_level(logging.ERROR):
        assert box.enqueue(_pay("K"), adapter="wazuh-alerts") is False
    assert caplog.records == [], "re-collecting the same event must not warn"


def test_a_colliding_adapter_is_reported(tmp_path, caplog):
    box = SqliteOutbox(str(tmp_path / "o.db"))
    box.enqueue(_pay("K"), adapter="wazuh-alerts")
    with caplog.at_level(logging.ERROR):
        assert box.enqueue(_pay("K"), adapter="acme-siem") is False
    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert "collision" in msg and "wazuh-alerts" in msg and "acme-siem" in msg


def test_rows_predating_the_adapter_column_do_not_look_like_collisions(tmp_path, caplog):
    """Every row in an existing deployment has adapter NULL. Those must stay
    silent, or the first run after upgrading logs an error per known key."""
    path = str(tmp_path / "o.db")
    box = SqliteOutbox(path)
    box.enqueue(_pay("K"))                       # legacy call site, no adapter
    with caplog.at_level(logging.ERROR):
        assert box.enqueue(_pay("K"), adapter="wazuh-alerts") is False
    assert caplog.records == []


def test_the_adapter_column_is_added_to_an_existing_outbox(tmp_path):
    """The schema is CREATE TABLE IF NOT EXISTS, so a new column reaches an
    existing DB only through the explicit migration."""
    path = str(tmp_path / "o.db")
    box = SqliteOutbox(path)
    box.enqueue(_pay("OLD"))
    box._conn.close()
    con = sqlite3.connect(path)
    con.execute("ALTER TABLE outbox DROP COLUMN adapter")   # simulate the old shape
    con.close()
    box2 = SqliteOutbox(path)                                # must migrate, not crash
    assert "adapter" in {r[1] for r in box2._conn.execute("PRAGMA table_info(outbox)")}
    assert box2.enqueue(_pay("NEW"), adapter="x") is True
    assert box2.stats()["pending"] == 2                      # existing row survived


# --- per-telemetry statistics ------------------------------------------------
# `stats()` is the flat total the CLI has always printed. `breakdown()` is what
# the overview shows, because "are my cases getting through" is the question an
# operator actually has, and one aggregate number cannot answer it.

def _typed(key: str, finding_type: str) -> dict:
    return {"idempotency_key": key, "finding_type": finding_type,
            "tier": "realtime", "body": {}}


def _seed(tmp_path):
    box = SqliteOutbox(str(tmp_path / "o.db"))
    for i in range(3):
        box.enqueue(_typed(f"c{i}", "incident_report"))
    for i in range(5):
        box.enqueue(_typed(f"a{i}", "alert"))
    box.enqueue(_typed("s0", "asset_inventory"))
    return box


def test_breakdown_splits_counts_by_telemetry(tmp_path):
    box = _seed(tmp_path)
    rows = box.claim_due(20)
    by_type = {}
    for row in rows:
        by_type.setdefault(row.finding_type, []).append(row)
    for row in by_type["incident_report"][:2]:
        box.mark_sent(row.id)
    box.mark_failed(by_type["alert"][0].id, "422 rejected")

    b = box.breakdown()
    assert b["incident_report"] == dict(b["incident_report"],
                                        sent=2, pending=1, failed=0, total=3)
    assert b["alert"]["failed"] == 1 and b["alert"]["pending"] == 4
    assert b["asset_inventory"]["total"] == 1
    # The flat total must still agree with the sum of the parts.
    flat = box.stats()
    for field in ("sent", "pending", "failed"):
        assert sum(t[field] for t in b.values()) == flat[field]


def test_delivered_windows_count_delivery_not_collection(tmp_path):
    """created_at is when we COLLECTED it. An operator asking "how many went out
    today" is asking about delivery, and a backlog drained this morning would
    answer that question wrongly from created_at."""
    import time as _t
    from datetime import datetime, timezone

    box = _seed(tmp_path)
    rows = [r for r in box.claim_due(20) if r.finding_type == "alert"]
    for row in rows[:3]:
        box.mark_sent(row.id)
    # Move one delivery into an earlier DAY: past the 24h window, inside 7d.
    # The windows read the per-day counters now, because the rows they used to
    # be measured on are deleted once capped.
    old_day = datetime.fromtimestamp(_t.time() - 3 * 86400,
                                     timezone.utc).strftime("%Y-%m-%d")
    box._conn.execute("UPDATE delivery_daily SET n = n - 1 WHERE finding_type='alert'"
                      " AND day = (SELECT MAX(day) FROM delivery_daily)")
    box._conn.execute("INSERT INTO delivery_daily(instance_id, finding_type, day, n)"
                      " VALUES ('', 'alert', ?, 1)", (old_day,))

    b = box.breakdown()["alert"]
    assert b["sent"] == 3
    assert b["delivered_24h"] == 2
    assert b["delivered_7d"] == 3


def test_deliveries_predating_the_column_are_reported_not_silently_zero(tmp_path):
    """An outbox upgraded to this version has deliveries in its lifetime total
    that predate the per-day counters. Counting those as "0 today" would make a
    healthy connector read as an outage, so they surface as sent_undated."""
    box = _seed(tmp_path)
    for row in box.claim_due(20):
        box.mark_sent(row.id)
    # The shape `_backfill_delivery_totals` produces: a lifetime total with no
    # day-by-day history behind it, because settled_at was NULL on those rows.
    box._conn.execute("DELETE FROM delivery_daily")
    b = box.breakdown()["alert"]
    assert b["sent"] == 5 and b["sent_undated"] == 5
    assert b["delivered_24h"] == 0


def test_settled_at_is_added_to_an_existing_outbox(tmp_path):
    path = str(tmp_path / "o.db")
    box = SqliteOutbox(path)
    box.enqueue(_typed("OLD", "alert"))
    box._conn.close()
    con = sqlite3.connect(path)
    con.execute("ALTER TABLE outbox DROP COLUMN settled_at")
    con.close()
    box2 = SqliteOutbox(path)
    assert "settled_at" in {r[1] for r in box2._conn.execute("PRAGMA table_info(outbox)")}
    box2.mark_sent(box2.claim_due(1)[0].id)
    assert box2.breakdown()["alert"]["delivered_24h"] == 1


def test_a_redriven_row_stops_counting_as_delivered(tmp_path):
    """Retry all puts failed rows back to pending. Leaving settled_at behind
    would keep counting them in "delivered today" while they sit in the queue."""
    box = _seed(tmp_path)
    row = box.claim_due(20)[0]
    box.mark_failed(row.id, "500")
    assert box.breakdown()[row.finding_type]["failed"] == 1
    box.redrive()
    b = box.breakdown()[row.finding_type]
    assert b["failed"] == 0 and b["delivered_24h"] == 0


def test_only_credential_refusals_are_redriven_on_reload(tmp_path):
    """A 401/403 is the credential, not the row: once it is fixed, an unchanged
    case must go again -- its key would otherwise dedup every later scan, and
    it would never be sent. A 422 is the body, and the same body would 422."""
    box = _seed(tmp_path)
    rows = {r.idempotency_key: r for r in box.claim_due(20)}
    box.mark_failed(rows["c0"].id, "401: bad signature")
    box.mark_failed(rows["c1"].id, "403: org not allowed")
    box.mark_failed(rows["c2"].id, "422: lifecycle.updated_at required")
    box.mark_failed(rows["a0"].id, "max attempts: 503")

    assert box.redrive_auth_failures() == 2
    status = dict(box._conn.execute("SELECT idempotency_key, status FROM outbox"))
    assert status["c0"] == status["c1"] == "pending"
    assert status["c2"] == status["a0"] == "failed"
    assert box.redrive_auth_failures() == 0


# --- delivery priority -------------------------------------------------------

def _enqueue(box, finding_type, n, tier="realtime"):
    keys = []
    for i in range(n):
        key = f"{finding_type}-{i}"
        box.enqueue({"idempotency_key": key, "finding_type": finding_type,
                     "tier": tier, "body": {}}, adapter="t")
        keys.append(key)
    return keys


def test_incidents_are_claimed_ahead_of_a_large_alert_backlog(tmp_path):
    """The measured failure: 255,191 alerts queued ahead of seven incidents put
    them roughly 408,000 rows down a FIFO queue. At 50 rows a cycle they would
    not have been delivered for days."""
    box = SqliteOutbox(str(tmp_path / "o.db"))
    _enqueue(box, "alert", 500)                 # the backlog, enqueued FIRST
    _enqueue(box, "incident_report", 7)         # ...then the incidents
    _enqueue(box, "asset_inventory", 1, tier="batch")

    claimed = box.claim_due(50)
    kinds = [r.finding_type for r in claimed]
    assert kinds[:7] == ["incident_report"] * 7, kinds[:10]
    assert kinds[7] == "asset_inventory"
    assert set(kinds[8:]) == {"alert"}
    assert len(claimed) == 50


def test_alerts_still_flow_once_the_urgent_groups_are_empty(tmp_path):
    """Priority must not become starvation in the other direction."""
    box = SqliteOutbox(str(tmp_path / "o.db"))
    _enqueue(box, "alert", 20)
    _enqueue(box, "incident_report", 2)
    first = box.claim_due(50)
    assert [r.finding_type for r in first][:2] == ["incident_report"] * 2
    for row in first:
        box.mark_sent(row.id)
    assert box.claim_due(50) == []


def test_priority_is_fifo_within_a_group(tmp_path):
    """Ordering BETWEEN groups changed; ordering WITHIN one must not."""
    box = SqliteOutbox(str(tmp_path / "o.db"))
    keys = _enqueue(box, "incident_report", 5)
    claimed = box.claim_due(50)
    assert [r.idempotency_key for r in claimed] == keys


def test_an_unlisted_finding_type_is_still_delivered(tmp_path):
    """The catch-all group is `NOT IN (listed)`, never an explicit list of the
    remaining types. An `IN` list would make a finding type nobody remembered to
    prioritise silently undeliverable forever -- invariant #7."""
    box = SqliteOutbox(str(tmp_path / "o.db"))
    _enqueue(box, "some_future_telemetry", 3)
    claimed = box.claim_due(50)
    assert len(claimed) == 3
    assert {r.finding_type for r in claimed} == {"some_future_telemetry"}


def test_priority_respects_the_instance_filter(tmp_path):
    """A batch is signed once, so a claim may only return one credential's rows.
    Prioritising must not widen that."""
    box = SqliteOutbox(str(tmp_path / "o.db"))
    box.enqueue({"idempotency_key": "a", "finding_type": "incident_report",
                 "tier": "realtime", "body": {}}, adapter="t", instance_id="org-a")
    box.enqueue({"idempotency_key": "b", "finding_type": "incident_report",
                 "tier": "realtime", "body": {}}, adapter="t", instance_id="org-b")
    got = box.claim_due(50, instance_id="org-a")
    assert [r.idempotency_key for r in got] == ["a"]


def test_priority_respects_the_retry_backoff(tmp_path):
    """A prioritised row that is backing off must not jump its own schedule."""
    box = SqliteOutbox(str(tmp_path / "o.db"))
    _enqueue(box, "incident_report", 1)
    _enqueue(box, "alert", 1)
    row = box.claim_due(50)[0]
    box.mark_retry(row.id, "boom", 3600)
    kinds = [r.finding_type for r in box.claim_due(50)]
    assert kinds == ["alert"], kinds


def test_the_claim_is_index_driven_not_a_sort(tmp_path):
    """Priority ordering is only usable if the planner picks the index.

    Without statistics SQLite assumes `next_attempt_at<?` is selective, chooses
    idx_outbox_due and sorts every pending row in a temp B-tree -- measured at
    160 ms per claim on a 255k-row backlog, against 0.4 ms once analysed. The
    migration runs an explicit bounded ANALYZE for exactly this; `PRAGMA
    optimize` does not work there because it only considers tables the
    connection has already queried.
    """
    box = SqliteOutbox(str(tmp_path / "o.db"))
    _enqueue(box, "alert", 300)
    _enqueue(box, "incident_report", 3)
    # Stats are refreshed by the periodic sweep, because the migration's ANALYZE
    # sees an EMPTY table on a fresh install and would otherwise fix "0 rows"
    # forever.
    box.vacuum()
    plan = " ".join(
        r[-1] for r in box._conn.execute(
            "EXPLAIN QUERY PLAN SELECT id FROM outbox WHERE status='pending' "
            "AND next_attempt_at<=9e9 ORDER BY priority, id LIMIT 50"))
    assert "idx_outbox_priority" in plan, plan
    assert "TEMP B-TREE" not in plan, plan


def test_priority_is_stamped_on_enqueue_and_backfilled_on_migration(tmp_path):
    """Rows written before the column existed must be stamped on upgrade.

    If the backfill were skipped they would all keep the DEFAULT, and an
    existing deployment's queued incidents would stay stuck behind its alert
    backlog -- the exact bug this change exists to fix, surviving the fix.
    """
    import sqlite3
    path = str(tmp_path / "legacy.db")

    # A pre-migration outbox: the real schema with the priority column removed.
    # (Built rather than DROP COLUMN'd -- SQLite re-parses the stored CREATE
    # TABLE when dropping, and ours carries `--` comments it cannot re-parse.)
    con = sqlite3.connect(path)
    con.execute("""CREATE TABLE outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        idempotency_key TEXT NOT NULL UNIQUE,
        finding_type TEXT NOT NULL,
        tier TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at REAL NOT NULL DEFAULT 0,
        last_error TEXT,
        created_at REAL NOT NULL,
        adapter TEXT,
        instance_id TEXT NOT NULL DEFAULT '',
        settled_at REAL)""")
    for i, ft in enumerate(["alert"] * 3 + ["incident_report"] * 2 + ["asset_inventory"]):
        con.execute("INSERT INTO outbox(idempotency_key, finding_type, tier,"
                    " payload_json, created_at) VALUES (?,?,?,?,0)",
                    (f"k{i}", ft, "realtime", "{}"))
    con.commit(); con.close()

    box = SqliteOutbox(path)                       # migration runs here
    got = dict(box._conn.execute(
        "SELECT finding_type, MIN(priority) FROM outbox GROUP BY finding_type"))
    assert got == {"incident_report": 0, "asset_inventory": 1, "alert": 9}

    kinds = [r.finding_type for r in box.claim_due(10)]
    assert kinds[:3] == ["incident_report", "incident_report", "asset_inventory"], kinds
