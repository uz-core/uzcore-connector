"""Durable on-disk outbox.

Write-through queue so nothing is lost across restarts or a platform outage.
Dedups on idempotency_key at enqueue time, then the submitter drains it with
retry/backoff. This is the sleep-and-requeue pattern, pointed at the ingest API.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

# The delivery order lives with the finding types it orders, not here, so
# there is one place to read and one place to change it.
from ..models import DELIVERY_PRIORITY, delivery_priority

log = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    -- UNIQUE stays on idempotency_key ALONE, across every connector instance.
    -- That is not an oversight and it is not a multi-org bug: the runtime folds
    -- an instance's `key_prefix` INTO the key before it ever gets here (see
    -- Runtime.ingest), so two orgs reading the same source produce two
    -- different keys and never suppress each other. Keeping one global
    -- namespace is what let the multi-org change ship without rebuilding a
    -- live 22 MB table -- and it is the stronger guarantee anyway, since the
    -- keys differ on the WIRE too, not merely in this file.
    idempotency_key  TEXT NOT NULL UNIQUE,
    finding_type     TEXT NOT NULL,
    tier             TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending',  -- pending|sent|failed
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  REAL NOT NULL DEFAULT 0,
    last_error       TEXT,
    created_at       REAL NOT NULL,
    -- Which adapter produced this row. Only used to tell a real cross-adapter
    -- key collision apart from an ordinary re-collection; see enqueue().
    adapter          TEXT,
    -- Which connector instance produced it, and therefore which credential
    -- signs it. Empty on rows written before the connector was multi-org; the
    -- migration backfills those from `adapter`, and the drain resolves whatever
    -- is left rather than guessing (invariant #7).
    instance_id      TEXT NOT NULL DEFAULT '',
    settled_at       REAL,
    -- Delivery order, lowest first. Derived from `models.DELIVERY_PRIORITY` at
    -- enqueue and stored rather than computed, because a CASE expression in the
    -- ORDER BY cannot be served by an index: SQLite fell back to sorting every
    -- pending row in a temp B-tree, 468 ms per claim on a 255k-row backlog.
    -- The DEFAULT is the lowest priority, so a finding type nobody prioritised
    -- still drains -- last, but never never (invariant #7).
    priority         INTEGER NOT NULL DEFAULT 9
);
-- NOTE: no index on instance_id here. This script runs BEFORE the additive
-- ALTERs below, so on an outbox created before the column existed an index
-- naming it would fail the whole script with "no such column". It is created
-- in the migration instead, where the column is guaranteed to be there.
CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox(status, next_attempt_at);
-- Retention sweeps scan by age within a status; without this they full-scan.
CREATE INDEX IF NOT EXISTS idx_outbox_retention ON outbox(status, created_at);

CREATE TABLE IF NOT EXISTS watermark (
    adapter_name TEXT PRIMARY KEY,
    since_value  TEXT NOT NULL,
    updated_at   REAL NOT NULL
);

-- Delivery history that OUTLIVES the rows it counts. `cap_sent_rows` deletes
-- delivered rows to bound the file, and the overview's "delivered" figure is
-- read from here rather than from COUNT(*) -- otherwise capping alerts at 1000
-- would make a connector that has delivered 20,989 of them report 1,000, which
-- reads as an outage rather than as retention working.
CREATE TABLE IF NOT EXISTS delivery_totals (
    instance_id     TEXT NOT NULL,
    finding_type    TEXT NOT NULL,
    sent_total      INTEGER NOT NULL DEFAULT 0,
    last_settled_at REAL,
    PRIMARY KEY (instance_id, finding_type)
);

-- One row per day per (connector, type), for the 24h / 7d windows. Those used
-- to be measured on `settled_at` across the whole table; at 20k alerts a day a
-- 1000-row cap covers about an hour, so the windows had to stop depending on
-- the rows still being there. Swept to _DAILY_RETENTION_DAYS, so a few hundred
-- rows at most.
CREATE TABLE IF NOT EXISTS delivery_daily (
    instance_id  TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    day          TEXT NOT NULL,          -- UTC 'YYYY-MM-DD'
    n            INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (instance_id, finding_type, day)
);
"""

# How long the per-day delivery counters are kept. Only the 24h and 7d windows
# read them, so anything past a month is dead weight.
_DAILY_RETENTION_DAYS = 30


@dataclass
class OutboxRow:
    id: int
    idempotency_key: str
    finding_type: str
    tier: str
    payload: Dict[str, Any]
    attempts: int
    # Which connector instance owns this row -- the drain groups on it to pick
    # the signing credential. "" on pre-multi-org rows the backfill could not
    # attribute; `Submitter` never guesses one, it fails the row loudly.
    instance_id: str = ""


# How much of an error is kept in `last_error`. The column is TEXT, which SQLite
# does not bound; this cap is the only limit. It has to hold a whole RFC 9457
# problem from the platform -- a 422 lists every failing field in `errors[]`,
# with a JSON pointer each, and a 500-alert batch can carry many -- because a
# truncated one hides exactly the pointer an operator needs. 64 KiB fits that
# with room to spare, and still stops a runaway response body (an HTML error
# page from a proxy, say) from bloating every failed row.
MAX_ERROR_CHARS = 65536

# Finding types where one entity is re-sent as successive versions under the
# same `body.report_id`, and the platform keeps the last one it receives -- so
# a newer version must retire the older undelivered ones. See
# `_supersede_older_versions`.
_SUPERSEDED_BY_REPORT_ID = frozenset({"incident_report"})


class SqliteOutbox:
    def __init__(self, path: str):
        self.path = path
        # `check_same_thread=False` + a lock, because `connector serve` runs the
        # collection loop on one thread and the admin UI's request handlers on
        # others. SQLite pins a connection to its creating thread otherwise.
        # The lock is what makes sharing safe, so every method below takes it.
        #
        # busy_timeout matters here more than anywhere else in the project: the
        # daily prune runs VACUUM, which takes an EXCLUSIVE lock on a file that
        # is already tens of megabytes. Without a timeout a concurrent reader
        # raises "database is locked" instead of waiting.
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, isolation_level=None,  # autocommit
                                     timeout=15.0, check_same_thread=False)
        self._conn.execute("PRAGMA busy_timeout=15000;")
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.executescript(_SCHEMA)
        # Additive migration. The schema above is CREATE TABLE IF NOT EXISTS,
        # which SKIPS a table that already exists -- so on every outbox created
        # before `adapter` existed the column would silently never appear, and
        # the first enqueue would fail with "no such column".
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(outbox)")}
        if "adapter" not in cols:
            self._conn.execute("ALTER TABLE outbox ADD COLUMN adapter TEXT")
        # When the row stopped being pending. `created_at` is when we COLLECTED
        # it, which is not when it was delivered -- and "is delivery working
        # right now" is the one question the overview has to answer. NULL on
        # every row settled before this column existed; `breakdown()` reports
        # those separately rather than counting them as zero and making a
        # healthy connector look idle.
        if "settled_at" not in cols:
            self._conn.execute("ALTER TABLE outbox ADD COLUMN settled_at REAL")
        # Delivery order. Stored rather than computed from finding_type at query
        # time: a CASE expression in the ORDER BY cannot be served by an index,
        # and SQLite fell back to sorting every pending row in a temp B-tree --
        # 468 ms per claim against a 255k-row backlog, on every cycle.
        if "priority" not in cols:
            self._conn.execute(
                "ALTER TABLE outbox ADD COLUMN priority INTEGER NOT NULL DEFAULT 9")
            self._backfill_priorities()
        if "instance_id" not in cols:
            self._conn.execute(
                "ALTER TABLE outbox ADD COLUMN instance_id TEXT NOT NULL DEFAULT ''")
            self._backfill_instances()
        # Unconditional and idempotent: a fresh DB gets the column from _SCHEMA
        # and never enters the branch above, but still needs the index.
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_instance"
                           " ON outbox(instance_id, status)")
        # (status, priority, id) exactly matches `WHERE status=? ORDER BY
        # priority, id`, so the claim is an index walk that stops at LIMIT.
        # next_attempt_at is deliberately NOT in it: as a range it would break
        # the id ordering, and nearly every pending row is due anyway.
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_priority"
                           " ON outbox(status, priority, id)")
        # ...and the planner has to KNOW to use it. Without statistics SQLite
        # assumes `next_attempt_at<?` is selective, picks idx_outbox_due, and
        # sorts every pending row in a temp B-tree: 160 ms per claim on a
        # 255k-row backlog against 0.06 ms with stats.
        #
        # `PRAGMA optimize` is the usual advice and does NOT work here: it only
        # considers tables the CONNECTION has queried, and this one has just
        # opened and run DDL, so it wrote no sqlite_stat1 at all. An explicit
        # ANALYZE is unconditional. `analysis_limit` is what keeps it cheap --
        # it caps rows visited per index, making this ~1 ms on a 257k-row
        # outbox instead of a full scan.
        self._conn.execute("PRAGMA analysis_limit=400")
        self._conn.execute("ANALYZE")
        self._backfill_delivery_totals()

    # The national contract the queued bodies are written in. 0 = anything
    # before UzCORE 1.0 (nSOC v2 shapes). Stored as the file's PRAGMA
    # user_version, which nothing else in this file uses.
    CONTRACT_VERSION = 1
    # The telemetries whose body shape the UzCORE move changed.
    _UZCORE_TYPES = ("alert", "incident_report", "asset_inventory")

    def contract_version(self) -> int:
        with self._lock:
            return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    def purge_pre_uzcore(self, validate_body, *, dry_run: bool = False) -> Dict[str, int]:
        """DELETE undelivered rows whose body is not a valid UzCORE 1.0 item.

        One-time, for the move from the nSOC v2 shapes (docs/decisions.md M17,
        decided with the operator 2026-10-08): a row queued in the old shape can
        only ever 422 now. Undelivered means `pending` or `failed`; a `sent`
        row is kept, because its idempotency key is what stops a re-collected
        finding being sent twice. Case keys moved, so every case is
        re-collected in the new shape anyway; asset snapshots recur daily; an
        undelivered OLD alert is past its watermark and is lost -- which is the
        trade-off the operator chose over a projection of old bodies.

        `validate_body(finding_type, body)` raises on an invalid body. Returns
        the per-type count of rows deleted (or that would be, with dry_run).
        Loud on purpose: this is a deletion, so it is never silent (#7).
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, finding_type, payload_json FROM outbox "
                "WHERE status IN ('pending','failed') AND finding_type IN (?,?,?)",
                self._UZCORE_TYPES).fetchall()
            doomed: List[int] = []
            counts: Dict[str, int] = {}
            for row_id, finding_type, payload_json in rows:
                try:
                    validate_body(finding_type, (json.loads(payload_json) or {}).get("body") or {})
                    continue
                except Exception:               # noqa: BLE001 -- any failure = old shape
                    doomed.append(row_id)
                    counts[finding_type] = counts.get(finding_type, 0) + 1
            if dry_run:
                return counts
            self._conn.execute("BEGIN")
            try:
                self._conn.executemany("DELETE FROM outbox WHERE id=?",
                                       [(i,) for i in doomed])
                self._conn.execute(f"PRAGMA user_version={int(self.CONTRACT_VERSION)}")
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        if doomed:
            log.warning("UzCORE 1.0 migration: deleted %d undelivered outbox row(s) "
                        "queued in the old nSOC shape (%s). They could only ever be "
                        "rejected by the platform; cases are re-collected in the "
                        "new shape, old alerts are not.", len(doomed),
                        ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        return counts

    def migrate_contract(self, validate_body) -> Dict[str, int]:
        """Run the UzCORE purge once per outbox file; a no-op afterwards."""
        if self.contract_version() >= self.CONTRACT_VERSION:
            return {}
        return self.purge_pre_uzcore(validate_body)

    def _backfill_priorities(self) -> None:
        """Stamp the priority onto rows written before the column existed.

        One UPDATE per group, and everything else keeps the DEFAULT. Runs once,
        guarded by the ALTER that precedes it.
        """
        for rank, group in enumerate(DELIVERY_PRIORITY):
            self._conn.execute(
                "UPDATE outbox SET priority=? WHERE finding_type IN (%s)"
                % ",".join("?" * len(group)), (rank, *group))
        log.info("outbox: delivery priorities backfilled")

    def _backfill_delivery_totals(self) -> None:
        """Seed the lifetime counters from rows delivered before they existed.

        Runs once -- the guard is the table being empty. Without it, an existing
        deployment's overview would drop to zero deliveries the first time it
        started on this version, which looks exactly like an outage.

        `delivery_daily` is deliberately NOT backfilled: `settled_at` is NULL on
        everything delivered before that column existed, so a day-by-day
        reconstruction would invent numbers. The 24h/7d windows simply fill in
        from the next delivery onwards.
        """
        if self._conn.execute("SELECT 1 FROM delivery_totals LIMIT 1").fetchone():
            return
        self._conn.execute(
            "INSERT INTO delivery_totals(instance_id, finding_type, sent_total,"
            " last_settled_at)"
            " SELECT COALESCE(instance_id,''), finding_type, COUNT(*), MAX(settled_at)"
            " FROM outbox WHERE status='sent' GROUP BY 1, 2")

    def _backfill_instances(self) -> None:
        """Attribute pre-multi-org rows to the tool's own instance.

        Every row written before this column existed came from a deployment
        that had at most one connector per tool, whose instance id IS the tool
        key. Adapter names start with that key by convention (`soar`,
        `soar-alerts`, `wazuh-assets`), which is enough to attribute them
        without the outbox having to know anything about adapters.

        Deliberately an UPDATE and not a table rebuild: the uniqueness
        constraint is unchanged, so there is nothing to rebuild, and a live
        outbox is tens of megabytes of delivered history.
        """
        from . import catalog
        for key in sorted(catalog.TOOLS):
            self._conn.execute(
                "UPDATE outbox SET instance_id=? WHERE instance_id='' AND"
                " (adapter=? OR adapter LIKE ?)", (key, key, key + "-%"))
        left = self._conn.execute(
            "SELECT COUNT(*) FROM outbox WHERE instance_id=''").fetchone()[0]
        if left:
            # Not fatal, and not silent: these are almost certainly `file`
            # adapter rows. The drain resolves them if exactly one instance is
            # configured and fails them loudly otherwise.
            log.info("outbox: %d row(s) could not be attributed to a connector "
                     "instance; they will be resolved at drain time", left)

    def enqueue(self, payload: Dict[str, Any], adapter: str = "",
                instance_id: str = "") -> bool:
        """Insert a finding. Returns False if it was already queued (dedup).

        `adapter` is recorded so a KEY COLLISION BETWEEN ADAPTERS can be told
        apart from an ordinary re-collection. `idempotency_key` is a single
        global UNIQUE namespace, and every adapter *conventionally* starts its
        key with its own name -- but nothing enforces that. An adapter that
        omits it, or picks a name another adapter already uses, silently
        suppresses the other's findings: enqueue returns False, the runtime
        counts a "duplicate", and no error appears anywhere. Survivable while we
        write every adapter ourselves; not once users do.
        """
        with self._lock:
            key = payload["idempotency_key"]
            try:
                self._conn.execute(
                    "INSERT INTO outbox(priority, idempotency_key, finding_type, tier, payload_json,"
                    " created_at, adapter, instance_id) VALUES (?,?,?,?,?,?,?,?)",
                    (delivery_priority(payload["finding_type"]), key,
                     payload["finding_type"], payload["tier"], json.dumps(payload),
                     time.time(), adapter, instance_id),
                )
                self._supersede_older_versions(payload, instance_id)
                return True
            except sqlite3.IntegrityError:
                if adapter:
                    row = self._conn.execute(
                        "SELECT adapter, instance_id FROM outbox WHERE idempotency_key=?",
                        (key,)).fetchone()
                    owner = row[0] if row else None
                    owner_instance = (row[1] if row else "") or ""
                    # An EMPTY instance on either side means "not attributed",
                    # not "a different org" -- comparing against it would cry
                    # collision every time a legacy row is re-collected.
                    rival_instance = bool(owner_instance and instance_id
                                          and owner_instance != instance_id)
                    if owner and (owner != adapter or rival_instance):
                        log.error(
                            "idempotency key collision: %r already belongs to adapter %r "
                            "on instance %r, but adapter %r on instance %r produced the "
                            "same key -- one is suppressing the other's findings. An "
                            "adapter's key must start with its own name, and an "
                            "instance's key_prefix must be unique.",
                            key, owner, owner_instance, adapter, instance_id)
                return False  # already present -- idempotent enqueue

    def _supersede_older_versions(self, payload: Dict[str, Any], instance_id: str) -> None:
        """Delete undelivered OLDER versions of the report just queued.

        A case is re-sent under one `report_id` on every update, and the
        platform keeps whichever version it received LAST. An older version
        still waiting -- in backoff, failed and then re-driven ("Retry all", or
        `redrive_auth_failures` on a credential fix) -- would otherwise be
        delivered after this one and put a closed case back to open on the
        platform, with every row here reading `sent`.

        Not a silent drop (invariant #7): each version carries the case's whole
        state and its whole activity trail (§2.4.9), so the newest one is a
        superset of what the older ones would have said. Deleted rather than
        marked: the old key guards nothing -- if the case ever returns to exactly
        that state, sending it again is correct. Delivered rows are untouched.
        Called with the lock held, right after the new row's INSERT.
        """
        if payload.get("finding_type") not in _SUPERSEDED_BY_REPORT_ID:
            return
        report_id = (payload.get("body") or {}).get("report_id")
        if not report_id:
            return
        key = payload["idempotency_key"]
        rows = self._conn.execute(
            "SELECT id, idempotency_key, status, payload_json FROM outbox"
            " WHERE finding_type=? AND status IN ('pending','failed')"
            " AND COALESCE(instance_id,'')=? AND idempotency_key<>? AND payload_json<>''",
            (payload["finding_type"], instance_id or "", key)).fetchall()
        doomed = []
        for row_id, old_key, status, payload_json in rows:
            try:
                old = (json.loads(payload_json).get("body") or {}).get("report_id")
            except (ValueError, AttributeError):
                continue
            if old == report_id:
                doomed.append((row_id, old_key, status))
        if not doomed:
            return
        self._conn.executemany("DELETE FROM outbox WHERE id=?", [(d[0],) for d in doomed])
        log.info("outbox: report_id=%s has a newer version (key=%s); dropped %d older "
                 "undelivered version(s) so they cannot overwrite it on the platform: %s",
                 report_id, key, len(doomed),
                 ", ".join(f"id={i} ({s})" for i, _, s in doomed))

    def claim_due(self, limit: int, now: Optional[float] = None,
                  instance_id: Optional[str] = None) -> List[OutboxRow]:
        """Rows ready to send, most urgent first.

        status='pending' is load-bearing: it is also what keeps pruned rows out
        of here, since prune_payloads only ever touches 'sent'. Any future
        re-drive of `failed` rows must re-check that (a pruned row has no payload
        left to send).

        `instance_id` narrows the claim to one connector, because that connector
        has its own signing credential. None means every row, which is the
        single-credential path and what every caller did before multi-org.

        **Ordering.** This used to be a flat `ORDER BY id` -- strict FIFO across
        every finding type. That is fine until one type outruns the others, and
        then it fails badly: with 255,191 alerts queued, seven incident_reports
        sat behind roughly 408,000 alert rows and would not have been reached for
        days. Incidents are what a national SOC acts on in minutes, so they
        cannot queue behind the bulk stream.

        `priority` (from `models.DELIVERY_PRIORITY`, stamped at enqueue) leads
        the sort; `id` still breaks ties, so ordering WITHIN a group is unchanged
        FIFO. A finding type nobody prioritised keeps the column default and
        drains last, never not at all (invariant #7).

        Starvation in the other direction is not a live risk: the prioritised
        groups are low-volume by nature -- a handful of incidents, one asset
        snapshot a day -- so they clear in a cycle or two and alerts resume.
        """
        with self._lock:
            now = time.time() if now is None else now
            where, params = "", []
            if instance_id is not None:
                where = " AND COALESCE(instance_id, '') = ?"
                params.append(instance_id)
            cur = self._conn.execute(
                "SELECT id, idempotency_key, finding_type, tier, payload_json, attempts, "
                "COALESCE(instance_id, '') "
                "FROM outbox WHERE status='pending' AND next_attempt_at<=?" + where +
                " ORDER BY priority, id LIMIT ?",
                (now, *params, limit),
            )
            return [OutboxRow(r[0], r[1], r[2], r[3], json.loads(r[4]), r[5],
                              instance_id=r[6]) for r in cur.fetchall()]

    def mark_sent(self, row_id: int) -> None:
        """Record delivery of one row. See `mark_sent_many`."""
        self.mark_sent_many((row_id,))

    def mark_sent_many(self, row_ids: Sequence[int]) -> None:
        """Record delivery, and drop the payloads, in ONE transaction.

        The payload is what makes this file grow, and once the platform has
        accepted a finding nothing here needs its body again -- `redrive` only
        ever targets `failed` rows, which keep theirs. The row survives for its
        idempotency key; `cap_sent_rows` is what eventually removes that.

        The counters are bumped here rather than derived from the rows later,
        because the rows are not permanent any more.

        **Why this takes a batch.** The connection is in autocommit, so marking
        rows one at a time costs a commit -- and an fsync -- per row: measured at
        4.15 ms, which turns a 500-row drain pass into 2 seconds of pure disk
        work and would spend most of a 60s cycle writing bookkeeping instead of
        delivering. One transaction per batch is ~50x cheaper and is what makes
        a larger `batch_size` usable at all.
        """
        ids = [int(i) for i in row_ids]
        if not ids:
            return
        now = time.time()
        marks = ",".join("?" * len(ids))
        with self._lock:
            self._conn.execute("BEGIN")
            try:
                rows = self._conn.execute(
                    "SELECT finding_type, COALESCE(instance_id,'') FROM outbox "
                    f"WHERE id IN ({marks})", ids).fetchall()
                self._conn.execute(
                    "UPDATE outbox SET status='sent', last_error=NULL, settled_at=?,"
                    f" payload_json='' WHERE id IN ({marks})", (now, *ids))
                for finding_type, instance_id in rows:
                    self._count_delivery(finding_type, instance_id, now)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def _count_delivery(self, finding_type: str, instance_id: str, when: float) -> None:
        day = datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d")
        self._conn.execute(
            "INSERT INTO delivery_totals(instance_id, finding_type, sent_total,"
            " last_settled_at) VALUES (?,?,1,?)"
            " ON CONFLICT(instance_id, finding_type) DO UPDATE SET"
            "   sent_total = sent_total + 1, last_settled_at = excluded.last_settled_at",
            (instance_id, finding_type, when))
        self._conn.execute(
            "INSERT INTO delivery_daily(instance_id, finding_type, day, n)"
            " VALUES (?,?,?,1)"
            " ON CONFLICT(instance_id, finding_type, day) DO UPDATE SET n = n + 1",
            (instance_id, finding_type, day))

    def mark_retry(self, row_id: int, error: str, backoff_seconds: float) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE outbox SET attempts=attempts+1, next_attempt_at=?, last_error=? WHERE id=?",
                (time.time() + backoff_seconds, error[:MAX_ERROR_CHARS], row_id),
            )

    def mark_failed(self, row_id: int, error: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE outbox SET status='failed', attempts=attempts+1, last_error=?,"
                " settled_at=? WHERE id=?",
                (error[:MAX_ERROR_CHARS], time.time(), row_id),
            )

    def get_watermark(self, adapter_name: str) -> Optional[str]:
        """Last-seen `since` value for this adapter, or None if never set."""
        with self._lock:
            cur = self._conn.execute(
                "SELECT since_value FROM watermark WHERE adapter_name=?", (adapter_name,)
            )
            row = cur.fetchone()
            return row[0] if row else None

    def set_watermark(self, adapter_name: str, since_value: str) -> None:
        """Upsert the watermark for this adapter -- same file/connection as the
        outbox itself, so it's durable at the same commit granularity."""
        with self._lock:
            self._conn.execute(
                "INSERT INTO watermark(adapter_name, since_value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(adapter_name) DO UPDATE SET "
                "since_value=excluded.since_value, updated_at=excluded.updated_at",
                (adapter_name, since_value, time.time()),
            )

    def pending_count(self, finding_type: str,
                      instance_id: Optional[str] = None) -> int:
        """How many undelivered rows of one finding type are queued.

        The input to collection backpressure. Served by idx_outbox_priority,
        which already leads with `status` -- so this is an index count, not a
        scan of the queue.
        """
        where, params = "", [finding_type]
        if instance_id is not None:
            where = " AND COALESCE(instance_id, '') = ?"
            params.append(instance_id)
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM outbox WHERE status='pending' "
                "AND finding_type=?" + where, params).fetchone()[0]

    def prune_payloads(self, older_than_seconds: float,
                       now: Optional[float] = None) -> int:
        """Reclaim the body of delivered rows past the retention window.

        Blanks `payload_json` but KEEPS the row, so its UNIQUE idempotency_key
        goes on dedupping forever. That matters: local dedup is the only thing
        stopping an adapter that re-collects the same list every few minutes
        (the SOAR/CoPilot lifecycle path) from re-sending everything it has ever
        seen. Deleting the row instead would trade disk for traffic; blanking
        drops a row from ~2.4 KB to ~150 B and costs nothing.

        Only status='sent' is touched. A 'pending' row still needs its payload
        to be sent, and a 'failed' row still needs it to be inspected or
        re-driven by an operator.

        Returns the number of rows blanked.
        """
        with self._lock:
            cutoff = (time.time() if now is None else now) - older_than_seconds
            cur = self._conn.execute(
                "UPDATE outbox SET payload_json='' "
                "WHERE status='sent' AND payload_json<>'' AND created_at<?",
                (cutoff,),
            )
            return cur.rowcount or 0

    def cap_sent_rows(self, finding_types, max_rows: int) -> int:
        """Keep at most `max_rows` delivered rows per (connector, finding type).

        This is what stops the file growing without bound: a delivered row costs
        ~260 B even with its payload gone, and at ~20k alerts a day that is
        ~1.8 GB a year of pure dedup ledger.

        `finding_types` is deliberately a PARAMETER, not a decision made here --
        `catalog.cappable_finding_types()` supplies only the types whose every
        producer is watermark-driven. Deleting a key for a source that re-reads
        the same objects each cycle (a `full_scan` case list, a daily snapshot)
        makes it re-send that finding forever, so those types are never passed
        in. The outbox stays ignorant of adapters; the caller knows the modes.

        Only `status='sent'` rows are removed. A `pending` row still needs its
        payload to be sent and a `failed` one to be redriven -- the same rule
        `prune_payloads` follows. Newest are kept: the most recent keys are the
        ones a source might still re-offer.
        """
        types = [t for t in (finding_types or ()) if t]
        if not types or max_rows <= 0:
            return 0
        removed = 0
        with self._lock:
            for ft in types:
                pairs = self._conn.execute(
                    "SELECT COALESCE(instance_id,''), COUNT(*) FROM outbox"
                    " WHERE status='sent' AND finding_type=?"
                    " GROUP BY 1 HAVING COUNT(*) > ?", (ft, max_rows)).fetchall()
                for instance_id, _n in pairs:
                    cur = self._conn.execute(
                        "DELETE FROM outbox WHERE status='sent' AND finding_type=?"
                        " AND COALESCE(instance_id,'')=? AND id NOT IN ("
                        "   SELECT id FROM outbox WHERE status='sent'"
                        "    AND finding_type=? AND COALESCE(instance_id,'')=?"
                        "    ORDER BY id DESC LIMIT ?)",
                        (ft, instance_id, ft, instance_id, max_rows))
                    removed += cur.rowcount or 0
            # The daily counters are bounded here too, on the same sweep.
            cutoff = datetime.fromtimestamp(
                time.time() - _DAILY_RETENTION_DAYS * 86400, timezone.utc
            ).strftime("%Y-%m-%d")
            self._conn.execute("DELETE FROM delivery_daily WHERE day < ?", (cutoff,))
        if removed:
            log.info("outbox cap: removed %d delivered row(s) beyond %d per "
                     "connector per type (%s)", removed, max_rows, ", ".join(types))
        return removed

    def checkpoint(self) -> bool:
        """Fold the WAL back into the main DB and truncate it. Without this a
        long-running service leaves a multi-MB -wal file that only shrinks on a
        clean close().

        Returns False when SQLite reported BUSY. That case is why the result is
        checked at all: TRUNCATE needs every reader to drain, and with the admin
        UI holding a read it silently does NOTHING and returns busy=1 -- no
        exception. Unchecked, the WAL then grows without bound, which is the
        exact failure this method exists to prevent.
        """
        with self._lock:
            row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        busy = bool(row and row[0])
        if busy:
            log.debug("wal checkpoint busy; a reader is holding the WAL open")
        return not busy

    def vacuum(self) -> int:
        """Rewrite the file to release freed pages. Blanking a payload frees the
        space inside the DB but does not shrink it on disk. Returns bytes
        reclaimed.

        The trailing checkpoint is not optional: in WAL mode VACUUM writes the
        rewritten database into the -wal, so without it the main file keeps its
        old size and the WAL balloons to match -- measurably worse than not
        vacuuming at all.
        """
        with self._lock:
            before = self.size_bytes()
            self._conn.execute("VACUUM;")
            self.checkpoint()
            # Refresh planner statistics while we are already doing maintenance.
            # The ANALYZE at migration time runs against whatever the table held
            # THEN -- on a fresh install that is an empty table, so the stats say
            # "0 rows" and never learn otherwise. Without this the drain silently
            # reverts to sorting every pending row once a backlog builds: 160 ms
            # a claim instead of 0.4 ms. Bounded by analysis_limit, so it costs
            # about a millisecond.
            self._conn.execute("PRAGMA analysis_limit=400")
            self._conn.execute("ANALYZE")
            return max(0, before - self.size_bytes())

    def size_bytes(self) -> int:
        """On-disk size of the DB plus its WAL -- what an operator actually has
        to budget for."""
        with self._lock:
            total = 0
            for suffix in ("", "-wal", "-shm"):
                try:
                    total += os.path.getsize(self.path + suffix)
                except OSError:
                    pass
            return total

    def retention_stats(self) -> Dict[str, int]:
        """How much of the outbox is still carrying payload bytes."""
        with self._lock:
            cur = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(length(payload_json)),0) "
                "FROM outbox WHERE payload_json<>''"
            )
            rows, payload_bytes = cur.fetchone()
            cur = self._conn.execute("SELECT COUNT(*) FROM outbox WHERE payload_json=''")
            return {"with_payload": rows, "payload_bytes": payload_bytes,
                    "pruned": cur.fetchone()[0], "db_bytes": self.size_bytes()}

    def breakdown_by_instance(
            self, now: Optional[float] = None) -> Dict[str, Dict[str, Dict[str, Any]]]:
        """The same counts, split per connector instance then per telemetry.

        A multi-org deployment cannot be operated off the aggregate: "incidents
        are flowing" is not an answer when six orgs report incidents and one of
        them stopped. Rows the backfill could not attribute group under "" and
        are rendered as unattributed rather than hidden.
        """
        now = time.time() if now is None else now
        out: Dict[str, Dict[str, Dict[str, Any]]] = {}
        for inst in self.instance_ids():
            counts = self.breakdown(now=now, instance_id=inst)
            if counts:
                out[inst] = counts
        return out

    def instance_ids(self) -> List[str]:
        """Every instance that owns at least one outbox row."""
        with self._lock:
            return [r[0] or "" for r in self._conn.execute(
                "SELECT DISTINCT COALESCE(instance_id, '') FROM outbox"
                " ORDER BY 1")]

    def breakdown(self, now: Optional[float] = None,
                  instance_id: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        """Per-telemetry delivery counts, for the overview.

        One row per `finding_type`, which is the unit an operator actually
        thinks in: "are my cases getting through, and how many alerts went out
        today". `stats()` stays the flat total the CLI prints.

        `delivered_24h` / `delivered_7d` count `settled_at`, so they mean
        DELIVERED in that window, not collected in it. Rows sent before that
        column existed have no timestamp and are reported as `sent_undated`
        rather than silently dropped from the windows -- otherwise an outbox
        full of successful deliveries would show "0 today" and read as an
        outage.

        `instance_id` narrows it to one connector; None is every connector,
        which is what the all-telemetries total on the overview still shows.
        """
        now = time.time() if now is None else now
        day, week = now - 86400, now - 604800
        out: Dict[str, Dict[str, Any]] = {}

        def slot(ft: str) -> Dict[str, Any]:
            return out.setdefault(str(ft or "unknown"), {
                "sent": 0, "pending": 0, "failed": 0, "total": 0,
                "delivered_24h": 0, "delivered_7d": 0, "sent_undated": 0,
                "last_collected_at": None, "last_delivered_at": None,
                "oldest_pending_at": None,
            })

        where, params = "", []
        if instance_id is not None:
            where = " WHERE COALESCE(instance_id, '') = ?"
            params.append(instance_id)

        with self._lock:
            rows = self._conn.execute(
                "SELECT finding_type, status, COUNT(*), MAX(created_at), MIN(created_at)"
                " FROM outbox" + where + " GROUP BY finding_type, status",
                params).fetchall()
            # Delivered figures come from the COUNTERS, not from the rows: rows
            # are deleted once capped, so counting them would report a connector
            # that has delivered 20,989 alerts as having delivered 1,000.
            totals = self._conn.execute(
                "SELECT finding_type, SUM(sent_total), MAX(last_settled_at)"
                " FROM delivery_totals" + where + " GROUP BY finding_type",
                params).fetchall()
            daily = self._conn.execute(
                "SELECT finding_type, day, SUM(n) FROM delivery_daily" + where +
                " GROUP BY finding_type, day", params).fetchall()

        for ft, status, n, newest, oldest in rows:
            d = slot(ft)
            d["total"] += n
            if status in d:
                d[status] = n
            d["last_collected_at"] = max(d["last_collected_at"] or 0, newest or 0) or None
            if status == "pending":
                d["oldest_pending_at"] = oldest

        for ft, sent_total, last_settled in totals:
            d = slot(ft)
            d["sent"] = sent_total or 0
            d["last_delivered_at"] = last_settled
            # Rows delivered before this connector recorded per-day counts. They
            # are in the lifetime total but cannot appear in a window, and are
            # reported separately rather than making a healthy connector read as
            # idle -- the same reason `sent_undated` existed before.
            d["total"] = max(d["total"], d["sent"])

        day_24h = datetime.fromtimestamp(day, timezone.utc).strftime("%Y-%m-%d")
        day_7d = datetime.fromtimestamp(week, timezone.utc).strftime("%Y-%m-%d")
        for ft, dstr, n in daily:
            d = slot(ft)
            if dstr >= day_24h:
                d["delivered_24h"] += n or 0
            if dstr >= day_7d:
                d["delivered_7d"] += n or 0
        for ft in out:
            counted = out[ft]["delivered_7d"]
            out[ft]["sent_undated"] = max(0, out[ft]["sent"] - counted)
        return out

    def attribute_orphans(self, instance_ids: List[str]) -> int:
        """Give pre-multi-org rows an owner, now that the owners are known.

        Idempotent, and only ever fills in a BLANK instance_id -- it can never
        move a row from one org to another. Returns how many rows are still
        unattributed, which the caller surfaces rather than leaving them to sit
        pending forever (invariant #7).
        """
        with self._lock:
            for inst in instance_ids:
                self._conn.execute(
                    "UPDATE outbox SET instance_id=? WHERE instance_id='' AND"
                    " (adapter=? OR adapter LIKE ?)", (inst, inst, inst + "-%"))
            return self._conn.execute(
                "SELECT COUNT(*) FROM outbox WHERE instance_id='' AND status='pending'"
            ).fetchone()[0]

    def orphan_adapters(self) -> List[str]:
        """Adapter names on pending rows nothing claims. For the error message."""
        with self._lock:
            return [r[0] or "?" for r in self._conn.execute(
                "SELECT DISTINCT adapter FROM outbox"
                " WHERE instance_id='' AND status='pending' ORDER BY 1")]

    def watermarks(self) -> Dict[str, str]:
        """Every adapter's read position, for the status view."""
        with self._lock:
            return {name: value for name, value in self._conn.execute(
                "SELECT adapter_name, since_value FROM watermark ORDER BY adapter_name")}

    def failed_rows(self, limit: int = 200) -> List[Dict[str, Any]]:
        """Dead letters, newest first, for the operator to inspect.

        `last_error` is text the REMOTE PLATFORM returned (transport stores the
        response body, capped at `MAX_ERROR_CHARS`), so it is
        attacker-influenceable and must be escaped wherever it is rendered.
        """
        with self._lock:
            cur = self._conn.execute(
                "SELECT id, idempotency_key, finding_type, attempts, last_error,"
                " created_at, payload_json<>'' FROM outbox WHERE status='failed'"
                " ORDER BY id DESC LIMIT ?", (limit,))
            return [{"id": r[0], "idempotency_key": r[1], "finding_type": r[2],
                     "attempts": r[3], "last_error": r[4], "created_at": r[5],
                     "has_payload": bool(r[6])} for r in cur.fetchall()]

    def redrive_auth_failures(self, rescan_adapters: Sequence[str] = ()) -> int:
        """Re-drive rows the platform refused with 401/403.

        Those are credential faults, not payload faults: the row was never
        looked at. Left `failed`, an unchanged case is stuck for good -- its key
        stays UNIQUE, so every later full scan counts it a duplicate and never
        queues it again, while alerts (new events, new keys) keep flowing and
        the connector looks healthy. Called when the configuration is reloaded,
        which is when a credential can have been fixed. A credential still
        wrong costs one more 401 per row, once per reload.

        400/422 rows are left alone: the same body would be refused again.
        `rescan_adapters`: see `redrive`.
        """
        return self._redrive("(last_error LIKE '401:%' OR last_error LIKE '403:%')", (),
                             rescan_adapters)

    def redrive(self, row_ids: Optional[List[int]] = None,
                rescan_adapters: Sequence[str] = ()) -> int:
        """Re-drive failed rows. Returns how many.

        Only rows that still HAVE a payload: a pruned row has nothing left to
        send, and flipping it to pending would hand the submitter an empty body
        forever. `prune_payloads` only blanks `sent` rows, so in practice every
        failed row qualifies -- the guard is here so that stops being an
        assumption if retention ever widens.

        A row from one of `rescan_adapters` -- a `full_scan` source, which
        re-reads every record each cycle -- is DELETED instead of re-sent. Its
        body is one old version of a case; sending it now could land after a
        newer version the platform already holds, and put a closed case back
        to open. Deleting its key makes the next scan queue the case's CURRENT
        state: the same row again if nothing changed since, nothing if that
        state was already delivered. Nothing is lost -- the source is the copy.
        """
        if row_ids:
            return self._redrive("id IN (%s)" % ",".join("?" * len(row_ids)),
                                 tuple(row_ids), rescan_adapters)
        return self._redrive("1", (), rescan_adapters)

    def _redrive(self, where: str, params: tuple, rescan_adapters: Sequence[str]) -> int:
        base = f"status='failed' AND payload_json<>'' AND ({where})"
        rescan = [a for a in rescan_adapters if a]
        with self._lock:
            n = 0
            if rescan:
                marks = ",".join("?" * len(rescan))
                cur = self._conn.execute(
                    f"DELETE FROM outbox WHERE {base} AND adapter IN ({marks})",
                    (*params, *rescan))
                if cur.rowcount:
                    log.info("re-drive: %d failed row(s) from full-scan sources dropped; "
                             "the next scan re-queues each record's current state",
                             cur.rowcount)
                n += cur.rowcount or 0
                base += f" AND COALESCE(adapter,'') NOT IN ({marks})"
                params = (*params, *rescan)
            cur = self._conn.execute(
                "UPDATE outbox SET status='pending', attempts=0, next_attempt_at=0,"
                f" last_error=NULL, settled_at=NULL WHERE {base}", params)
            return n + (cur.rowcount or 0)

    def stats(self) -> Dict[str, int]:
        with self._lock:
            cur = self._conn.execute("SELECT status, COUNT(*) FROM outbox GROUP BY status")
            out = {"pending": 0, "sent": 0, "failed": 0}
            for status, n in cur.fetchall():
                out[status] = n
            return out

    def close(self) -> None:
        with self._lock:
            self._conn.close()
