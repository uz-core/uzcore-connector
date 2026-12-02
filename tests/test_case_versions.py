"""A case is re-sent under one `report_id` on every update, and the platform
keeps whichever version it receives LAST. So an older version must never be
delivered after a newer one -- that is how a case closed in the SOAR stays open
on the platform while every outbox row reads `sent`.

Two ways an old version used to come back: it sat in backoff (or failed) while
the newer one was queued and delivered, or an operator / credential fix
re-drove it later. Both are covered here, through the real runtime and outbox.
"""
from __future__ import annotations

import json
from pathlib import Path

from connector.adapters.soar.cases import SoarIncidentAdapter
from connector.core import catalog
from connector.core.outbox import SqliteOutbox
from connector.core.runtime import Config, Runtime

SCHEMAS_DIR = Path(__file__).resolve().parent.parent / "connector" / "schemas"
ORG = "11111111-2222-3333-4444-555555555555"


def _case(status, updated_at):
    return {"id": "7d3c1a52-0000-4000-8000-000000000115", "short_id": "CASE-0115",
            "summary": "Chain: Sensitive API Access After Login", "description": "",
            "status": status, "severity": "high", "payload": None,
            "created_at": "2026-10-23T04:52:46Z", "updated_at": updated_at,
            "alerts": [], "assets": [], "events": [], "comments": []}


class _Client:
    def __init__(self):
        self.cases = []

    def iter_cases(self):
        return iter(list(self.cases))


class _Resp:
    def __init__(self, status):
        self.status_code = status
        self.headers = {}
        self.text = ""

    def json(self):
        raise ValueError("no body")


class _Platform:
    """Records what reached the platform; answers from a script, then 200."""
    def __init__(self, statuses=()):
        self.statuses = list(statuses)
        self.received = []

    def post(self, url, data=None, headers=None, timeout=None):
        status = self.statuses.pop(0) if self.statuses else 200
        if status < 300:
            for item in json.loads(data)["incidents"]:
                self.received.append(item["lifecycle"]["status_id"])
        return _Resp(status)


def _runtime(tmp_path, platform):
    rt = Runtime(Config(base_url="http://platform.invalid", org_id=ORG, hmac_key="k",
                        schemas_dir=str(SCHEMAS_DIR), outbox_path=str(tmp_path / "o.db")))
    rt.submitter._session = platform
    return rt


def _due_now(rt):
    rt.outbox._conn.execute("UPDATE outbox SET next_attempt_at=0")


def test_a_close_is_not_overwritten_by_the_open_version_still_in_backoff(tmp_path):
    platform = _Platform(statuses=[503])          # the open version's first try
    rt = _runtime(tmp_path, platform)
    client = _Client()
    adapter = SoarIncidentAdapter(client, org_id=ORG, source_system="UpdiveSOAR")
    try:
        client.cases = [_case("in_progress", "2026-10-27T10:00:00Z")]
        assert rt.ingest(adapter)["enqueued"] == 1
        rt.flush(sleep=0)                          # 503: open version waits in backoff
        assert platform.received == []

        client.cases = [_case("closed", "2026-10-27T15:04:08Z")]
        assert rt.ingest(adapter)["enqueued"] == 1
        rt.flush(sleep=0)                          # the close goes out at once
        _due_now(rt)                               # then the open version's backoff ends
        rt.flush(sleep=0)

        assert platform.received == [5], "the open version must not land after the close"
        assert rt.outbox.stats() == {"pending": 0, "sent": 1, "failed": 0}
    finally:
        rt.close()


def test_a_failed_open_version_is_superseded_by_the_close(tmp_path):
    platform = _Platform(statuses=[401])          # wrong key at first
    rt = _runtime(tmp_path, platform)
    client = _Client()
    adapter = SoarIncidentAdapter(client, org_id=ORG, source_system="UpdiveSOAR")
    try:
        client.cases = [_case("in_progress", "2026-10-27T10:00:00Z")]
        rt.ingest(adapter)
        rt.flush(sleep=0)
        assert rt.outbox.stats()["failed"] == 1

        client.cases = [_case("closed", "2026-10-27T15:04:08Z")]
        rt.ingest(adapter)
        rt.flush(sleep=0)
        # and a later "Retry all" / credential fix finds nothing stale to resend
        assert rt.outbox.redrive(rescan_adapters=catalog.rescan_adapter_names()) == 0
        rt.flush(sleep=0)
        assert platform.received == [5]
    finally:
        rt.close()


def test_redriving_a_stale_case_version_resends_only_the_current_state(tmp_path):
    """The database a pre-fix connector leaves behind: an OPEN version failed
    with 401, then the close delivered under the fixed key. "Retry all" used to
    send the open version again -- reopening the case on the platform."""
    platform = _Platform(statuses=[401])
    rt = _runtime(tmp_path, platform)
    client = _Client()
    adapter = SoarIncidentAdapter(client, org_id=ORG, source_system="UpdiveSOAR")
    try:
        client.cases = [_case("in_progress", "2026-10-27T10:00:00Z")]
        rt.ingest(adapter)
        rt.flush(sleep=0)
        stale = rt.outbox._conn.execute("SELECT * FROM outbox").fetchall()
        assert rt.outbox.stats()["failed"] == 1

        client.cases = [_case("closed", "2026-10-27T15:04:08Z")]
        rt.ingest(adapter)
        rt.flush(sleep=0)
        # put the stale failed row back, as the old code would have left it
        cols = [d[1] for d in rt.outbox._conn.execute("PRAGMA table_info(outbox)")]
        rt.outbox._conn.execute(
            f"INSERT INTO outbox({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
            stale[0])
        assert platform.received == [5]

        n = rt.outbox.redrive(rescan_adapters=catalog.rescan_adapter_names())
        assert n == 1
        assert rt.ingest(adapter)["enqueued"] == 0   # current state already delivered
        rt.flush(sleep=0)
        assert platform.received == [5]
    finally:
        rt.close()


def test_a_redriven_case_that_never_got_through_is_sent_once_by_the_next_scan(tmp_path):
    platform = _Platform(statuses=[401])
    rt = _runtime(tmp_path, platform)
    client = _Client()
    adapter = SoarIncidentAdapter(client, org_id=ORG, source_system="UpdiveSOAR")
    try:
        client.cases = [_case("closed", "2026-10-27T15:04:08Z")]
        rt.ingest(adapter)
        rt.flush(sleep=0)
        assert rt.outbox.stats()["failed"] == 1

        rt.outbox.redrive_auth_failures(catalog.rescan_adapter_names())
        assert rt.ingest(adapter)["enqueued"] == 1
        rt.flush(sleep=0)
        assert platform.received == [5]
    finally:
        rt.close()


# --- the outbox rules on their own ------------------------------------------

def _incident(key, report_id):
    return {"idempotency_key": key, "finding_type": "incident_report",
            "tier": "realtime", "body": {"report_id": report_id}}


def test_only_undelivered_older_versions_of_the_same_report_are_dropped(tmp_path):
    box = SqliteOutbox(str(tmp_path / "o.db"))
    box.enqueue(_incident("v1", "r1"), adapter="soar", instance_id="soar")
    box.enqueue(_incident("other", "r2"), adapter="soar", instance_id="soar")
    box.enqueue(_incident("org-b", "r1"), adapter="soar", instance_id="soar-2")
    rows = {r.idempotency_key: r for r in box.claim_due(10)}
    box.mark_sent(rows["other"].id)

    box.enqueue(_incident("v2", "r1"), adapter="soar", instance_id="soar")

    keys = {k for (k,) in box._conn.execute("SELECT idempotency_key FROM outbox")}
    assert keys == {"v2", "other", "org-b"}


def test_redrive_drops_full_scan_rows_and_requeues_the_rest(tmp_path):
    box = SqliteOutbox(str(tmp_path / "o.db"))
    box.enqueue(_incident("case", "r1"), adapter="soar")
    box.enqueue({"idempotency_key": "alert", "finding_type": "alert", "tier": "realtime",
                 "body": {}}, adapter="soar-alerts")
    for row in box.claim_due(10):
        box.mark_failed(row.id, "401: bad key")

    assert box.redrive_auth_failures(catalog.rescan_adapter_names()) == 2
    status = dict(box._conn.execute("SELECT idempotency_key, status FROM outbox"))
    assert status == {"alert": "pending"}


def test_only_case_adapters_are_rescanned():
    """An alert adapter in this set would have its failed alerts deleted and
    never re-read -- they are past the watermark."""
    names = catalog.rescan_adapter_names()
    assert "soar" in names
    for tool in catalog.TOOLS.values():
        for tel in tool.telemetries.values():
            if tel.mode != "full_scan":
                assert tel.load().name not in names
