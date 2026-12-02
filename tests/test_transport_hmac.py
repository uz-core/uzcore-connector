"""Unit tests for the HMAC platform path: JS-compatible serialization, the
signature, and per-finding-type routing in the submitter. No network."""
from __future__ import annotations

import hashlib
import hmac as hmaclib
import json

import pytest

from connector.core.outbox import OutboxRow
from connector.core.transport import (HmacAuth, SubmitConfig, Submitter,
                                 _json_compact, _js_numbers, build_request)

# The data owner every test submitter reports for: the request envelope's org_id.
DATA_ORG = "b3f1c2a4-1d2e-4f56-9abc-1234567890ab"


# ----------------------------------------------------------- serialization
def test_json_compact_preserves_order_and_is_compact():
    assert _json_compact({"b": 1, "a": 2}) == '{"b":1,"a":2}'


def test_json_compact_keeps_unicode_raw():
    # Must not \\uXXXX-escape (JS JSON.stringify emits raw UTF-8).
    assert _json_compact({"name": "Встроенная"}) == '{"name":"Встроенная"}'


def test_json_compact_integral_floats_drop_dot_zero():
    # JS prints 7, not 7.0; non-integral floats stay as-is.
    assert _json_compact({"cvss": 7.0}) == '{"cvss":7}'
    assert _json_compact({"cvss": 9.8}) == '{"cvss":9.8}'
    assert _js_numbers([1.0, 2.5, {"x": 3.0}]) == [1, 2.5, {"x": 3}]


# ----------------------------------------------------------- signature
def test_sign_obj_matches_independent_hmac():
    key = "super-secret-128bit-key"
    auth = HmacAuth("3fa85f64-org", key)
    body = {"subject_org_id": "3fa85f64-org", "assets": [{"asset_uid": "001", "cvss": 7.0}]}

    headers = auth.sign_obj(body, timestamp="1700000000", nonce="fixed-nonce")

    expected_raw = ('{"params":{},"query":{},"body":'
                    '{"subject_org_id":"3fa85f64-org","assets":[{"asset_uid":"001","cvss":7}]},'
                    '"timestamp":"1700000000","nonce":"fixed-nonce"}')
    expected_sig = hmaclib.new(key.encode(), expected_raw.encode(), hashlib.sha256).hexdigest()

    assert headers["x-hmac"] == expected_sig
    assert headers["x-timestamp"] == "1700000000"
    assert headers["x-nonce"] == "fixed-nonce"
    assert headers["x-org-id"] == "3fa85f64-org"


def test_sign_obj_generates_ts_and_nonce_by_default():
    h1 = HmacAuth("org", "k").sign_obj({"a": 1})
    h2 = HmacAuth("org", "k").sign_obj({"a": 1})
    assert h1["x-nonce"] != h2["x-nonce"]        # fresh nonce each call
    assert set(h1) == {"x-timestamp", "x-nonce", "x-hmac", "x-org-id"}


# ----------------------------------------------------------- routing
class _Resp:
    def __init__(self, status=201, body=None):
        self.status_code = status
        self.headers = {}
        self.text = "" if body is None else json.dumps(body)
        self._body = body

    def json(self):
        """Mirrors requests: a body that is not JSON raises ValueError. Most
        tests send none, which is the 'status only' case the submitter must
        still handle."""
        if self._body is None:
            raise ValueError("no json")
        return self._body


class _FakeSession:
    def __init__(self):
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return _Resp(201)


class _FakeOutbox:
    def __init__(self, rows):
        self._rows = rows
        self.sent = []

    def claim_due(self, limit, now=None, instance_id=None):
        # Signature tracks SqliteOutbox: the submitter filters by instance, and
        # a double that silently ignored that would hide a mis-routed drain.
        self.claimed_instance = instance_id
        return self._rows

    def mark_sent(self, row_id):
        self.sent.append(row_id)

    def mark_sent_many(self, row_ids):
        # Tracks SqliteOutbox: the batch path marks a whole POST in ONE
        # transaction, because autocommit made per-row marking cost an fsync
        # each (4.15 ms measured).
        self.sent.extend(int(i) for i in row_ids)


def _row(rid, ftype, payload):
    return OutboxRow(id=rid, idempotency_key=f"key-{rid}", finding_type=ftype,
                     tier="batch", payload=payload, attempts=0)


def _submitter(rows, hmac):
    cfg = SubmitConfig(base_url="https://platform.example", data_org_id=DATA_ORG)
    sub = Submitter(cfg, _FakeOutbox(rows), hmac=hmac)
    sub._session = _FakeSession()
    return sub


def test_asset_row_routes_to_bulk_assets_body_only_signed():
    body = {"subject_org_id": "org-uuid", "collected_at": "2026-07-22T02:00:00Z",
            "collection_method": "agent_inventory", "assets": [{"asset_uid": "001"}]}
    envelope = {"schema_version": "0.1.0", "finding_type": "asset_inventory",
                "finding_id": "fid", "tier": "batch", "body": body}
    sub = _submitter([_row(1, "asset_inventory", envelope)], HmacAuth("org-uuid", "k"))

    res = sub.run_once()
    call = sub._session.calls[0]

    assert res["sent"] == 1
    assert call["url"] == "https://platform.example/api/connector/bulk-assets"
    # body-only, exact bytes we signed -- NOT the envelope, and not via json=
    assert "json" not in call
    assert call["data"] == _json_compact(body).encode("utf-8")
    assert json.loads(call["data"]) == body                 # no schema_version/finding_type
    assert set(call["headers"]) >= {"x-timestamp", "x-nonce", "x-hmac", "x-org-id"}


def test_a_finding_type_with_no_platform_route_is_refused():
    """There is exactly one delivery path now: HMAC to the platform's three
    routes. A finding type with no route must fail loudly rather than be posted
    somewhere approximate -- silently mis-routing national telemetry is worse
    than not sending it."""
    envelope = {"schema_version": "0.1.0", "finding_type": "incident",
                "finding_id": "fid", "body": {"title": "x"}}
    sub = _submitter([_row(2, "incident", envelope)], HmacAuth("org-uuid", "k"))

    with pytest.raises(ValueError, match="no platform route"):
        sub._post(_row(2, "incident", envelope))


def test_incident_report_row_routes_to_bulk_incidents_in_an_incident_batch():
    body = {"report_id": "r-1", "source_case_id": "c-1", "tlp": "AMBER",
            "lifecycle": {"status_id": 1}}
    envelope = {"schema_version": "0.1.0", "finding_type": "incident_report",
                "finding_id": "fid", "tier": "realtime", "body": body}
    sub = _submitter([_row(4, "incident_report", envelope)], HmacAuth("org-uuid", "k"))

    res = sub.run_once()
    call = sub._session.calls[0]

    assert res["sent"] == 1
    assert call["url"] == "https://platform.example/api/connector/bulk-incidents"
    # UzCORE: an incident_batch envelope, org_id once, one case per request
    assert "json" not in call
    sent = json.loads(call["data"])
    assert list(sent) == ["telemetry_type", "schema_version", "org_id",
                          "collected_at", "incidents"]
    assert sent["telemetry_type"] == "incident_batch"
    assert sent["schema_version"] == "1.0"
    assert sent["org_id"] == DATA_ORG
    assert sent["incidents"] == [body]
    assert call["data"] == _json_compact(sent).encode("utf-8")
    assert set(call["headers"]) >= {"x-timestamp", "x-nonce", "x-hmac", "x-org-id"}
    assert call["headers"]["Idempotency-Key"] == "key-4"


def test_incident_report_signature_covers_the_array_actually_sent():
    key = "super-secret-128bit-key"
    body = {"report_id": "r-1", "lifecycle": {"detected_at": 1700000000000}}
    envelope = {"finding_type": "incident_report", "body": body}
    hmac = HmacAuth("org-uuid", key)
    sub = _submitter([_row(5, "incident_report", envelope)], hmac)

    sub.run_once()
    call = sub._session.calls[0]

    # Reconstruct the signature independently from the bytes on the wire.
    raw = ('{"params":{},"query":{},"body":' + call["data"].decode("utf-8")
           + f',"timestamp":"{call["headers"]["x-timestamp"]}"'
           + f',"nonce":"{call["headers"]["x-nonce"]}"}}')
    assert call["headers"]["x-hmac"] == hmaclib.new(
        key.encode(), raw.encode(), hashlib.sha256).hexdigest()




# ----------------------------------------------------------- status matrix
class _StatusSession:
    """Returns a fixed status for every POST, so the submitter's disposition of
    that status can be asserted without a network."""
    def __init__(self, status):
        self._status = status
        self.calls = 0

    def post(self, url, **kwargs):
        self.calls += 1
        return _Resp(self._status)


class _RecordingOutbox(_FakeOutbox):
    def __init__(self, rows):
        super().__init__(rows)
        self.failed = []
        self.retried = []

    def mark_failed(self, row_id, error):
        self.failed.append((row_id, error))

    def mark_retry(self, row_id, delay, error=None):
        self.retried.append((row_id, delay, error))


def _run_with_status(status):
    row = _row(1, "asset_inventory", {"body": {"subject_org_id": "org"}})
    outbox = _RecordingOutbox([row])
    cfg = SubmitConfig(base_url="https://platform.example")
    sub = Submitter(cfg, outbox, hmac=HmacAuth("org-1", "k"))
    sub._session = _StatusSession(status)
    result = sub.run_once()
    return outbox, result


def test_413_is_permanent_not_retried():
    """A 413 means the snapshot is too large. The outbox replays the SAME bytes
    every attempt, so retrying can never succeed -- it would just burn
    max_attempts and delay the operator seeing that the payload must shrink.
    Observed live: a CoPilot asset snapshot with 10,445 CVEs (0.45 MiB)."""
    outbox, result = _run_with_status(413)
    assert outbox.failed and outbox.failed[0][0] == 1
    assert "413" in str(outbox.failed[0][1])
    assert not outbox.retried
    assert result["failed"] == 1


@pytest.mark.parametrize("status", [400, 401, 403, 422])
def test_other_permanent_statuses_still_fail_fast(status):
    outbox, _ = _run_with_status(status)
    assert outbox.failed and not outbox.retried


@pytest.mark.parametrize("status", [429, 500, 502, 503])
def test_transient_statuses_are_retried_not_failed(status):
    """Invariant #7: transient failures retry from the durable outbox."""
    outbox, _ = _run_with_status(status)
    assert outbox.retried and not outbox.failed


@pytest.mark.parametrize("status", [200, 201, 202, 409])
def test_success_and_409_count_as_delivered(status):
    """Invariant #6: 409 means already-delivered."""
    outbox, result = _run_with_status(status)
    assert outbox.sent == [1]
    assert result["sent"] == 1
    assert not outbox.failed and not outbox.retried


# ----------------------------------------------------------- alert batching
class _BatchSession:
    """Records each POST and returns a status chosen per call, so the batching
    and the isolation fallback can be asserted without a network."""
    def __init__(self, statuses=None):
        self.statuses = list(statuses or [])
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        status = self.statuses.pop(0) if self.statuses else 201
        return _Resp(status)


def _alert_row(rid):
    return _row(rid, "alert", {"body": {"class_uid": 2004, "finding_info": {"uid": str(rid)}}})


def _sent_alerts(call):
    """The alert bodies out of one recorded POST, asserting the UzCORE envelope
    on the way through: an `alert_batch` object, org_id ONCE, items in
    `alerts` -- never a bare array (guide §3.6: a bare array is a 400)."""
    data = call["data"]
    payload = json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
    assert isinstance(payload, dict), f"expected an object, got {type(payload).__name__}"
    assert list(payload) == ["telemetry_type", "schema_version", "org_id",
                             "collected_at", "alerts"], f"unexpected wire keys: {list(payload)}"
    assert payload["telemetry_type"] == "alert_batch"
    assert payload["org_id"] == DATA_ORG
    assert isinstance(payload["alerts"], list)
    return payload["alerts"]


def _alert_submitter(rows, statuses=None, batch_size=100):
    cfg = SubmitConfig(base_url="https://platform.example", alert_batch_size=batch_size,
                       data_org_id=DATA_ORG)
    outbox = _RecordingOutbox(rows)
    sub = Submitter(cfg, outbox, hmac=HmacAuth("org-1", "k"))
    sub._session = _BatchSession(statuses)
    return sub, outbox


def test_alerts_are_delivered_as_one_batched_post():
    """148k alerts cannot be 148k signed requests."""
    rows = [_alert_row(i) for i in range(5)]
    sub, outbox = _alert_submitter(rows)
    result = sub.run_once()

    assert len(sub._session.calls) == 1, "expected ONE request for the whole batch"
    call = sub._session.calls[0]
    assert call["url"] == "https://platform.example/api/connector/bulk-alerts"
    assert len(_sent_alerts(call)) == 5
    # Per-alert outbox semantics survive batching.
    assert sorted(outbox.sent) == [0, 1, 2, 3, 4]
    assert result["sent"] == 5


def test_batches_respect_alert_batch_size():
    rows = [_alert_row(i) for i in range(7)]
    sub, outbox = _alert_submitter(rows, batch_size=3)
    sub.run_once()
    assert [len(_sent_alerts(c)) for c in sub._session.calls] == [3, 3, 1]
    assert len(outbox.sent) == 7


def test_batch_hmac_signs_the_envelope_actually_sent():
    """The signature must cover the whole envelope, not the inner array:
    the platform verifies against the request body it received, so signing
    anything else fails every request."""
    rows = [_alert_row(i) for i in range(3)]
    sub, _ = _alert_submitter(rows)
    sub.run_once()
    call = sub._session.calls[0]
    payload = json.loads(call["data"].decode("utf-8"))
    expected = HmacAuth("org-1", "k").sign_obj(
        payload, timestamp=call["headers"]["x-timestamp"], nonce=call["headers"]["x-nonce"])
    assert call["headers"]["x-hmac"] == expected["x-hmac"]

    # ...and signing the bare array would NOT have matched.
    bare = HmacAuth("org-1", "k").sign_obj(
        payload["alerts"], timestamp=call["headers"]["x-timestamp"],
        nonce=call["headers"]["x-nonce"])
    assert call["headers"]["x-hmac"] != bare["x-hmac"]


def test_batch_idempotency_key_is_deterministic():
    """A batch replayed after a crash must present the same key, not look like
    new work."""
    rows = [_alert_row(i) for i in range(3)]
    sub_a, _ = _alert_submitter(rows)
    sub_a.run_once()
    sub_b, _ = _alert_submitter(list(reversed([_alert_row(i) for i in range(3)])))
    sub_b.run_once()
    assert sub_a._session.calls[0]["headers"]["Idempotency-Key"] == \
        sub_b._session.calls[0]["headers"]["Idempotency-Key"]


def test_a_rejected_batch_is_retried_row_by_row_to_isolate_the_bad_alert():
    """THE COST OF BATCHING, paid explicitly: the server says the batch is bad,
    not which member. Without this, one malformed alert would take 99 good ones
    with it (invariant #7: never drop a good finding)."""
    rows = [_alert_row(i) for i in range(4)]
    # batch 422, then per-row: row0 ok, row1 bad, row2 ok, row3 ok
    sub, outbox = _alert_submitter(rows, statuses=[422, 201, 422, 201, 201])
    result = sub.run_once()

    assert len(sub._session.calls) == 5           # 1 batch + 4 singles
    assert sorted(outbox.sent) == [0, 2, 3]
    assert [rid for rid, _ in outbox.failed] == [1]
    assert result["sent"] == 3 and result["failed"] == 1


def test_a_transient_batch_failure_retries_every_row():
    rows = [_alert_row(i) for i in range(4)]
    sub, outbox = _alert_submitter(rows, statuses=[503])
    result = sub.run_once()
    assert len(sub._session.calls) == 1            # not re-split; the whole batch retries
    assert sorted(rid for rid, *_ in outbox.retried) == [0, 1, 2, 3]
    assert not outbox.failed and result["retried"] == 4


def test_a_single_alert_row_skips_batching_but_keeps_the_envelope():
    """One row gains nothing from the batch path and loses error precision -- but
    it must still use the same `alert_batch` envelope. If the single and batch
    shapes diverged, every batch rejection would produce a second, differently
    shaped rejection during the row-by-row isolation pass."""
    sub, outbox = _alert_submitter([_alert_row(1)])
    sub.run_once()
    assert len(_sent_alerts(sub._session.calls[0])) == 1
    assert outbox.sent == [1]



def test_an_alert_batch_never_exceeds_the_contracts_500_items():
    """`alerts` has maxItems 500: a configured batch size above it is clamped
    rather than producing requests the platform must reject whole."""
    rows = [_alert_row(i) for i in range(501)]
    sub, outbox = _alert_submitter(rows, batch_size=10_000)
    sub.cfg.alert_batch_max_bytes = 10_000_000
    sub.run_once()
    assert [len(_sent_alerts(c)) for c in sub._session.calls] == [500, 1]


def test_a_request_failing_the_official_schema_is_failed_not_sent():
    """Invariant #3 covers the envelope too: a request the official UzCORE
    schema rejects (here: a data-owner org_id that is not a UUID) is never
    signed or sent, and its row is marked failed WITH the reason (#7)."""
    from connector.schema import SchemaValidator

    body = {"report_id": "8f339179-64ae-5763-99ab-2a0c6562203e", "source_case_id": "C-1",
            "tlp": "AMBER",
            "lifecycle": {"status_id": 1, "detected_at": "2026-08-13T03:42:00Z",
                          "opened_at": "2026-08-13T03:50:00Z",
                          "updated_at": "2026-08-13T03:50:00Z", "closed_at": None},
            "classification": {"event_category": "other", "title": "Case one",
                               "severity_id": 0},
            "technical": {"affected_asset_uids": [], "indicators": []}}
    outbox = _RecordingOutbox([_row(1, "incident_report", {"body": body})])
    cfg = SubmitConfig(base_url="https://platform.example", data_org_id="not-a-uuid")
    sub = Submitter(cfg, outbox, hmac=HmacAuth("org-1", "k"), validator=SchemaValidator())
    sub._session = _BatchSession()
    result = sub.run_once()
    assert sub._session.calls == []
    assert [rid for rid, _ in outbox.failed] == [1]
    assert "request invalid" in outbox.failed[0][1]
    assert result["failed"] == 1

    # ...and the same body under a real data-owner org passes and is sent.
    outbox = _RecordingOutbox([_row(1, "incident_report", {"body": body})])
    sub = Submitter(SubmitConfig(base_url="https://platform.example", data_org_id=DATA_ORG),
                    outbox, hmac=HmacAuth("org-1", "k"), validator=SchemaValidator())
    sub._session = _BatchSession()
    assert sub.run_once()["sent"] == 1


def test_non_alert_types_are_never_batched():
    """Only alerts batch; a rejection of anything else must stay unambiguous."""
    rows = [_row(i, "incident_report", {"body": {"report_id": str(i)}}) for i in range(3)]
    cfg = SubmitConfig(base_url="https://platform.example")
    outbox = _RecordingOutbox(rows)
    sub = Submitter(cfg, outbox, hmac=HmacAuth("org-1", "k"))
    sub._session = _BatchSession()
    sub.run_once()
    assert len(sub._session.calls) == 3
    assert all(c["url"].endswith("/bulk-incidents") for c in sub._session.calls)


# ------------------------------------ per-item verdicts inside a 200 response
#
# The live platform answers bulk-alerts with 200 and a per-item body:
#   {"total_processed": 3, "created_count": 1, "unchanged_count": 1,
#    "failed_count": 1, "results": [{"finding_uid": ..., "action": "CREATED"}]}
# so a partial failure arrives inside a SUCCESS status. Reading the status alone
# would mark every row sent while the platform had rejected some -- the silent
# drop invariant #7 forbids. Shapes below are copied from a live response.

class _BodySession:
    """Returns a chosen (status, json body) per call."""
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        status, body = self.responses.pop(0) if self.responses else (201, None)
        return _Resp(status, body)


def _result(uid, action):
    return {"alert_uid": f"sha-{uid}", "finding_uid": str(uid), "action": action}


def _uid_alert_row(rid, uid):
    return _row(rid, "alert", {"body": {"class_uid": 2004,
                                        "finding_info": {"uid": str(uid)}}})


def _verdict_submitter(rows, responses):
    cfg = SubmitConfig(base_url="https://platform.example")
    outbox = _RecordingOutbox(rows)
    sub = Submitter(cfg, outbox, hmac=HmacAuth("org-1", "k"))
    sub._session = _BodySession(responses)
    return sub, outbox


def test_a_rejection_inside_a_200_marks_only_that_row_failed():
    rows = [_uid_alert_row(i, f"u{i}") for i in range(3)]
    sub, outbox = _verdict_submitter(rows, [(200, {
        "total_processed": 3, "created_count": 2, "failed_count": 1,
        "results": [_result("u0", "CREATED"), _result("u1", "FAILED"),
                    _result("u2", "CREATED")]})])
    result = sub.run_once()

    assert sorted(outbox.sent) == [0, 2]
    assert [rid for rid, _ in outbox.failed] == [1]
    assert result["sent"] == 2 and result["failed"] == 1


def test_every_delivered_action_the_platform_uses_counts_as_delivered():
    """CREATED / UPDATED / UNCHANGED are all 'the platform has it'. UNCHANGED is
    what a replayed alert returns, and is how dedup shows up on this endpoint --
    there is no 409 here."""
    rows = [_uid_alert_row(i, f"u{i}") for i in range(3)]
    sub, outbox = _verdict_submitter(rows, [(200, {
        "failed_count": 0,
        "results": [_result("u0", "CREATED"), _result("u1", "UPDATED"),
                    _result("u2", "UNCHANGED")]})])
    result = sub.run_once()
    assert sorted(outbox.sent) == [0, 1, 2] and result["failed"] == 0


def test_an_unrecognized_action_is_not_read_as_success():
    """A whitelist, on purpose: guessing that an unknown verdict means delivered
    would drop the finding silently, which is the one outcome invariant #7 rules
    out. Failing loudly is recoverable; a silent drop is not."""
    rows = [_uid_alert_row(0, "u0")]
    sub, outbox = _verdict_submitter(rows, [(200, {
        "failed_count": 0, "results": [_result("u0", "QUARANTINED")]})])
    sub.run_once()
    assert not outbox.sent and [rid for rid, _ in outbox.failed] == [0]


def test_a_row_the_platform_never_mentions_is_retried_not_assumed_sent():
    rows = [_uid_alert_row(i, f"u{i}") for i in range(3)]
    sub, outbox = _verdict_submitter(rows, [(200, {
        "failed_count": 0,
        "results": [_result("u0", "CREATED"), _result("u2", "CREATED")]})])
    result = sub.run_once()

    assert sorted(outbox.sent) == [0, 2]
    assert [rid for rid, *_ in outbox.retried] == [1]
    assert not outbox.failed and result["retried"] == 1


def test_a_failure_count_without_per_item_detail_falls_back_to_isolation():
    """Same problem a 4xx poses -- something was rejected but not which -- so the
    same answer: re-send row by row until the platform names it."""
    rows = [_uid_alert_row(i, f"u{i}") for i in range(3)]
    sub, outbox = _verdict_submitter(rows, [
        (200, {"total_processed": 3, "failed_count": 1}),      # no results[]
        (200, {"failed_count": 0, "results": [_result("u0", "CREATED")]}),
        (200, {"failed_count": 1, "results": [_result("u1", "FAILED")]}),
        (200, {"failed_count": 0, "results": [_result("u2", "CREATED")]}),
    ])
    result = sub.run_once()

    assert len(sub._session.calls) == 4               # 1 batch + 3 singles
    assert sorted(outbox.sent) == [0, 2]
    assert [rid for rid, _ in outbox.failed] == [1]
    assert result["sent"] == 2 and result["failed"] == 1


def test_a_single_row_rejected_inside_a_200_is_failed_not_sent():
    rows = [_uid_alert_row(0, "u0")]
    sub, outbox = _verdict_submitter(rows, [(200, {
        "total_processed": 1, "failed_count": 1,
        "results": [_result("u0", "FAILED")]})])
    result = sub.run_once()
    assert not outbox.sent and [rid for rid, _ in outbox.failed] == [0]
    assert result["failed"] == 1


def test_a_status_only_success_still_means_delivered():
    """Two of the three endpoints answer with a status and no per-item body.
    That must keep working unchanged."""
    rows = [_uid_alert_row(i, f"u{i}") for i in range(3)]
    sub, outbox = _verdict_submitter(rows, [(201, None)])
    result = sub.run_once()
    assert sorted(outbox.sent) == [0, 1, 2] and result["sent"] == 3


# An incident carries no `finding_info.uid`; its item can only be named by
# `report_id`. Reading `finding_uid` alone left every incident verdict
# unattributed, so a FAILED inside a 200 with no failed_count was marked sent.

_REPORT = "6f1c5f0e-4c1b-5d0a-9a51-0d2b8f6f1a11"


def _incident_row(rid, report_id=_REPORT):
    return _row(rid, "incident_report", {"body": {"report_id": report_id}})


@pytest.mark.parametrize("result_entry", [
    {"report_id": _REPORT, "action": "FAILED"},
    {"report_id": _REPORT, "action": "UPDATED", "error": "stale updated_at"},
    # One row in the request, one verdict back: it is this row's, whatever id
    # the platform chose to echo.
    {"incident_uid": "x", "finding_uid": "something-else", "action": "FAILED"},
])
def test_an_incident_rejected_inside_a_200_is_failed_not_sent(result_entry):
    sub, outbox = _verdict_submitter([_incident_row(0)], [(200, {
        "total_processed": 1, "results": [result_entry]})])
    result = sub.run_once()
    assert not outbox.sent and [rid for rid, _ in outbox.failed] == [0]
    assert result["failed"] == 1


@pytest.mark.parametrize("action", ["CREATED", "UPDATED", "UNCHANGED"])
def test_an_incident_the_platform_names_as_delivered_is_sent(action):
    sub, outbox = _verdict_submitter([_incident_row(0)], [(200, {
        "failed_count": 0, "results": [{"report_id": _REPORT, "action": action}]})])
    assert sub.run_once()["sent"] == 1 and outbox.sent == [0]


# ------------------------------------------------- size-aware alert batching
def _sized_alert_row(rid, payload_bytes):
    """An alert row whose serialized body is approximately `payload_bytes`."""
    filler = "x" * max(0, payload_bytes - 60)
    return _row(rid, "alert", {"body": {"class_uid": 2004, "raw_data": filler,
                                        "finding_info": {"uid": str(rid)}}})


def _sized_submitter(rows, max_bytes, batch_size=50):
    cfg = SubmitConfig(base_url="https://platform.example", alert_batch_size=batch_size,
                       alert_batch_max_bytes=max_bytes, data_org_id=DATA_ORG)
    outbox = _RecordingOutbox(rows)
    sub = Submitter(cfg, outbox, hmac=HmacAuth("org-1", "k"))
    sub._session = _BatchSession()
    return sub, outbox


def test_batches_are_bounded_by_bytes_not_just_count():
    """A count-only batcher cannot know how big a source's alerts are; it would
    silently start emitting oversized requests the platform 413s. (Measured
    live in the nSOC era: 50 raw-carrying alerts = 113 KiB, over an 80 KiB
    budget.) The padding below is just bulk -- no schema check runs here."""
    rows = [_sized_alert_row(i, 1000) for i in range(10)]
    sub, outbox = _sized_submitter(rows, max_bytes=3000)
    sub.run_once()

    sizes = [len(c["data"]) for c in sub._session.calls]
    assert len(sub._session.calls) > 1, "expected the byte budget to split this"
    assert all(s <= 3000 for s in sizes), sizes
    assert sorted(outbox.sent) == list(range(10))       # every alert still delivered


def test_count_ceiling_still_applies_when_alerts_are_tiny():
    rows = [_sized_alert_row(i, 50) for i in range(9)]
    sub, outbox = _sized_submitter(rows, max_bytes=1_000_000, batch_size=4)
    sub.run_once()
    assert [len(_sent_alerts(c)) for c in sub._session.calls] == [4, 4, 1]
    assert len(outbox.sent) == 9


def test_an_alert_larger_than_the_whole_budget_is_sent_alone():
    """It cannot be split. Sending it alone is the only way it can succeed, and
    a 413 then fails just that row instead of a whole batch."""
    rows = [_sized_alert_row(0, 100), _sized_alert_row(1, 5000), _sized_alert_row(2, 100)]
    sub, outbox = _sized_submitter(rows, max_bytes=1000)
    sub.run_once()

    batches = [_sent_alerts(c) for c in sub._session.calls]
    oversized = [b for b in batches if len(b) == 1 and len(b[0].get("raw_data", "")) > 1000]
    assert oversized, "the oversized alert should have gone in a batch of its own"
    assert sorted(outbox.sent) == [0, 1, 2]


def test_byte_budget_does_not_change_behaviour_without_raw():
    """Regression guard: normal-sized alerts must still pack to the count
    ceiling, so enabling this cannot quietly shrink existing throughput."""
    rows = [_sized_alert_row(i, 800) for i in range(50)]
    sub, outbox = _sized_submitter(rows, max_bytes=81920, batch_size=50)
    sub.run_once()
    assert len(sub._session.calls) == 1
    assert len(outbox.sent) == 50


def test_the_byte_budget_counts_utf8_bytes_not_characters():
    """Today's live alerts are Latin-script (measured UTF-8/char ratio 1.00), so a
    character count is only accidentally right. Cyrillic costs 2 bytes per
    character and would under-estimate the request by ~half, straight into a
    413 -- so the budget measures encoded bytes."""
    # ~400 characters of Cyrillic == ~800 bytes each.
    rows = [_row(i, "alert", {"body": {"class_uid": 2004, "raw_data": "ш" * 400,
                                       "finding_info": {"uid": str(i)}}})
            for i in range(6)]
    sub, outbox = _sized_submitter(rows, max_bytes=2000)
    sub.run_once()

    for call in sub._session.calls:
        assert len(call["data"]) <= 2000, "a request exceeded the byte budget"
    # Two per batch by bytes; a character count would have packed four.
    assert max(len(_sent_alerts(c)) for c in sub._session.calls) <= 2
    assert sorted(outbox.sent) == list(range(6))


def test_the_budget_accounts_for_the_envelope_itself():
    """The wrapper is part of the request. A batch sized to the budget while
    ignoring the envelope would overshoot by exactly its width."""
    body_bytes = len(json.dumps({"class_uid": 2004, "finding_info": {"uid": "0"}},
                                separators=(",", ":")).encode("utf-8"))
    rows = [_alert_row(i) for i in range(4)]
    envelope = len(_json_compact(build_request("alert", DATA_ORG, [])).encode("utf-8"))
    # A budget that fits 4 bodies + commas but NOT the whole envelope on top.
    budget = (body_bytes + 1) * 4 + envelope - 10
    sub, outbox = _sized_submitter(rows, max_bytes=budget)
    sub.run_once()

    assert len(sub._session.calls) > 1, "the envelope's own bytes must force a split"
    for call in sub._session.calls:
        assert len(call["data"]) <= budget
    assert sorted(outbox.sent) == list(range(4))


def test_chunking_never_loses_or_duplicates_a_row():
    rows = [_sized_alert_row(i, 200 + (i * 137) % 900) for i in range(37)]
    sub, _ = _sized_submitter(rows, max_bytes=2500, batch_size=8)
    chunks = list(sub._chunk_by_size(rows))
    ids = [r.id for chunk in chunks for r in chunk]
    assert ids == list(range(37))
    assert all(len(c) <= 8 for c in chunks)


def test_a_long_rejection_is_stored_whole_not_cut_at_300_chars(tmp_path):
    """A 422 lists every failing field with its JSON pointer; the operator needs
    all of them. `last_error` keeps the full response up to the outbox's cap."""
    from connector.core.outbox import MAX_ERROR_CHARS, SqliteOutbox

    problem = {"type": "https://uzcore.csec.uz/problems/validation-failed", "status": 422,
               "errors": [{"pointer": f"/incidents/0/field_{i}", "code": "required"}
                          for i in range(60)]}
    outbox = SqliteOutbox(str(tmp_path / "o.db"))
    outbox.enqueue({"idempotency_key": "k1", "finding_type": "asset_inventory",
                    "tier": "batch", "body": {"x": 1}})

    class _Reject:
        def post(self, url, **kw):
            return _Resp(422, problem)

    sub = Submitter(SubmitConfig(base_url="https://platform.example"), outbox,
                    hmac=HmacAuth("org-1", "k"))
    sub._session = _Reject()
    sub.run_once()
    (err,) = [r["last_error"] for r in outbox.failed_rows()]
    assert len(err) > 300
    assert "/incidents/0/field_59" in err             # the LAST pointer survives
    assert json.loads(err.split(": ", 1)[1]) == problem

    huge = "x" * (MAX_ERROR_CHARS * 2)
    outbox.mark_failed(outbox.failed_rows()[0]["id"], huge)
    assert len(outbox.failed_rows()[0]["last_error"]) == MAX_ERROR_CHARS
