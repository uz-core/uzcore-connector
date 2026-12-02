"""Transport layer: authentication + the submitter that drains the outbox.

Delivery is at-least-once; the server dedups on the idempotency key, giving
effectively-once without distributed transactions. Transient failures retry
with jittered backoff; a circuit breaker stops hammering a down platform;
schema rejections fail permanently and surface to operators.
"""
from __future__ import annotations

import hashlib
import hmac as hmaclib
import json
import logging
import random
import time
import uuid
from dataclasses import dataclass
from typing import Any, Optional

import requests

from .. import identity
from ..core.outbox import SqliteOutbox
from ..schema import ValidationError

log = logging.getLogger(__name__)


# The JS-number rule lives in `identity`, because the delivery key and the HMAC
# `dataToSign` string must agree on number formatting. Two copies would drift,
# and the symptom would be a signature the platform rejects with nothing wrong
# locally. Aliased rather than re-exported so the name here still reads.
_js_numbers = identity.js_numbers


def _json_compact(obj: Any) -> str:
    """JS `JSON.stringify`-compatible serialization: compact separators, raw
    UTF-8 (no \\uXXXX escaping), insertion order preserved, integral floats
    without a trailing .0. The single canonicalizer used for both the wire body
    and the HMAC `dataToSign` string, so the two always agree."""
    return json.dumps(_js_numbers(obj), separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------- auth
class HmacAuth:
    """Platform HMAC-SHA256 request signing (bulk-assets endpoint).

    Signs, per request, the string
        JSON.stringify({params:{}, query:{}, body, timestamp, nonce})
    with the org's shared key, hex-encoded, exactly matching the platform's
    Postman reference. Method/path are not signed. The signed body object and
    the wire body are serialized by the same `_json_compact`, so they match what
    the server reconstructs when it re-parses and re-serializes our body."""

    def __init__(self, org_id: str, hmac_key: str):
        self.org_id = org_id
        self._key = hmac_key.encode("utf-8")

    def sign_obj(self, body_obj: Any, *, timestamp: Optional[str] = None,
                 nonce: Optional[str] = None) -> dict:
        ts = timestamp if timestamp is not None else str(int(time.time()))
        nc = nonce if nonce is not None else str(uuid.uuid4())
        data_to_sign = {"params": {}, "query": {}, "body": body_obj,
                        "timestamp": ts, "nonce": nc}
        raw = _json_compact(data_to_sign)
        signature = hmaclib.new(self._key, raw.encode("utf-8"), hashlib.sha256).hexdigest()
        return {"x-timestamp": ts, "x-nonce": nc, "x-hmac": signature,
                "x-org-id": self.org_id}


# ---------------------------------------------------------------- circuit breaker
class CircuitBreaker:
    def __init__(self, fail_threshold: int = 5, cooldown_seconds: float = 30.0):
        self.fail_threshold = fail_threshold
        self.cooldown = cooldown_seconds
        self._failures = 0
        self._open_until = 0.0

    def is_open(self) -> bool:
        return time.time() < self._open_until

    def record_success(self) -> None:
        self._failures = 0

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.fail_threshold:
            self._open_until = time.time() + self.cooldown
            self._failures = 0
            log.warning("circuit breaker OPEN for %.0fs", self.cooldown)


# ---------------------------------------------------------------- submitter
@dataclass
class SubmitConfig:
    base_url: str = ""                                    # platform root
    batch_size: int = 50
    max_attempts: int = 8
    base_backoff: float = 1.0
    max_backoff: float = 300.0
    timeout: float = 20.0
    alert_batch_size: int = 50                            # count ceiling per wire POST
    alert_batch_max_bytes: int = 81920                    # byte budget per wire POST
    # The DATA OWNER this submitter's rows belong to: the request envelope's
    # `org_id` (guide §1.3). Not necessarily the signing org in `x-org-id` --
    # a sectoral SOC signs as itself and reports on behalf of a member.
    data_org_id: str = ""


# Terminal server responses = permanent failures (bad data). No point retrying.
# 413 (payload too large) belongs here even though it is not a validation error:
# the outbox replays the *same bytes* every attempt, so a size rejection can never
# succeed on retry. Retrying it just burns max_attempts and delays the operator
# seeing that a snapshot needs to be made smaller.
_PERMANENT = {400, 401, 403, 413, 422}

# How much of a platform response a LOG line quotes. The full response (up to
# outbox.MAX_ERROR_CHARS) goes into the row's `last_error`, where an operator
# reads it; a log line only has to say what kind of failure it was.
_LOG_EXCERPT = 2000

# Finding types delivered many-per-POST. Alerts arrive in the tens of thousands,
# so one signed request each is not viable; everything else stays one-per-POST,
# where a rejection unambiguously identifies the offending record.
_BATCHABLE = {"alert"}

# The platform's routes. Hardcoded rather than configured: they are part of the
# national contract, not a per-deployment choice, and a configurable path only
# ever produced a way to point a connector at nothing.
ASSETS_ENDPOINT = "/api/connector/bulk-assets"
INCIDENTS_ENDPOINT = "/api/connector/bulk-incidents"
ALERTS_ENDPOINT = "/api/connector/bulk-alerts"

ENDPOINT_BY_FINDING_TYPE = {
    "asset_inventory": ASSETS_ENDPOINT,
    "incident_report": INCIDENTS_ENDPOINT,
    "alert": ALERTS_ENDPOINT,
}

# UzCORE 1.0: every request is an ENVELOPE -- who the data belongs to, once,
# then the items (guide §2.4.3 / §3.2). An outbox row holds one item; the
# envelope is built here, in exactly one place, because it is also what the
# HMAC signature covers. An asset row already IS a whole request (one snapshot).
_ENVELOPE = {
    "alert": ("alert_batch", "alerts"),
    "incident_report": ("incident_batch", "incidents"),
}
# The contract's per-request item ceiling (`alerts` maxItems).
MAX_ALERTS_PER_REQUEST = 500


def _now_z() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_request(finding_type: str, org_id: str, bodies: list,
                  collected_at: Optional[str] = None) -> dict:
    """The UzCORE request for a group of items of one telemetry and ONE org.

    `collected_at` is when the integration assembled this request, which is
    what the platform reads it as: `collected_at - updated_at` is its delivery
    latency metric, and the latest value is its liveness signal (§2.4.3).
    """
    telemetry_type, items_key = _ENVELOPE[finding_type]
    return {"telemetry_type": telemetry_type, "schema_version": "1.0",
            "org_id": org_id, "collected_at": collected_at or _now_z(),
            items_key: bodies}


# Bytes the envelope itself costs on the wire. Counted against the batch budget
# so a full batch cannot overshoot by the wrapper's width.
_ALERT_ENVELOPE_OVERHEAD = len(_json_compact(build_request(
    "alert", "00000000-0000-0000-0000-000000000000", [],
    "2000-01-01T00:00:00Z")).encode("utf-8"))

# Per-item `action` values that mean the platform HAS the alert. Deliberately a
# whitelist: an unrecognized action must not be read as success, because the
# failure mode of guessing wrong is a silently dropped finding (invariant #7).
_DELIVERED_ACTIONS = {"CREATED", "UPDATED", "UNCHANGED", "STORED", "DUPLICATE"}

# Where a per-item result names its item, in order of preference.
_RESULT_UID_KEYS = ("finding_uid", "report_id")


def _bulk_outcomes(resp) -> tuple:
    """Read a platform bulk response's PER-ITEM verdicts.

    The alert endpoint answers 200 with a body like
        {"total_processed": 3, "created_count": 1, "unchanged_count": 2,
         "failed_count": 0, "results": [{"finding_uid": ..., "action": ...}]}
    so a partial failure arrives inside a SUCCESS status. Taking the status code
    alone would mark every row in the batch sent while the platform had rejected
    some of them -- exactly the silent drop invariant #7 forbids.

    Returns (outcomes, failed_count):
      outcomes     {finding_uid: delivered?}, or None when the response carries
                   no usable per-item detail (any endpoint that just returns a
                   status).
      failed_count the reported count, or 0 when absent.
    """
    try:
        doc = resp.json()
    except ValueError:
        return None, 0
    if not isinstance(doc, dict):
        return None, 0
    try:
        failed = int(doc.get("failed_count") or 0)
    except (TypeError, ValueError):
        failed = 0

    results = doc.get("results")
    if not isinstance(results, list):
        return None, failed
    outcomes = {}
    for entry in results:
        if not isinstance(entry, dict):
            continue
        # Alerts echo `finding_uid`; an incident has none, so its item can only
        # be named by `report_id`. Reading `finding_uid`
        # alone left every incident result unattributed -- and an unattributed
        # FAILED inside a 200 was then marked sent.
        uid = next((entry[k] for k in _RESULT_UID_KEYS if entry.get(k) is not None), None)
        if uid is None:
            continue
        action = str(entry.get("action") or "").upper()
        outcomes[str(uid)] = (action in _DELIVERED_ACTIONS and not entry.get("error"))
    return (outcomes or None), failed


def _platform_action(resp, uid: Optional[str]) -> str:
    """The `action` the platform reported for one item, for the delivery log."""
    try:
        doc = resp.json()
    except ValueError:
        return "(no body)"
    results = doc.get("results") if isinstance(doc, dict) else None
    for entry in results if isinstance(results, list) else []:
        if isinstance(entry, dict) and (uid is None or uid in
                                        {str(entry.get(k)) for k in _RESULT_UID_KEYS}):
            return str(entry.get("action") or "?")
    return "(no per-item result)"


def _finding_uid(row) -> Optional[str]:
    """The id the platform echoes back for this row in `results[]`: an alert's
    `finding_info.uid`, an incident's `report_id`."""
    body = row.payload.get("body") or {}
    uid = (body.get("finding_info") or {}).get("uid")
    if uid is None:
        uid = body.get("report_id")
    return None if uid is None else str(uid)


class Submitter:
    def __init__(self, cfg: SubmitConfig, outbox: SqliteOutbox,
                 hmac: Optional[HmacAuth] = None,
                 breaker: Optional[CircuitBreaker] = None,
                 instance_id: Optional[str] = None,
                 validator: Any = None):
        self.cfg = cfg
        # Validates each assembled REQUEST against the official UzCORE schema
        # before it is signed (invariant #3 covers the envelope too, not only
        # the items validated at enqueue). None only in narrow unit tests.
        self.validator = validator
        self.outbox = outbox
        self.hmac = hmac
        # One breaker and one Session PER SUBMITTER, and a Submitter is per
        # connector instance: an org whose credential the platform is rejecting
        # must not open the breaker for every other org in the process.
        self.breaker = breaker or CircuitBreaker()
        self._session = requests.Session()
        # Which instance's rows this submitter owns. None = every row, the
        # single-credential path.
        self.instance_id = instance_id

    def _backoff(self, attempts: int) -> float:
        raw = min(self.cfg.base_backoff * (2 ** attempts), self.cfg.max_backoff)
        return raw * (0.5 + random.random() / 2)  # 50–100% jitter

    def _post_hmac(self, row, body_obj, endpoint: str):
        """POST one body to a real-platform endpoint, HMAC-signed. The signed
        object and the wire bytes come from the same `_json_compact` call, so
        they can never drift apart."""
        body_bytes = _json_compact(body_obj).encode("utf-8")
        headers = {"Content-Type": "application/json",
                   "Idempotency-Key": row.idempotency_key}
        headers.update(self.hmac.sign_obj(body_obj))      # signs the same bytes
        url = self.cfg.base_url.rstrip("/") + endpoint
        return self._session.post(url, data=body_bytes, headers=headers,
                                  timeout=self.cfg.timeout)

    def request_for(self, rows) -> dict:
        """The wire request for rows of ONE finding type, as it will be signed.

        Raises `ValidationError` when the assembled request does not satisfy
        the official schema -- a permanent condition: the same rows would build
        the same invalid request on every retry.
        """
        finding_type = rows[0].finding_type
        if finding_type == "asset_inventory":
            # One snapshot per row, already the complete request document.
            request = rows[0].payload["body"]
        elif finding_type in _ENVELOPE:
            request = build_request(finding_type, self.cfg.data_org_id,
                                    [r.payload["body"] for r in rows])
        else:
            raise ValueError(f"no platform route for finding_type {finding_type!r}")
        if self.validator is not None:
            self.validator.validate_request(finding_type, request)
        return request

    def _post(self, row):
        """Build and send one row's request.

        Each telemetry has its own platform route. There is exactly one
        delivery path -- HMAC to the platform -- so an unconfigured credential
        is a startup error (`Config.validate`), never a silent fall back to
        some other transport. An incident goes one per request even though the
        envelope takes 200: it keeps per-row retry / 409 / 422 attribution, and
        incident volume is low. A single alert uses the SAME envelope as a
        batch, so a batch rejection re-sent row by row is shaped identically.
        """
        endpoint = ENDPOINT_BY_FINDING_TYPE.get(row.finding_type)
        if endpoint is None:
            raise ValueError(f"no platform route for finding_type {row.finding_type!r}")
        return self._post_hmac(row, self.request_for([row]), endpoint)

    def _post_batch(self, rows):
        """POST many alert bodies as ONE `alert_batch` request to the platform,
        HMAC-signed. Signed object and wire bytes come from the same
        `_json_compact` call, so the signature always covers what is sent."""
        payload = self.request_for(rows)
        body_bytes = _json_compact(payload).encode("utf-8")
        headers = {"Content-Type": "application/json",
                   "Idempotency-Key": self._batch_key(rows)}
        headers.update(self.hmac.sign_obj(payload))       # signs the same bytes
        url = self.cfg.base_url.rstrip("/") + ALERTS_ENDPOINT
        return self._session.post(url, data=body_bytes, headers=headers,
                                  timeout=self.cfg.timeout)

    @staticmethod
    def _batch_key(rows) -> str:
        """Deterministic from the member keys, so re-sending the same batch after a
        crash presents the same Idempotency-Key rather than looking like new work."""
        digest = hashlib.sha256("|".join(sorted(r.idempotency_key for r in rows))
                                .encode("utf-8")).hexdigest()
        return f"batch-{digest}"

    def _can_batch(self, row) -> bool:
        return row.finding_type in _BATCHABLE

    def run_once(self) -> dict:
        """Drain due rows once. Returns a small result summary."""
        result = {"sent": 0, "retried": 0, "failed": 0, "skipped_open": False}
        if self.breaker.is_open():
            result["skipped_open"] = True
            return result

        batchable, singles = [], []
        for row in self.outbox.claim_due(self.cfg.batch_size,
                                         instance_id=self.instance_id):
            # A batch is signed once, so it may only ever hold rows belonging to
            # the credential doing the signing. claim_due already filters, and
            # this is the assertion that keeps it that way.
            (batchable if self._can_batch(row) else singles).append(row)

        for row in singles:
            self._submit_single(row, result)

        for chunk in self._chunk_by_size(batchable):
            self._submit_batch(chunk, result)
        return result

    def _chunk_by_size(self, rows):
        """Group alert rows into batches bounded by BOTH a byte budget and a count.

        A fixed count cannot know how big a source's alerts are, so a
        count-only batcher silently starts producing oversized requests that
        the platform 413s. Measuring the actual serialized bytes is
        self-correcting: ~50 alerts per batch without raw, ~35 with it, fewer
        again if a source gets chattier -- and only one number to change when the
        platform's real limit is known.

        Sizes come from the same `_json_compact` used to build the request body,
        and are measured in ENCODED BYTES, not characters. On the live data today
        the two agree (measured ratio 1.00 -- Uzbek here is Latin-script), but a
        character count is only accidentally right: any Cyrillic description
        costs 2 bytes per character, and the budget would then under-estimate the
        real request by up to half and walk into a 413.
        """
        budget = max(1, int(self.cfg.alert_batch_max_bytes))
        ceiling = min(MAX_ALERTS_PER_REQUEST, max(1, int(self.cfg.alert_batch_size)))
        overhead = _ALERT_ENVELOPE_OVERHEAD
        chunk, total = [], overhead                # the enclosing envelope

        for row in rows:
            size = len(_json_compact(row.payload.get("body", {}))
                       .encode("utf-8")) + 1       # + one comma
            if chunk and (total + size > budget or len(chunk) >= ceiling):
                yield chunk
                chunk, total = [], overhead
            if not chunk and size + overhead > budget:
                # Cannot be split any further. Send it alone and let the platform
                # decide -- a 413 then fails just this row, not a whole batch.
                log.warning("alert row id=%s serializes to %d bytes, over the whole "
                            "%d-byte batch budget; sending it alone", row.id, size, budget)
                yield [row]
                continue
            chunk.append(row)
            total += size
        if chunk:
            yield chunk

    def _reject_request(self, rows, exc: ValidationError, result: dict) -> None:
        """The assembled request failed the official schema. Permanent: the
        same rows rebuild the same request on every retry. Marked `failed` with
        the reason so an operator sees it (invariant #7), never retried blind."""
        for row in rows:
            self.outbox.mark_failed(row.id, f"request invalid: {exc}")
            result["failed"] += 1
        log.error("refusing to send %d %s row(s): the assembled request fails the "
                  "UzCORE schema: %s", len(rows), rows[0].finding_type, exc)

    def _submit_single(self, row, result: dict) -> None:
        try:
            resp = self._post(row)
        except ValidationError as exc:
            self._reject_request([row], exc, result)
            return
        except requests.RequestException as exc:
            self.breaker.record_failure()
            self._retry_or_fail(row, f"network: {exc}")
            result["retried"] += 1
            return

        if resp.status_code in (200, 201, 202, 409):
            # 409 = server already has it (idempotent) → treat as delivered
            self.breaker.record_success()
            outcomes, failed = _bulk_outcomes(resp)
            uid = _finding_uid(row)
            delivered = True
            if outcomes is not None and uid is not None and uid in outcomes:
                delivered = outcomes[uid]
            elif outcomes is not None and len(outcomes) == 1:
                # One row in the request and one verdict back: it can only be
                # this row's, whatever id the platform chose to echo.
                delivered = next(iter(outcomes.values()))
            elif failed:
                # The platform reported a failure it did not attribute to an item.
                # With one row in the request, it can only be this one.
                delivered = False
            if delivered:
                self.outbox.mark_sent(row.id)
                result["sent"] += 1
                if row.finding_type == "incident_report":
                    # One line per case version, at INFO: which report, which
                    # status it carried, and what the platform said it did with
                    # it. Without this a delivered close is indistinguishable
                    # from one the platform ignored -- the row only says `sent`.
                    body = row.payload.get("body") or {}
                    log.info("incident delivered report_id=%s status_id=%s updated_at=%s "
                             "-> %s %s", body.get("report_id"),
                             (body.get("lifecycle") or {}).get("status_id"),
                             (body.get("lifecycle") or {}).get("updated_at"),
                             resp.status_code, _platform_action(resp, uid))
                else:
                    log.debug("delivered id=%s %s -> %s %s", row.id, row.finding_type,
                              resp.status_code, resp.text[:_LOG_EXCERPT])
            else:
                self.outbox.mark_failed(row.id, f"{resp.status_code} rejected: {resp.text}")
                result["failed"] += 1
                log.error("platform rejected id=%s key=%s inside a %s response: %s",
                          row.id, row.idempotency_key, resp.status_code, resp.text[:_LOG_EXCERPT])
        elif resp.status_code in _PERMANENT:
            self.outbox.mark_failed(row.id, f"{resp.status_code}: {resp.text}")
            result["failed"] += 1
            log.error("permanent reject id=%s key=%s -> %s", row.id, row.idempotency_key,
                      resp.text[:_LOG_EXCERPT])
        else:
            # 429 / 5xx / anything else → transient
            self._warn_if_route_missing(resp, row.finding_type, 1)
            self.breaker.record_failure()
            delay = self._retry_after(resp) or self._backoff(row.attempts)
            self._retry_or_fail(row, f"{resp.status_code}", delay)
            result["retried"] += 1

    def _submit_batch(self, rows, result: dict) -> None:
        """Deliver a chunk of alert rows in one request.

        Each row keeps its own outbox identity: on success every row is marked
        sent individually, so per-alert dedup and retry survive batching.
        """
        if len(rows) == 1:
            return self._submit_single(rows[0], result)   # no benefit; keeps error precision

        try:
            resp = self._post_batch(rows)
        except ValidationError as exc:
            # Items were validated at enqueue, so this is the envelope -- shared
            # by every row. Still re-tried one by one, so a single bad item
            # cannot take good ones with it.
            log.warning("batch of %d failed request validation; re-submitting "
                        "individually to isolate the cause", len(rows))
            for row in rows:
                self._submit_single(row, result)
            return
        except requests.RequestException as exc:
            self.breaker.record_failure()
            for row in rows:
                self._retry_or_fail(row, f"network: {exc}")
                result["retried"] += 1
            return

        if resp.status_code in (200, 201, 202, 409):
            self.breaker.record_success()
            outcomes, failed = _bulk_outcomes(resp)
            if outcomes is None and failed:
                # A failure count with no per-item detail: the response says some
                # member was rejected but not which. Same problem a 4xx poses, so
                # the same answer -- re-send row by row to find it.
                log.warning("batch of %d returned %s with failed_count=%d and no "
                            "per-item detail; re-submitting individually to isolate "
                            "the offending alert(s)", len(rows), resp.status_code, failed)
                for row in rows:
                    self._submit_single(row, result)
                return
            self._settle_batch(rows, outcomes, resp, result)
        elif resp.status_code in _PERMANENT:
            # The response says the batch was bad, not WHICH member. Re-submit one
            # at a time so a single malformed alert fails alone instead of taking
            # the other 99 with it (invariant #7: never drop a good finding).
            log.warning("batch of %d rejected %s; re-submitting individually to isolate "
                        "the offending alert(s)", len(rows), resp.status_code)
            for row in rows:
                self._submit_single(row, result)
        else:
            self._warn_if_route_missing(resp, rows[0].finding_type, len(rows))
            self.breaker.record_failure()
            delay = self._retry_after(resp) or self._backoff(rows[0].attempts)
            for row in rows:
                self._retry_or_fail(row, f"{resp.status_code}", delay)
                result["retried"] += 1

    def _settle_batch(self, rows, outcomes, resp, result: dict) -> None:
        """Mark each row of an accepted batch from the platform's per-item verdicts.

        Three cases, and only the first is the common one:
          * no per-item detail  -> the status covered the whole batch; all sent.
          * reported delivered  -> sent.
          * reported rejected   -> failed, with the response attached, so an
            operator sees WHICH alert the platform refused (invariant #7).
        A row the platform did not mention at all is retried rather than assumed:
        an unacknowledged alert is not a delivered one.
        """
        if outcomes is None:
            # One transaction for the whole batch: see mark_sent_many.
            self.outbox.mark_sent_many([r.id for r in rows])
            result["sent"] += len(rows)
            return

        for row in rows:
            uid = _finding_uid(row)
            verdict = outcomes.get(uid) if uid is not None else None
            if verdict is True or (uid is None and not outcomes):
                self.outbox.mark_sent(row.id)
                result["sent"] += 1
            elif verdict is False:
                self.outbox.mark_failed(row.id, f"rejected in batch: {resp.text}")
                result["failed"] += 1
                log.error("platform rejected alert uid=%s (outbox id=%s) inside an "
                          "otherwise accepted batch", uid, row.id)
            else:
                log.warning("alert uid=%s (outbox id=%s) was not acknowledged in the "
                            "batch response; retrying rather than assuming delivery",
                            uid, row.id)
                self._retry_or_fail(row, f"{resp.status_code}: unacknowledged in batch")
                result["retried"] += 1

    def _warn_if_route_missing(self, resp, finding_type: str, count: int) -> None:
        """A 404 is kept transient on purpose -- during a platform deploy the route
        can briefly disappear and the outbox should ride that out. The failure mode
        is that a genuinely wrong path looks identical: rows quietly accumulate as
        `pending` forever. Name the URL so an operator can tell the two apart."""
        if resp.status_code != 404:
            return
        endpoint = ENDPOINT_BY_FINDING_TYPE.get(finding_type)
        log.warning("404 from %s%s for %d %s row(s) -- retrying, but if base_url is "
                    "wrong these rows will sit pending indefinitely; check it against "
                    "the platform's address",
                    self.cfg.base_url.rstrip("/"), endpoint or "", count, finding_type)

    def _retry_or_fail(self, row, error: str, delay: Optional[float] = None) -> None:
        if row.attempts + 1 >= self.cfg.max_attempts:
            self.outbox.mark_failed(row.id, f"max attempts: {error}")
            log.error("giving up id=%s key=%s: %s", row.id, row.idempotency_key, error)
        else:
            self.outbox.mark_retry(row.id, error, delay if delay is not None else self._backoff(row.attempts))

    @staticmethod
    def _retry_after(resp) -> Optional[float]:
        val = resp.headers.get("Retry-After")
        if val is None:
            return None
        try:
            return float(val)
        except ValueError:
            return None
