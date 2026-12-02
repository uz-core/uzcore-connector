"""Unit tests for Runtime.ingest's watermark tracking and resolve_since's
precedence logic -- the core pieces `run --loop` depends on. No network:
Runtime/Submitter are constructed but flush()/submitter.run_once() are never
called here, so nothing hits the network."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, Optional

import pytest

from connector.adapters import ocsf
from connector.models import Finding, FindingType, RawEvent, stable_idempotency_key
from connector.core.runtime import Config, Runtime

REPO = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO / "connector" / "schemas"


def _finding(source_id: str, observed_at: str, valid: bool = True) -> Finding:
    body: Dict[str, object] = ocsf.detection_finding(
        time_ms=1782900000000, severity_id=ocsf.SEVERITY_HIGH,
        product={"name": "fake"}, finding_uid=source_id, title=f"finding {source_id}")
    if not valid:
        del body["severity_id"]  # required field -- makes payload schema-invalid
    return Finding(
        finding_type=FindingType.ALERT,
        body=body,
        idempotency_key=stable_idempotency_key("fake", source_id),
        observed_at=observed_at,
        connector_name="fake",
        connector_version="0.1.0",
    )


class FakeAdapter:
    """Test double: each raw event maps to either a Finding or a raised exception."""
    name = "fake"
    finding_type = FindingType.ALERT

    def __init__(self, outcomes: Dict[str, object]):
        # outcomes: source_id -> Finding | Exception
        self._outcomes = outcomes

    def collect(self, since: Optional[str]) -> Iterable[RawEvent]:
        return [RawEvent(source_id=sid, data={}) for sid in self._outcomes]

    def to_finding(self, raw: RawEvent) -> Finding:
        outcome = self._outcomes[raw.source_id]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _make_runtime(tmp_path: Path) -> Runtime:
    cfg = Config(
        base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key", outbox_path=str(tmp_path / "outbox.db"),
        schemas_dir=str(SCHEMAS_DIR),
    )
    return Runtime(cfg)


def test_ingest_tracks_chronological_max_observed_at(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    try:
        # e2's string sorts *after* e3's string lexicographically ("...T23..." > "...T20...")
        # even though e3 (20:00 UTC) is chronologically later than e2 (18:00 UTC == 23:00+05:00).
        adapter = FakeAdapter({
            "e1": _finding("e1", "2026-07-01T10:00:00+00:00"),
            "e2": _finding("e2", "2026-07-01T23:00:00+05:00"),  # 18:00 UTC
            "e3": _finding("e3", "2026-07-01T20:00:00+00:00"),  # 20:00 UTC -- true latest
        })

        result = rt.ingest(adapter)

        assert result["max_observed_at"] == "2026-07-01T20:00:00+00:00"
    finally:
        rt.close()


def test_ingest_advances_past_schema_invalid_record(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    try:
        adapter = FakeAdapter({
            "valid": _finding("valid", "2026-07-01T10:00:00+00:00", valid=True),
            "invalid": _finding("invalid", "2026-07-02T10:00:00+00:00", valid=False),
        })

        result = rt.ingest(adapter)

        assert result["rejected"] == 1
        assert result["enqueued"] == 1
        assert result["max_observed_at"] == "2026-07-02T10:00:00+00:00"
    finally:
        rt.close()


def test_ingest_does_not_advance_past_to_finding_failure(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    try:
        adapter = FakeAdapter({
            "valid": _finding("valid", "2026-07-01T10:00:00+00:00"),
            "broken": KeyError("missing field"),
        })

        result = rt.ingest(adapter)

        assert result["rejected"] == 1
        assert result["enqueued"] == 1
        # "broken" has no observed_at to advance past -- watermark stays at "valid"'s.
        assert result["max_observed_at"] == "2026-07-01T10:00:00+00:00"
    finally:
        rt.close()


def test_resolve_since_uses_watermark_when_present(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    try:
        rt.outbox.set_watermark("x", "2026-01-01T00:00:00+00:00")

        since = rt.resolve_since("x", "2020-01-01T00:00:00+00:00")

        assert since == "2026-01-01T00:00:00+00:00"
    finally:
        rt.close()


def test_resolve_since_falls_back_to_cli_since_when_no_watermark(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    try:
        since = rt.resolve_since("x", "2020-01-01T00:00:00+00:00")

        assert since == "2020-01-01T00:00:00+00:00"
    finally:
        rt.close()


def test_resolve_since_falls_back_to_now_when_neither(tmp_path: Path):
    rt = _make_runtime(tmp_path)
    try:
        since = rt.resolve_since("x", None)

        parsed = datetime.fromisoformat(since)
        assert abs(datetime.now(timezone.utc) - parsed) < timedelta(seconds=5)
    finally:
        rt.close()


def test_cold_start_point_is_kept_until_the_first_event(tmp_path: Path):
    """Without a watermark every cycle used to pick a NEW "now", so anything
    between two cycles was skipped (FortiSIEM 2026-11-24: 0 alerts for hours).
    The first "now" is kept until a real watermark exists."""
    rt = _make_runtime(tmp_path)
    try:
        first = rt.resolve_since("x", None)
        assert rt.resolve_since("x", None) == first        # not a new "now" each cycle
        assert rt.resolve_since("x", "2020-01-01T00:00:00+00:00") == \
            "2020-01-01T00:00:00+00:00"                     # --since still wins
        rt.outbox.set_watermark("x", "2026-01-01T00:00:00+00:00")
        assert rt.resolve_since("x", None) == "2026-01-01T00:00:00+00:00"
    finally:
        rt.close()


def test_cold_start_points_are_per_adapter(tmp_path: Path):
    """Two instances must not share a start point (key_prefix scoping)."""
    rt = _make_runtime(tmp_path)
    try:
        a = rt.resolve_since("a/x", None)
        rt.outbox.set_watermark("b/x:coldstart", "2020-01-01T00:00:00+00:00")
        assert rt.resolve_since("b/x", None) == "2020-01-01T00:00:00+00:00"
        assert rt.resolve_since("a/x", None) == a
    finally:
        rt.close()


def test_cold_start_warns_that_it_is_tail_only(tmp_path, caplog):
    """A cold start at *now* collects nothing on a quiet source, which looks
    identical to a broken connector. It has to say so."""
    rt = Runtime(Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key", schemas_dir=str(SCHEMAS_DIR),
                        outbox_path=str(tmp_path / "outbox.db")))
    try:
        with caplog.at_level("WARNING"):
            since = rt.resolve_since("soar-alerts", None)
        assert since
        assert "no watermark" in caplog.text and "--since" in caplog.text

        caplog.clear()
        with caplog.at_level("WARNING"):
            rt.resolve_since("soar-alerts", "2026-07-01T00:00:00Z")
        assert caplog.text == ""          # --since given: nothing to warn about

        rt.outbox.set_watermark("soar-alerts", "2026-07-30T00:00:00Z")
        caplog.clear()
        with caplog.at_level("WARNING"):
            assert rt.resolve_since("soar-alerts", None) == "2026-07-30T00:00:00Z"
        assert caplog.text == ""          # resuming: nothing to warn about
    finally:
        rt.close()
