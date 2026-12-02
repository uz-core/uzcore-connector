"""Unit tests for the outbox's per-adapter watermark storage -- the state
that lets `run --loop` resume from where it left off across restarts."""
from __future__ import annotations

from pathlib import Path

from connector.core.outbox import SqliteOutbox


def test_get_watermark_returns_none_when_absent(tmp_path: Path):
    outbox = SqliteOutbox(str(tmp_path / "outbox.db"))
    try:
        assert outbox.get_watermark("wazuh") is None
    finally:
        outbox.close()


def test_set_then_get_watermark_roundtrip(tmp_path: Path):
    outbox = SqliteOutbox(str(tmp_path / "outbox.db"))
    try:
        outbox.set_watermark("wazuh", "2026-07-01T00:00:00+00:00")
        assert outbox.get_watermark("wazuh") == "2026-07-01T00:00:00+00:00"
    finally:
        outbox.close()


def test_set_watermark_upserts_on_second_call(tmp_path: Path):
    outbox = SqliteOutbox(str(tmp_path / "outbox.db"))
    try:
        outbox.set_watermark("wazuh", "2026-07-01T00:00:00+00:00")
        outbox.set_watermark("wazuh", "2026-07-02T00:00:00+00:00")
        assert outbox.get_watermark("wazuh") == "2026-07-02T00:00:00+00:00"
    finally:
        outbox.close()


def test_watermark_is_independent_per_adapter_name(tmp_path: Path):
    outbox = SqliteOutbox(str(tmp_path / "outbox.db"))
    try:
        outbox.set_watermark("wazuh", "2026-07-01T00:00:00+00:00")
        outbox.set_watermark("file-incident", "2026-06-01T00:00:00+00:00")
        assert outbox.get_watermark("wazuh") == "2026-07-01T00:00:00+00:00"
        assert outbox.get_watermark("file-incident") == "2026-06-01T00:00:00+00:00"
    finally:
        outbox.close()


def test_watermark_survives_reopen(tmp_path: Path):
    path = str(tmp_path / "outbox.db")
    outbox = SqliteOutbox(path)
    outbox.set_watermark("wazuh", "2026-07-01T00:00:00+00:00")
    outbox.close()

    reopened = SqliteOutbox(path)
    try:
        assert reopened.get_watermark("wazuh") == "2026-07-01T00:00:00+00:00"
    finally:
        reopened.close()
