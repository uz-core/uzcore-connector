"""Suite-wide test isolation: keep the suite away from the operator's real data.

THE IMPORTANT ONE, and why this file exists at all. Two incidents shaped it:

  * `Config.load` used to call `_load_dotenv()`, which read the repo's `.env`
    into the process environment. That file held the REAL platform credentials,
    so any test that built a Runtime and flushed signed findings with the live
    HMAC key and POSTed them to the production ingestion API. That is exactly
    what happened while writing `test_service.py`.
  * When `.env` and `config.json` support was removed (2026-09-03), the
    `test_service` fixture -- which had been passing its temp paths through a
    written `config.json` -- silently fell back to the DEFAULTS, which are
    `connector-outbox.db` and `connector-config.db` RELATIVE TO THE CWD. The
    suite runs from the repo root, so it wrote 61 rows into the live outbox and
    overwrote the operator's saved connector.

Both were the same shape: a test reached the developer's own deployment because
nothing structurally stopped it. So there are two guards here, and the second
does not depend on any fixture remembering anything:

  1. every test starts with the `CONNECTOR_*` overrides pointing at a temp
     directory, so `Config.load()` can never resolve to the repo's files;
  2. opening either live database FAILS the test, wherever the path came from.

`CLAUDE.md` says "No network calls in unit tests". This keeps that structural
rather than a convention nobody can verify.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

# The operator's real databases. Nothing in the suite may open these.
_LIVE_DBS = {
    (REPO / "connector-outbox.db").resolve(),
    (REPO / "connector-config.db").resolve(),
}

# DELETED, not blanked: `Config.load` treats an empty string as "not set", but
# deleting is unambiguous, and these are the only way a developer's shell can
# now reach a test process.
_PREFIXED_ENV = (
    "CONNECTOR_BASE_URL", "CONNECTOR_ORG_ID", "CONNECTOR_HMAC_KEY",
    "CONNECTOR_SUBJECT_ORG_ID", "CONNECTOR_SENDER_ID",
    "CONNECTOR_SOAR_URL", "CONNECTOR_SOAR_KEY",
    "CONNECTOR_WAZUH_URL", "CONNECTOR_WAZUH_USERNAME", "CONNECTOR_WAZUH_PASSWORD",
    "CONNECTOR_COPILOT_URL", "CONNECTOR_COPILOT_USERNAME",
    "CONNECTOR_COPILOT_PASSWORD", "CONNECTOR_COPILOT_CUSTOMER_CODE",
    "CONNECTOR_ALERT_MAX_PER_CYCLE", "CONNECTOR_SOAR_ALERT_BACKFILL_BATCH",
    "CONNECTOR_PLUGINS_DIR",
    # Not credentials, but the same hazard: these decide where the admin UI
    # listens, so a developer's shell must not reach the bind tests either.
    "CONNECTOR_UI_HOST", "CONNECTOR_UI_PORT",
)


@pytest.fixture(autouse=True)
def _no_live_credentials(monkeypatch, tmp_path):
    for name in _PREFIXED_ENV:
        monkeypatch.delenv(name, raising=False)
    # Point the bootstrap paths somewhere disposable. A fixture that forgets to
    # pass its own path now lands here rather than on the developer's outbox.
    monkeypatch.setenv("CONNECTOR_OUTBOX_PATH", str(tmp_path / "default-outbox.db"))
    monkeypatch.setenv("CONNECTOR_CONFIG_DB_PATH", str(tmp_path / "default-config.db"))


@pytest.fixture(autouse=True)
def _never_touch_the_live_databases(monkeypatch):
    """Fail loudly if anything opens the operator's real databases.

    Independent of the redirect above on purpose: that one only covers paths
    that came through `Config.load`, and the incident it is named for came
    through a default nobody passed.
    """
    from connector.core.outbox import SqliteOutbox
    from connector.core.store import ConfigStore

    for cls in (SqliteOutbox, ConfigStore):
        original = cls.__init__

        def guarded(self, path, *a, _orig=original, **kw):
            if Path(path).resolve() in _LIVE_DBS:
                raise AssertionError(
                    f"test tried to open the LIVE database {path!r}. Pass a "
                    f"tmp_path; see tests/conftest.py.")
            return _orig(self, path, *a, **kw)

        monkeypatch.setattr(cls, "__init__", guarded)
