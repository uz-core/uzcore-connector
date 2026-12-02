"""Connector configuration store.

Holds what an operator configures through the admin UI: one row per source tool
(url, credentials, TLS posture, per-tool options) and one row per telemetry that
tool can produce. The runner reads this instead of argparse flags, so onboarding
a tool no longer means editing files and a systemd unit by hand.

WHY A SEPARATE DATABASE from the outbox, rather than two more tables in it:

  * `outbox_path` is itself a configuration value. Putting configuration inside
    the outbox makes reading the configuration depend on the configuration.
  * The outbox runs `VACUUM` and `wal_checkpoint(TRUNCATE)` on a daily timer
    against a file that is already tens of megabytes. Both take exclusive locks;
    a UI request landing mid-prune would block or fail.
  * `SqliteOutbox` keeps one autocommit connection bound to the thread that
    created it, with no busy timeout. A threaded web server needs its own.

CREDENTIALS ARE STORED IN CLEARTEXT, and the admin API returns them. This is a
deliberate decision (2026-08-20) to match SOCFortress CoPilot's connector model,
whose `/connectors` endpoint likewise returns `connector_password` verbatim. It
is a documented amendment to invariant #10, not an oversight. What keeps it
defensible lives elsewhere and must not be weakened:

    the DB file is created 0600, the admin API binds loopback only, and it
    requires a token on every request.

Anyone changing those three should revisit this decision rather than route
around it.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Bumped whenever the schema changes; `_migrate` walks from whatever the file
# reports up to this. The outbox has no such mechanism -- it relies on
# `CREATE TABLE IF NOT EXISTS`, which silently skips added columns -- so this is
# the first real migration path in the project. Do not copy the outbox pattern.
SCHEMA_VERSION = 5

_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS connectors (
    tool_type        TEXT PRIMARY KEY,      -- wazuh | soar | copilot
    name             TEXT NOT NULL,         -- operator-facing label
    url              TEXT NOT NULL DEFAULT '',
    username         TEXT NOT NULL DEFAULT '',
    password         TEXT NOT NULL DEFAULT '',
    api_key          TEXT NOT NULL DEFAULT '',
    verify_tls       INTEGER NOT NULL DEFAULT 1,
    ca_bundle        TEXT NOT NULL DEFAULT '',
    options_json     TEXT NOT NULL DEFAULT '{}',
    configured       INTEGER NOT NULL DEFAULT 0,
    verified         INTEGER NOT NULL DEFAULT 0,
    enabled          INTEGER NOT NULL DEFAULT 0,
    last_verified_at REAL,
    last_error       TEXT,
    created_at       REAL NOT NULL,
    updated_at       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS connector_telemetries (
    tool_type TEXT NOT NULL,
    telemetry TEXT NOT NULL,                 -- alerts | cases | assets
    enabled   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tool_type, telemetry)
);
"""

# v2: platform delivery settings, and an audit trail for changing them.
_SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL DEFAULT '',
    updated_at REAL NOT NULL
);

-- Who changed which setting, and when. Deliberately records only THAT a value
-- changed, never the value: this table exists because hmac_key -- the credential
-- authenticating this organisation to the national platform -- is editable from a
-- browser, and an audit log that copies the secret is a second copy of the secret.
CREATE TABLE IF NOT EXISTS audit (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     REAL NOT NULL,
    actor  TEXT NOT NULL DEFAULT 'ui',
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at DESC);

-- Declarative adapter specs, the tier that is safe to paste: data, never code.
-- Stored rather than kept on disk so they travel with the rest of the operator's
-- configuration, and so the UI can edit one without filesystem access.
-- Python plugins are deliberately NOT here -- they live in a directory a
-- sysadmin controls, because loading one is equivalent to granting shell access
-- as the connector user.
CREATE TABLE IF NOT EXISTS adapter_specs (
    tool_key   TEXT PRIMARY KEY,
    spec_json  TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    updated_at REAL NOT NULL
);
"""

# Platform/bootstrap fields the UI may manage. Everything else in Config stays
# file/env-only -- these are the ones an operator needs to onboard end-to-end.
SETTING_KEYS = (
    # National Platform -- the only three delivery settings there are.
    "base_url", "org_id", "hmac_key",
    # The data owner, for the sectoral-SOC relay model (the request org_id).
    "subject_org_id",
    # General.
    "poll_interval_seconds", "asset_poll_interval_seconds",
    "outbox_prune_interval_seconds", "outbox_retention_days",
    "outbox_max_rows_per_type",
    # Where operator-supplied Python adapters are loaded from.
    "plugins_dir",
)

# Rendered as two groups in the admin UI, in this order.
SETTING_GROUPS = (
    ("National Platform", ("base_url", "org_id", "hmac_key",
                           # Hidden from the UI: it is for the sectoral-SOC
                           # relay model (reporting on behalf of another org),
                           # which a single-org deployment never needs. It stays
                           # in SETTING_KEYS and falls back cleanly to org_id,
                           # so nothing breaks while it is unset -- and
                           # re-enabling it is uncommenting one line.
                           # "subject_org_id",
                           )),
    ("General", ("poll_interval_seconds", "asset_poll_interval_seconds",
                 "outbox_prune_interval_seconds", "outbox_retention_days",
                 "outbox_max_rows_per_type", "plugins_dir")),
)

# Labels and help for the settings page, so it stops rendering raw field names.
SETTING_LABELS = {
    "base_url": ("Platform URL", "Root of the national ingestion API, e.g. https://platform.example"),
    "org_id": ("Organization ID", "Your organization's UUID. Sent as x-org-id and as the org_id of every UzCORE request."),
    "hmac_key": ("HMAC key", "Shared secret that signs every request. Identifies this organization to the platform."),
    "subject_org_id": ("Subject organization ID", "Only when reporting on behalf of another org (sectoral SOC). Defaults to the Organization ID."),
    "poll_interval_seconds": ("Poll interval (seconds)", "How often every alert and case source is collected."),
    "asset_poll_interval_seconds": ("Asset snapshot interval (seconds)", "Asset inventories are a full estate scan and dedup per day, so this is deliberately slower. 86400 = daily."),
    "outbox_prune_interval_seconds": ("Retention sweep interval (seconds)", "How often delivered payloads are reclaimed. 86400 = daily."),
    "outbox_retention_days": ("Retention (days)", "Backstop for payloads left by an older version; a delivered payload is now dropped the moment the platform accepts it."),
    "outbox_max_rows_per_type": ("Max delivered rows kept", "Per connector, per finding type. A delivered row keeps only its dedup key, which stops a re-collected finding being sent twice. Case and asset sources are exempt -- they re-read the same records every cycle, so dropping their key would re-send them."),
    "plugins_dir": ("Plugins directory", "Filesystem path holding operator-written Python adapters, loaded at startup. Anything here runs with the connector's full privileges, so it is a directory a sysadmin controls -- adapters are never pasted into this UI."),
}

# Keys removed in earlier versions. Dropped on migration and warned about if
# they are still set in the environment, so an operator is not
# left wondering why an interval they configured has no effect.
RETIRED_SETTING_KEYS = (
    "ingest_url", "auth_mode", "soar_poll_interval_seconds",
    "soar_full_scan_interval_seconds", "copilot_asset_poll_interval_seconds",
    # UzCORE 1.0 (2026-10-08): the sender is the signing x-org-id, never a body
    # field, and the alert profile has no raw_data to curate.
    "sender_id", "alert_include_raw", "alert_raw_max_bytes", "alert_raw_redact_keys",
)

# Of those, the ones that must never be echoed into a log or an audit row.
SECRET_SETTING_KEYS = frozenset({"hmac_key"})

# `instance_id` is the PRIMARY KEY (schema v5); `tool_type` is now a plain
# indexed column, so one process can serve SEVERAL orgs -- two Wazuhs, three
# Updive SOARs -- each row carrying its own source credentials AND its own
# national-platform credential (`org_id` / `hmac_key`).
#
# What used to make that impossible is still true: `adapter.name` is a class
# attribute used both as the watermark key and as the first component of every
# idempotency key, so two instances of one tool would share a read position and
# dedup each other's findings. `key_prefix` is what separates them. It is
# assigned ONCE, at creation, from the instance id, and is never editable:
#
#   instance_id == tool_type  ->  key_prefix = ''          (the migrated row)
#   anything else             ->  key_prefix = '<id>/'
#
# The empty prefix is why the v4->v5 migration moves nothing: every watermark,
# cadence stamp and idempotency key of an existing deployment stays byte for
# byte what it was, which is what `connector preflight` proves. A second
# instance lives in a namespace nothing has ever used. See
# connector/core/instances.py for the one helper that applies it.


# Labels the UI wrote into `connectors.name` before v5 made the field
# operator-editable. A row still holding one of these was never named by a
# person, so the migration may safely refresh it to the current catalog label.
_MACHINE_WRITTEN_LABELS = frozenset({
    "SOAR (case management)",
    "Updive SOAR (case management)",
    "Wazuh Indexer",
    "SOCFortress CoPilot",
    "SOAR", "Wazuh", "CoPilot", "",
})


def _is_stale_label(name: str) -> bool:
    return (name or "").strip() in _MACHINE_WRITTEN_LABELS


def _catalog_tool(tool_type: str):
    """Lazy, because `core.catalog` must keep importing nothing from the package
    (docs/architecture.md layering rule 2) and this module is imported by it."""
    from . import catalog
    return catalog.tool(tool_type)


def derive_key_prefix(tool_type: str, instance_id: str) -> str:
    """The namespace every derived name of this connector lives in.

    Empty for the tool's own instance, so an existing deployment's watermarks,
    cadence stamps and idempotency keys do not move. See the block comment
    above; `connector/core/instances.py` is what applies the result.
    """
    return "" if instance_id == tool_type else f"{instance_id}/"


@dataclass
class ConnectorRow:
    tool_type: str
    # Identity of THIS configured connector. Defaults to the tool key, which is
    # what the v4->v5 migration writes, so a single-org deployment keeps every
    # derived name it already has.
    instance_id: str = ""
    # Derived from instance_id at creation and then frozen -- `upsert` never
    # updates it. See the block comment above.
    key_prefix: str = ""
    # Per-instance national-platform credential. Empty means "inherit the
    # global settings row", which is what every migrated connector does.
    org_id: str = ""
    hmac_key: str = ""
    # Cadence overrides. Empty means "inherit the global interval".
    poll_interval_seconds: str = ""
    asset_poll_interval_seconds: str = ""
    name: str = ""
    url: str = ""
    username: str = ""
    password: str = ""
    api_key: str = ""
    verify_tls: bool = True
    ca_bundle: str = ""
    options: Dict[str, Any] = field(default_factory=dict)
    configured: bool = False
    verified: bool = False
    enabled: bool = False
    last_verified_at: Optional[float] = None
    last_error: Optional[str] = None
    created_at: float = 0.0
    updated_at: float = 0.0

    def __post_init__(self) -> None:
        # An unqualified row is the tool's own instance. This is what keeps
        # every pre-v5 caller -- and every existing test -- correct unchanged.
        if not self.instance_id:
            self.instance_id = self.tool_type
        if not self.key_prefix:
            self.key_prefix = derive_key_prefix(self.tool_type, self.instance_id)

    def to_json(self) -> Dict[str, Any]:
        """Wire form for the admin API. Credentials included -- see the module
        docstring; the control is access to the API, not omission here."""
        return {
            "tool_type": self.tool_type, "instance_id": self.instance_id,
            "key_prefix": self.key_prefix,
            "org_id": self.org_id, "hmac_key": self.hmac_key,
            "poll_interval_seconds": self.poll_interval_seconds,
            "asset_poll_interval_seconds": self.asset_poll_interval_seconds,
            "name": self.name, "url": self.url,
            "username": self.username, "password": self.password,
            "api_key": self.api_key, "verify_tls": self.verify_tls,
            "ca_bundle": self.ca_bundle, "options": self.options,
            "configured": self.configured, "verified": self.verified,
            "enabled": self.enabled, "last_verified_at": self.last_verified_at,
            "last_error": self.last_error, "updated_at": self.updated_at,
        }


@dataclass
class TelemetryRow:
    instance_id: str
    telemetry: str
    enabled: bool = False
    # The catalog tool this instance is an instance OF. Empty when the caller
    # only asked about one connector and already knows.
    tool_type: str = ""


def _row_to_connector(r: sqlite3.Row) -> ConnectorRow:
    try:
        options = json.loads(r["options_json"] or "{}")
    except (TypeError, ValueError):
        options = {}
    return ConnectorRow(
        tool_type=r["tool_type"], instance_id=r["instance_id"],
        key_prefix=r["key_prefix"], org_id=r["org_id"], hmac_key=r["hmac_key"],
        poll_interval_seconds=r["poll_interval_seconds"],
        asset_poll_interval_seconds=r["asset_poll_interval_seconds"],
        name=r["name"], url=r["url"],
        username=r["username"], password=r["password"], api_key=r["api_key"],
        verify_tls=bool(r["verify_tls"]), ca_bundle=r["ca_bundle"],
        options=options if isinstance(options, dict) else {},
        configured=bool(r["configured"]), verified=bool(r["verified"]),
        enabled=bool(r["enabled"]), last_verified_at=r["last_verified_at"],
        last_error=r["last_error"], created_at=r["created_at"],
        updated_at=r["updated_at"],
    )


class ConfigStore:
    """SQLite-backed connector configuration."""

    def __init__(self, path: str):
        self.path = path
        fresh = not os.path.exists(path)
        # `check_same_thread=False` + an internal lock, because the admin UI is a
        # ThreadingHTTPServer: every request arrives on a new thread, and SQLite
        # connections are otherwise pinned to their creating thread. The lock is
        # what makes that safe, so every method below must take it -- serialising
        # a config store costs nothing and callers cannot then get it wrong.
        # busy_timeout covers the other axis: two PROCESSES touch this file, the
        # UI writing while the collection daemon reads.
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, isolation_level=None, timeout=5.0,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        if fresh:
            # Before anything is written to it. The file holds credentials in
            # cleartext, so the permission bits are load-bearing.
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        self._migrate()

    def _migrate(self) -> None:
        current = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if current >= SCHEMA_VERSION:
            return
        if current < 1:
            self._conn.executescript(_SCHEMA_V1)
        if current < 2:
            self._conn.executescript(_SCHEMA_V2)
        if current < 3:
            # Settings that no longer exist. `overlay_store` already skips keys
            # that are not Config fields, so these were inert -- but a settings
            # table holding knobs nothing reads is a trap for the next operator
            # who edits one and waits for something to happen.
            self._conn.executemany("DELETE FROM settings WHERE key=?",
                                   [(k,) for k in RETIRED_SETTING_KEYS])
            # Per-telemetry interval column: written by the UI, never read by any
            # cadence decision. Cadence is now two global knobs.
            cols = {r[1] for r in
                    self._conn.execute("PRAGMA table_info(connector_telemetries)")}
            if "poll_interval_seconds" in cols:
                self._conn.executescript("""
                    CREATE TABLE connector_telemetries_v3 (
                        tool_type TEXT NOT NULL,
                        telemetry TEXT NOT NULL,
                        enabled   INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (tool_type, telemetry)
                    );
                    INSERT INTO connector_telemetries_v3(tool_type, telemetry, enabled)
                        SELECT tool_type, telemetry, enabled FROM connector_telemetries;
                    DROP TABLE connector_telemetries;
                    ALTER TABLE connector_telemetries_v3 RENAME TO connector_telemetries;
                """)
        if current < 4:
            # Additive: the table above is CREATE TABLE IF NOT EXISTS and this
            # one is new, so the executescript at v1 already made it on a fresh
            # DB. Nothing to move -- there were no specs before v4.
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS adapter_specs (
                    tool_key   TEXT PRIMARY KEY,
                    spec_json  TEXT NOT NULL,
                    enabled    INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL
                );
            """)
        if current < 5:
            self._migrate_v5()
        self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    def _migrate_v5(self) -> None:
        """One connector row per (tool, org) instead of one per tool.

        The primary key moves from `tool_type` to `instance_id`, which SQLite
        can only do by rebuilding the table. Existing rows become the tool's own
        instance -- `instance_id = tool_type`, `key_prefix = ''` -- so nothing
        an operator has already collected changes identity. `org_id` and
        `hmac_key` are left EMPTY on purpose: empty means "inherit the global
        settings row", so a single-org deployment keeps delivering with exactly
        the credential it had before anyone opens the UI.
        """
        self._conn.executescript("""
            CREATE TABLE connectors_v5 (
                instance_id      TEXT PRIMARY KEY,
                tool_type        TEXT NOT NULL,
                key_prefix       TEXT NOT NULL DEFAULT '',
                name             TEXT NOT NULL,
                url              TEXT NOT NULL DEFAULT '',
                username         TEXT NOT NULL DEFAULT '',
                password         TEXT NOT NULL DEFAULT '',
                api_key          TEXT NOT NULL DEFAULT '',
                verify_tls       INTEGER NOT NULL DEFAULT 1,
                ca_bundle        TEXT NOT NULL DEFAULT '',
                options_json     TEXT NOT NULL DEFAULT '{}',
                org_id           TEXT NOT NULL DEFAULT '',
                hmac_key         TEXT NOT NULL DEFAULT '',
                poll_interval_seconds       TEXT NOT NULL DEFAULT '',
                asset_poll_interval_seconds TEXT NOT NULL DEFAULT '',
                configured       INTEGER NOT NULL DEFAULT 0,
                verified         INTEGER NOT NULL DEFAULT 0,
                enabled          INTEGER NOT NULL DEFAULT 0,
                last_verified_at REAL,
                last_error       TEXT,
                created_at       REAL NOT NULL,
                updated_at       REAL NOT NULL
            );
            INSERT INTO connectors_v5(instance_id, tool_type, key_prefix, name, url,
                username, password, api_key, verify_tls, ca_bundle, options_json,
                configured, verified, enabled, last_verified_at, last_error,
                created_at, updated_at)
              SELECT tool_type, tool_type, '', name, url, username, password,
                     api_key, verify_tls, ca_bundle, options_json, configured,
                     verified, enabled, last_verified_at, last_error,
                     created_at, updated_at
              FROM connectors;
            DROP TABLE connectors;
            ALTER TABLE connectors_v5 RENAME TO connectors;
            CREATE INDEX IF NOT EXISTS idx_connectors_tool ON connectors(tool_type);

            CREATE TABLE connector_telemetries_v5 (
                instance_id TEXT NOT NULL,
                telemetry   TEXT NOT NULL,
                enabled     INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (instance_id, telemetry)
            );
            INSERT INTO connector_telemetries_v5(instance_id, telemetry, enabled)
              SELECT tool_type, telemetry, enabled FROM connector_telemetries;
            DROP TABLE connector_telemetries;
            ALTER TABLE connector_telemetries_v5 RENAME TO connector_telemetries;
        """)
        # `name` becomes operator-editable in v5. Until now the UI force-set it
        # to the catalog label on every save, so anything in there is a machine
        # -written label, not a choice -- refreshing the ones that still match a
        # built-in label is how the SOAR relabel reaches an existing deployment.
        for row in self._conn.execute(
                "SELECT instance_id, tool_type, name FROM connectors").fetchall():
            tool = _catalog_tool(row[1])
            if tool is not None and row[2] != tool.label and _is_stale_label(row[2]):
                self._conn.execute("UPDATE connectors SET name=? WHERE instance_id=?",
                                   (tool.label, row[0]))

    # ------------------------------------------------------------------ read
    def get(self, instance_id: str) -> Optional[ConnectorRow]:
        """One configured connector. For a single-org deployment the instance id
        IS the tool key, so `get("soar")` keeps meaning what it always did."""
        with self._lock:
            r = self._conn.execute("SELECT * FROM connectors WHERE instance_id=?",
                                   (instance_id,)).fetchone()
            return _row_to_connector(r) if r else None

    def instances_of(self, tool_type: str) -> List[ConnectorRow]:
        """Every configured instance of one catalog tool."""
        with self._lock:
            return [_row_to_connector(r) for r in self._conn.execute(
                "SELECT * FROM connectors WHERE tool_type=? ORDER BY instance_id",
                (tool_type,))]

    def list_connectors(self) -> List[ConnectorRow]:
        with self._lock:
            return [_row_to_connector(r) for r in
                    self._conn.execute(
                        "SELECT * FROM connectors ORDER BY tool_type, instance_id")]

    def telemetries(self, instance_id: str) -> List[TelemetryRow]:
        with self._lock:
            return [TelemetryRow(r["instance_id"], r["telemetry"], bool(r["enabled"]))
                    for r in self._conn.execute(
                        "SELECT * FROM connector_telemetries WHERE instance_id=? "
                        "ORDER BY telemetry", (instance_id,))]

    def enabled_telemetries(self) -> List[TelemetryRow]:
        """Every (instance, telemetry) the runner should collect this cycle.

        Both the connector AND the telemetry must be enabled: disabling a
        connector turns off everything under it without losing which telemetries
        were ticked, so re-enabling restores the operator's selection.
        """
        with self._lock:
            return [TelemetryRow(r["instance_id"], r["telemetry"], True,
                                 tool_type=r["tool_type"])
                    for r in self._conn.execute(
                        "SELECT t.instance_id, t.telemetry, c.tool_type "
                        "FROM connector_telemetries t "
                        "JOIN connectors c ON c.instance_id = t.instance_id "
                        "WHERE t.enabled=1 AND c.enabled=1 "
                        "ORDER BY c.tool_type, t.instance_id, t.telemetry")]

    def settings(self) -> Dict[str, str]:
        """Platform delivery settings as a plain dict."""
        with self._lock:
            return {k: v for k, v in
                    self._conn.execute("SELECT key, value FROM settings")}

    def set_settings(self, values: Dict[str, Any], actor: str = "ui") -> int:
        """Upsert platform settings, recording an audit entry per real change.

        Unknown keys raise rather than being ignored: this table can hold the
        national HMAC credential, so a typo that silently writes a row nobody
        reads is not an acceptable failure mode.
        """
        changed = 0
        now = time.time()
        with self._lock:
            existing = self.settings()
            for key, value in values.items():
                if key not in SETTING_KEYS:
                    raise ValueError(f"unknown setting {key!r}")
                text = "" if value is None else str(value)
                if existing.get(key) == text:
                    continue
                self._conn.execute(
                    "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                    " updated_at=excluded.updated_at", (key, text, now))
                self._audit(actor, "set_setting", key,
                            "cleared" if not text else
                            ("set" if key in SECRET_SETTING_KEYS else text[:200]))
                changed += 1
        return changed

    def _audit(self, actor: str, action: str, target: str = "", detail: str = "") -> None:
        self._conn.execute(
            "INSERT INTO audit(at, actor, action, target, detail) VALUES (?,?,?,?,?)",
            (time.time(), actor[:60], action[:60], target[:120], detail[:500]))

    def record(self, action: str, target: str = "", detail: str = "",
               actor: str = "ui") -> None:
        """Audit an operator action (enable, delete, redrive, pause...)."""
        with self._lock:
            self._audit(actor, action, target, detail)

    def audit_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return [{"at": r["at"], "actor": r["actor"], "action": r["action"],
                     "target": r["target"], "detail": r["detail"]}
                    for r in self._conn.execute(
                        "SELECT * FROM audit ORDER BY at DESC LIMIT ?", (limit,))]

    def revision(self) -> str:
        """A cheap fingerprint of the whole configuration.

        The loop memoizes adapters for the process lifetime (CoPilot's
        `from_config` performs a password login, so rebuilding every cycle would
        mean ~1440 logins/day). That cache is keyed on this, so saving a
        credential in the UI invalidates it instead of the daemon quietly
        continuing to use the old one until someone restarts it.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT COALESCE(MAX(updated_at), 0), COUNT(*) FROM connectors").fetchone()
            tele = self._conn.execute(
                "SELECT COUNT(*) FROM connector_telemetries WHERE enabled=1").fetchone()
            # Settings are in the fingerprint too: editing hmac_key must make the
            # service rebuild its Runtime, or it keeps signing with the old key.
            sett = self._conn.execute(
                "SELECT COALESCE(MAX(updated_at), 0), COUNT(*) FROM settings").fetchone()
            # And specs: editing one changes what an adapter emits, so a cached
            # adapter built from the old spec must not survive the save.
            spec = self._conn.execute(
                "SELECT COALESCE(MAX(updated_at), 0), COUNT(*) FROM adapter_specs"
            ).fetchone()
            return (f"{row[0]:.6f}:{row[1]}:{tele[0]}:{sett[0]:.6f}:{sett[1]}"
                    f":{spec[0]:.6f}:{spec[1]}")

        # ----------------------------------------------------------------- write

    # ------------------------------------------------------- adapter specs
    def list_specs(self, enabled_only: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            sql = ("SELECT tool_key, spec_json, enabled, updated_at FROM adapter_specs"
                   + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY tool_key")
            return [{"tool_key": r[0], "spec": json.loads(r[1]), "enabled": bool(r[2]),
                     "updated_at": r[3]} for r in self._conn.execute(sql)]

    def get_spec(self, tool_key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute(
                "SELECT tool_key, spec_json, enabled, updated_at FROM adapter_specs"
                " WHERE tool_key=?", (tool_key,)).fetchone()
        if r is None:
            return None
        return {"tool_key": r[0], "spec": json.loads(r[1]), "enabled": bool(r[2]),
                "updated_at": r[3]}

    def put_spec(self, tool_key: str, spec: Dict[str, Any], enabled: bool = False) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO adapter_specs(tool_key, spec_json, enabled, updated_at)"
                " VALUES (?,?,?,?) ON CONFLICT(tool_key) DO UPDATE SET"
                " spec_json=excluded.spec_json, enabled=excluded.enabled,"
                " updated_at=excluded.updated_at",
                (tool_key, json.dumps(spec, sort_keys=True), int(enabled), time.time()))

    def delete_spec(self, tool_key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM adapter_specs WHERE tool_key=?", (tool_key,))

    def upsert(self, row: ConnectorRow) -> ConnectorRow:
        """Create or update one connector instance.

        `tool_type` and `key_prefix` are deliberately absent from the UPDATE
        clause: both are identity. Letting an operator re-point a saved
        connector at another tool, or edit its prefix, would silently orphan
        every watermark and idempotency key already written under it.
        """
        with self._lock:
            now = time.time()
            existing = self.get(row.instance_id)
            created = existing.created_at if existing else now
            self._conn.execute(
                "INSERT INTO connectors(instance_id, tool_type, key_prefix, name, url,"
                " username, password, api_key, verify_tls, ca_bundle, options_json,"
                " org_id, hmac_key, poll_interval_seconds, asset_poll_interval_seconds,"
                " configured, verified, enabled,"
                " last_verified_at, last_error, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(instance_id) DO UPDATE SET"
                "   name=excluded.name, url=excluded.url, username=excluded.username,"
                "   password=excluded.password, api_key=excluded.api_key,"
                "   verify_tls=excluded.verify_tls, ca_bundle=excluded.ca_bundle,"
                "   options_json=excluded.options_json, configured=excluded.configured,"
                "   org_id=excluded.org_id, hmac_key=excluded.hmac_key,"
                "   poll_interval_seconds=excluded.poll_interval_seconds,"
                "   asset_poll_interval_seconds=excluded.asset_poll_interval_seconds,"
                "   enabled=excluded.enabled, updated_at=excluded.updated_at,"
                # A credential change invalidates any previous verification: the
                # green tick must never outlive the thing it was testing.
                "   verified=CASE WHEN excluded.url=connectors.url"
                "                  AND excluded.username=connectors.username"
                "                  AND excluded.password=connectors.password"
                "                  AND excluded.api_key=connectors.api_key"
                "             THEN connectors.verified ELSE 0 END",
                (row.instance_id, row.tool_type, row.key_prefix, row.name, row.url,
                 row.username, row.password, row.api_key, int(row.verify_tls),
                 row.ca_bundle, json.dumps(row.options, ensure_ascii=False),
                 row.org_id, row.hmac_key, str(row.poll_interval_seconds or ""),
                 str(row.asset_poll_interval_seconds or ""),
                 int(row.configured), int(row.verified), int(row.enabled),
                 row.last_verified_at, row.last_error, created, now),
            )
            saved = self.get(row.instance_id)
            assert saved is not None
            return saved

    def delete(self, instance_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM connectors WHERE instance_id=?",
                                     (instance_id,))
            self._conn.execute("DELETE FROM connector_telemetries WHERE instance_id=?",
                               (instance_id,))
            return bool(cur.rowcount)

    def set_enabled(self, instance_id: str, enabled: bool) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE connectors SET enabled=?, updated_at=? WHERE instance_id=?",
                (int(enabled), time.time(), instance_id))
            return bool(cur.rowcount)

    def set_verified(self, instance_id: str, ok: bool, error: Optional[str] = None) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE connectors SET verified=?, last_verified_at=?, last_error=?,"
                " updated_at=? WHERE instance_id=?",
                (int(ok), time.time(), (error or "")[:1000] or None, time.time(),
                 instance_id))

    def set_telemetry(self, instance_id: str, telemetry: str, enabled: bool) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO connector_telemetries(instance_id, telemetry, enabled)"
                " VALUES (?,?,?)"
                " ON CONFLICT(instance_id, telemetry) DO UPDATE SET"
                "   enabled=excluded.enabled",
                (instance_id, telemetry, int(enabled)))
            self._conn.execute("UPDATE connectors SET updated_at=? WHERE instance_id=?",
                               (time.time(), instance_id))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
