"""Local admin UI for connector configuration.

Serves a single page plus a small JSON API so an operator can enter a tool's URL
and credentials, tick which telemetries to pull from it, test the connection and
enable it -- instead of hand-editing files and a systemd unit.

INVARIANT #8 says the connector never exposes an inbound interface *to the
platform*, and explicitly permits local listeners. This is the first listening
socket in production code, so the boundary is enforced rather than assumed:

  * it binds 127.0.0.1 by default and warns loudly on any other address,
  * every request needs a token, compared with hmac.compare_digest,
  * the token travels in a header, never a cookie, so there is no CSRF surface
    (a cross-origin page cannot set custom headers without a preflight, and no
    CORS headers are ever sent),
  * request bodies are capped -- BaseHTTPRequestHandler imposes no limit, so an
    unbounded Content-Length would be a trivial local DoS.

The API returns stored credentials, matching SOCFortress CoPilot's connector
model. That is a deliberate decision recorded in connector/store.py; the token
and the loopback bind are what make it defensible, which is why neither is
optional.

Stdlib only.
"""
from __future__ import annotations

import dataclasses
import errno
import hmac
import json
import logging
import os
import secrets
import socket
import sqlite3
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from .core import catalog
from .__init__ import __version__
from .models import SCHEMA_VERSION, RawEvent
from .schema import SchemaValidator
from .core.runtime import Config, Runtime
from .core.outbox import SqliteOutbox
from .core.store import (SECRET_SETTING_KEYS, SETTING_GROUPS, SETTING_LABELS,
                    ConfigStore, ConnectorRow)

log = logging.getLogger(__name__)

_UI_DIR = Path(__file__).resolve().parent / "ui"
_MAX_BODY = 256 * 1024          # generous for a config form, bounded on purpose
_TOKEN_HEADER = "X-Connector-Token"


class _Api:
    """The request handlers, independent of HTTP plumbing so tests can call them
    directly."""

    def __init__(self, cfg: Config, store: ConfigStore, service=None):
        self.cfg = cfg
        self.store = store
        # None when running `connector ui` standalone: the config surface works
        # without a collector, the control surface simply is not offered.
        self.service = service
        self._lock = threading.Lock()

    # ------------------------------------------------------------ read
    def catalog(self) -> Dict[str, Any]:
        return {"tools": catalog.to_json()}

    def connectors(self) -> Dict[str, Any]:
        with self._lock:
            out = []
            for row in self.store.list_connectors():
                item = row.to_json()
                item["telemetries"] = {t.telemetry: {"enabled": t.enabled}
                                       for t in self.store.telemetries(row.instance_id)}
                out.append(item)
            return {"connectors": out}

    def _outbox(self):
        """The outbox to read from.

        Prefers the running collector's -- SqliteOutbox is now safe to share
        across threads. Falls back to a short-lived one for `connector ui`,
        where there is no collector. Deliberately NOT a whole Runtime per
        request: that also built a SchemaValidator and a requests.Session, and
        `Runtime.close()` closes only the outbox, so every status poll leaked a
        Session.
        """
        if self.service is not None and self.service.runtime is not None:
            return self.service.runtime.outbox, False
        return SqliteOutbox(self.cfg.outbox_path), True

    def status(self) -> Dict[str, Any]:
        """Read-only view of what the collection loop has been doing."""
        outbox, disposable = self._outbox()
        try:
            stats = outbox.stats()
            stats.update(outbox.retention_stats())
            by_type = outbox.breakdown()
            by_instance = outbox.breakdown_by_instance()
            marks = outbox.watermarks()
        finally:
            if disposable:
                outbox.close()
        # `by_instance` is what makes a multi-org deployment operable: the
        # aggregate cannot answer "has Org B stopped delivering".
        out = {"outbox": stats, "by_type": by_type, "by_instance": by_instance,
               "watermarks": marks, "labels": self._instance_labels()}
        if self.service is not None:
            out["service"] = self.service.state()
        return out

    def _instance_labels(self) -> Dict[str, Any]:
        """instance id -> what to call it and which tool it is, for the UI."""
        with self._lock:
            return {r.instance_id: {"name": r.name, "tool_type": r.tool_type,
                                    "enabled": r.enabled}
                    for r in self.store.list_connectors()}

    def failed(self, limit: int = 200) -> Dict[str, Any]:
        outbox, disposable = self._outbox()
        try:
            return {"failed": outbox.failed_rows(limit)}
        finally:
            if disposable:
                outbox.close()

    def logs(self, after: int = 0, limit: int = 200) -> Dict[str, Any]:
        from .core import logbuffer

        buf = logbuffer.buffer()
        return {"logs": buf.tail(limit=limit, after=after) if buf else []}

    def audit(self) -> Dict[str, Any]:
        with self._lock:
            return {"audit": self.store.audit_log()}

    # --------------------------------------------------- declarative adapters
    def specs(self) -> Dict[str, Any]:
        from .adapters import plugins

        with self._lock:
            rows = self.store.list_specs()
        return {
            "specs": [{"tool_key": r["tool_key"], "enabled": r["enabled"],
                       "updated_at": r["updated_at"], "spec": r["spec"]}
                      for r in rows],
            # Python plugins are listed but not editable here: they are files a
            # sysadmin controls, and offering an edit box would imply the browser
            # can install code, which is exactly what must not be true.
            "plugins": [{"tool_key": k, "path": v} for k, v in plugins.loaded().items()],
        }

    def validate_spec(self, payload: Dict[str, Any]) -> tuple:
        """Check a pasted spec without saving it."""
        from .adapters import declarative

        try:
            spec = declarative.validate_spec(payload.get("spec"))
        except declarative.SpecError as exc:
            return 200, {"ok": False, "error": str(exc)}
        return 200, {"ok": True, "key": spec.key, "label": spec.label,
                     "finding_type": spec.finding_type,
                     "read_paths": spec.read_paths()}

    def preview_spec(self, payload: Dict[str, Any]) -> tuple:
        """Run a spec against ONE real record and return the body it produces.

        The single most useful thing in this whole flow. A spec that validates
        can still map the wrong field, and without a preview the first evidence
        of that is wrong data sitting on the national platform. Reading one page
        and mapping the first record is bounded work -- the same rule the probe
        follows.
        """
        from .adapters import declarative

        try:
            spec = declarative.validate_spec(payload.get("spec"))
        except declarative.SpecError as exc:
            return 200, {"ok": False, "error": str(exc)}

        sample = payload.get("sample")
        cfg = Config(**{f: getattr(self.cfg, f) for f in self.cfg.__dataclass_fields__})
        with self._lock:
            cfg.overlay_store(self.store)
        try:
            if sample is not None:
                # A pasted record needs no connection: this is the first thing an
                # author does, before the tool is configured at all, and
                # demanding a URL here would make the preview useless exactly
                # when it is most wanted.
                adapter = declarative.DeclarativeAdapter(
                    spec, declarative.RestSource("", spec.fetch),
                    tz_offset_hours=int(getattr(cfg, f"{spec.key}_tz_offset_hours", 0) or 0))
            else:
                adapter = declarative.DeclarativeAdapter.for_spec(spec, cfg)
                page = next(iter(adapter.source.pages()), None)
                if not page:
                    return 200, {"ok": False,
                                 "error": "the source returned no records to preview"}
                sample = page[0]
            source_id = declarative.dig(sample, spec.fetch["id_path"])
            if source_id is None:
                return 200, {"ok": False,
                             "error": f"the record has no {spec.fetch['id_path']!r}; "
                                      f"without it there is no stable key"}
            finding = adapter.to_finding(RawEvent(source_id=str(source_id), data=sample))
            payload_out = finding.to_payload()
            # The same validation the collector does. Showing an operator a body
            # the platform would reject, and calling it a preview, is worse than
            # showing nothing.
            SchemaValidator(self.cfg.schemas_dir).validate_payload(payload_out)
        except Exception as exc:                 # noqa: BLE001 - shown to the operator
            return 200, {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:600]}
        return 200, {"ok": True, "sample": sample, "payload": payload_out}

    def save_spec(self, payload: Dict[str, Any]) -> tuple:
        from .adapters import declarative
        from .adapters import plugins

        try:
            spec = declarative.validate_spec(payload.get("spec"))
        except declarative.SpecError as exc:
            return 400, {"error": str(exc)}
        enabled = bool(payload.get("enabled"))
        with self._lock:
            self.store.put_spec(spec.key, spec.doc, enabled=enabled)
            self.store.record("save_spec", spec.key,
                              "enabled" if enabled else "disabled")
            plugins.load_all(self.cfg, self.store)
        return 200, {"ok": True, "key": spec.key, "enabled": enabled}

    def delete_spec(self, tool_key: str) -> tuple:
        from .adapters import plugins

        with self._lock:
            if self.store.get_spec(tool_key) is None:
                return 404, {"error": "not found"}
            self.store.delete_spec(tool_key)
            self.store.record("delete_spec", tool_key, "")
            plugins.load_all(self.cfg, self.store)
        return 200, {"ok": True}

    # ---------------------------------------------------------- settings
    def get_settings(self) -> Dict[str, Any]:
        """Settings as two labelled groups, so the page renders real prose rather
        than raw field names in whatever order the tuple happens to be in."""
        with self._lock:
            stored = self.store.settings()
        groups = []
        for title, keys in SETTING_GROUPS:
            fields = []
            for key in keys:
                label, help_text = SETTING_LABELS.get(key, (key, ""))
                fields.append({"key": key, "label": label, "help": help_text,
                               "secret": key in SECRET_SETTING_KEYS,
                               "kind": ("password" if key in SECRET_SETTING_KEYS
                                        else "number" if key.endswith(("_seconds", "_days"))
                                        else "text")})
            groups.append({"title": title, "fields": fields})
        return {"settings": stored, "groups": groups,
                "secret_keys": sorted(SECRET_SETTING_KEYS)}

    def save_settings(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        values = payload.get("settings", payload)
        if not isinstance(values, dict):
            return 400, {"error": "expected an object of settings"}
        try:
            with self._lock:
                changed = self.store.set_settings(values)
        except ValueError as exc:
            return 400, {"error": str(exc)}
        # The Submitter captures base_url and the HMAC credentials at
        # construction, so the collector has to rebuild -- it notices via the
        # store revision, which includes settings.
        return 200, {"changed": changed}

    # ----------------------------------------------------------- control
    def control(self, action: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if self.service is None:
            return 409, {"error": "no collector in this process; run `connector serve`"}
        svc = self.service
        if action == "pause":
            svc.pause()
        elif action == "resume":
            svc.resume()
        elif action == "prune":
            svc.submit("prune")
        elif action == "collect":
            svc.collect_now(payload.get("instance_id") or payload.get("tool_type"),
                            payload.get("telemetry"))
        elif action == "redrive":
            ids = payload.get("ids")
            svc.submit("redrive", ids=[int(i) for i in ids] if ids else None)
        else:
            return 404, {"error": f"unknown action {action!r}"}
        with self._lock:
            self.store.record(f"control:{action}",
                              target=str(payload.get("tool_type") or ""),
                              detail=str(payload.get("telemetry") or ""))
        return 200, {"ok": True, "action": action, "state": svc.state()}

    # ----------------------------------------------------------- write
    def create(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        """Add a connector. Several of one tool is the point.

        The instance id is ASSIGNED, not asked for: it is identity, it fixes the
        key namespace for the life of the connector, and it can never be edited
        -- none of which an operator should have to reason about while adding a
        source. The admin UI sends no `instance_id` at all; the first connector
        of a tool takes the tool's own id (`soar`), and the rest are numbered
        (`soar-2`, `soar-3`), which is what makes a fresh install and an
        upgraded one derive identical names.

        `instance_id` is still honoured when supplied, because this is an API
        and a scripted deployment may want ids it chose. It is slugged and
        checked in that case -- it ends up in watermark rows, and it is the one
        field no later edit can correct.
        """
        tool_type = str(payload.get("tool_type") or "")
        tool = catalog.tool(tool_type)
        if tool is None:
            return 404, {"error": f"unknown tool type {tool_type!r}"}

        raw_id = str(payload.get("instance_id") or "")
        wanted = _slug(raw_id)
        if raw_id.strip() and not wanted:
            return 400, {"error": "an id must contain a letter or a digit"}
        # An id that is ANOTHER tool's key reads as that tool everywhere it is
        # shown -- in `connector status`, in `--instance`, in this connector's
        # watermark rows -- while belonging to something else. Cheap to refuse,
        # and it cannot be corrected later because the id is immutable.
        if wanted and wanted != tool_type and catalog.tool(wanted) is not None:
            return 400, {"error": f"{wanted!r} is the id of another tool; "
                                  f"choose something else"}

        with self._lock:
            # Machine identity: the id becomes this connector's key_prefix and
            # shows up in every watermark row it writes. So it is derived from
            # the TOOL, or supplied deliberately -- never from the display name,
            # which is the free-form label an operator renames at will.
            taken = {r.instance_id for r in self.store.list_connectors()}
            instance_id = wanted or _free_instance_id(tool_type, taken)
            if instance_id in taken:
                return 409, {"error": f"a connector with id {instance_id!r} "
                                      f"already exists"}
            # No name is a real answer: the id already distinguishes this
            # connector, and inventing "Updive SOAR (case management)" for the
            # second and third one makes three identical-looking cards. The UI
            # falls back to the id, which is unique by construction.
            row = ConnectorRow(
                tool_type=tool_type, instance_id=instance_id,
                name=str(payload.get("name") or "").strip(),
                options={f.key: f.default for f in tool.fields if not f.column},
            )
            saved = self.store.upsert(row)
            self.store.record("connector:create", instance_id, tool_type)
        return 201, saved.to_json()

    def _row_from_payload(self, tool, instance_id: str, payload: Dict[str, Any],
                          existing) -> Tuple[Any, list]:
        """Build a ConnectorRow from an admin-API payload. Persists nothing.

        Shared by `save` and `test` so that testing a connector exercises the
        SAME assembly the save would perform. They used to be written
        separately, which is how "Test connection" came to probe the stored row
        while the operator was looking at an unsaved form -- and then reported a
        client error about `.env` for a URL they had just typed in.

        Returns `(row, missing)`; `missing` is the required keys the payload did
        not supply, for the caller to turn into a 400.
        """
        options: Dict[str, Any] = {}
        columns: Dict[str, Any] = {}
        missing = []
        for f in tool.fields:
            raw = payload.get(f.key, payload.get("options", {}).get(f.key))
            if raw is None or raw == "":
                if f.required:
                    missing.append(f.key)
                # Absent optional field: fall through to the catalog default so
                # the stored row is complete rather than half-empty.
                raw = f.default if not f.column else raw
            value = _coerce(f.kind, raw)
            (columns if f.column else options)[f.key] = value

        # Columns are applied by NAME from the catalog, not by a hardcoded
        # list: a Field(column=True) whose key was not one of six known names
        # used to be computed and then silently dropped. Anything the row has no
        # column for falls back into options, so a tool can declare a credential
        # shape we did not anticipate.
        known = {f.name for f in dataclasses.fields(ConnectorRow)}
        for key, value in list(columns.items()):
            if key not in known:
                options[key] = columns.pop(key)
        columns["url"] = catalog.normalize_url(tool.key, str(columns.get("url") or ""))

        row = ConnectorRow(
            tool_type=tool.key,
            instance_id=instance_id,
            # A cleared name is a deliberate answer, not a missing one: the card
            # then shows the id, which is unique. Only an ABSENT key keeps
            # whatever was there.
            name=(str(payload["name"]).strip() if "name" in payload
                  else (existing.name if existing else "")),
            url=str(columns.get("url") or ""),
            username=str(columns.get("username") or ""),
            password=str(columns.get("password") or ""),
            api_key=str(columns.get("api_key") or ""),
            verify_tls=bool(columns.get("verify_tls", True)),
            ca_bundle=str(columns.get("ca_bundle") or ""),
            options=options,
            # Per-connector platform identity. Empty inherits the global
            # setting, which is what every upgraded connector does.
            org_id=str(payload.get("org_id") or "").strip(),
            hmac_key=str(payload.get("hmac_key")
                         if payload.get("hmac_key") is not None
                         else (existing.hmac_key if existing else "")).strip(),
            poll_interval_seconds=str(payload.get("poll_interval_seconds") or "").strip(),
            asset_poll_interval_seconds=str(
                payload.get("asset_poll_interval_seconds") or "").strip(),
            configured=True,
            enabled=bool(payload.get("enabled", existing.enabled if existing else False)),
        )
        return row, missing

    def _tool_for(self, instance_id: str, payload: Dict[str, Any]):
        """The catalog tool this request is about, and the stored row if any.

        An unsaved id addressed directly is the tool's own instance being
        configured for the first time -- the pre-multi-org flow, which must keep
        working so an upgraded deployment's UI and every scripted PUT behave the
        same as before.
        """
        existing = self.store.get(instance_id)
        tool_type = (existing.tool_type if existing
                     else str(payload.get("tool_type") or instance_id))
        return catalog.tool(tool_type), existing

    def save(self, instance_id: str, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        tool, existing_row = self._tool_for(instance_id, payload)
        if tool is None:
            return 404, {"error": f"unknown tool type for {instance_id!r}"}

        with self._lock:
            existing = self.store.get(instance_id)
            row, missing = self._row_from_payload(tool, instance_id, payload, existing)
            if missing:
                return 400, {"error": "missing required field(s)",
                             "fields": sorted(missing)}
            saved = self.store.upsert(row)
            for key, spec in (payload.get("telemetries") or {}).items():
                if key not in tool.telemetries:
                    return 400, {"error": f"unknown telemetry {key!r} for {tool.key}"}
                enabled = spec.get("enabled") if isinstance(spec, dict) else bool(spec)
                self.store.set_telemetry(instance_id, key, bool(enabled))
            # Audited because a connector row now holds a PLATFORM credential:
            # the detail says THAT it changed, never what it changed to.
            changed = "hmac_key changed" if (
                existing is None or existing.hmac_key != saved.hmac_key) else ""
            self.store.record("connector:save", instance_id, changed)
        return 200, saved.to_json()

    def delete(self, instance_id: str) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            if not self.store.delete(instance_id):
                return 404, {"error": "not found"}
            self.store.record("connector:delete", instance_id)
            return 200, {"deleted": True}

    def set_enabled(self, instance_id: str, enabled: bool) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            if not self.store.set_enabled(instance_id, enabled):
                return 404, {"error": "not found"}
            self.store.record(
                "connector:enable" if enabled else "connector:disable", instance_id)
            return 200, {"instance_id": instance_id, "enabled": enabled}

    def test(self, instance_id: str,
             payload: Optional[Dict[str, Any]] = None) -> Tuple[int, Dict[str, Any]]:
        """One cheap authenticated read against the tool.

        Probes what the OPERATOR IS LOOKING AT. With a payload -- what the form
        currently holds -- the row is assembled but not stored, so pressing Test
        before Save answers the question actually being asked. It used to probe
        the saved row, so a connector created and filled in but not yet saved
        was tested with an empty URL, and the client's own error ("set SOAR_URL
        in .env") sent the operator to a file instead of the field in front of
        them.

        Reuses the real clients rather than a parallel code path, so a green
        tick means the same construction the collector will do actually worked.
        Built from THIS connector's Config: with several instances of one tool,
        a probe assembled from the merged config would test whichever row
        happened to be applied last and report its result against all of them.
        """
        with self._lock:
            stored = self.store.get(instance_id)
            tool, _ = self._tool_for(instance_id, payload or {})
            if tool is None:
                return 404, {"error": "not found"}
            if payload:
                row, missing = self._row_from_payload(tool, instance_id, payload, stored)
                if missing:
                    # The same answer `save` gives, rather than letting the
                    # client raise about a credential it was never handed.
                    return 400, {"error": "missing required field(s)",
                                 "fields": sorted(missing)}
            elif stored is None:
                return 404, {"error": "not found"}
            else:
                row = stored

        base = Config(**{f: getattr(self.cfg, f) for f in self.cfg.__dataclass_fields__})
        for key, value in self.store.settings().items():
            if value != "" and key in base.__dataclass_fields__:
                setattr(base, key, value)
        cfg = base.for_instance(row)
        # Only a probe of the STORED settings may move the verified flag: the
        # green tick describes what the connector will actually run with, and
        # unsaved form values are not that.
        #
        # Compared, not inferred from whether a body was sent. That is what this
        # used to do -- and since the form ALWAYS sends one, `set_verified` was
        # never reached from a browser and the badge could not go green at all.
        record = (stored is not None
                  and _connection_fingerprint(row) == _connection_fingerprint(stored))
        try:
            detail = _probe(row.tool_type, cfg)
        except Exception as exc:                     # noqa: BLE001 - surfaced to operator
            message = f"{type(exc).__name__}: {exc}"[:500]
            if record:
                with self._lock:
                    self.store.set_verified(instance_id, False, message)
            log.info("test connection for %s failed: %s", instance_id, type(exc).__name__)
            return 200, {"ok": False, "error": message, "saved": record}
        if record:
            with self._lock:
                self.store.set_verified(instance_id, True, None)
        return 200, {"ok": True, "detail": detail, "saved": record}


def _connection_fingerprint(row) -> tuple:
    """The settings a probe actually exercises.

    Deliberately excludes `org_id`, `hmac_key` and the interval overrides:
    `verified` means "this connector can reach its source tool", and none of
    those reach the source. A pending edit to a platform credential must not
    invalidate a source test that genuinely passed.
    """
    return (row.url, row.username, row.password, row.api_key,
            bool(row.verify_tls), row.ca_bundle,
            json.dumps(row.options, sort_keys=True))


def _slug(text: str) -> str:
    """A connector id an operator can read in a watermark key.

    Restricted because it becomes a `key_prefix`, and therefore part of every
    watermark and cadence-stamp name this connector writes.
    """
    out = "".join(c if (c.isalnum() or c in "-_") else "-"
                  for c in text.strip().lower()).strip("-")
    while "--" in out:
        out = out.replace("--", "-")
    return out[:40]


def _free_instance_id(tool_type: str, taken) -> str:
    """The tool's own id for the first connector, then `<tool>-2`, `-3`...

    The first one matters: it is the id an upgraded deployment already has, so
    a connector added to a fresh install lands on the same names an upgraded
    install kept, and the two stay comparable.
    """
    if tool_type not in taken:
        return tool_type
    n = 2
    while f"{tool_type}-{n}" in taken:
        n += 1
    return f"{tool_type}-{n}"


def _coerce(kind: str, value: Any) -> Any:
    if kind == catalog.BOOL:
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if kind == catalog.NUMBER:
        # Via float() BOTH times. `int("30.0")` raises ValueError, so the old
        # version fell into the except and silently returned 0 for any integral
        # FLOAT -- including a catalog default like soar_timeout=30.0, which is
        # exactly what a newly added connector is seeded with. The connector
        # then built its client with timeout=0 and never collected anything,
        # reporting only "connect timeout cannot be <= 0" once per cycle.
        try:
            text = str(value).strip()
            if not text:
                return 0
            n = float(text)
            return int(n) if n.is_integer() else n
        except (TypeError, ValueError):
            return 0
    return "" if value is None else str(value)


def _probe(tool_type: str, cfg: Config) -> str:
    """Read-only reachability + credential check, delegated to the adapter.

    This used to be one hardcoded branch per tool, reaching into `adapter.client`
    and even a private `_login()`. A tool the UI had never heard of could not be
    tested at all -- which is most of the point of letting users add tools. Now
    the adapter answers for itself through the protocol's optional `probe()`.

    The rule `probe()` must honour is documented on the protocol: a BOUNDED
    number of requests. The clients paginate to exhaustion, so a probe that
    consumes a generator becomes a full extract of the source.
    """
    tool = catalog.tool(tool_type)
    if tool is None or not tool.telemetries:
        raise ValueError(f"unknown tool type {tool_type!r}")
    key = tool.probe_telemetry or next(iter(tool.telemetries))
    tel = tool.telemetries.get(key)
    if tel is None:
        raise ValueError(f"{tool_type} declares no probe telemetry {key!r}")

    adapter = tel.load().from_config(cfg)
    probe = getattr(adapter, "probe", None)
    if probe is None:
        raise ValueError(
            f"the {tool.label} adapter defines no probe(); it cannot be tested "
            f"from here. Add one -- it should make a single bounded request.")
    return probe()


def make_handler(api: _Api, token: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "uzcore-connector-ui"

        # -------------------------------------------------------- plumbing
        def _json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            # No CORS headers, ever: this API is same-origin only by design.
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _authed(self) -> bool:
            supplied = self.headers.get(_TOKEN_HEADER, "")
            return hmac.compare_digest(supplied, token)

        def _body(self) -> Optional[Dict[str, Any]]:
            try:
                length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                return None
            if length > _MAX_BODY:
                self._json(413, {"error": "request body too large"})
                return None
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, OSError):
                self._json(400, {"error": "invalid json"})
                return None

        def handle_one_request(self):
            """Never let a handler exception escape as a stderr traceback and a
            dropped socket. `database is locked` during a VACUUM is the realistic
            case, and the operator deserves a 503 that says so."""
            try:
                super().handle_one_request()
            except (BrokenPipeError, ConnectionResetError):
                pass
            except sqlite3.OperationalError as exc:
                log.warning("request failed against a busy database: %s", exc)
                try:
                    self._json(503, {"error": f"database busy: {exc}"})
                except Exception:               # noqa: BLE001
                    pass
            except Exception:                   # noqa: BLE001
                log.exception("unhandled error serving %s", self.path)
                try:
                    self._json(500, {"error": "internal error"})
                except Exception:               # noqa: BLE001
                    pass

        def log_message(self, fmt, *args):
            # Never the default stderr line: the query string could carry
            # anything an operator pasted into the URL bar.
            log.debug("ui %s", fmt % args)

        # ------------------------------------------------------------ GET
        def do_GET(self):
            if self.path in ("/", "/index.html"):
                return self._page()
            # Liveness: no token, and it must touch no SQLite, so a VACUUM
            # holding the outbox can never make the service look dead.
            if self.path == "/healthz":
                return self._json(200, {"status": "ok"})
            if not self.path.startswith("/api/"):
                return self._json(404, {"error": "not found"})
            if not self._authed():
                return self._json(401, {"error": "missing or invalid token"})
            path, _, query = self.path.partition("?")
            params = urllib.parse.parse_qs(query)

            def _int(name, default):
                try:
                    return int(params.get(name, [default])[0])
                except (TypeError, ValueError):
                    return default

            if path == "/api/catalog":
                return self._json(200, api.catalog())
            if path == "/api/connectors":
                return self._json(200, api.connectors())
            if path == "/api/status":
                return self._json(200, api.status())
            if path == "/api/settings":
                return self._json(200, api.get_settings())
            if path == "/api/logs":
                return self._json(200, api.logs(after=_int("after", 0),
                                                limit=_int("limit", 200)))
            if path == "/api/outbox/failed":
                return self._json(200, api.failed(limit=_int("limit", 200)))
            if path == "/api/audit":
                return self._json(200, api.audit())
            if path == "/api/specs":
                return self._json(200, api.specs())
            if path == "/api/version":
                return self._json(200, {"schema_version": SCHEMA_VERSION,
                                        "version": __version__})
            return self._json(404, {"error": "not found"})

        def _page(self) -> None:
            try:
                html = (_UI_DIR / "index.html").read_bytes()
            except OSError:
                return self._json(500, {"error": "ui assets missing"})
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            # The page builds its DOM with textContent and fetch(); nothing is
            # loaded from anywhere else, so lock that in.
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; "
                             "style-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(html)

        # ---------------------------------------------------- POST / PUT / DELETE
        def _route_write(self):
            parts = [p for p in self.path.split("/") if p]
            # api/connectors/<instance>[/<action>] -- the segment is a CONNECTOR
            # id, not a tool key. On a single-org deployment they are the same
            # string, which is what keeps existing URLs working.
            if len(parts) < 3 or parts[0] != "api" or parts[1] != "connectors":
                return None
            return parts[2], (parts[3] if len(parts) > 3 else None)

        def do_PUT(self):
            if not self._authed():
                return self._json(401, {"error": "missing or invalid token"})
            if self.path == "/api/settings":
                payload = self._body()
                if payload is None:
                    return
                return self._json(*api.save_settings(payload))
            route = self._route_write()
            if route is None:
                return self._json(404, {"error": "not found"})
            instance_id, action = route
            payload = self._body()
            if payload is None:
                return
            if action is None:
                return self._json(*api.save(instance_id, payload))
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._authed():
                return self._json(401, {"error": "missing or invalid token"})
            parts = [p for p in self.path.split("/") if p]
            if parts[:2] == ["api", "specs"]:
                payload = self._body()
                if payload is None:
                    return
                if len(parts) == 3 and parts[2] == "validate":
                    return self._json(*api.validate_spec(payload))
                if len(parts) == 3 and parts[2] == "preview":
                    return self._json(*api.preview_spec(payload))
                if len(parts) == 2:
                    return self._json(*api.save_spec(payload))
                return self._json(404, {"error": "not found"})
            if len(parts) == 3 and parts[:2] == ["api", "control"]:
                payload = self._body()
                if payload is None:
                    return
                return self._json(*api.control(parts[2], payload))
            if parts == ["api", "connectors"]:
                payload = self._body()
                if payload is None:
                    return
                return self._json(*api.create(payload))
            route = self._route_write()
            if route is None:
                return self._json(404, {"error": "not found"})
            instance_id, action = route
            payload = self._body()
            if payload is None:
                return
            if action == "test":
                # The body is the form's current values; an empty one means
                # "test what is stored", which is what a scripted call sends.
                return self._json(*api.test(instance_id, payload or None))
            if action == "enable":
                return self._json(*api.set_enabled(instance_id,
                                                   bool(payload.get("enabled"))))
            return self._json(404, {"error": "not found"})

        def do_DELETE(self):
            if not self._authed():
                return self._json(401, {"error": "missing or invalid token"})
            parts = [p for p in self.path.split("/") if p]
            if len(parts) == 3 and parts[:2] == ["api", "specs"]:
                return self._json(*api.delete_spec(parts[2]))
            route = self._route_write()
            if route is None:
                return self._json(404, {"error": "not found"})
            return self._json(*api.delete(route[0]))

    return Handler


def resolve_token(required: bool = False) -> str:
    """The admin token.

    `serve` REQUIRES it. A long-running service must not mint a new token on
    every restart -- and since the API serves stored credentials, including the
    platform HMAC key, starting without one at all is not something to make
    convenient.
    """
    token = os.environ.get("CONNECTOR_UI_TOKEN", "").strip()
    if token:
        return token
    if required:
        raise SystemExit(
            "CONNECTOR_UI_TOKEN is required for `connector serve`.\n"
            "The admin API serves stored credentials, so it is never started "
            "without one.\n"
            f"Generate one with:  export CONNECTOR_UI_TOKEN={secrets.token_urlsafe(24)}")
    return secrets.token_urlsafe(24)


DEFAULT_UI_HOST = "127.0.0.1"
DEFAULT_UI_PORT = 8770
# Loopback for the purpose of the warning. `::1` is here because a caller that
# passes it must not be told it is exposing anything -- but it is NOT in
# _NO_LOOKUP below: the server is AF_INET, so `::1` cannot actually be bound and
# resolve_bind refuses it with the IPv4-only message rather than later.
_LOOPBACK = ("127.0.0.1", "localhost", "::1")
_NO_LOOKUP = ("127.0.0.1", "localhost")


def resolve_bind(host: Optional[str] = None,
                 port: Optional[int] = None) -> Tuple[str, int]:
    """The listen address: explicit argument, else CONNECTOR_UI_HOST /
    CONNECTOR_UI_PORT, else loopback:8770.

    Bootstrap only, like CONNECTOR_UI_TOKEN -- deliberately NOT a Config field
    and not in the config store. Three reasons: this is the socket the admin UI
    is reached THROUGH, so a typo entered there locks the operator out of the
    only place to correct it; nothing re-binds a live socket, so a stored value
    would be the one setting needing a restart; and exposing stored credentials
    past loopback is a privilege decision that belongs in a root-owned file in
    /etc, not behind a web form.

    Raises SystemExit -- never ValueError. `Config.validate()` raising ValueError
    means "not configured yet" and idles the collector (see service.py), so a
    mistyped port must not also silence collection.
    """
    if host is None:
        # Empty means unset, as everywhere else: `CONNECTOR_UI_HOST=` on a
        # command line must not silently bind every interface.
        host = os.environ.get("CONNECTOR_UI_HOST", "").strip() or DEFAULT_UI_HOST
    if port is None:
        raw = os.environ.get("CONNECTOR_UI_PORT", "").strip()
        if raw:
            try:
                port = int(raw)
            except ValueError:
                raise SystemExit(f"CONNECTOR_UI_PORT={raw!r} is not a number.")
        else:
            port = DEFAULT_UI_PORT
    if not 1 <= port <= 65535:
        raise SystemExit(f"port {port} is out of range; use 1-65535.")

    # IPv4 only, and resolved here so a wrong address fails with a sentence
    # rather than a socket.gaierror traceback -- which, under Restart=always,
    # would otherwise repeat every RestartSec forever.
    if host not in _NO_LOOKUP:
        try:
            socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            raise SystemExit(
                f"cannot bind {host!r}: not an IPv4 address or resolvable name.\n"
                "Use the IPv4 address of the interface to listen on, 0.0.0.0 for "
                "all of them, or 127.0.0.1 for loopback only.")
    return host, port


def _warn_if_public(host: str) -> None:
    """Invariant #8: binding past loopback is permitted and is the operator's
    explicit choice -- but it is never silent."""
    if host in _LOOPBACK:
        return
    log.warning("BINDING %s, NOT LOOPBACK. This serves stored credentials -- "
                "including the platform HMAC key -- over plain HTTP to anyone who "
                "can reach the port and obtain the token. Put it behind a reverse "
                "proxy with TLS, or bind 127.0.0.1 and use an SSH tunnel.", host)


def bind_error(exc: OSError, host: str, port: int) -> str:
    """An operator-readable line for a bind that failed, for the CLI to print
    instead of a traceback."""
    if exc.errno == errno.EADDRNOTAVAIL:
        why = "that address is not configured on this host"
    elif exc.errno == errno.EADDRINUSE:
        why = "something is already listening there"
    elif exc.errno == errno.EACCES:
        why = ("permission denied -- a port below 1024 needs "
               "CAP_NET_BIND_SERVICE, and the service runs unprivileged")
    else:
        why = exc.strerror or str(exc)
    return f"cannot listen on {host}:{port}: {why}"


def build_server(cfg: Config, store: ConfigStore, host: str, port: int,
                 token: str, service=None) -> ThreadingHTTPServer:
    """The HTTP server, without running it -- so `serve` can block on it and
    `cmd_serve` can run it alongside the collector thread."""
    _warn_if_public(host)
    return ThreadingHTTPServer((host, port), make_handler(_Api(cfg, store, service), token))


def serve(cfg: Config, host: str = DEFAULT_UI_HOST, port: int = DEFAULT_UI_PORT,
          token: Optional[str] = None) -> None:
    store = ConfigStore(cfg.config_db_path)
    api = _Api(cfg, store)
    token = token or os.environ.get("CONNECTOR_UI_TOKEN") or secrets.token_urlsafe(24)
    generated = not os.environ.get("CONNECTOR_UI_TOKEN")

    _warn_if_public(host)

    try:
        srv = ThreadingHTTPServer((host, port), make_handler(api, token))
    except OSError as exc:
        store.close()
        raise SystemExit(bind_error(exc, host, port))
    print(f"connector admin UI  ->  http://{host}:{port}/")
    if generated:
        # Printed once, to the operator's terminal, never to the log stream.
        print(f"access token (set CONNECTOR_UI_TOKEN to keep it stable): {token}")
    print(f"config store: {Path(cfg.config_db_path).resolve()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        store.close()
