"""Adapters written as data, not code.

A declarative spec is a JSON document describing how to read a REST source and
how to map its records onto a national finding. It is executed by
`DeclarativeAdapter`, which implements the same `SourceAdapter` protocol as the
hand-written adapters -- so everything downstream (validation, the outbox, HMAC
delivery, batching, retry) is byte-for-byte the same code path.

WHY DATA AND NOT CODE
A spec is safe to paste into the browser. It cannot import, open files, spawn
processes, or reach anything but the source URL it declares, because it never
becomes Python: every operation it can request is a name looked up in
`TRANSFORMS` below, an allow-list this module owns. Python plugins exist for
what a spec cannot express (see `connector/plugins.py`), and those are installed
by a sysadmin on the filesystem, never pasted -- pasted Python would be code
execution as the connector user, in a process holding the platform HMAC key.

WHAT IT DELIBERATELY CANNOT EXPRESS
Measured against the hand-written adapters, mapping-as-data covers the fetch
loop and most of the field mapping, and none of these:

  * timestamp REPAIRS -- the SOAR's `first_seen_at` correction is a
    validate -> re-parse -> re-validate loop, not a mapping;
  * cross-record AGGREGATION -- min/max/count over child records;
  * size-budgeted raw CURATION -- dropping whole branches and re-serialising,
    which cannot be a string truncation or `raw_data` stops parsing;
  * anything needing a second request per record.

Those need a plugin. Claiming otherwise would produce specs that look right and
emit subtly wrong bodies, which is worse than not supporting them.

THE CHANGE FINGERPRINT IS DERIVED, NOT DECLARED
The one thing here that a human author reliably gets wrong. For a source whose
records mutate, re-collection must re-deliver a record when -- and only when --
something that reaches the body changed. Too narrow and edits are silently
dropped (invariant #7); too wide and every cycle re-sends everything. It is not
a judgement call: it is exactly the set of source paths the mapping reads, which
this module can compute from the spec because the mapping is data. See
`Spec.read_paths`.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field as dc_field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from ..adapters import lib as adapterlib
from ..core import catalog
from ..adapters import ocsf
from ..models import Finding, FindingType, RawEvent, stable_idempotency_key

log = logging.getLogger(__name__)

SPEC_VERSION = 1


# --- paths -----------------------------------------------------------------

_INDEX_RE = re.compile(r"^\[(\d+)\]$")


def dig(obj: Any, path: str) -> Any:
    """Read a dotted path. `a.b`, `a.[0].b`, missing -> None.

    Never raises: a source that omits a field is ordinary, and a spec should not
    be able to kill a collect cycle by naming one.
    """
    cur = obj
    if not path:
        return cur
    for part in path.split("."):
        if cur is None:
            return None
        m = _INDEX_RE.match(part)
        if m:
            idx = int(m.group(1))
            if not isinstance(cur, (list, tuple)) or idx >= len(cur):
                return None
            cur = cur[idx]
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


# --- transforms ------------------------------------------------------------
# The complete vocabulary a spec may invoke. Adding a name here is a deliberate
# decision to expose that behaviour to untrusted documents; there is no escape
# hatch, no eval, and no import by name.

def _t_lower(v, ctx):  return str(v).lower() if v is not None else None
def _t_upper(v, ctx):  return str(v).upper() if v is not None else None
def _t_strip(v, ctx):  return str(v).strip() if v is not None else None
def _t_str(v, ctx):    return str(v) if v is not None else None
def _t_bool(v, ctx):   return bool(v) if v is not None else None


def _t_int(v, ctx):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _t_float(v, ctx):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _t_normalize_host(v, ctx):
    """THE JOIN KEY. Adapters may not reimplement it -- see adapterlib."""
    return adapterlib.normalize_host(v)


def _t_epoch_ms(v, ctx):
    return ocsf.epoch_ms(v, ctx.get("tz_offset_hours", 0))


def _t_tz_offset_minutes(v, ctx):
    return ocsf.tz_offset_minutes(v, ctx.get("tz_offset_hours", 0))


def _t_iso_utc(v, ctx):
    dt = adapterlib.parse_dt(v, ctx.get("tz_offset_hours", 0))
    return dt.isoformat().replace("+00:00", "Z") if dt else None


def _t_ip_observable_type(v, ctx):
    return adapterlib.ip_observable_type(str(v)) if v else None


def _t_ip_scope(v, ctx):
    return adapterlib.ip_scope(str(v)) if v else None


def _t_ip_version(v, ctx):
    return adapterlib.ip_version(str(v)) if v else None


def _t_unique(v, ctx):
    if not isinstance(v, (list, tuple)):
        return v
    out, seen = [], set()
    for item in v:
        k = json.dumps(item, sort_keys=True, default=str)
        if k not in seen:
            seen.add(k)
            out.append(item)
    return out


def _t_join_comma(v, ctx):
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v if x is not None) or None
    return str(v) if v is not None else None


def _t_count(v, ctx):
    return len(v) if isinstance(v, (list, tuple, dict, str)) else None


TRANSFORMS: Dict[str, Callable[[Any, Dict[str, Any]], Any]] = {
    "lower": _t_lower, "upper": _t_upper, "strip": _t_strip,
    "str": _t_str, "int": _t_int, "float": _t_float, "bool": _t_bool,
    "normalize_host": _t_normalize_host,
    "epoch_ms": _t_epoch_ms, "tz_offset_minutes": _t_tz_offset_minutes,
    "iso_utc": _t_iso_utc,
    "ip_observable_type": _t_ip_observable_type,
    "ip_scope": _t_ip_scope, "ip_version": _t_ip_version,
    "unique": _t_unique, "join_comma": _t_join_comma, "count": _t_count,
}


# --- rules -----------------------------------------------------------------

def apply_rule(rule: Dict[str, Any], record: Any, ctx: Dict[str, Any]) -> Any:
    """Evaluate one mapping rule against one source record.

    Order is fixed and total: read -> enum -> transforms -> default -> clamp.
    `default` applies to a MISSING value, never to a present-but-falsy one; a
    severity of 0 and an absent severity mean different things, and collapsing
    them is how a spec silently reports every unknown record as Informational.
    """
    if "concat" in rule:
        # Several source locations feeding ONE list field. Common enough to be
        # worth expressing -- observables and data sources are almost never in a
        # single place -- and impossible to fake with a single path.
        merged: List[Any] = []
        for sub in rule["concat"]:
            got = apply_rule(sub, record, ctx)
            if got is None:
                continue
            merged.extend(got if isinstance(got, (list, tuple)) else [got])
        value = merged or None
    elif "const" in rule:
        value = rule["const"]
    elif "paths" in rule:                       # first path that yields non-None
        value = None
        for p in rule["paths"]:
            value = dig(record, p)
            if value is not None:
                break
    else:
        value = dig(record, rule.get("path", ""))

    if "enum" in rule and value is not None:
        table = rule["enum"]
        key = str(value).strip().lower()
        value = table.get(key, table.get(str(value), rule.get("enum_default")))

    if "list_of" in rule:
        items = value if isinstance(value, (list, tuple)) else ([] if value is None else [value])
        sub = rule["list_of"]
        out = []
        for item in items:
            got = apply_rule(sub, item, ctx)
            if got is not None and got != {} and got != []:
                out.append(got)
        value = out or None

    elif "fields" in rule:                      # build an object from sub-rules
        based = "path" in rule or "paths" in rule
        if based and value is None:
            # The source location is absent, so there is no object here. Without
            # this the constant sub-rules still fire and the body gains a
            # phantom entry -- an observable with a name and a type but no
            # value, which is worse than an omission because it looks like data.
            return rule.get("default")
        base = value if based else record
        flat = {k: apply_rule(r, base, ctx) for k, r in rule["fields"].items()}
        # Dotted keys nest, so a spec can express the shapes OCSF actually uses
        # (`technique.uid`, not `technique_uid`) without a rule per level.
        value = _nest({k: v for k, v in flat.items() if v is not None}) or None

    for name in rule.get("transforms", []):
        if value is None:
            break
        value = TRANSFORMS[name](value, ctx)

    if value is None and "default" in rule:
        value = rule["default"]

    if isinstance(value, str):
        limit = rule.get("max_len")
        if limit:
            value = value[:limit]
        if not value:
            value = None
    return value


def _rule_paths(rule: Dict[str, Any], acc: List[str], prefix: str = "") -> None:
    """Every source path a rule reads, as paths from the RECORD ROOT.

    A rule that names a container stops there: hashing `raw_payload.host`
    already covers everything beneath it, so recursing into the sub-rules would
    add nothing. It would also add something wrong -- sub-rules under `list_of`
    or a based `fields` are relative to the ITEM, not the record, so
    `technique_id` read from the root is None for every record and contributes a
    constant to the hash while looking like real coverage.
    """
    base = ""
    if "concat" in rule:
        for sub in rule["concat"]:
            _rule_paths(sub, acc, prefix)
        return
    if "paths" in rule:
        for p in rule["paths"]:
            if p:
                acc.append(prefix + p)
        base = rule["paths"][0]
    elif "path" in rule:
        if rule["path"]:
            acc.append(prefix + rule["path"])
        base = rule["path"]

    # Only recurse when the sub-rules read from where we already are -- i.e. the
    # rule named no container of its own.
    if "fields" in rule and not base:
        for r in rule["fields"].values():
            _rule_paths(r, acc, prefix)


# --- the spec --------------------------------------------------------------

_RULE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "path": {"type": "string"},
        "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1},
        "const": {},
        "default": {},
        "enum": {"type": "object"},
        "enum_default": {},
        "transforms": {"type": "array",
                       "items": {"type": "string", "enum": sorted(TRANSFORMS)}},
        "max_len": {"type": "integer", "minimum": 1},
        "list_of": {"$ref": "#/$defs/rule"},
        "concat": {"type": "array", "items": {"$ref": "#/$defs/rule"}, "minItems": 1},
        "fields": {"type": "object", "additionalProperties": {"$ref": "#/$defs/rule"}},
    },
}

META_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["spec_version", "key", "label", "telemetry", "fetch", "map"],
    "additionalProperties": False,
    "$defs": {"rule": _RULE_SCHEMA},
    "properties": {
        "spec_version": {"type": "integer", "enum": [SPEC_VERSION]},
        # Reaches store rows, watermark keys and the UI. Keep it boring.
        "key": {"type": "string", "pattern": "^[a-z][a-z0-9_-]{1,31}$"},
        "label": {"type": "string", "minLength": 1, "maxLength": 80},
        "description": {"type": "string", "maxLength": 400},
        "telemetry": {
            "type": "object",
            "required": ["key", "label", "finding_type"],
            "additionalProperties": False,
            "properties": {
                "key": {"type": "string", "pattern": "^[a-z][a-z0-9_-]{1,31}$"},
                "label": {"type": "string", "minLength": 1, "maxLength": 80},
                "finding_type": {"type": "string",
                                 "enum": ["alert", "incident_report", "asset_inventory"]},
                "mode": {"type": "string",
                         "enum": ["incremental", "full_scan", "snapshot"]},
                "cadence_field": {"type": "string",
                                  "enum": ["poll_interval_seconds",
                                           "asset_poll_interval_seconds"]},
                "help": {"type": "string", "maxLength": 400},
            },
        },
        "fetch": {
            "type": "object",
            "required": ["path", "id_path"],
            "additionalProperties": False,
            "properties": {
                "path": {"type": "string"},          # appended to the configured URL
                "method": {"type": "string", "enum": ["GET", "POST"]},
                "items_path": {"type": "string"},    # where the array lives in the body
                "id_path": {"type": "string"},       # the source's own stable id
                "time_path": {"type": "string"},     # what `since` compares against
                "auth": {
                    "type": "object",
                    "required": ["style"],
                    "additionalProperties": False,
                    "properties": {
                        "style": {"type": "string",
                                  "enum": ["none", "bearer", "basic", "header", "query"]},
                        "name": {"type": "string"},  # header/query parameter name
                    },
                },
                "pagination": {
                    "type": "object",
                    "required": ["style"],
                    "additionalProperties": False,
                    "properties": {
                        "style": {"type": "string",
                                  "enum": ["none", "page", "offset", "cursor"]},
                        "param": {"type": "string"},
                        "size_param": {"type": "string"},
                        "cursor_path": {"type": "string"},
                        "start": {"type": "integer"},
                        "max_pages": {"type": "integer", "minimum": 1},
                    },
                },
                # How the source narrows to new records. All four exist among the
                # hand-written adapters, and the right one is a CORRECTNESS
                # property of the source, not a preference:
                #   server_param       the API filters (cheapest, and exact)
                #   client_filter      we fetch all and drop old ones
                #   client_early_stop  results are newest-first; stop at the first
                #                      old record (only valid if truly ordered)
                #   ignored            the source mutates records without moving
                #                      any timestamp, so a filter would silently
                #                      drop exactly the edits we exist to report
                "since": {
                    "type": "object",
                    "required": ["style"],
                    "additionalProperties": False,
                    "properties": {
                        "style": {"type": "string",
                                  "enum": ["server_param", "client_filter",
                                           "client_early_stop", "ignored"]},
                        "param": {"type": "string"},
                    },
                },
                "params": {"type": "object", "additionalProperties": {"type": "string"}},
            },
        },
        "body_builder": {"type": "string", "enum": ["ocsf_detection_finding", "direct"]},
        "map": {"type": "object", "minProperties": 1,
                "additionalProperties": {"$ref": "#/$defs/rule"}},
        "product_name": {"type": "string", "maxLength": 80},
    },
}


class SpecError(ValueError):
    """A spec that cannot be accepted. The message is shown to the operator."""


@dataclass
class Spec:
    doc: Dict[str, Any]

    @property
    def key(self) -> str: return self.doc["key"]
    @property
    def label(self) -> str: return self.doc["label"]
    @property
    def telemetry(self) -> Dict[str, Any]: return self.doc["telemetry"]
    @property
    def fetch(self) -> Dict[str, Any]: return self.doc["fetch"]
    @property
    def map(self) -> Dict[str, Any]: return self.doc["map"]
    @property
    def finding_type(self) -> str: return self.telemetry["finding_type"]
    @property
    def mode(self) -> str: return self.telemetry.get("mode", "incremental")

    def read_paths(self) -> List[str]:
        """Every source path the mapping reads, sorted and deduplicated.

        This -- not a hand-written list -- is what the change fingerprint hashes.
        A field that cannot reach the body cannot move the fingerprint, and a
        field that can, always does. Both directions matter: the first stops
        every cycle re-sending unchanged records, the second stops edits being
        dropped in silence.
        """
        acc: List[str] = []
        for rule in self.map.values():
            _rule_paths(rule, acc)
        return sorted(set(acc))

    def fingerprint(self, record: Any) -> str:
        values = [[p, dig(record, p)] for p in self.read_paths()]
        blob = json.dumps(values, sort_keys=True, default=str, separators=(",", ":"))
        return hashlib.sha256(blob.encode()).hexdigest()[:16]


def validate_spec(doc: Any) -> Spec:
    """Parse and check a spec. Raises SpecError with an operator-readable message."""
    import jsonschema

    if isinstance(doc, (str, bytes)):
        try:
            doc = json.loads(doc)
        except json.JSONDecodeError as e:
            raise SpecError(f"not valid JSON: {e}") from None
    if not isinstance(doc, dict):
        raise SpecError("a spec must be a JSON object")
    try:
        jsonschema.validate(doc, META_SCHEMA)
    except jsonschema.ValidationError as e:
        where = "/".join(str(p) for p in e.absolute_path) or "(root)"
        raise SpecError(f"{where}: {e.message}") from None

    spec = Spec(doc)
    if catalog.is_built_in(spec.key):
        raise SpecError(
            f"{spec.key!r} is a built-in tool. A spec taking that key would "
            f"inherit the built-in's stored credentials; choose another key.")

    # A rule must actually read something, or it is a typo that silently maps to
    # null forever.
    for name, rule in spec.map.items():
        if not ({"path", "paths", "const", "fields", "concat"} & set(rule)):
            raise SpecError(f"map/{name}: needs one of path, paths, const or fields")

    if spec.mode == "full_scan" and spec.fetch.get("since", {}).get("style", "ignored") != "ignored":
        raise SpecError(
            "telemetry.mode 'full_scan' means the source mutates records without "
            "moving a timestamp, so fetch.since.style must be 'ignored' -- any "
            "filter would drop exactly the edits full_scan exists to report.")

    since = spec.fetch.get("since", {})
    if since.get("style") == "server_param" and not since.get("param"):
        raise SpecError("fetch.since: style 'server_param' needs a param name")
    if since.get("style") in ("client_filter", "client_early_stop") and not spec.fetch.get("time_path"):
        raise SpecError(f"fetch.since: style {since['style']!r} needs fetch.time_path "
                        "to compare against")
    if spec.fetch.get("pagination", {}).get("style") == "cursor" \
            and not spec.fetch["pagination"].get("cursor_path"):
        raise SpecError("fetch.pagination: style 'cursor' needs a cursor_path")
    return spec


# --- fetching --------------------------------------------------------------

class RestSource:
    """The one HTTP client a declarative spec can drive.

    A spec chooses a path, a page style and an auth style; it cannot choose a
    host per request, a method beyond GET/POST, or any header not derived from
    its declared auth. `max_pages` is a hard stop, not a suggestion: an API that
    ignores its own paging parameter otherwise turns one collect cycle into an
    unbounded loop -- which is exactly how "Test connection" once became a full
    extract of the alert index.
    """

    def __init__(self, base_url: str, fetch: Dict[str, Any], *, secret: str = "",
                 username: str = "", verify: Any = True, timeout: int = 30,
                 page_size: int = 100):
        self.base_url = (base_url or "").rstrip("/")
        self.fetch = fetch
        self.secret, self.username = secret, username
        self.verify, self.timeout, self.page_size = verify, timeout, page_size

    def _session(self):
        import requests

        s = requests.Session()
        auth = self.fetch.get("auth", {"style": "none"})
        style = auth.get("style", "none")
        if style == "bearer":
            s.headers["Authorization"] = f"Bearer {self.secret}"
        elif style == "basic":
            s.auth = (self.username, self.secret)
        elif style == "header":
            s.headers[auth.get("name") or "X-API-Key"] = self.secret
        return s

    def _items(self, body: Any) -> List[Dict[str, Any]]:
        items = dig(body, self.fetch.get("items_path", "")) if self.fetch.get("items_path") else body
        if isinstance(items, dict):
            items = [items]
        return [i for i in (items or []) if isinstance(i, dict)]

    def pages(self, extra: Optional[Dict[str, Any]] = None) -> Iterable[List[Dict[str, Any]]]:
        """Yield one list of records per request, honouring the declared paging."""
        import requests

        url = self.base_url + self.fetch["path"]
        method = self.fetch.get("method", "GET")
        page_cfg = self.fetch.get("pagination", {"style": "none"})
        style = page_cfg.get("style", "none")
        max_pages = page_cfg.get("max_pages", 1000)
        auth = self.fetch.get("auth", {"style": "none"})

        params: Dict[str, Any] = dict(self.fetch.get("params") or {})
        params.update(extra or {})
        if auth.get("style") == "query":
            params[auth.get("name") or "api_key"] = self.secret
        if page_cfg.get("size_param"):
            params[page_cfg["size_param"]] = self.page_size

        session = self._session()
        cursor = None
        n = page_cfg.get("start", 1 if style == "page" else 0)
        for _ in range(max_pages):
            q = dict(params)
            if style == "page":
                q[page_cfg.get("param") or "page"] = n
            elif style == "offset":
                q[page_cfg.get("param") or "offset"] = n
            elif style == "cursor" and cursor:
                q[page_cfg.get("param") or "cursor"] = cursor

            kwargs = {"timeout": self.timeout, "verify": self.verify}
            if method == "POST":
                resp = session.post(url, json=q, **kwargs)
            else:
                resp = session.get(url, params=q, **kwargs)
            resp.raise_for_status()
            body = resp.json()
            batch = self._items(body)
            yield batch

            if style == "none" or not batch:
                return
            if style == "cursor":
                cursor = dig(body, page_cfg["cursor_path"])
                if not cursor:
                    return
            elif style == "offset":
                n += len(batch)
            else:
                n += 1
        log.warning("declarative source %s hit the %d-page ceiling; the API may be "
                    "ignoring its paging parameter", url, max_pages)


# --- the adapter -----------------------------------------------------------

_ADAPTER_VERSION = "0.1.0"


class DeclarativeAdapter:
    """Runs one spec. Implements `SourceAdapter`, and nothing more.

    Note what this class does NOT do, per invariant #2: no platform auth, no
    retry, no outbox, no tenant logic. It reads a source and returns findings;
    the identical core delivers them.

    The idempotency key is built HERE, from the adapter name and the source's
    own id -- never from the spec. A spec cannot influence the key beyond
    choosing `id_path`, so a supplied adapter cannot collide into another tool's
    dedup namespace (see `outbox.enqueue`, which now reports it if one tries).
    """

    finding_type: FindingType

    def __init__(self, spec: Spec, source: RestSource, *,
                 tz_offset_hours: int = 0, product_name: str = ""):
        self.spec = spec
        self.source = source
        self.name = f"{spec.key}-{spec.telemetry['key']}"
        self.finding_type = FindingType(spec.finding_type)
        self.tz_offset_hours = int(tz_offset_hours or 0)
        self.product_name = product_name or spec.label
        self._ctx = {"tz_offset_hours": self.tz_offset_hours}

    # -- construction from the operator's saved configuration
    @classmethod
    def for_spec(cls, spec: Spec, cfg: Any) -> "DeclarativeAdapter":
        k = spec.key
        url = getattr(cfg, f"{k}_url", "")
        if not url:
            raise ValueError(f"{spec.label}: no URL configured")
        verify: Any = not bool(getattr(cfg, f"{k}_insecure", False))
        ca = getattr(cfg, f"{k}_ca_bundle", "")
        if verify and ca:
            verify = ca
        source = RestSource(
            url, spec.fetch,
            secret=getattr(cfg, f"{k}_secret", "") or getattr(cfg, f"{k}_password", ""),
            username=getattr(cfg, f"{k}_username", ""),
            verify=verify,
            timeout=int(getattr(cfg, f"{k}_timeout", 30) or 30),
            page_size=int(getattr(cfg, f"{k}_page_size", 100) or 100),
        )
        return cls(spec, source,
                   tz_offset_hours=int(getattr(cfg, f"{k}_tz_offset_hours", 0) or 0),
                   product_name=spec.doc.get("product_name", ""))

    # -- SourceAdapter
    def probe(self) -> str:
        """One request, one page. Bounded by construction -- see the protocol."""
        page = next(iter(self.source.pages()), None)
        if page is None:
            raise ValueError("no response from the source")
        return f"reachable; first page returned {len(page)} record(s)"

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        style = self.spec.fetch.get("since", {}).get("style", "ignored")
        param = self.spec.fetch.get("since", {}).get("param")
        time_path = self.spec.fetch.get("time_path", "")
        id_path = self.spec.fetch["id_path"]

        extra: Dict[str, Any] = {}
        if since and style == "server_param":
            extra[param] = since
        floor = ocsf.epoch_ms(since, self.tz_offset_hours) if since else None

        for batch in self.source.pages(extra):
            for record in batch:
                if floor is not None and style in ("client_filter", "client_early_stop"):
                    ts = ocsf.epoch_ms(dig(record, time_path), self.tz_offset_hours)
                    if ts is not None and ts <= floor:
                        # `client_early_stop` is only sound when the source really
                        # returns newest-first; the spec author asserts that by
                        # choosing it, and gets a cheap collect in exchange.
                        if style == "client_early_stop":
                            return
                        continue
                source_id = dig(record, id_path)
                if source_id is None:
                    log.warning("%s: record without %s; skipped", self.name, id_path)
                    continue
                yield RawEvent(source_id=str(source_id), data=record)

    def to_finding(self, raw: RawEvent) -> Finding:
        record = raw.data
        values = {k: apply_rule(r, record, self._ctx) for k, r in self.spec.map.items()}
        values = {k: v for k, v in values.items() if v is not None}

        if self.spec.doc.get("body_builder", "ocsf_detection_finding") == "ocsf_detection_finding" \
                and self.finding_type is FindingType.ALERT:
            body = self._ocsf_body(raw, values)
        else:
            body = _nest(values)

        observed = values.get("observed_at") or _iso(values.get("time_ms")) \
            or _iso(ocsf.epoch_ms(dig(record, self.spec.fetch.get("time_path", "")),
                                  self.tz_offset_hours))

        # Core-owned key. A mutable source additionally folds in the DERIVED
        # fingerprint, so an edit re-delivers and an unchanged record does not.
        parts = [self.name, str(raw.source_id)]
        if self.spec.mode == "full_scan":
            parts.append(self.spec.fingerprint(record))
        return Finding(
            finding_type=self.finding_type,
            body=body,
            idempotency_key=stable_idempotency_key(*parts),
            observed_at=observed,
            connector_name=self.name,
            connector_version=_ADAPTER_VERSION,
        )

    def _ocsf_body(self, raw: RawEvent, values: Dict[str, Any]) -> Dict[str, Any]:
        kwargs = dict(values)
        time_ms = kwargs.pop("time_ms", None)
        if time_ms is None:
            raise ValueError(
                f"{self.name}: the mapping produced no `time_ms` for record "
                f"{raw.source_id!r}. An OCSF Detection Finding cannot be built "
                f"without an event time.")
        kwargs.pop("observed_at", None)
        # A scalar landing in a list-typed argument is the DSL's sharpest edge:
        # `data_sources` given a single index name is a string, and a string is
        # iterable, so the body ships 44 one-character "sources" and still
        # validates. Coerce rather than trust the author to remember.
        for name in _OCSF_LIST_KWARGS:
            v = kwargs.get(name)
            if v is not None and not isinstance(v, (list, tuple)):
                kwargs[name] = [v]
        return ocsf.detection_finding(
            time_ms=int(time_ms),
            severity_id=int(kwargs.pop("severity_id", 0) or 0),
            product=kwargs.pop("product", None) or {"name": self.product_name},
            finding_uid=str(kwargs.pop("finding_uid", None) or raw.source_id),
            **{k: v for k, v in kwargs.items() if k in _OCSF_KWARGS},
        )


# Exactly the arguments the UzCORE alert profile has a slot for. A spec mapping
# anything else (`desc`, `src_url`, `labels`... -- fields older OCSF specs used)
# is ignored here rather than reaching the wire as a 422.
_OCSF_KWARGS = {
    "title", "description", "status_id", "attacks", "device", "observables", "vulnerabilities",
    "event_code", "event_name", "logged_time_ms", "start_time_ms", "end_time_ms", "count",
}


# Arguments `detection_finding` treats as sequences.
_OCSF_LIST_KWARGS = frozenset({"attacks", "observables", "vulnerabilities"})


def _iso(ms: Optional[int]) -> Optional[str]:
    if ms is None:
        return None
    from datetime import datetime, timezone

    return datetime.fromtimestamp(int(ms) / 1000, timezone.utc).isoformat().replace("+00:00", "Z")


def _nest(values: Dict[str, Any]) -> Dict[str, Any]:
    """Expand dotted output keys into nested objects."""
    out: Dict[str, Any] = {}
    for key, value in values.items():
        cur = out
        parts = key.split(".")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value
    return out


# --- joining the catalog ---------------------------------------------------
# From here on a supplied tool is indistinguishable to the rest of the program:
# the runner iterates it, the UI renders it, the store overlays it. That is the
# point of Stage 1's catalog-driven runner -- there is no second code path to
# keep in step.

# Every declarative tool gets the same connection form. The keys match the
# `<tool>_*` attributes `DeclarativeAdapter.for_spec` reads, and the store
# overlay sets them on Config by name.
def _spec_fields(key: str, auth_style: str) -> List[catalog.Field]:
    fields = [
        catalog.Field("url", "URL", f"{key}_url", catalog.TEXT, required=True,
                      column=True, help="Base URL of the source's API."),
        catalog.Field("verify_tls", "Verify TLS certificate", f"{key}_insecure",
                      catalog.BOOL, default=True, invert=True, column=True,
                      help="Turning this off disables certificate verification "
                           "entirely: anyone on the path can impersonate the tool "
                           "and capture the credential below. Lab use only."),
        catalog.Field("ca_bundle", "CA bundle path", f"{key}_ca_bundle",
                      catalog.TEXT, column=True,
                      help="PEM file for a private CA. Preferred over disabling "
                           "verification."),
    ]
    if auth_style == "basic":
        fields.append(catalog.Field("username", "Username", f"{key}_username",
                                    catalog.TEXT, required=True, column=True))
    if auth_style != "none":
        fields.append(catalog.Field(
            "password", "Credential", f"{key}_secret", catalog.PASSWORD,
            required=True, column=True,
            help="Authenticates to this source only -- never to the national "
                 "platform."))
    fields += [
        catalog.Field("tz_offset_hours", "Timezone offset (hours)",
                      f"{key}_tz_offset_hours", catalog.NUMBER, default=0,
                      help="How to read naive source timestamps. Asia/Tashkent is +5. "
                           "Getting this wrong shifts every reported time by hours."),
        catalog.Field("page_size", "Page size", f"{key}_page_size",
                      catalog.NUMBER, default=100),
        catalog.Field("timeout", "Request timeout (s)", f"{key}_timeout",
                      catalog.NUMBER, default=30),
    ]
    return fields


_SPECS: Dict[str, Spec] = {}


def spec_for(tool_key: str) -> Optional[Spec]:
    return _SPECS.get(tool_key)


def adapter_factory(tool_key: str):
    """The class-like object `Telemetry.load()` resolves to for a spec.

    `Telemetry.adapter` is a dotted "module:name" string, and the runner calls
    `.from_config(cfg)` on whatever it names. A spec has no class of its own, so
    this returns a small shim bound to that spec -- keeping the runner's single
    code path with no `if declarative:` branch anywhere in it.
    """
    class _Bound:
        @staticmethod
        def from_config(cfg: Any) -> DeclarativeAdapter:
            spec = _SPECS.get(tool_key)
            if spec is None:
                raise ValueError(f"no declarative spec registered for {tool_key!r}")
            return DeclarativeAdapter.for_spec(spec, cfg)
    return _Bound


def register_spec(doc: Any) -> catalog.Tool:
    """Validate a spec and put it in the catalog. Returns the resulting Tool."""
    spec = validate_spec(doc)
    tel = spec.telemetry
    auth_style = spec.fetch.get("auth", {}).get("style", "none")
    mode = spec.mode
    tool = catalog.Tool(
        key=spec.key, label=spec.label,
        description=spec.doc.get("description", ""),
        provenance=catalog.DECLARATIVE,
        fields=_spec_fields(spec.key, auth_style),
        telemetries={tel["key"]: catalog.Telemetry(
            key=tel["key"], label=tel["label"],
            adapter=f"connector.adapters.declarative:_spec_{spec.key}",
            finding_type=tel["finding_type"],
            cadence_field=tel.get("cadence_field",
                                  "asset_poll_interval_seconds"
                                  if tel["finding_type"] == "asset_inventory"
                                  else "poll_interval_seconds"),
            mode=mode,
            # Its own cadence stamp, so a supplied source can never be the reason
            # a built-in one skips a cycle.
            lastrun_key="" if mode != "snapshot" else f"{spec.key}-{tel['key']}:lastrun",
            advance_watermark=(mode == "incremental"),
            help=tel.get("help", ""),
        )},
    )
    _SPECS[spec.key] = spec
    globals()[f"_spec_{spec.key}"] = adapter_factory(spec.key)
    catalog.register(tool)
    return tool


def unregister_spec(tool_key: str) -> None:
    catalog.unregister(tool_key)
    _SPECS.pop(tool_key, None)
    globals().pop(f"_spec_{tool_key}", None)
