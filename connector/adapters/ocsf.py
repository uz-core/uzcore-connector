"""OCSF Detection Finding construction -- the `alert` telemetry's contract layer.

Core module, not an adapter: it holds the constants and the body builder that
the UzCORE 1.0 alert contract (`schemas/uzcore.alert.schema.json`, one element
of its `alerts[]`) is written against, so every alert source produces
conformant OCSF without each adapter re-deriving the standard. Adapters import
this the same way they import `models` (invariant #2 forbids adapters importing
*each other*, not importing core).

Everything here targets **OCSF 1.9.0**, class Detection Finding (`class_uid`
2004) in the Findings category (`category_uid` 2) -- as PROFILED by UzCORE: the
contract is `additionalProperties: false` at every level and keeps only a small
subset of OCSF (guide §3). This builder emits exactly that subset and nothing
else, so an adapter cannot reintroduce a field the platform would 422.

Profile rules enforced here rather than in each adapter:

  * `metadata.tenant_uid` is never set: attribution is the request envelope's
    `org_id` (invariant #1).
  * `activity_id` is always 1 (Create). Lifecycle belongs to the incident.
  * No caption strings (`class_name`, `severity`...), no free text beyond the
    rule title, no raw event: `full_log`-style content is never sent.
  * `device.hostname` is THE join key to `assets[].asset_uid`, so it is always
    `normalize_host`-ed here; `device.mac` is lowercase colon form.
  * `attacks[]` carries ids only; `T1110.001` becomes technique `T1110` plus
    sub_technique `T1110.001`; a tactic NAME is resolved to its `TA####` id.
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

log = logging.getLogger(__name__)

OCSF_VERSION = "1.9.0"

CLASS_UID_DETECTION_FINDING = 2004
CATEGORY_UID_FINDINGS = 2
ACTIVITY_ID_CREATE = 1
# OCSF defines type_uid as class_uid * 100 + activity_id. Computed, never typed
# as a literal, so the arithmetic relation cannot silently drift.
TYPE_UID_CREATE = CLASS_UID_DETECTION_FINDING * 100 + ACTIVITY_ID_CREATE
# The caption for that type_uid, composed from the same two names rather than
# typed out, for the same reason.
CLASS_NAME = "Detection Finding"
ACTIVITY_NAME_CREATE = "Create"
TYPE_NAME_CREATE = f"{CLASS_NAME}: {ACTIVITY_NAME_CREATE}"

# severity_id -- UzCORE Appendix B.1. OCSF's 6 (Fatal) is NOT in the contract;
# the builder folds it into Critical.
SEVERITY_UNKNOWN = 0
SEVERITY_INFORMATIONAL = 1
SEVERITY_LOW = 2
SEVERITY_MEDIUM = 3
SEVERITY_HIGH = 4
SEVERITY_CRITICAL = 5
SEVERITY_OTHER = 99
_SEVERITY_IDS = frozenset({0, 1, 2, 3, 4, 5, 99})

# status_id -- alert triage state, Appendix B.2. NOT the incident scale.
STATUS_UNKNOWN = 0
STATUS_NEW = 1
STATUS_IN_PROGRESS = 2
STATUS_SUPPRESSED = 3
STATUS_RESOLVED = 4
STATUS_ARCHIVED = 5
STATUS_OTHER = 99
_STATUS_IDS = frozenset({0, 1, 2, 3, 4, 5, 99})

# observable.type_id -- the contract's enum (Appendix B.3). 13/15/19 are
# deliberately absent: the platform refuses them for privacy reasons.
OBS_UNKNOWN = 0
OBS_HOSTNAME = 1
OBS_IP = 2
OBS_MAC = 3
OBS_USER_NAME = 4
OBS_EMAIL = 5
OBS_URL = 6
OBS_FILE_NAME = 7
OBS_HASH = 8
OBS_RESOURCE_UID = 10
OBS_PORT = 11
OBS_CVE = 18
OBS_OTHER = 99
_OBS_IDS = frozenset({0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 18, 99})


# What a source writes when it has nothing to say. Never sent as finding_info.desc.
_NO_DESCRIPTION = frozenset({"-", "--", "n/a", "na", "none", "null", "tbd",
                             "no description", "no description provided"})
DESCRIPTION_MAX = 8000   # platform API, AlertFindingInfo.description.maxLength


def _description(text: Any, title: str) -> Optional[str]:
    """The source's own alert text, or None: never a placeholder, never the title again."""
    if not isinstance(text, str):
        return None
    text = text.strip()
    if  not text or text.lower() in _NO_DESCRIPTION or text == title:
        return None
    return text[:DESCRIPTION_MAX]


def epoch_ms(value: Any, tz_offset_hours: int = 0) -> Optional[int]:
    """Any source timestamp -> OCSF `timestamp_t` (epoch MILLISECONDS).

    Naive strings are interpreted in `tz_offset_hours` rather than silently
    treated as UTC, which would misplace every alert on the national timeline.
    """
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone(timedelta(hours=tz_offset_hours)))
    return int(dt.timestamp() * 1000)


def tz_offset_minutes(value: Any, default_hours: int = 0) -> Optional[int]:
    """Minutes a timestamp's local time is ahead of UTC ("+0500" -> 300, "Z" ->
    0); a naive value falls back to `default_hours`. No UzCORE alert field
    carries it any more -- it remains because the declarative DSL exposes it as
    a transform, and a spec using it must keep parsing."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        return int(default_hours) * 60
    offset = dt.utcoffset()
    return None if offset is None else int(offset.total_seconds() // 60)


def observable(type_id: int, value: Any) -> Optional[Dict[str, Any]]:
    """One `{type_id, value}` observable, or None when there is nothing worth
    reporting. UzCORE keeps only those two keys (no `name`, no `type`).

    Unlike incident indicators, internal values ARE sent here -- the victim host
    and its internal IP are what ties an alert to an asset (guide §3.4.7).
    """
    if value is None or type_id not in _OBS_IDS:
        return None
    text = str(value).strip()
    if not text or len(text) > 2048:
        return None
    if type_id in (OBS_HOSTNAME, OBS_IP, OBS_URL, OBS_EMAIL):
        # §3.4.7: values are refanged, domains and hashes lowercase.
        from .lib import _refang
        text = _refang(text)
    if type_id == OBS_MAC:
        from .lib import normalize_mac
        text = normalize_mac(text) or text.lower()
    elif type_id in (OBS_HASH, OBS_HOSTNAME):
        text = text.lower()
    elif type_id == OBS_CVE:
        text = text.upper()
    return {"type_id": type_id, "value": text}


def dedup_observables(items: Sequence[Optional[Dict[str, Any]]],
                      limit: int = 200) -> List[Dict[str, Any]]:
    """Drop Nones and exact duplicates, preserving first-seen order."""
    out: List[Dict[str, Any]] = []
    seen = set()
    for obs in items:
        if not obs:
            continue
        marker = (obs["type_id"], obs.get("value"))
        if marker in seen:
            continue
        seen.add(marker)
        out.append(obs)
    return out[:limit]


def attack(technique_uid: Optional[str] = None,
           tactic: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """One `finding_info.attacks[]` entry -- ids only.

    `technique_uid` may be a sub-technique (`T1110.001`): it is reported as
    technique `T1110` plus sub_technique `T1110.001`, the shape the guide's
    example uses. `tactic` is an id or a name. The contract requires at least
    one of the three, so an entry with nothing usable returns None rather than
    an object the schema would reject.
    """
    from .lib import MITRE_RE, tactic_id

    entry: Dict[str, Any] = {}
    tech = str(technique_uid or "").strip().upper()
    if MITRE_RE.match(tech):
        entry["technique"] = {"uid": tech.split(".")[0]}
        if "." in tech:
            entry["sub_technique"] = {"uid": tech}
    ta = tactic_id(tactic)
    if ta:
        entry["tactic"] = {"uid": ta}
    return entry or None


def _reattack(entry: Any) -> Optional[Dict[str, Any]]:
    """Re-normalise an attacks[] entry built elsewhere (a declarative spec, a
    plugin, an older OCSF shape with names and src_urls) to the ids-only form."""
    if not isinstance(entry, dict):
        return None
    tech = entry.get("sub_technique") or entry.get("technique") or {}
    tactic = entry.get("tactic") or {}
    return attack(technique_uid=tech.get("uid") if isinstance(tech, dict) else None,
                  tactic=(tactic.get("uid") or tactic.get("name"))
                  if isinstance(tactic, dict) else None)


def dedup_attacks(items: Sequence[Optional[Dict[str, Any]]], limit: int = 50) -> list:
    out, seen = [], set()
    for entry in items:
        if not entry:
            continue
        marker = json.dumps(entry, sort_keys=True)
        if marker not in seen:
            seen.add(marker)
            out.append(entry)
    return out[:limit]


def vulnerability(cve: Any, severity: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """One `vulnerabilities[]` entry, or None unless `cve` is a real CVE id."""
    from .lib import cve_id

    uid = cve_id(cve)
    if not uid:
        return None
    entry: Dict[str, Any] = {"cve": {"uid": uid}}
    if severity:
        entry["severity"] = str(severity)[:40]
    return entry


def affected_device(hostname: Any = None, ip: Any = None, mac: Any = None) -> Optional[Dict[str, Any]]:
    """The affected device. `hostname` is the asset join key, normalised here so
    no adapter can send a form `assets[].asset_uid` will not match.

    Since UzCORE 1.2.0 the hostname is optional: an IP is never a hostname
    (guide §2.4.7), so an IP passed as `hostname` is kept as `ip` instead."""
    from .lib import ip_version, normalize_host, normalize_mac

    host = normalize_host(hostname) if isinstance(hostname, str) else None
    if not host and ip in (None, "") and isinstance(hostname, str) \
            and ip_version(hostname.strip()):
        ip = hostname.strip()
    out: Dict[str, Any] = {"hostname": host[:253] if host else None}
    if ip not in (None, ""):
        out["ip"] = str(ip).strip()[:45] or None
    out["mac"] = normalize_mac(mac)
    return _prune(out) or None


_FQDN = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")


def website_device(hostname: Any = None, ip: Any = None) -> Dict[str, Any]:
    """The affected device when it is a WEBSITE (a WAF alert), not a machine.

    A machine joins to assets[].asset_uid by its first label (§2.4.7). A
    website's first label is not a name -- "www.example.org" became "www" (issue #8)
    -- so the FQDN is kept whole. Only a real FQDN is accepted: an IP is never
    a hostname, and a dotless value ("www-example-org", "ubuntu") is not a site.
    """
    from .lib import ip_version

    host = None
    if isinstance(hostname, str):
        cand = hostname.strip().lower().rstrip(".")
        if _FQDN.fullmatch(cand) and not ip_version(cand) and len(cand) <= 253:
            host = cand
    out: Dict[str, Any] = {"hostname": host}
    if isinstance(ip, str) and ip_version(ip.strip()):
        out["ip"] = ip.strip()
    return _prune(out)


def _prune(obj: Any) -> Any:
    """Drop None values and empty containers recursively.

    The schema is `additionalProperties: false` with no nullable types, so an
    explicit null or an empty object would be rejected at the edge. Building
    bodies with optional fields and pruning once is far less error-prone than a
    conditional around every assignment.
    """
    if isinstance(obj, dict):
        cleaned = {k: _prune(v) for k, v in obj.items()}
        return {k: v for k, v in cleaned.items()
                if v is not None and v != {} and v != []}
    if isinstance(obj, list):
        pruned = [_prune(v) for v in obj]
        return [v for v in pruned if v is not None and v != {} and v != []]
    return obj


def detection_finding(*, time_ms: int, severity_id: int, product: Dict[str, Any],
                      finding_uid: str, title: Optional[str] = None,
                      status_id: Optional[int] = None,
                      attacks: Optional[Sequence[Dict[str, Any]]] = None,
                      device: Optional[Dict[str, Any]] = None,
                      observables: Optional[Sequence[Dict[str, Any]]] = None,
                      vulnerabilities: Optional[Sequence[Dict[str, Any]]] = None,
                      event_code: Optional[str] = None,
                      event_name: Optional[str] = None,
                      description: Optional[str] = None,
                      logged_time_ms: Optional[int] = None,
                      start_time_ms: Optional[int] = None,
                      end_time_ms: Optional[int] = None,
                      count: Optional[int] = None,
                      device_is_website: bool = False) -> Dict[str, Any]:
    """Build one UzCORE alert: an OCSF Detection Finding, profiled.

    `finding_uid` is the source tool's own id for the detection -- stable, the
    connector's idempotency key, and what an incident lists in `alerts[]`.

    `title` is the RULE name, not the event text (§3.4.5). It is required by the
    contract, so with none the rule code or product name stands in rather than
    the finding being lost.

    `event_name` is the rule/signature NAME that pairs with `event_code`
    (UzCORE 1.1.0 extension). Only a source's own rule name belongs here; it is
    never derived from the title.

    `device` should come from `ocsf.affected_device(...)`; a raw dict is re-normalised
    the same way. Since UzCORE 1.2.0 the hostname is optional and `device` may be
    `{}`: an alert naming no host is sent without one -- the join key is never
    invented.
    """
    sev = int(severity_id)
    if sev == 6:                      # OCSF Fatal -> UzCORE has no 6
        sev = SEVERITY_CRITICAL
    if sev not in _SEVERITY_IDS:
        sev = SEVERITY_UNKNOWN
    if status_id is not None:
        status_id = int(status_id)
        if status_id not in _STATUS_IDS:
            status_id = STATUS_OTHER
    if isinstance(device, dict):
        device = (website_device(device.get("hostname"), device.get("ip"))
                  if device_is_website else
                  affected_device(device.get("hostname"), device.get("ip"),
                                  device.get("mac")))
    # end_time without start_time is a 422 (the pair rule); start > end is a
    # server-side 422. Keep what is consistent, drop what is not.
    if end_time_ms is not None and (start_time_ms is None or start_time_ms > end_time_ms):
        end_time_ms = None
    name = (product or {}).get("name") or "unknown"
    final_title = (str(title or "").strip() or str(event_code or "").strip()
                   or str(name))[:300]
    body: Dict[str, Any] = {
        "class_uid": CLASS_UID_DETECTION_FINDING,
        "category_uid": CATEGORY_UID_FINDINGS,
        "activity_id": ACTIVITY_ID_CREATE,
        "type_uid": TYPE_UID_CREATE,
        "time": int(time_ms),
        "start_time": int(start_time_ms) if start_time_ms is not None else None,
        "end_time": int(end_time_ms) if end_time_ms is not None else None,
        "severity_id": sev,
        "status_id": status_id,
        "count": int(count) if count and int(count) >= 1 else None,
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": str(name)[:120],
                        "version": str((product or {}).get("version") or "")[:60] or None},
            "event_code": str(event_code)[:120] if event_code not in (None, "") else None,
            "event_name": str(event_name).strip()[:300] or None
            if event_name not in (None, "") else None,
            "logged_time": int(logged_time_ms) if logged_time_ms is not None else None,
        },
        "finding_info": {
            "uid": str(finding_uid)[:200],
            "title": final_title,
            "desc": _description(description, final_title),
            "attacks": dedup_attacks([_reattack(a) for a in (attacks or [])]) or None,
        },
        "device": device,
        "observables": dedup_observables(
            [observable(o.get("type_id"), o.get("value")) if isinstance(o, dict) else None
             for o in (observables or [])]) or None,
        "vulnerabilities": [v for v in (vulnerabilities or []) if v][:200] or None,
    }
    body = _prune(body)
    body["device"] = body.get("device") or {}   # required, even when empty
    return body
