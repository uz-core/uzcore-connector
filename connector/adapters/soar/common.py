"""The SOAR detection -> OCSF mapping, shared by both SOAR adapters.

This is `soar/alerts.py`'s mapping half, lifted out verbatim so `soar/cases.py`
can reach it too. It moved for a structural reason, not a stylistic one:
an incident lists the `finding_info.uid` of every detection it was opened from,
and its `mitre_attacks[]` must agree with those detections' `attacks[]` -- the
only way to guarantee that is for both to come out of ONE mapper.

`cases.py` importing `alerts.py` directly is rejected by
`tests/test_layering.py::test_no_adapter_imports_another_adapter` -- two adapters
may share a `client`, `common`, `lib` or `ocsf` module and nothing else, because
an adapter importing an adapter couples two organisations' mappings together.
`common.py` is that sanctioned seam, mirroring `copilot/common.py`.

Everything below is a pure function of a source record: no I/O, no config
objects, no platform contact. The measurements that justify the mapping (the
false `Z` on `first_seen_at`, the real severity, the `case_id` join) are
documented in `alerts.py`, which is still where the collection half lives.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ...adapters import ocsf
from ...adapters import lib as adapterlib

log = logging.getLogger(__name__)

def _ip_type_id(value):
    return adapterlib.ip_observable_type(value, ocsf.OBS_HOSTNAME)


# Shared with every other adapter -- see connector/adapterlib.py.
# Aliased rather than inlined so the call sites below read the same,
# but there is now exactly ONE implementation in the tree.
_normalize_host = adapterlib.normalize_host


# Source severity -> OCSF severity_id. Anything unrecognised stays Unknown: a
# guessed level would corrupt the national severity distribution.
_SEVERITY = {
    # In the SOAR's enum since its v2 API. UzCORE has no Fatal (6), so it is
    # reported as the top of the contract's scale.
    "fatal": ocsf.SEVERITY_CRITICAL,
    "critical": ocsf.SEVERITY_CRITICAL,
    "high": ocsf.SEVERITY_HIGH,
    "medium": ocsf.SEVERITY_MEDIUM,
    "low": ocsf.SEVERITY_LOW,
    "info": ocsf.SEVERITY_INFORMATIONAL,
    "informational": ocsf.SEVERITY_INFORMATIONAL,
}

# Triage state -> OCSF status_id (UzCORE Appendix B.2). `false_positive` maps to Suppressed rather than Resolved because OCSF's
# Resolved says the finding was actioned, not that it was dismissed.
_STATUS = {
    "pending": ocsf.STATUS_NEW,
    "new": ocsf.STATUS_NEW,
    "in_progress": ocsf.STATUS_IN_PROGRESS,
    "uncertain": ocsf.STATUS_IN_PROGRESS,
    "true_positive": ocsf.STATUS_RESOLVED,
    "resolved": ocsf.STATUS_RESOLVED,
    "false_positive": ocsf.STATUS_SUPPRESSED,
    "benign": ocsf.STATUS_SUPPRESSED,
}

# Values of a SOAR alert's `source` meaning "forwarded by the Updive SIEM".
# Older records say `updive-siem`; since 2026-11 the SOAR says `SIEM`.
_SIEM_SOURCES = frozenset({"siem", "updive-siem"})


def alert_uid(alert: Dict[str, Any]) -> str:
    """The `finding_info.uid` a SOAR alert is reported under.

    The SOAR receives every SIEM alert, and the SIEM connector reports the same
    detection under the SIEM's `alert_id`. Reporting the SOAR's own id here
    would send one detection to the platform under two uids, and it could
    never fold them (decisions.md M22). So an alert the SIEM forwarded keeps
    the SIEM's id -- `raw_payload.finding_info.uid` in the current shape
    (measured 2026-11-03: equal to the SIEM `alert_id` on 63/63 alerts and
    4,622/4,622 case-embedded ones), `raw_payload.siem_alert_id` in the older
    one. Anything else (EDR alerts) keeps the SOAR id.

    One rule for both paths: an incident's `alerts[]` must name exactly the
    uids its alerts were delivered under.
    """
    if str(alert.get("source") or "").strip().lower() in _SIEM_SOURCES:
        raw = _raw(alert)
        for candidate in (raw.get("siem_alert_id"),
                          (raw.get("finding_info") or {}).get("uid")
                          if isinstance(raw.get("finding_info"), dict) else None):
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
    return str(alert.get("id") or "")


# A detection reported as happening after the SOAR stored it is impossible; this
# much slack absorbs ordinary clock jitter between the source tool and the SOAR
# without swallowing the 5-hour timezone error.
_FUTURE_SLACK_MS = 120_000

def _raw(alert: Dict[str, Any]) -> Dict[str, Any]:
    raw = alert.get("raw_payload") or {}
    return raw if isinstance(raw, dict) else {}


def _severity_id(alert: Dict[str, Any]) -> int:
    return _SEVERITY.get(str(alert.get("severity") or "").strip().lower(),
                         ocsf.SEVERITY_UNKNOWN)


def _status_id(alert: Dict[str, Any]) -> Optional[int]:
    return _STATUS.get(str(alert.get("triage_status") or "").strip().lower())


def _detection_time_ms(alert: Dict[str, Any], tz_offset_hours: int) -> int:
    """When the detection actually happened, in epoch ms.

    THE TIMEZONE CORRECTION, and why it is not a source-name lookup: some
    sources stamp `first_seen_at` with a `Z` it has not earned. Rather than
    hardcode which ones (the live deployment already has a third source,
    "Test Corp", and will grow more), use the physical invariant -- a detection
    cannot post-date the SOAR row that records it. If `first_seen_at` runs ahead
    of `created_at`, its `Z` is false and the value is local wall-clock, so
    re-read it at `tz_offset_hours`.

    Measured: this corrects all 806 SIEM-shape alerts (+5h -> a few seconds
    before ingest) and leaves all 392 EDR-shape alerts untouched.

    `raw_payload.time` is preferred when present: it is a real epoch and carries
    no timezone ambiguity at all.
    """
    raw = _raw(alert)
    raw_time = raw.get("time")
    if isinstance(raw_time, (int, float)) and not isinstance(raw_time, bool):
        return int(raw_time)

    created_ms = ocsf.epoch_ms(alert.get("created_at"))
    seen = alert.get("first_seen_at") or raw.get("detected_at")
    seen_ms = ocsf.epoch_ms(seen, tz_offset_hours)

    if seen_ms is not None and created_ms is not None and seen_ms > created_ms + _FUTURE_SLACK_MS:
        corrected = ocsf.epoch_ms(_strip_tz(seen), tz_offset_hours)
        if corrected is not None and corrected <= created_ms + _FUTURE_SLACK_MS:
            return corrected
        log.debug("alert %s: first_seen_at %s is ahead of created_at and the tz "
                  "correction did not resolve it; falling back to created_at",
                  alert.get("id"), seen)
        return created_ms
    if seen_ms is not None:
        return seen_ms
    if created_ms is not None:
        return created_ms
    raise ValueError(f"alert {alert.get('id')} has no usable timestamp")


def _microsecond_before(value: str) -> Optional[str]:
    """One microsecond earlier, as an ISO-8601 UTC string.

    Used to step a backfill floor past a timestamp tie: `created_before` is
    inclusive, so without this a floor landing on a shared created_at re-reads
    the same rows every cycle and never reaches anything older.
    """
    from datetime import timedelta
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    dt = (dt - timedelta(microseconds=1)).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _strip_tz(value: Any) -> Any:
    """Drop a trailing UTC designator so the value re-reads as naive local."""
    if not isinstance(value, str):
        return value
    text = value.strip()
    if text.endswith(("Z", "z")):
        return text[:-1]
    return text


def _attacks(raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    """OCSF `attacks[]` (ids only) from either raw shape.

    SIEM: detection_rule.mitre[].{technique_id, tactic_id, tactic_name}
    EDR:  finding_info.attacks[].{technique:{uid}, tactic:{uid,name}}
    """
    out: List[Optional[Dict[str, Any]]] = []
    for m in (raw.get("detection_rule") or {}).get("mitre") or []:
        if isinstance(m, dict):
            out.append(ocsf.attack(technique_uid=m.get("technique_id"),
                                   tactic=m.get("tactic_id") or m.get("tactic_name")))
    for a in (raw.get("finding_info") or {}).get("attacks") or []:
        if isinstance(a, dict):
            technique = a.get("technique") or {}
            sub = a.get("sub_technique") or {}
            tactic = a.get("tactic") or {}
            out.append(ocsf.attack(technique_uid=sub.get("uid") or technique.get("uid"),
                                   tactic=tactic.get("uid") or tactic.get("name")))
    if not any(out) and raw.get("technique_id"):
        out.append(ocsf.attack(technique_uid=raw.get("technique_id")))
    return ocsf.dedup_attacks(out)


def attack_pairs(raw: Dict[str, Any]) -> List[tuple]:
    """(technique, tactic) pairs for the incident's nested `mitre_attacks[]`,
    read from the same shapes `_attacks` reads -- so an alert and the incident
    it belongs to cannot disagree about which tactic a technique served."""
    pairs = []
    for entry in _attacks(raw):
        tech = (entry.get("sub_technique") or entry.get("technique") or {}).get("uid")
        pairs.append((tech, (entry.get("tactic") or {}).get("uid")))
    return pairs


# A WAF alert (Updive WAF) names three resources. Only the `Website` is the
# affected host; the `Attacker` and the `WAF Server` never are (issue #8).
_WEBSITE = "website"


def website_resource(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The WAF alert's `Website` resource, or None when this is not a WAF alert.

    Only an alert with no host and no agent qualifies; anything else is a
    machine and keeps the first-label join key. An EMPTY Website
    (`reason=unknown_host`: the request named no protected site) is still
    returned, so the caller sends `device: {}` rather than falling back to the
    WAF Server.
    """
    host = raw.get("host") if isinstance(raw.get("host"), dict) else {}
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    if host.get("name") or agent:
        return None
    return next((r for r in raw.get("resources") or []
                 if isinstance(r, dict)
                 and str(r.get("type") or "").strip().lower() == _WEBSITE), None)


def website_host(raw: Dict[str, Any]) -> Optional[str]:
    """The protected site's full FQDN -- a WAF alert's join key -- or None."""
    site = website_resource(raw)
    if site is None:
        return None
    return ocsf.website_device(site.get("hostname")).get("hostname")



def _device(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The device the detection fired on. `hostname` is the join key to
    `assets[].asset_uid`, normalised inside `ocsf.affected_device`."""
    site = website_resource(raw)
    if site is not None:                 # WAF: the site, full FQDN, or nothing
        return ocsf.website_device(site.get("hostname"), site.get("ip"))
    host = raw.get("host") if isinstance(raw.get("host"), dict) else {}
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
    resource = next((r for r in raw.get("resources") or []
                     if isinstance(r, dict) and r.get("hostname")), {})

    ip = agent.get("ip") or resource.get("ip")
    if not ip:
        host_ips = host.get("ip")
        ip = next((i for i in (host_ips if isinstance(host_ips, list) else [host_ips])
                   if isinstance(i, str)), None)
    return ocsf.affected_device(host.get("name") or resource.get("hostname"),
                                ip, agent.get("mac"))


def _observables(alert: Dict[str, Any], raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    items: List[Optional[Dict[str, Any]]] = []
    host = raw.get("host") if isinstance(raw.get("host"), dict) else {}
    agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}

    hostname = _normalize_host(host.get("name"))
    if hostname:
        items.append(ocsf.observable(ocsf.OBS_HOSTNAME, hostname))
    host_ips = host.get("ip")
    for ip in (host_ips if isinstance(host_ips, list) else [host_ips]):
        if isinstance(ip, str) and ip.strip():
            items.append(ocsf.observable(_ip_type_id(ip.strip()), ip.strip()))
    if agent.get("ip"):
        items.append(ocsf.observable(_ip_type_id(str(agent["ip"])), agent["ip"]))
    if agent.get("mac"):
        items.append(ocsf.observable(ocsf.OBS_MAC, agent["mac"]))

    site = website_resource(raw)
    for resource in raw.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        # short = _normalize_host(resource.get("hostname"))
        name = (website_host(raw) if resource is site
                else _normalize_host(resource.get("hostname")))
        if name:
            items.append(ocsf.observable(ocsf.OBS_HOSTNAME, name))

        # if short:
        #     items.append(ocsf.observable(ocsf.OBS_HOSTNAME, short))
        if resource.get("ip"):
            items.append(ocsf.observable(_ip_type_id(str(resource["ip"])), resource["ip"]))
        if resource.get("uid"):
            items.append(ocsf.observable(ocsf.OBS_RESOURCE_UID, resource["uid"]))

    source = raw.get("source") if isinstance(raw.get("source"), dict) else {}
    if source.get("ip"):
        items.append(ocsf.observable(_ip_type_id(str(source["ip"])), source["ip"]))
    return ocsf.dedup_observables(items)


def alert_to_ocsf(alert: Dict[str, Any], *, source_system: str = "UpdiveSOAR",
                  tz_offset_hours: int = 0) -> Dict[str, Any]:
    """Map one SOAR alert to a UzCORE alert body.

    Raises KeyError/ValueError on unmappable input; the runtime catches both and
    counts the record rejected rather than shipping a malformed finding.
    """
    alert_id = alert.get("id")
    if not alert_id:
        raise ValueError("SOAR alert has no id")
    title = str(alert.get("title") or "").strip()
    if not title:
        raise ValueError(f"alert {alert_id} has no title")

    raw = _raw(alert)
    rule = raw.get("detection_rule") if isinstance(raw.get("detection_rule"), dict) else {}
    seen = alert.get("seen_count")
    return ocsf.detection_finding(
        time_ms=_detection_time_ms(alert, tz_offset_hours),
        severity_id=_severity_id(alert),
        # The SOAR is the reporting product. (The detecting integration --
        # `updive-siem`, `UpdiveEDR` -- has no slot in the UzCORE profile.)
        product={"name": (source_system or "UpdiveSOAR")[:120]},
        finding_uid=alert_uid(alert),
        title=title,
        status_id=_status_id(alert),
        attacks=_attacks(raw),
        device=_device(raw),
        device_is_website=website_resource(raw) is not None,
        observables=_observables(alert, raw),
        event_code=str(rule.get("id")) if rule.get("id") is not None else None,
        event_name=rule.get("name"),
        description=alert.get("description") or (raw.get("finding_info") or {}).get("desc"),
        logged_time_ms=ocsf.epoch_ms(alert.get("created_at")),
        count=seen if isinstance(seen, int) else None,
    )
