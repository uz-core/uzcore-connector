"""Shared TheHive mapping: vocabularies, and the ONE OCSF alert mapper.

`alert_to_ocsf` is the standalone `alert` telemetry's mapper; `cases.py` lists
the same alerts' `finding_info.uid` (the alert `_id`) in an incident's
`alerts[]`, so both must agree on what that uid is -- which is why the uid is
decided here and nowhere else.

The legacy `report_id` (a uuid5 over the case `_id`) is kept only so tests and
`identity.legacy_report_id` can still name what was delivered before UzCORE.
UzCORE incidents use `identity.uzcore_report_id(org_id, source_case_id)`.
"""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional, Sequence

from .. import lib as adapterlib
from .. import ocsf

# Fixed, never regenerate: every incident this adapter reports is identified by
# what it produces. Written as a uuid5 over a constant URL so any reader can
# re-derive and verify it rather than trusting a magic hex literal.
# The domain here is historical and MUST NOT be updated to the platform's
# current one: this string is the uuid5 namespace, so changing it re-keys
# every report_id already delivered. The schema $ids moved; this did not.
#   == uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.uz/ns/thehive/incident_report")
_THEHIVE_REPORT_NS = uuid.uuid5(
    uuid.NAMESPACE_URL, "https://nsoc.uz/ns/thehive/incident_report")


def report_id(case_id: Any) -> str:
    """`incident_report.report_id` for a TheHive case.

    TheHive case ids look like `~41025576` -- a JanusGraph vertex id, not a uuid,
    and the schema requires a uuid. uuid5 over a fixed namespace makes it
    deterministic from source identity alone (invariant #5).

    `_id` rather than `number`: `_id` is what every API endpoint addresses a case
    by and is unique across organisations, whereas `number` is per-organisation.
    The trade-off, recorded because it is permanent: `_id` is an internal graph
    id, so restoring TheHive into a NEW cluster could change it and would re-key
    every incident already delivered.

    NEVER change the namespace or the input format.
    """
    return str(uuid.uuid5(_THEHIVE_REPORT_NS, f"thehive:{case_id}"))


# --- vocabularies, MEASURED from a live 5.7.6-1 ------------------------------
#
# `labs/thehive/README.md` records the measurements. Two of these were wrong
# when guessed from the documentation and cost a 400 each.

# TheHive severity is 1-4 (0 and 5 are rejected). UzCORE's severity_id is the
# OCSF scale with 1 Informational, so TheHive LOW is Low(2), not
# Informational(1) -- for alerts and incidents alike (one scale, Appendix B.1).
SEVERITY_TO_OCSF = {1: 2, 2: 3, 3: 4, 4: 5}

# `tlpLabel` is rendered BY THE API and already matches the platform enum
# exactly, `AMBER+STRICT` included -- so it is used directly rather than
# re-derived from the integer. The integer scales differ: tlp is 0-4 but
# **pap is 0-3**, and an adapter that assumes they are symmetric produces a
# value TheHive itself rejects.
TLP_LABELS = {"CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"}

# Alert stage, which gains `Imported` once an alert is pulled into a case.
_ALERT_STATUS_ID = {
    "New": 1,            # New
    "InProgress": 2,     # In Progress
    "Imported": 2,
    "Pending": 2,
    "Ignored": 3,        # Suppressed
    # Guide Appendix B: "alerts closed as false positive" -> 3 Suppressed.
    "FalsePositive": 3,
    "Duplicate": 3,
}


def _severity_id(value: Any) -> int:
    try:
        return SEVERITY_TO_OCSF.get(int(value), 0)
    except (TypeError, ValueError):
        return 0


def tlp_label(record: Dict[str, Any], default: str = "AMBER") -> str:
    """The TLP the API already rendered, validated against the platform enum."""
    label = str(record.get("tlpLabel") or "").strip().upper()
    return label if label in TLP_LABELS else default


def mitre_ids(tags: Sequence[str]) -> List[str]:
    """MITRE technique ids carried as tags.

    TheHive has no MITRE field on a case or an alert; analysts tag them, and the
    tags arrive lowercased (`t1190`). `adapterlib.MITRE_RE` is the one matcher --
    never re-derive it.
    """
    out: List[str] = []
    for tag in tags or []:
        candidate = str(tag).strip().upper()
        if adapterlib.MITRE_RE.match(candidate) and candidate not in out:
            out.append(candidate)
    return out


_HOST_TYPES = ("hostname", "fqdn")


def _observables(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """TheHive observables -> OCSF `{type_id, value}` observables.

    `dataType` is an instance-configurable vocabulary too, so an unknown type
    becomes OBS_OTHER rather than being dropped: an indicator we cannot classify
    is still an indicator.
    """
    by_type = {
        "ip": None,                       # resolved per value, v4/v6/hostname
        "domain": ocsf.OBS_HOSTNAME,
        "fqdn": ocsf.OBS_HOSTNAME,
        "hostname": ocsf.OBS_HOSTNAME,
        "url": ocsf.OBS_URL,
        "mail": ocsf.OBS_EMAIL,
        "mail_subject": ocsf.OBS_OTHER,
        "filename": ocsf.OBS_FILE_NAME,
        "hash": ocsf.OBS_HASH,
        "user-agent": ocsf.OBS_OTHER,
        "username": ocsf.OBS_USER_NAME,
        "mac": ocsf.OBS_MAC,
        "uri_path": ocsf.OBS_URL,
        "registry": ocsf.OBS_OTHER,
        "other": ocsf.OBS_OTHER,
    }
    items: List[Optional[Dict[str, Any]]] = []
    for rec in records or []:
        data = rec.get("data")
        if not data:
            continue
        dtype = str(rec.get("dataType") or "other").lower()
        if dtype == "ip":
            type_id = adapterlib.ip_observable_type(str(data), ocsf.OBS_HOSTNAME)
        else:
            type_id = by_type.get(dtype, ocsf.OBS_OTHER)
        items.append(ocsf.observable(type_id, data))
    return ocsf.dedup_observables(items)


def affected_host(records: Sequence[Dict[str, Any]]) -> Optional[str]:
    """The host an alert concerns: its first `hostname`/`fqdn` observable.

    TheHive alerts have no device field at all; the host lives among the
    observables when the source integration put it there. None means the alert
    names no host -- such an alert is sent without one (optional since UzCORE
    1.2.0) rather than given an invented hostname.
    """
    for rec in records or []:
        if str(rec.get("dataType") or "").lower() in _HOST_TYPES:
            host = adapterlib.normalize_host(str(rec.get("data") or ""))
            if host:
                return host
    return None


def alert_to_ocsf(alert: Dict[str, Any], *, source_system: str = "TheHive",
                  observables: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """One TheHive alert as a UzCORE alert (OCSF 1.9.0 Detection Finding).

    `observables` are the alert's raw TheHive observable records, when fetched;
    they supply both the observables and the affected host.
    """
    title = str(alert.get("title") or "").strip()
    if not title:
        raise ValueError(f"thehive alert {alert.get('_id')!r} has no title")

    # Already epoch milliseconds, UTC, measured with no skew -- so unlike the
    # SOAR and Wazuh paths there is nothing to repair here. `date` is when the
    # detection happened; `_createdAt` is when TheHive learned of it.
    time_ms = alert.get("date") or alert.get("_createdAt")
    if not isinstance(time_ms, (int, float)):
        raise ValueError(f"thehive alert {alert.get('_id')!r} has no usable date")

    records = list(observables or [])
    created = alert.get("_createdAt")
    return ocsf.detection_finding(
        product={"name": (source_system or "TheHive")[:120]},
        time_ms=int(time_ms),
        # Guide §3.4: no severity at the source -> 0, never an invented Medium.
        severity_id=_severity_id(alert.get("severity")),
        finding_uid=str(alert.get("_id")),
        title=title,
        status_id=_ALERT_STATUS_ID.get(str(alert.get("stage") or alert.get("status")),
                                       ocsf.STATUS_UNKNOWN),
        attacks=[ocsf.attack(technique_uid=t) for t in mitre_ids(alert.get("tags") or [])],
        device=ocsf.affected_device(affected_host(records)),
        observables=_observables(records),
        event_code=str(alert.get("sourceRef") or "") or None,
        description=alert.get("description"),
        logged_time_ms=int(created) if isinstance(created, (int, float)) else None,
    )
