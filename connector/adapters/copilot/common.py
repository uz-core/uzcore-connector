"""Helpers shared by the CoPilot telemetries.

A shared MODULE, not one adapter importing the other -- invariant #2 forbids
adapters importing each other, which is exactly why `client.py` exists too.
"""
from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from .. import lib as adapterlib
from .. import ocsf

_parse_dt = adapterlib.parse_dt
_MAX_PLAUSIBLE_YEAR = 2100


def _iso_offsetaware(value: Any, tz_offset_hours: int = 0) -> Optional[str]:
    """UTC `...Z` string for the asset timestamps -- the only date-time form
    UzCORE accepts (every asset timestamp has a `Z$` pattern).

    Drops BOTH sentinel values CoPilot uses for "no real observation", because
    either one would be reported to the platform as a genuine sighting:

      * 1970-01-01T00:00:00 -- the zero default (e.g. velociraptor_last_seen)
      * 9999-12-31T23:59:59 -- the "never expires / unknown" far-future marker,
        observed on the Wazuh manager's own agent 000 on a live deployment

    Anything after `_MAX_PLAUSIBLE_YEAR` is a sentinel by construction: a
    *last_seen* is by definition in the past, so a far-future value is never a
    real reading. The bound is a fixed year rather than "now + delta" to keep
    this function deterministic and free of wall-clock dependence.
    """
    dt = _parse_dt(value, tz_offset_hours)
    if dt is None or dt.timestamp() <= 0 or dt.year >= _MAX_PLAUSIBLE_YEAR:
        return None
    return adapterlib.iso_z(dt)

# --- case identity -----------------------------------------------------------

# Fixed, never regenerate: every existing incident's identity on the platform
# derives from this. Written as a uuid5 over a constant URL so any reader can
# re-derive and verify it rather than trusting a magic hex literal.
# The domain here is historical and MUST NOT be updated to the platform's
# current one: this string is the uuid5 namespace, so changing it re-keys
# every report_id already delivered. The schema $ids moved; this did not.
#   == uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.uz/ns/copilot/incident_report")
_COPILOT_REPORT_NS = uuid.UUID("e012994d-ede5-56bf-b56b-eb98eb949ad1")


def _report_id(customer_code: str, case_id: Any) -> str:
    """CoPilot case ids are ints; incident_report.report_id must be a uuid.

    uuid5 over a fixed namespace makes it deterministic from source identity
    alone (invariant #5). The customer code is folded in so two CoPilot tenants
    that both have case 42 can never collide.

    NEVER change the namespace or the input format: every incident already on
    the platform is identified by the value this produces.

    It lives here, not in `cases.py`, because the alert mapper needs it too: a
    detection's link to its case must name the SAME uuid the incident is filed
    under, or the join points at an id the platform has never seen.
    """
    return str(uuid.uuid5(_COPILOT_REPORT_NS, f"copilot:{customer_code}:{case_id}"))


# --- the detection -> OCSF mapping -------------------------------------------
# Lifted out of `copilot/alerts.py` so `copilot/cases.py` can reach it too: an
# incident's `alerts[]` lists these alerts' `finding_info.uid`, and the host key
# the alert reports must be the one the case reports as an affected asset.
#
# `cases.py` importing `alerts.py` directly is rejected by
# tests/test_layering.py::test_no_adapter_imports_another_adapter -- two
# adapters may share a `client`, `common`, `lib` or `ocsf` module and nothing
# else. This is that sanctioned seam.

def _ip_type_id(value):
    return adapterlib.ip_observable_type(value, None)


# Shared with every other adapter -- see connector/adapterlib.py.
# Aliased rather than inlined so the call sites below read the same,
# but there is now exactly ONE implementation in the tree.
def _normalize_host(value):
    """The shared join key, plus CoPilot's own "no asset" sentinel.

    Without the sentinel every unattributed alert would share one fictional
    device called `no asset found`, and it would join to nothing."""
    return adapterlib.normalize_host(value, placeholders=(_NO_ASSET,))


_SHA256_RE = adapterlib.SHA256_RE

# CoPilot AlertStatus -> OCSF status_id.
_STATUS = {
    "OPEN": ocsf.STATUS_NEW,
    "IN_PROGRESS": ocsf.STATUS_IN_PROGRESS,
    "CLOSED": ocsf.STATUS_ARCHIVED,   # guide Appendix B: closed -> 5 Archived
}

# CoPilot's placeholder when an alert could not be tied to a device. Emitting it
# as a hostname would create a fake asset called "No asset found" in the national
# estate view and poison the incident<->asset join.
_NO_ASSET = "no asset found"



def _status_id(status: Any) -> int:
    return _STATUS.get(str(status or "").strip().upper(), ocsf.STATUS_UNKNOWN)


def _host(alert: Dict[str, Any]) -> Optional[str]:
    """First real asset on the alert, as the join key. CoPilot attaches a
    literal 'No asset found' placeholder when it could not resolve one."""
    for asset in alert.get("assets") or []:
        if isinstance(asset, dict):
            host = _normalize_host(asset.get("asset_name"))
            if host:
                return host
    return None


def _observables(alert: Dict[str, Any]) -> List[Dict[str, Any]]:
    """IOCs plus the affected host. CoPilot's AlertIocValue enum is
    {IP, DOMAIN, HASH, URL}; HASH is untyped, so it is only emitted when it is 64
    hex chars -- labelling an unknown digest as a national IOC hash is a claim
    we cannot support."""
    items = [ocsf.observable(ocsf.OBS_HOSTNAME, _host(alert))]
    for ioc in alert.get("iocs") or []:
        if not isinstance(ioc, dict):
            continue
        value = ioc.get("value")
        if not isinstance(value, str) or not value.strip():
            continue
        value = value.strip()
        kind = str(ioc.get("type") or "").strip().upper()
        if kind == "IP":
            type_id = _ip_type_id(value)
        elif kind == "DOMAIN":
            type_id = ocsf.OBS_HOSTNAME
        elif kind == "URL":
            type_id = ocsf.OBS_URL if value.lower().startswith(("http://", "https://")) else None
        elif kind == "HASH":
            type_id = ocsf.OBS_HASH if _SHA256_RE.match(value) else None
        else:
            type_id = None
        if type_id is not None:
            items.append(ocsf.observable(type_id, value))
    return ocsf.dedup_observables(items)


def alert_to_ocsf(alert: Dict[str, Any], *, tz_offset_hours: int = 0) -> Dict[str, Any]:
    """Map one CoPilot alert to a UzCORE alert body.

    Raises KeyError/ValueError on unmappable input; the runtime catches both and
    counts the record rejected rather than shipping a malformed finding.
    """
    alert_id = alert.get("id")
    if not alert_id:
        raise ValueError("copilot alert has no id")
    time_ms = ocsf.epoch_ms(alert.get("alert_creation_time"), tz_offset_hours)
    if time_ms is None:
        raise ValueError(f"copilot alert {alert_id} has no parseable alert_creation_time")

    title = str(alert.get("alert_name") or "").strip()
    if not title:
        raise ValueError(f"copilot alert {alert_id} has no alert_name")

    return ocsf.detection_finding(
        time_ms=time_ms,
        # See the module docstring: CoPilot's alert list carries no severity, and
        # 0/Unknown is the honest report rather than an invented level.
        severity_id=ocsf.SEVERITY_UNKNOWN,
        product={"name": "SOCFortress CoPilot"},
        finding_uid=str(alert_id),
        title=title,
        status_id=_status_id(alert.get("status")),
        device=ocsf.affected_device(_host(alert)),
        observables=_observables(alert),
        description=alert.get("alert_description"),
        # The raw event (`/alert/context/{id}`) is deliberately NOT fetched: one
        # extra GET per alert against the high-volume source. If that is ever
        # revisited, map its source_ip -> observable 2 and fortigate_user -> 4;
        # UzCORE has no raw_data slot. Tracked in PRODUCTION_CHECKLIST.md.
    )
