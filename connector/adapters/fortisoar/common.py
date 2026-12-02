"""Helpers both FortiSOAR telemetries share.

THE FOLD (decisions.md M22, the Updive SIEM<->SOAR rule applied to Fortinet):
FortiSOAR pulls every FortiSIEM incident in as an alert, and the FortiSIEM
connector already reports that incident under its `incidentId`. So a FortiSIEM-
forwarded alert is reported under `sourceId` (== incidentId, measured 3/3 live),
with the body built by FortiSIEM's own mapper from `sourcedata.incident_data` --
only `status_id` (the analyst's triage) comes from FortiSOAR. Any other alert is
reported under its `uuid`, NEVER its `id`: FortiSOAR's ids are small integers
that collide with FortiSIEM's.
"""
from __future__ import annotations

import html
import json
import re
from typing import Any, Dict, Optional

from .. import  lib as adapterlib
from .. import ocsf
from ..fortinet import incident_to_ocsf as fortisiem_incident_to_ocsf

_FORTISIEM_SOURCES = {"fortinet fortisiem", "fortisiem"}

# AlertStatus picklist (7.6.1): Open, Investigating, Pending, Closed, Re-Opened.
_ALERT_STATUS = {"open": ocsf.STATUS_NEW, "re-opened": ocsf.STATUS_NEW,
                 "investigating": ocsf.STATUS_IN_PROGRESS,
                 "pending": ocsf.STATUS_IN_PROGRESS,
                 "closed": ocsf.STATUS_ARCHIVED}        # Appendix B: closed -> 5
_TAG_RE = re.compile(r"<[^>]+>")


def word(value: Any) -> str:
    """A picklist (dict with itemValue) or plain value, as a lowercase word."""
    if isinstance(value, dict):
        value = value.get("itemValue")
    return str(value or "").strip().lower()


def sec_to_ms(value: Any) -> Optional[int]:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return None
    return int(v * 1000) if v > 0 else None


def clean_text(value: Any) -> Optional[str]:
    """FortiSOAR descriptions are HTML: tags stripped, entities decoded, spaces collapsed."""
    if not value:
        return None
    text = " ".join(html.unescape(_TAG_RE.sub(" ", str(value))).split())
    return text or None


def fortisiem_incident(alert: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The original FortiSIEM incident behind a forwarded alert, or None."""
    if word(alert.get("source")) not in _FORTISIEM_SOURCES:
        return None
    data = alert.get("sourcedata")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError:
            return None
    inc = (data or {}).get("incident_data") if isinstance(data, dict) else None
    return inc if isinstance(inc, dict) and inc.get("incidentId") not in (None, "") else None


def alert_uid(alert: Dict[str, Any]) -> str:
    """THE one rule: used by alerts.py AND by cases.py's alerts[]."""
    if word(alert.get("source")) in _FORTISIEM_SOURCES and alert.get("sourceId"):
        return str(alert["sourceId"]).strip()
    return str(alert.get("uuid") or "")


def alert_status_id(alert: Dict[str, Any]) -> Optional[int]:
    if word(alert.get("closureReason")) == "false positive":
        return ocsf.STATUS_SUPPRESSED
    return _ALERT_STATUS.get(word(alert.get("status")))


def severity_id(value: Any) -> int:
    w = word(value)
    return ocsf.SEVERITY_INFORMATIONAL if w == "minimal" else adapterlib.severity_id(w)


def alert_to_ocsf(alert: Dict[str, Any], *, source_system: str = "FortiSOAR") -> Dict[str, Any]:
    inc = fortisiem_incident(alert)
    status = alert_status_id(alert)
    if inc is not None:
        body = fortisiem_incident_to_ocsf(inc, source_system=source_system)
        body["finding_info"]["uid"] = alert_uid(alert)
        if status is not None:
            body["status_id"] = status
        return body
    # A FortiSOAR-native alert. No live sample yet: mapped from the field list.
    time_ms = (adapterlib_int(alert.get("epochTime")) or sec_to_ms(alert.get("eventTime"))
               or sec_to_ms(alert.get("createDate")))
    if not time_ms:
        raise ValueError(f"fortisoar alert {alert.get('uuid')} has no time")
    host = adapterlib.normalize_host(alert.get("computerName"))
    return ocsf.detection_finding(
        time_ms=time_ms,
        severity_id=severity_id(alert.get("severity")),
        product={"name": source_system},
        finding_uid=alert_uid(alert),
        title=alert.get("rule") or alert.get("name"),
        description=clean_text(alert.get("description")) or alert.get("name"),
        status_id=status,
        device=ocsf.affected_device(host, None),
        observables=[ocsf.observable(ocsf.OBS_HOSTNAME, host)],
    )


def adapterlib_int(value: Any) -> Optional[int]:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    return v if v > 0 else None