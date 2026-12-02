"""Helpers FortiSIEM and FortiSOAR share -- top-level so both tools may import it (invariant #2).

The alert and the asset inventory MUST agree on how a device is named, or the
alert's `device.hostname` and the inventory's `asset_uid` stop joining -- so
that one rule (`host_key`) lives here, not in either adapter.

FIELD NAMES ARE FROM FORTINET'S PUBLISHED INCIDENT API, NOT YET FROM A LIVE
RECORD: the lab appliance held no incidents when this was written (2026-10-27).
Every read is defensive for that reason, and the names get pinned against
captured records before the alert telemetry is enabled anywhere.

What the documented shape looks like, and why each mapping is what it is:

  * `incidentSrc` / `incidentTarget` are not objects but `key:value,` strings,
    e.g. `"srcIpAddr:198.51.100.1,hostName:WS-01,"`. `parse_kv` reads them.
  * `eventSeverity` is FortiSIEM's 0-10 scale and `eventSeverityCat` its word
    (LOW / MEDIUM / HIGH / CRITICAL). The word wins; the number is the fallback.
  * `incidentStatus`: 0 Active, 1 Auto Cleared, 2 Manually Cleared,
    3 System Cleared. `incidentReso`: 1 Open, 2 True Positive,
    3 False Positive, 4 In Progress.
  * `attackTechnique` is a JSON-encoded list of `{name, techniqueid}`, and
    `attackTactic` a tactic NAME (sometimes comma-separated).
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from . import lib as adapterlib
from . import ocsf

# incidentStatus -> OCSF finding status. Guide Appendix B: a cleared incident
# is 5 Archived, never 4 Resolved -- clearing says the condition stopped, not
# that anyone resolved it.
_STATUS_ACTIVE, _STATUS_CLOSED, _STATUS_SUPPRESSED = 1, 5, 3
# incidentReso: FortiSIEM 7.x sends the WORD ("Open", "True Positive",
# "False Positive" -- seen live 2026-11-24); the documented number 3 is kept.
_RESO_FALSE_POSITIVE = {"3", "false positive"}

# Keys inside incidentSrc / incidentTarget that name a HOST, in preference
# order. IP keys are deliberately absent: an IP is never a hostname (§2.4.7).
_HOST_KEYS = ("hostName", "destName", "srcName", "computer", "deviceName")
_IP_KEYS = ("hostIpAddr", "destIpAddr", "srcIpAddr", "ipAddr")
_USER_KEYS = ("user", "destUser", "srcUser")


def host_key(name: Any) -> Optional[str]:
    """The FortiSIEM device's join key -- shared by `alerts` and `assets`, so the
    alert's `device.hostname` and the inventory's `asset_uid` are one string."""
    return adapterlib.normalize_host(name) if isinstance(name, str) else None


def parse_kv(value: Any) -> Dict[str, str]:
    """`"srcIpAddr:198.51.100.1,hostName:WS-01,"` -> {"srcIpAddr": ..., "hostName": ...}.

    Splits each pair on its FIRST colon only, so an IPv6 address or a
    `domain\\user` value survives. A dict (should a release send one) is taken
    as-is.
    """
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items() if v not in (None, "")}
    out: Dict[str, str] = {}
    for part in str(value or "").split(","):
        key, sep, val = part.partition(":")
        if sep and key.strip() and val.strip():
            out.setdefault(key.strip(), val.strip())
    return out


def _int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def severity_id(inc: Dict[str, Any]) -> int:
    word = adapterlib.severity_id(inc.get("eventSeverityCat"))
    if word:
        return word
    num = _int(inc.get("eventSeverity"))
    if num is None:
        return 0
    # FortiSIEM's own banding: 0-4 LOW, 5-8 MEDIUM, 9-10 HIGH.
    return 2 if num <= 4 else 3 if num <= 8 else 4


def status_id(inc: Dict[str, Any]) -> Optional[int]:
    if str(inc.get("incidentReso") or "").strip().lower() in _RESO_FALSE_POSITIVE:
        return _STATUS_SUPPRESSED
    status = _int(inc.get("incidentStatus"))
    if status is None:
        return None
    return _STATUS_ACTIVE if status == 0 else _STATUS_CLOSED



def technique_ids(inc: Dict[str, Any]) -> List[str]:
    """ATT&CK technique ids from `attackTechnique`, a JSON-encoded list of
    `{name, techniqueid}` (a plain comma list is accepted too)."""
    raw = inc.get("attackTechnique")
    items: List[Any] = []
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            items = parsed if isinstance(parsed, list) else [parsed]
        except ValueError:
            items = [t.strip() for t in raw.split(",")]
    out = []
    for item in items:
        tid = (item.get("techniqueid") or item.get("techniqueId") or item.get("id")
               if isinstance(item, dict) else item)
        if tid and str(tid).strip() not in out:
            out.append(str(tid).strip())
    return out


def tactic_names(inc: Dict[str, Any]) -> List[str]:
    return [t.strip() for t in str(inc.get("attackTactic") or "").split(",") if t.strip()]


def attack_pairs(inc: Dict[str, Any]) -> List[tuple]:
    """(technique, tactic) pairs for `lib.mitre_attacks`. Shared by the alert
    and the case mapping so an incident report's `mitre_attacks` and its
    alerts' `attacks` cannot disagree. Tactic None = let the ATT&CK table
    decide, narrowed by the tactics the incident names."""
    pairs: List[tuple] = [(t, None) for t in technique_ids(inc)]
    pairs += [(None, ta) for ta in tactic_names(inc)]
    return pairs


def attacks(inc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """`finding_info.attacks[]`: each technique under the tactic(s) it sits in
    (packaged ATT&CK table -- every technique must have a tactic), plus the
    incident's own tactic names on their own."""
    out = []
    for tech in technique_ids(inc):
        known = adapterlib.technique_tactics(tech)
        if known:
            out.extend(ocsf.attack(technique_uid=tech, tactic=ta) for ta in known)
        else:
            out.append(ocsf.attack(technique_uid=tech))
    out.extend(ocsf.attack(tactic=ta) for ta in tactic_names(inc))
    return ocsf.dedup_attacks(out)


def affected(inc: Dict[str, Any]) -> Dict[str, Optional[str]]:
    """The affected host: the TARGET first (what the rule says was hit), the
    source second. Returns hostname (normalised) and the matching IP."""
    for field in ("incidentTarget", "incidentSrc"):
        kv = parse_kv(inc.get(field))
        host = next((h for h in (host_key(kv.get(k)) for k in _HOST_KEYS) if h), None)
        if host:
            ip = next((kv[k] for k in _IP_KEYS if kv.get(k)), None)
            return {"hostname": host, "ip": ip}
    target = parse_kv(inc.get("incidentTarget"))
    target_ip = next((target[k] for k in _IP_KEYS if target.get(k)), None)
    # The reporting device is the affected host only for a host-based rule --
    # when the target names no OTHER address. "No logs from a device" names the
    # quiet device by IP and is reported by FortiSIEM itself (live, 2026-11-24),
    # so falling back to the reporter would blame FortiSIEM.
    rpt_ip = inc.get("incidentRptIp")
    host = host_key(inc.get("incidentRptDevName"))
    if host and (not target_ip or target_ip == rpt_ip):
        return {"hostname": host, "ip": rpt_ip}
    # No hostname anywhere (UzCORE 1.2.0 makes it optional): the target's
    # address still says which device was hit.
    return {"hostname": None, "ip": target_ip}


def observables(inc: Dict[str, Any], host: Optional[str]) -> List[Optional[Dict[str, Any]]]:
    src, dst = parse_kv(inc.get("incidentSrc")), parse_kv(inc.get("incidentTarget"))
    out: List[Optional[Dict[str, Any]]] = [ocsf.observable(ocsf.OBS_HOSTNAME, host)]
    for kv in (src, dst):
        for key in _IP_KEYS:
            if kv.get(key):
                # No fallback: a value under an IP key that is not an address
                # is dropped rather than mislabelled.
                out.append(ocsf.observable(adapterlib.ip_observable_type(kv[key]),
                                           kv[key]))
        for key in _USER_KEYS:
            if kv.get(key):
                out.append(ocsf.observable(ocsf.OBS_USER_NAME, kv[key]))
        for key in ("hashCode", "fileHash", "md5", "sha1", "sha256"):
            if kv.get(key):
                out.append(ocsf.observable(ocsf.OBS_HASH, kv[key]))
        if kv.get("fileName"):
            out.append(ocsf.observable(ocsf.OBS_FILE_NAME, kv["fileName"]))
        if kv.get("infoURL") or kv.get("url"):
            out.append(ocsf.observable(ocsf.OBS_URL, kv.get("infoURL") or kv.get("url")))
    return out


def incident_to_ocsf(inc: Dict[str, Any], *, source_system: str = "FortiSIEM") -> Dict[str, Any]:
    """Map one FortiSIEM incident (a rule trigger) to a UzCORE alert body."""
    first = _int(inc.get("incidentFirstSeen"))
    last = _int(inc.get("incidentLastSeen"))
    time_ms = first or last
    if not time_ms:
        raise ValueError(f"FortiSIEM incident {inc.get('incidentId')} has no "
                         f"incidentFirstSeen/incidentLastSeen")
    dev = affected(inc)
    return ocsf.detection_finding(
        time_ms=time_ms,
        start_time_ms=first,
        end_time_ms=last,
        severity_id=severity_id(inc),
        product={"name": source_system},
        finding_uid=str(inc.get("incidentId")),
        # The rule's NAME, not the event text (§3.4.5).
        title=inc.get("eventName") or inc.get("ruleName") or inc.get("incidentTitle"),
        description=inc.get("incidentTitle"),
        status_id=status_id(inc),
        attacks=attacks(inc),
        device=ocsf.affected_device(dev["hostname"], dev["ip"]),
        observables=observables(inc, dev["hostname"]),
        event_code=inc.get("eventType") or inc.get("ruleId"),
        event_name=inc.get("ruleName") or inc.get("eventName"),
        count=_int(inc.get("count")),
    )
