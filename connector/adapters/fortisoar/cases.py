"""FortiSOAR incidents -> UzCORE `incident_report`. full_scan + a state
fingerprint: incidents are edited for weeks and few in number."""
from __future__ import annotations


import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from ... import identity
from ...config import Config
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from .. import lib as adapterlib
from ..fortinet import affected, attack_pairs, technique_ids, tactic_names
from .client import FortiSoarClient, client_from_config
from .common import alert_uid, fortisiem_incident, sec_to_ms, severity_id, word

log = logging.getLogger(__name__)
_KEY_EPOCH = "uzcore-1"


# IncidentStatus picklist (7.6.1): Open, In Progress, Awaiting, Inactive.
_STATUS = {"open": adapterlib.STATUS_NEW, "in progress": adapterlib.STATUS_IN_PROGRESS,
           "awaiting": adapterlib.STATUS_ON_HOLD, "inactive": adapterlib.STATUS_CLOSED,
           "resolved": adapterlib.STATUS_CLOSED, "closed": adapterlib.STATUS_CLOSED}


# Incident `category` (the analyst's classification) -> RSIT. Seen live: the
# first two. Extend from the instance's category picklist; unknown -> MITRE/title.
_CATEGORY = {
    "brute force attempts": ("intrusion_attempts", "brute_force"),
    "data exfiltration": ("information_content_security", "unauthorised_information_access"),
    "denial of service": ("availability", "dos"),
    "malware": ("malicious_code", "infected_system"),
    "phishing": ("fraud", "phishing"),
    "unauthorized access": ("intrusions", "unprivileged_account_compromise"),
}



_PHASE_DATES = ("identificationDate", "confirmationDate", "containmentDate",
                "eradicationDate", "recoveryDate")



def _linked(incident: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [a for a in (incident.get("alerts") or []) if isinstance(a, dict)]


def _fingerprint(incident: Dict[str, Any]) -> str:
    """Every field that changes the body, nothing else (no people, no comments)."""
    material = {k: word(incident.get(k)) for k in ("status", "severity", "phase", "category")}
    material["name"] = incident.get("name")
    material.update({k: incident.get(k) for k in _PHASE_DATES})
    material["alerts"] = sorted(f"{alert_uid(a)}:{word(a.get('status'))}" for a in _linked(incident))
    raw = json.dumps(material, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def incident_to_body(incident: Dict[str, Any], *, org_id: str,
                     source_system: str = "FortiSOAR", tlp: str = "AMBER") -> Dict[str, Any]:
    case_id = str(incident.get("uuid") or "")
    opened_ms = sec_to_ms(incident.get("createDate"))
    if not case_id or not opened_ms:
        raise ValueError("fortisoar incident without uuid/createDate")
    alerts = _linked(incident)
    sources = [i for i in (fortisiem_incident(a) for a in alerts) if i]

    firsts = [m for m in (sec_to_ms(a.get("eventTime")) for a in alerts) if m]
    firsts += [int(i["incidentFirstSeen"]) for i in sources if str(i.get("incidentFirstSeen") or "").isdigit()]
    status_id = _STATUS.get(word(incident.get("status")),
                            adapterlib.incident_status_id(word(incident.get("status"))))
    closed_ms = None
    if status_id == adapterlib.STATUS_CLOSED:
        phase_ms = [m for m in (sec_to_ms(incident.get(k)) for k in _PHASE_DATES) if m]
        closed_ms = max(phase_ms or [sec_to_ms(incident.get("modifyDate")) or opened_ms])
    updated_ms = max(opened_ms, sec_to_ms(incident.get("modifyDate")) or 0, closed_ms or 0)

    hosts: List[str] = []
    for inc in sources:
        h = affected(inc)["hostname"]
        if h and h not in hosts:
            hosts.append(h)
    title = str(incident.get("name") or "").strip() or f"FortiSOAR incident {incident.get('id')}"
    category = _CATEGORY.get(word(incident.get("category"))) or adapterlib.rsit(
        [t for i in sources for t in technique_ids(i)],
        [t for i in sources for t in tactic_names(i)], title)

    lifecycle: Dict[str, Any] = {
        "status_id": status_id,
        "detected_at": adapterlib.iso_z(min([opened_ms, *firsts])),
        "opened_at": adapterlib.iso_z(opened_ms),
        "updated_at": adapterlib.iso_z(updated_ms),
    }
    contained = sec_to_ms(incident.get("containmentDate"))
    if contained and contained >= opened_ms:
        lifecycle["time_to_contain_sec"] = (contained - opened_ms) // 1000
    if closed_ms:
        lifecycle["closed_at"] = adapterlib.iso_z(closed_ms)
        lifecycle["time_to_resolve_sec"] = (closed_ms - opened_ms) // 1000

    scrubbed = adapterlib.scrub_free_text(title, hosts) or title
    body: Dict[str, Any] = {
        "report_id": identity.uzcore_report_id(org_id, case_id),
        "source_case_id": case_id,
        "source_system": source_system[:120],
        "tlp": tlp,
        "lifecycle": lifecycle,
        "classification": {
            "event_category": category[0], "event_type": category[1],
            "title": adapterlib.incident_title(scrubbed, incident.get("id")),
            "description": scrubbed[:2000],
            "severity_id": severity_id(incident.get("severity")),
        },
        "technical": {"affected_asset_uids": hosts, "indicators": []},
        "activity": [a for a in (
            {"time": adapterlib.iso_z(opened_ms), "type": "case_opened"},
            {"time": adapterlib.iso_z(closed_ms), "type": "case_closed"} if closed_ms else None,
        ) if a],
    }
    mitre = adapterlib.mitre_attacks([p for i in sources for p in attack_pairs(i)])
    if mitre:
        body["technical"]["mitre_attacks"] = mitre
    uids = [u for u in dict.fromkeys(alert_uid(a) for a in alerts) if u]
    if uids:
        body["alerts"] = uids
    return body


class FortiSoarIncidentAdapter:
    name = "fortisoar-cases"
    finding_type = FindingType.INCIDENT_REPORT

    def __init__(self, client: FortiSoarClient, org_id: str, *, source_system: str = "FortiSOAR",
                 tlp: str = "AMBER", connector_name: str = "fortisoar",
                 connector_version: str = "0.1.0"):
        if not org_id:
            raise ValueError("org_id is required for incident_report")
        self.client, self.org_id = client, org_id
        self.source_system, self.tlp = source_system, tlp
        self.connector_name, self.connector_version = connector_name, connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "FortiSoarIncidentAdapter":
        return cls(client_from_config(cfg), org_id=cfg.subject_org_id or cfg.org_id,
                   source_system=cfg.fortisoar_source_system or "FortiSOAR",
                   tlp=cfg.fortisoar_tlp or "AMBER")

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        for incident in self.client.iter_incidents():
            if incident.get("uuid"):
                yield RawEvent(source_id=str(incident["uuid"]), data=incident)

    def to_finding(self, raw: RawEvent) -> Finding:
        incident = raw.data
        body = incident_to_body(incident, org_id=self.org_id,
                                source_system=self.source_system, tlp=self.tlp)
        observed = adapterlib.parse_dt(body["lifecycle"]["updated_at"]) or datetime.now(timezone.utc)
        return Finding(
            finding_type=FindingType.INCIDENT_REPORT,
            body=body,
            idempotency_key=stable_idempotency_key(self.name, str(incident["uuid"]),
                                                   _fingerprint(incident), _KEY_EPOCH),
            observed_at=observed.isoformat(),
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        return self.client.probe()