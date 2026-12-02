"""FortiSIEM cases -> UzCORE `incident_report` (`incidents[]` elements).

A FortiSIEM *case* is the analyst workflow above its incidents (rule
triggers), so it is the incident report, and the incidents linked to it are the
alerts it lists in `alerts[]` -- exactly the alert telemetry's
`finding_info.uid`, both being FortiSIEM's `incidentId`.

Read through the web UI's own API (`/phoenix/rest/h5/case/*`, session login --
see `client.py`), because the documented `pub/case` refuses every body.

What drives the shape of this module:

**The vocabulary is FortiSIEM 7.6's, read from its UI bundle.** States:
New / Assigned / InProgress / PendCustFeedback / RecvCustFeedback / Closed.
Severity (`priority`): Critical / High / Medium / Low. Stages: Detection,
Analysis, Containment, Eradication, Recovery, Lesson Learned. Close codes are
"Solved (...)" / "Not Solved (...)" -- an outcome of the TICKET, not a verdict
on the threat, so the verdict comes from the linked incidents' resolution
(True / False Positive) instead.

**Cases are read in full every cycle** (`full_scan`): the list carries no
update time, so a date filter would drop exactly the state changes an incident
report exists to carry (invariant #7). `_fingerprint` makes that affordable --
an unchanged case re-collects to the same key and the outbox drops it.

**What is never sent:** the assignee, creator and interested users (people),
and note text. The close note goes out as `response.closing_note`, scrubbed of
hosts, IPs and e-mail addresses (§2.4.8).
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ... import identity
from ...config import Config
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from .. import lib as adapterlib
from .client import FortiSiemClient, client_from_config
from ..fortinet import affected, attack_pairs, host_key, parse_kv, tactic_names, technique_ids

log = logging.getLogger(__name__)

# FortiSIEM case state -> lifecycle.status_id (Appendix B.5).
_STATE_TO_STATUS_ID = {
    "new": adapterlib.STATUS_NEW,
    "assigned": adapterlib.STATUS_IN_PROGRESS,
    "inprogress": adapterlib.STATUS_IN_PROGRESS,
    "reopened": adapterlib.STATUS_IN_PROGRESS,
    "pendcustfeedback": adapterlib.STATUS_ON_HOLD,
    "recvcustfeedback": adapterlib.STATUS_IN_PROGRESS,
    "closed": adapterlib.STATUS_CLOSED,
}

# incidentReso: 2 True Positive, 3 False Positive (also seen as words).
_RESO_TP, _RESO_FP = {"2", "true positive"}, {"3", "false positive"}

_IP_SRC_KEYS = ("srcIpAddr",)
_KEY_EPOCH = "uzcore-1"


def _ms(value: Any) -> Optional[int]:
    """A case/incident time as epoch ms. The h5 API returns epoch ms; a
    string form is parsed defensively rather than dropped."""
    if isinstance(value, bool) or value in (None, "", 0, "0"):
        return None
    if isinstance(value, (int, float)):
        v = int(value)
        return v if v > 0 else None
    text = str(value).strip()
    if text.isdigit():
        return int(text) or None
    moment = adapterlib.parse_dt(text)
    return int(moment.timestamp() * 1000) if moment else None


def _first(case: Dict[str, Any], *names: str) -> Any:
    for n in names:
        if case.get(n) not in (None, ""):
            return case[n]
    return None


def _case_id(case: Dict[str, Any]) -> Optional[str]:
    cid = _first(case, "id", "ticketId", "caseId")
    return str(cid).strip() if cid not in (None, "") else None


def _status_id(case: Dict[str, Any]) -> int:
    state = str(case.get("state") or "").strip().lower().replace(" ", "")
    return _STATE_TO_STATUS_ID.get(state) or adapterlib.incident_status_id(case.get("state"))


def _verdict_id(incidents: Sequence[Dict[str, Any]]) -> Optional[int]:
    """From the linked incidents' resolutions: any TP -> true positive; all
    resolved FP -> false positive; otherwise none (never invented)."""
    resos = [str(i.get("incidentReso") or "").strip().lower() for i in incidents]
    if any(r in _RESO_TP for r in resos):
        return 2
    if resos and all(r in _RESO_FP for r in resos):
        return 1
    return None


def incident_ids(case: Dict[str, Any], incidents: Sequence[Dict[str, Any]]) -> List[str]:
    """Linked incident ids: the fetched incidents first, else the case's own
    comma-separated `ticketIncidentId` column."""
    ids = [str(i.get("incidentId")) for i in incidents if i.get("incidentId") not in (None, "")]
    if not ids:
        raw = _first(case, "ticketIncidentId", "incidentIds")
        ids = [p.strip() for p in str(raw or "").split(",") if p.strip()]
    out: List[str] = []
    for i in ids:
        if i not in out:
            out.append(i)
    return out[:500]


def _asset_uids(case: Dict[str, Any], incidents: Sequence[Dict[str, Any]]) -> List[str]:
    """The join key to `asset_inventory`: the incidents' affected hosts (the
    same rule the alert uses), then the case's own Assets column. IPs never
    become hostnames (`host_key` refuses them)."""
    out: List[str] = []
    for inc in incidents:
        host = affected(inc)["hostname"]
        if host and host not in out:
            out.append(host)
    for part in str(case.get("caseEntity") or "").replace(";", ",").split(","):
        host = host_key(part.strip())
        if host and host not in out:
            out.append(host)
    return out[:1000]


def _indicators(incidents: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attacker infrastructure only: the incidents' SOURCE addresses. The
    target is the victim and never an IOC (Appendix C.1); `lib.indicator`
    drops internal and non-routable addresses."""
    found = []
    for inc in incidents:
        kv = parse_kv(inc.get("incidentSrc"))
        for key in _IP_SRC_KEYS:
            if kv.get(key):
                found.append(adapterlib.indicator("ip", kv[key]))
    return adapterlib.dedupe_indicators(found)[:200]


def _fingerprint(case: Dict[str, Any], incidents: Sequence[Dict[str, Any]]) -> str:
    """Hash of every source field that can change the body -- and nothing else.

    Excluded on purpose: assignee/creator/interested (people, never sent, so a
    reassignment must not re-deliver), `elapsed` (grows every second) and
    `riskScore` (not reported).
    """
    material = {
        "state": case.get("state"), "stage": case.get("caseStage"),
        "priority": case.get("priority"), "summary": case.get("remark"),
        "assets": case.get("caseEntity"), "created": case.get("creationTime"),
        "closed": _first(case, "closedTime", "closeTime", "closed"),
        "resolve": case.get("resolveTime"), "closeCode": case.get("closeCode"),
        "closeNote": case.get("closeNote"),
        "incidents": sorted(
            f"{i.get('incidentId')}:{i.get('incidentReso')}:{i.get('incidentStatus')}:"
            f"{i.get('incidentTarget')}:{i.get('incidentSrc')}:{i.get('attackTechnique')}"
            for i in incidents),
        "ticketIncidentId": case.get("ticketIncidentId"),
    }
    raw = json.dumps(material, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def case_to_body(case: Dict[str, Any], *, org_id: str, source_system: str = "FortiSIEM",
                 tlp: str = "AMBER",
                 incidents: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """One FortiSIEM case as one UzCORE `incidents[]` element."""
    incidents = list(incidents or [])
    case_id = _case_id(case)
    if not case_id:
        raise ValueError("fortisiem case has no id")

    opened_ms = _ms(case.get("creationTime"))
    if not opened_ms:
        raise ValueError(f"fortisiem case {case_id} has no creationTime")
    firsts = [m for m in (_ms(i.get("incidentFirstSeen")) for i in incidents) if m]
    lasts = [m for m in (_ms(i.get("incidentLastSeen")) for i in incidents) if m]
    detected_ms = min([opened_ms, *firsts])

    status_id = _status_id(case)
    closed_ms = None
    if status_id == adapterlib.STATUS_CLOSED:
        resolve = _ms(case.get("resolveTime"))       # a DURATION in ms
        closed_ms = (_ms(_first(case, "closedTime", "closeTime", "closed"))
                     or (opened_ms + resolve if resolve else None) or opened_ms)
        closed_ms = max(closed_ms, opened_ms)
    updated_ms = max([opened_ms, *(lasts or []), *([closed_ms] if closed_ms else [])])

    title = str(case.get("remark") or "").strip() or f"FortiSIEM case {case_id}"
    techniques = [t for i in incidents for t in technique_ids(i)]
    tactics = [t for i in incidents for t in tactic_names(i)]
    category, event_type = adapterlib.rsit(techniques, tactics, title)
    asset_uids = _asset_uids(case, incidents)

    lifecycle: Dict[str, Any] = {
        "status_id": status_id,
        "detected_at": adapterlib.iso_z(detected_ms),
        "opened_at": adapterlib.iso_z(opened_ms),
        "updated_at": adapterlib.iso_z(updated_ms),
    }
    if closed_ms:
        lifecycle["closed_at"] = adapterlib.iso_z(closed_ms)
        resolve = _ms(case.get("resolveTime"))
        if resolve:
            lifecycle["time_to_resolve_sec"] = resolve // 1000
    verdict = _verdict_id(incidents)
    if verdict is not None:
        lifecycle["verdict_id"] = verdict

    body: Dict[str, Any] = {
        "report_id": identity.uzcore_report_id(org_id, case_id),
        "source_case_id": case_id,
        "source_system": source_system[:120],
        "tlp": tlp,
        "lifecycle": lifecycle,
        "classification": {
            "event_category": category,
            "event_type": event_type,
            "title": adapterlib.incident_title(
                adapterlib.scrub_free_text(title, asset_uids) or title, case_id),
            "description": (adapterlib.scrub_free_text(title, asset_uids) or title)[:2000],
            "severity_id": adapterlib.severity_id(case.get("priority")),
        },
        "technical": {
            "affected_asset_uids": asset_uids,
            "indicators": _indicators(incidents),
        },
        "activity": [a for a in (
            {"time": adapterlib.iso_z(opened_ms), "type": "case_opened"},
            {"time": adapterlib.iso_z(closed_ms), "type": "case_closed"} if closed_ms else None,
        ) if a and a["time"]],
    }
    mitre = adapterlib.mitre_attacks([p for i in incidents for p in attack_pairs(i)])
    if mitre:
        body["technical"]["mitre_attacks"] = mitre
    alert_ids = incident_ids(case, incidents)
    if alert_ids:
        body["alerts"] = alert_ids
    if closed_ms:
        note = adapterlib.scrub_free_text(case.get("closeNote"), asset_uids)
        if note:
            body["response"] = {"closing_note": note[:2000]}
    return body


class FortiSiemIncidentAdapter:
    name = "fortisiem-cases"
    finding_type = FindingType.INCIDENT_REPORT

    def __init__(self, client: FortiSiemClient, org_id: str, *,
                 source_system: str = "FortiSIEM", tlp: str = "AMBER",
                 include_incidents: bool = True,
                 connector_name: str = "fortisiem", connector_version: str = "0.1.0"):
        if not org_id:
            raise ValueError("org_id is required for incident_report "
                             "(set the Organization ID in the admin UI -- on the "
                             "General page, or on this connector)")
        self.client = client
        self.org_id = org_id
        self.source_system = source_system
        self.tlp = tlp
        self.include_incidents = bool(include_incidents)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "FortiSiemIncidentAdapter":
        from ...config import as_bool

        return cls(client_from_config(cfg),
                   org_id=cfg.subject_org_id or cfg.org_id,
                   source_system=cfg.fortisiem_source_system or "FortiSIEM",
                   tlp=cfg.fortisiem_tlp or "AMBER",
                   include_incidents=as_bool(cfg.fortisiem_case_include_incidents))

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Every case, every cycle (`full_scan`; `since` is ignored)."""
        seen = 0
        for case in self.client.iter_cases():
            case_id = _case_id(case)
            if not case_id:
                log.warning("skipping fortisiem case with no id (summary=%s)",
                            str(case.get("remark"))[:60])
                continue
            incidents: List[Dict[str, Any]] = []
            if self.include_incidents:
                incidents = self.client.case_incidents(case_id)
            seen += 1
            yield RawEvent(source_id=case_id, data={"case": case, "incidents": incidents})
        log.debug("fortisiem cases collect: %d", seen)

    def to_finding(self, raw: RawEvent) -> Finding:
        case = raw.data["case"]
        incidents = raw.data.get("incidents") or []
        body = case_to_body(case, org_id=self.org_id, source_system=self.source_system,
                            tlp=self.tlp, incidents=incidents)
        updated = body["lifecycle"]["updated_at"]
        observed_at = (adapterlib.parse_dt(updated) or datetime.now(timezone.utc)).isoformat()
        key = stable_idempotency_key(self.name, _case_id(case),
                                     _fingerprint(case, incidents), _KEY_EPOCH)
        return Finding(
            finding_type=FindingType.INCIDENT_REPORT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        return self.client.probe()
