"""TheHive cases -> UzCORE `incident_report` (`incidents[]` elements).

Written against a live TheHive 5.7.6-1, not against the documentation. Every
vocabulary below was measured; `labs/thehive/README.md` records the run and
`labs/thehive/probe.py` reproduces it. Two values that looked obvious from the
docs were wrong and cost a 400 each, so the measured ones are marked.

Three things drive the shape of this module:

**`stage`, not `status`, decides the lifecycle.** `listCaseStatus` returns
*objects* created by `system@thehive.local`, with `value`, `stage` and `order` --
an instance-configurable vocabulary, not an enum. A deployment can add its own
status. So the structural axis (`New`/`InProgress`/`Closed`) is what maps to
`lifecycle.status_id`, and `value` only refines it into a verdict. An
adapter that switched on `value` alone would emit nothing for a custom status.

**Cases are read in full, every cycle** (`mode="full_scan"`). The obvious
alternative -- filter on `_updatedAt` -- was measured and is wrong: the field is
ABSENT on a case that has never been edited, so `_gte _updatedAt >= 0` returned
10 of 12 cases. Those two would never be reported, silently and permanently
(invariant #7). `_case_state_fingerprint` is what makes a full scan cheap: an
unchanged case re-collects to the same key and the outbox drops it.

**Timestamps need no repair.** Everything is epoch milliseconds in UTC, verified
with no skew -- unlike the SOAR's false `Z` and Wazuh's naive local time. But
`timeToDetect`, `timeToAcknowledge`, `timeToResolve`, `timeToTriage` and
`handlingDuration` are DURATIONS in ms, not instants; `timeToAcknowledge` in
particular lands inside the plausible epoch-seconds range and reads as a 2004
timestamp if treated as one.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ...config import Config, as_bool
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from .. import lib as adapterlib
from .client import TheHiveClient, thehive_base_url
from ... import identity
from .common import SEVERITY_TO_OCSF, mitre_ids, tlp_label

log = logging.getLogger(__name__)

# MEASURED: stages are New / InProgress / Closed -> UzCORE status_id (B.5).
# TheHive expresses no On Hold or Resolved stage, so neither is invented.
_STAGE_TO_STATUS_ID = {
    "new": adapterlib.STATUS_NEW,
    "inprogress": adapterlib.STATUS_IN_PROGRESS,
    "closed": adapterlib.STATUS_CLOSED,
}

# MEASURED: the seven shipped status values -> verdict_id (Appendix B.6 names
# TheHive explicitly). `Other` and an unknown custom status map to nothing
# rather than being forced into a verdict nobody reached.
_STATUS_TO_VERDICT = {
    "truepositive": 2,
    "falsepositive": 1,
    "duplicated": 10,
    "indeterminate": 0,
}

# TheHive observable dataType -> `technical.indicators[].type`. `hostname` is
# absent on purpose: it names the organisation's own device (an affected asset),
# not attacker infrastructure. A hash is typed by its length.
_INDICATOR_KIND = {
    "ip": "ip", "domain": "domain", "fqdn": "domain", "url": "url",
    "uri_path": "url", "mail": "email", "filename": "file_name",
    "user-agent": "user_agent", "registry": "registry_key",
}
_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}

# Folded into every case key: the move to the UzCORE 1.0 shape re-delivers
# every case ONCE (docs/decisions.md M17).
_KEY_EPOCH = "uzcore-1"


def _epoch_ms(value: Any) -> Optional[int]:
    """TheHive timestamps are already epoch ms, UTC. No timezone repair."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        v = int(value)
        return v if v > 0 else None
    return None


def _iso_utc(ms: Optional[int]) -> Optional[str]:
    """Epoch ms -> offset-aware UTC ISO-8601, for the envelope's `observed_at`.

    TheHive's timestamps are already UTC epoch milliseconds (measured, no skew),
    so this is a format change and never a timezone repair -- which is why it
    does not go through `adapterlib.parse_dt`, whose job is repairing sources
    that serialize naive local time.
    """
    if not ms:
        return None
    return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).isoformat()


def _status_id(case: Dict[str, Any]) -> int:
    stage = str(case.get("stage") or "").strip().lower()
    return _STAGE_TO_STATUS_ID.get(stage) or adapterlib.incident_status_id(case.get("status"))


def _verdict_id(case: Dict[str, Any]) -> Optional[int]:
    return _STATUS_TO_VERDICT.get(str(case.get("status") or "").strip().lower())


def _duration_sec(value: Any) -> Optional[int]:
    """A `timeTo*` value, which is MILLISECONDS, as whole seconds."""
    ms = _epoch_ms(value)
    return ms // 1000 if ms else None


def _indicators(observables: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """IOCs from the case's observables -- only those an analyst flagged
    `ioc: true` (guide Appendix C.1 names exactly this filter for TheHive):
    everything else on a case is context, not an indicator. Normalised by the
    shared `lib.indicator`, which also drops internal addresses."""
    found = []
    for obs in observables or []:
        if not obs.get("ioc"):
            continue
        value = str(obs.get("data") or "").strip()
        dtype = str(obs.get("dataType") or "").lower()
        kind = _INDICATOR_KIND.get(dtype)
        if dtype == "hash":
            kind = _HASH_KIND.get(len(value)) if all(
                c in "0123456789abcdefABCDEF" for c in value) else None
        if kind:
            found.append(adapterlib.indicator(kind, value))
    return adapterlib.dedupe_indicators(found)[:200]


def _asset_uids(observables: Sequence[Dict[str, Any]]) -> List[str]:
    """The join key to `asset_inventory` -- from `hostname` observables ONLY.

    TheHive ships `hostname`, `fqdn` and `domain` as three distinct dataTypes
    (measured against listObservableType). Only `hostname` reliably names a
    device in the reporting organisation's own estate. `domain` is nearly always
    attacker infrastructure -- an early draft of this function accepted it, and a
    ransomware case's `pay-decrypt.example` became `pay-decrypt` in
    `affected_asset_uids`, which tells the platform that attacker domain is one
    of the organisation's assets. `fqdn` is genuinely ambiguous and is excluded
    for the same reason: a fabricated asset pollutes the national asset join for
    everyone, while a missing one is merely incomplete.

    Through `adapterlib.normalize_host`, never a local reimplementation: a
    missing `.lower()` here breaks national incident-to-asset correlation with no
    error anywhere.
    """
    out: List[str] = []
    for obs in observables or []:
        dtype = str(obs.get("dataType") or "").lower()
        if dtype != "hostname":
            continue
        host = adapterlib.normalize_host(obs.get("data"))
        if host and host not in out:
            out.append(host)
    return out[:1000]


def _case_state_fingerprint(case: Dict[str, Any],
                            observables: Sequence[Dict[str, Any]],
                            alerts: Sequence[Dict[str, Any]]) -> str:
    """A stable hash of the *mutable* case state.

    This is the primary change signal, not a backstop: cases are read with
    `full_scan`, so without it every cycle would re-enqueue every case, and
    `_updatedAt` cannot stand in because it is absent until a case is first
    edited.

    THE GOVERNING RULE, same as `soar/cases.py` and `copilot/cases.py`: every
    field that can change the emitted body must be in here, and nothing else may
    be. A body-changing field left out produces a silently undelivered
    correction; a non-body field left in re-delivers every case every cycle.

    Included: stage and status (status_id + verdict_id), severity, tlpLabel,
    title, description, tags (MITRE, RSIT keywords), the timestamps that reach
    the body, summary (the closing note), and a digest of the observables and
    the linked alert ids, which are body content and change independently of
    the case record.

    Excluded: `assignee` -- it is personal data, is banned from the body, and
    must not be hashed either, or a reassignment would re-deliver a case whose
    reported content did not change. `_updatedAt` is excluded for the same
    reason it cannot be the signal: it moves for edits that change nothing we
    report.
    """
    material = {
        "stage": case.get("stage"),
        "status": case.get("status"),
        "severity": case.get("severity"),
        "tlp": case.get("tlpLabel"),
        "title": case.get("title"),
        "description": case.get("description"),
        "tags": sorted(str(t) for t in (case.get("tags") or [])),
        "startDate": case.get("startDate"),
        "endDate": case.get("endDate"),
        "closedDate": case.get("closedDate"),
        "summary": case.get("summary"),
        "observables": sorted(
            f"{o.get('dataType')}:{o.get('data')}:{o.get('ioc')}:{o.get('sighted')}"
            for o in observables or []),
        "alerts": sorted(str(a.get("_id")) for a in alerts or []),
    }
    raw = json.dumps(material, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _activity(case: Dict[str, Any], closed_ms: Optional[int]) -> List[Dict[str, Any]]:
    """What TheHive's case record itself proves happened: it opened, and (if so)
    it closed. Its task and case logs would give a fuller trail, but each is a
    further request per case per cycle and is not fetched."""
    out = [{"time": adapterlib.iso_z(_epoch_ms(case.get("_createdAt"))), "type": "case_opened"}]
    if closed_ms:
        out.append({"time": adapterlib.iso_z(closed_ms), "type": "case_closed"})
    return [a for a in out if a["time"]]


def case_to_body(case: Dict[str, Any], *, org_id: str,
                 source_system: str = "TheHive", default_tlp: str = "AMBER",
                 observables: Optional[Sequence[Dict[str, Any]]] = None,
                 alerts: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """One TheHive case as one UzCORE `incidents[]` element.

    `alerts` are the case's TheHive alerts, when fetched; the incident lists
    their `_id`s, which are exactly the alert telemetry's `finding_info.uid`.
    """
    observables = list(observables or [])
    alerts = list(alerts or [])

    case_id = case.get("_id")
    if not case_id:
        raise ValueError("thehive case has no _id")

    title = str(case.get("title") or "").strip()
    if not title:
        raise ValueError(f"thehive case {case_id} has no title")

    opened_ms = _epoch_ms(case.get("_createdAt"))
    detected_ms = _epoch_ms(case.get("startDate")) or opened_ms
    updated_ms = _epoch_ms(case.get("_updatedAt")) or opened_ms
    if not (opened_ms and detected_ms and updated_ms):
        raise ValueError(f"thehive case {case_id} has no usable timestamps")
    # UzCORE checks detected_at <= opened_at <= updated_at server-side.
    detected_ms = min(detected_ms, opened_ms)
    updated_ms = max(updated_ms, opened_ms)

    techniques = mitre_ids(case.get("tags") or [])
    category, event_type = adapterlib.rsit(techniques, [], title)

    status_id = _status_id(case)
    closed_ms = None
    if status_id == adapterlib.STATUS_CLOSED:
        # Clamped like the SOAR's: an analyst-edited endDate before the case
        # opened would contradict detected_at <= opened_at <= closed_at.
        closed_ms = max(_epoch_ms(case.get("endDate")) or _epoch_ms(case.get("closedDate"))
                        or updated_ms, opened_ms)
    lifecycle: Dict[str, Any] = {
        "status_id": status_id,
        "detected_at": adapterlib.iso_z(detected_ms),
        "opened_at": adapterlib.iso_z(opened_ms),
        "updated_at": adapterlib.iso_z(updated_ms),
    }
    # closed_at only when closed. UzCORE's schema allows null, but the live
    # backend's IncidentCreateInput types it string-only and 422s a null --
    # omitting it is valid under both ("omitted on an update = stored value kept").
    if closed_ms:
        lifecycle["closed_at"] = adapterlib.iso_z(closed_ms)
    verdict = _verdict_id(case)
    if verdict is not None:
        lifecycle["verdict_id"] = verdict
    for src, dst in (("timeToAcknowledge", "time_to_acknowledge_sec"),
                     ("timeToResolve", "time_to_resolve_sec")):
        seconds = _duration_sec(case.get(src))
        if seconds:
            lifecycle[dst] = seconds

    asset_uids = _asset_uids(observables)
    body: Dict[str, Any] = {
        # `_id`, not `number`: `_id` is what every API endpoint addresses a case
        # by and is unique across organisations, whereas `number` is
        # per-organisation. The trade-off, recorded because it is permanent:
        # `_id` is an internal graph id, so restoring TheHive into a NEW cluster
        # could change it and would re-key every incident already delivered.
        "report_id": identity.uzcore_report_id(org_id, str(case_id)),
        "source_case_id": str(case_id),
        "source_system": source_system[:120],
        "tlp": tlp_label(case, default_tlp),
        "lifecycle": lifecycle,
        "classification": {
            "event_category": category,
            "event_type": event_type,
            "title": adapterlib.incident_title(title, case.get("number") or case_id),
            # §2.4: no IPs, e-mails or affected hosts in the description.
            "description": (adapterlib.scrub_free_text(case.get("description"), asset_uids)
                            or title)[:2000],
            "severity_id": SEVERITY_TO_OCSF.get(int(case.get("severity") or 2), 3),
        },
        "technical": {
            "affected_asset_uids": asset_uids,
            "indicators": _indicators(observables),
        },
        "activity": _activity(case, closed_ms),
    }
    mitre = adapterlib.mitre_attacks([(t, None) for t in techniques])
    if mitre:
        body["technical"]["mitre_attacks"] = mitre
    alert_ids = [str(a["_id"]) for a in alerts if a.get("_id")][:500]
    if alert_ids:
        body["alerts"] = alert_ids
    if closed_ms:
        # TheHive's close summary. Scrubbed: guide §2.4.8 bans hosts, IPs and
        # e-mail addresses from it.
        note = adapterlib.scrub_free_text(case.get("summary"), asset_uids)
        if note:
            body["response"] = {"closing_note": note[:2000]}
    return body


class TheHiveIncidentAdapter:
    name = "thehive-cases"
    finding_type = FindingType.INCIDENT_REPORT

    def __init__(self, client: TheHiveClient, org_id: str,
                 source_system: str = "TheHive", tlp: str = "AMBER",
                 include_observables: bool = True, max_observables: int = 500,
                 include_alerts: bool = True, max_alerts: int = 500,
                 connector_name: str = "thehive", connector_version: str = "0.1.0"):
        if not org_id:
            raise ValueError("org_id is required for incident_report "
                             "(set the Organization ID in the admin UI -- on the "
                             "General page, or on this connector)")
        self.client = client
        self.org_id = org_id
        self.source_system = source_system
        self.tlp = tlp
        self.include_observables = bool(include_observables)
        self.max_observables = int(max_observables)
        self.include_alerts = bool(include_alerts)
        self.max_alerts = int(max_alerts)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "TheHiveIncidentAdapter":
        client = TheHiveClient(
            base_url=thehive_base_url(cfg),
            api_key=cfg.thehive_key,
            organisation=cfg.thehive_organisation,
            page_size=int(cfg.thehive_page_size),
            max_pages=int(cfg.thehive_max_pages or 200),
            verify=False if as_bool(cfg.thehive_insecure) else True,
            timeout=float(cfg.thehive_timeout),
        )
        return cls(
            client,
            org_id=cfg.subject_org_id or cfg.org_id,
            source_system=cfg.thehive_source_system,
            tlp=cfg.thehive_tlp,
            include_observables=as_bool(cfg.thehive_case_include_observables),
            max_observables=int(cfg.thehive_case_max_observables),
            include_alerts=as_bool(cfg.thehive_case_include_alerts),
        )

    def _children(self, case_id: str):
        """Observables and, if linking, the case's alerts.

        One request each. A flat `listObservable` does not carry its parent and
        `extraData: ["observables"]` is unsupported, so the fan-out is the API's
        shape rather than a choice. Measured at ~30 ms/case.
        """
        observables = []
        if self.include_observables:
            observables = self.client.case_observables(case_id, self.max_observables)
        alerts = []
        if self.include_alerts:
            alerts = self.client.case_alerts(case_id, self.max_alerts)
        return observables, alerts

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Every case, every cycle.

        `since` is accepted and ignored -- the telemetry is `full_scan`, and the
        scheduler passes None. See the module docstring: `_updatedAt` is absent
        on unedited cases, so any date filter drops them permanently.
        """
        seen = 0
        for case in self.client.iter_cases():
            case_id = case.get("_id")
            if not case_id:
                log.warning("skipping thehive case with no _id (number=%s)",
                            case.get("number"))
                continue
            seen += 1
            observables, alerts = self._children(case_id)
            yield RawEvent(source_id=str(case_id),
                           data={"case": case, "observables": observables,
                                 "alerts": alerts})
        log.debug("thehive collect: %d cases", seen)

    def to_finding(self, raw: RawEvent) -> Finding:
        case = raw.data["case"]
        observables = raw.data.get("observables") or []
        alerts = raw.data.get("alerts") or []
        body = case_to_body(
            case, org_id=self.org_id,
            source_system=self.source_system, default_tlp=self.tlp,
            observables=observables, alerts=alerts,
        )
        # observed_at drives the watermark, so it tracks the update time --
        # otherwise a reopened old case would never advance past its creation.
        observed_ms = (_epoch_ms(case.get("_updatedAt"))
                       or _epoch_ms(case.get("_createdAt")))
        observed_at = _iso_utc(observed_ms)

        # The fingerprint IS the change signal here, not a backstop: an
        # unchanged case re-collects to the same key and the outbox drops it,
        # which is what makes a full scan affordable. Every part is a source
        # field, so the key stays deterministic (invariant #5).
        key = stable_idempotency_key(
            self.name, str(case["_id"]),
            _case_state_fingerprint(case, observables, alerts), _KEY_EPOCH)
        return Finding(
            finding_type=FindingType.INCIDENT_REPORT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        """ONE unauthenticated request. Never a list walk: every client here
        paginates to exhaustion, so a `list()` over one turns Test Connection
        into a full extract."""
        info = self.client.status()
        version = (info.get("versions") or {}).get("TheHive", "?")
        return f"reachable; TheHive {version}"
