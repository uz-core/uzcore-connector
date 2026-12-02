"""Updive SIEM detections -> UzCORE `alert` (OCSF 1.9.0 Detection Finding).

TIMESTAMPS ARE THE TRAP HERE, so it is stated first. The SIEM reports
`detected_at` and `created_at` as NAIVE LOCAL WALL CLOCK at UTC+05:00, with
second resolution, and the two fields are always equal -- verified against the
live deployment on 2026-09-07, where the newest alert read `18:06:11` while UTC
was `13:06:11`. Two consequences run through this module:

  * every timestamp that leaves the connector is converted with
    `tz_offset_hours` (default 5). Treating it as UTC would place every finding
    five hours in the future.
  * the WATERMARK is kept in the source's own naive-local format, because it is
    fed straight back as `detected_from`. Converting it to UTC before storing
    would shift the read position five hours and skip real alerts. The SOAR
    adapter avoids this by having a genuine UTC `created_at` to track; the SIEM
    offers no such field.

MITRE lives on the detection RULE, not on the alert -- `mitre_attack_associations`
on `GET /v1/detection-rules/{id}`. With ~500 rules against ~1M alerts, the
client memoises them, so enrichment costs one request per distinct rule rather
than one per finding.

The raw matched document is deliberately NOT collected: it is returned only by
`GET /v1/alerts/{id}`, one request per alert, and at ~200 alerts a minute that
is not a viable read pattern. The list response already carries rule, severity,
risk score, title, description and the agent, which is a complete finding.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...core.runtime import Config, as_bool
from .. import lib as adapterlib
from .. import ocsf
from ...adapters.siem.client import SiemClient
from ...adapters.siem.common import host_key

log = logging.getLogger(__name__)

# The SIEM's own severity vocabulary -> OCSF severity_id.
_SEVERITY_ID = {"low": 2, "medium": 3, "high": 4, "critical": 5}

# alert.status -> OCSF finding status. Guide Appendix B: "closed" is 5 Archived,
# distinct from 4 Resolved.
_STATUS_ID = {"open": 1, "acknowledged": 2, "resolved": 4, "closed": 5}

_SOURCE_FMT = "%Y-%m-%d %H:%M:%S"
_CLIENT_IP = re.compile(r"client_ip=([0-9A-Fa-f.:]+)")


def _severity_id(alert: Dict[str, Any]) -> int:
    return _SEVERITY_ID.get(str(alert.get("severity") or "").lower(), 0)


def _second_before(stamp: Optional[str]) -> Optional[str]:
    """One second earlier, in the source's own format.

    The SIEM reports whole seconds, and `detected_to` is inclusive, so a floor
    resting on a timestamp shared by several alerts would return the same rows
    for ever. One second is the finest step the source can express -- the SOAR
    equivalent steps by a microsecond because its timestamps carry them.
    """
    if not stamp:
        return None
    try:
        moment = datetime.strptime(str(stamp)[:19], _SOURCE_FMT)
    except (TypeError, ValueError):
        return None
    return (moment - timedelta(seconds=1)).strftime(_SOURCE_FMT)


def _to_utc_iso(stamp: Optional[str], tz_offset_hours: int) -> Optional[str]:
    """Naive local wall clock -> offset-aware UTC ISO-8601.

    Used for the envelope's `observed_at`. The watermark deliberately does NOT
    go through here; see the module docstring.
    """
    if not stamp:
        return None
    try:
        moment = datetime.strptime(str(stamp)[:19], _SOURCE_FMT)
    except (TypeError, ValueError):
        return None
    tz = timezone(timedelta(hours=int(tz_offset_hours)))
    return moment.replace(tzinfo=tz).astimezone(timezone.utc).isoformat()


def _attacks(rule: Dict[str, Any]) -> List[Dict[str, Any]]:
    """MITRE ATT&CK entries (ids only) from a detection rule's associations."""
    out: List[Dict[str, Any]] = []
    for a in rule.get("mitre_attack_associations") or []:
        if not isinstance(a, dict):
            continue
        tactic = a.get("tactic") if isinstance(a.get("tactic"), dict) else {}
        out.append(ocsf.attack(
            technique_uid=a.get("subtechnique_external_id") or a.get("technique_external_id"),
            tactic=a.get("tactic_external_id") or tactic.get("name")))
    return ocsf.dedup_attacks(out)


def _waf_device(alert: Dict[str, Any]) -> Dict[str, Any]:
    """The website a WAF alert is about, from `source_device`.

    The WAF changed format on 2026-11-18. New: {hostname: <site>, ip: <our
    server>}. Old: {ip, uid, name, hostname?} where ip/uid is the CLIENT --
    equal to `client_ip=` in the description in every live record -- so an ip
    is dropped when the record has a uid or matches client_ip. Reporting the
    attacker as the device would name them as the victim.
    """
    sd = alert.get("source_device")
    if not isinstance(sd, dict):
        return {}
    ip = sd.get("ip")
    m = _CLIENT_IP.search(str(alert.get("description") or ""))
    if "uid" in sd or (m and str(ip or "").strip() == m.group(1)):
        ip = None
    return ocsf.website_device(sd.get("hostname"), ip)


def alert_to_ocsf(alert: Dict[str, Any], rule: Optional[Dict[str, Any]] = None, *,
                  source_system: str = "UpdiveSIEM", tz_offset_hours: int = 5) -> Dict[str, Any]:
    """Map one SIEM alert to a UzCORE alert body."""
    rule = rule or {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    detected = alert.get("detected_at")
    time_ms = ocsf.epoch_ms(detected, tz_offset_hours=tz_offset_hours)
    if time_ms is None:
        raise ValueError(f"SIEM alert {alert.get('id')} has no usable detected_at")

    # A WAF alert has no agent: the device is the protected WEBSITE, sent as
    # its full FQDN (issue #8). Everything else is a machine and keeps the
    # first-label join key to assets[].asset_uid.
    is_waf = not agent and str(alert.get("source") or "").lower() == "waf"
    if is_waf:
        device = _waf_device(alert)
    else:
        device = ocsf.affected_device(host_key(agent), agent.get("ip"),
                                      agent.get("mac")) or {}
    observables = [
        ocsf.observable(ocsf.OBS_IP, device.get("ip")),
        ocsf.observable(ocsf.OBS_MAC, device.get("mac")),
        ocsf.observable(ocsf.OBS_HOSTNAME, device.get("hostname")),
        ocsf.observable(ocsf.OBS_RESOURCE_UID, alert.get("matched_document_index")),
    ]

    embedded = alert.get("detection_rule") if isinstance(
        alert.get("detection_rule"), dict) else {}
    return ocsf.detection_finding(
        time_ms=time_ms,
        severity_id=_severity_id(alert),
        product={"name": source_system},
        finding_uid=str(alert.get("alert_id") or alert.get("id")),
        title=alert.get("title") or embedded.get("name") or rule.get("name"),
        status_id=_STATUS_ID.get(str(alert.get("status") or "").lower()),
        attacks=_attacks(rule),
        device=device,
        observables=observables,
        event_code=str(alert.get("detection_rule_id") or "") or None,
        event_name=embedded.get("name") or rule.get("name"),
        device_is_website=is_waf,
        description=alert.get("description"),
    )


class SiemAlertAdapter:
    name = "siem-alerts"
    finding_type = FindingType.ALERT

    def __init__(self, client: SiemClient, *, source_system: str = "UpdiveSIEM",
                 tz_offset_hours: int = 5,
                 backfill_floor: Optional[str] = None, backfill_batch: int = 1000,
                 backfill_done: bool = False, backfill_max_age_days: int = 0, min_severity_id: int = 0,
                 max_per_cycle: int = 5000,
                 connector_name: str = "siem-alerts",
                 connector_version: str = "0.1.0"):
        self.client = client
        self.source_system = source_system
        self.tz_offset_hours = int(tz_offset_hours)
        self.backfill_floor = backfill_floor        # oldest detected_at reached
        self.backfill_batch = int(backfill_batch)
        self.backfill_next_floor: Optional[str] = None
        self.backfill_done = bool(backfill_done)
        # 0 = walk to the source's own floor. The 30-day POLICY lives in the
        # catalog/Config, not here: this constructor provides the mechanism,
        # and a caller that wants a cap says so.
        self.backfill_max_age_days = int(backfill_max_age_days)
        self.min_severity_id = int(min_severity_id)
        self.max_per_cycle = int(max_per_cycle)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "SiemAlertAdapter":
        tuning = adapterlib.alert_tuning(cfg)
        client = SiemClient(
            base_url=cfg.siem_url, username=cfg.siem_username,
            password=cfg.siem_password, page_size=int(cfg.siem_page_size),
            max_pages=int(cfg.siem_max_pages or 200),
            verify=False if as_bool(cfg.siem_insecure) else True,
            timeout=float(cfg.siem_timeout))
        return cls(client, source_system=cfg.siem_source_system,
                   tz_offset_hours=int(cfg.siem_tz_offset_hours),
                   backfill_batch=int(cfg.siem_alert_backfill_batch),
                   backfill_max_age_days=int(cfg.siem_alert_backfill_max_age_days),
                   min_severity_id=int(tuning["min_severity_id"]),
                   max_per_cycle=int(tuning["max_per_cycle"]))

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Every alert, eventually, with no --since from the operator.

        Two phases per cycle, both bounded server-side -- this endpoint honours
        `detected_from` AND `detected_to`:

          1. CATCH UP -- everything newer than the watermark, newest first.
          2. BACKFILL -- walk older than `backfill_floor`, `backfill_batch` at a
             time, until a pass comes back empty. That is what removes the need
             for --since against ~900k alerts of history: reporting starts
             immediately and the past fills in a chunk per cycle.

        The caller persists `backfill_next_floor` / `backfill_done` between
        cycles; the adapter never touches the outbox (invariant #2).
        """
        self.backfill_next_floor = None
        kept = 0
        oldest: Optional[str] = None
        truncated = False

        def usable(alert: Dict[str, Any]) -> bool:
            if self.min_severity_id and _severity_id(alert) < self.min_severity_id:
                return False
            if not alert.get("id"):
                log.warning("skipping SIEM alert with no id (alert_id=%s)",
                            alert.get("alert_id"))
                return False
            if not alert.get("detected_at"):
                log.warning("skipping SIEM alert %s with no detected_at", alert.get("id"))
                return False
            return True

        # --- phase 1: catch up ------------------------------------------------
        for alert in self.client.iter_alerts(detected_from=since):
            if not usable(alert):
                continue
            kept += 1
            detected = alert.get("detected_at")
            if detected and (oldest is None or detected < oldest):
                oldest = detected
            yield RawEvent(source_id=str(alert["id"]), data=alert)
            if self.max_per_cycle and kept >= self.max_per_cycle:
                truncated = True
                log.info("siem-alerts: hit alert_max_per_cycle=%d; the next cycle "
                         "resumes from the watermark", self.max_per_cycle)
                break

        # A cold start has no floor yet, and phase 1 just read the newest page,
        # so it doubles as the first step of the walk backwards.
        if self.backfill_floor is None and oldest:
            self.backfill_next_floor = oldest

        # --- phase 2: backfill ------------------------------------------------
        # Re-derived from the source every cycle, never read from stored state:
        # latching completion once made an equivalent adapter abandon 19,584
        # alerts after a single empty pass.
        self.backfill_done = False
        if truncated or not self.backfill_batch:
            return
        floor = self.backfill_floor or oldest

        # Stop the walk once it has gone as far back as policy allows. Without a
        # cap the backfill never ends -- it enqueues siem history at
        # `backfill_batch` a cycle forever, which is half of what filled the
        # outbox with a quarter of a million undelivered alerts.
        if adapterlib.backfill_exhausted(floor, self.backfill_max_age_days,
                                         self.tz_offset_hours):
            self.backfill_done = True
            log.info("siem-alerts: backfill floor %s is older than the %d-day limit; "
                     "history walk complete", floor, self.backfill_max_age_days)
            return
        if floor is None:
            return

        seen = 0
        oldest_seen: Optional[str] = None
        for alert in self.client.iter_alerts(detected_to=floor):
            if not usable(alert):
                continue
            seen += 1
            yield RawEvent(source_id=str(alert["id"]), data=alert)
            detected = alert.get("detected_at")
            if detected:
                # DESC order, so the last assigned is the oldest reached.
                oldest_seen = detected
                self.backfill_next_floor = detected
            if seen >= self.backfill_batch and detected != floor:
                # Stop at the batch size, but never mid-tie: leaving half of a
                # shared second unread would strand the rest of it.
                break

        if seen == 0:
            self.backfill_done = True
            log.info("siem-alerts: nothing older than %s; backfill idle", floor)
            return

        if oldest_seen == floor:
            # Every row read shares the floor and the tie was drained, so
            # stepping past it is safe. `detected_to` is inclusive, and at ~200
            # alerts a minute a single second routinely holds several.
            self.backfill_next_floor = _second_before(floor) or floor
            log.info("siem-alerts: %d alert(s) share %s; stepping the floor back "
                     "one second to get past the tie", seen, floor)
        else:
            log.info("siem-alerts: backfilled %d older alert(s); floor now %s",
                     seen, self.backfill_next_floor)

    def to_finding(self, raw: RawEvent) -> Finding:
        alert = raw.data
        rule = self.client.rule(alert.get("detection_rule_id"))
        body = alert_to_ocsf(alert, rule, source_system=self.source_system,
                             tz_offset_hours=self.tz_offset_hours)
        # The ENVELOPE carries real UTC; the watermark keeps the source's own
        # naive-local string (see the module docstring).
        observed_at = _to_utc_iso(alert.get("detected_at"), self.tz_offset_hours)

        # An alert is immutable, so the source id alone is a complete identity --
        # no timestamp, no content hash (invariant #5).
        key = stable_idempotency_key(self.name, str(alert["id"]))
        return Finding(
            finding_type=FindingType.ALERT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        return self.client.probe()
