"""Wazuh adapter: read alerts from the Wazuh Indexer, map to UzCORE `alert` findings.

Per-org code only. No auth/retry/tenant logic toward the *platform* lives here
(the SDK core owns that) -- the HTTP calls in this file talk to the *source
tool* (Wazuh's own indexer), which is exactly what collect() is for.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, Iterator, List, Optional

import requests

from ...adapters import lib as adapterlib
from ...adapters import ocsf
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...config import Config, as_bool

log = logging.getLogger(__name__)

_MITRE_RE = adapterlib.MITRE_RE

class WazuhClient:
    """Thin REST client for the Wazuh Indexer (OpenSearch-compatible) alerts index."""

    def __init__(self, base_url: str, username: str, password: str,
                 index: str = "wazuh-alerts-*", verify: bool | str = True, timeout: float = 20.0):
        self.base_url = base_url.rstrip("/")
        self.index = index
        self.timeout = timeout
        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify

    def search_alerts(self, since: Optional[str], size: int = 500) -> Iterator[Dict[str, Any]]:
        """Yield raw alert documents (the full `{"_id": ..., "_source": {...}}` hit),
        ascending by timestamp, paginating with search_after until exhausted."""
        query: Dict[str, Any] = {"match_all": {}}
        if since:
            query = {"range": {"timestamp": {"gte": since}}}
        body: Dict[str, Any] = {
            "size": size,
            "sort": [{"timestamp": "asc"}, {"_id": "asc"}],
            "query": query,
        }
        url = f"{self.base_url}/{self.index}/_search"
        while True:
            resp = self._session.post(url, json=body, timeout=self.timeout)
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            if not hits:
                return
            for hit in hits:
                yield hit
            if len(hits) < size:
                return
            body["search_after"] = hits[-1]["sort"]


# ---------------------------------------------------------------------------
# OCSF alert telemetry.
#
# Lives in this module (rather than a wazuh_alert_adapter.py) because it shares
# WazuhClient with the adapter above. Invariant #2 forbids adapters importing
# each OTHER; two adapters over one source client in one module is the same
# arrangement copilot_adapter.py already uses, and it avoids duplicating the
# paging/auth code that would inevitably drift.
# ---------------------------------------------------------------------------

# Wazuh rule levels run 0-15. OCSF severity_id is a different, coarser scale;
# this is the documented bridge between them.
_OCSF_SEVERITY_BUCKETS = (
    (3, ocsf.SEVERITY_INFORMATIONAL),
    (6, ocsf.SEVERITY_LOW),
    (9, ocsf.SEVERITY_MEDIUM),
    (12, ocsf.SEVERITY_HIGH),
)

# data.* keys worth lifting into observables. Wazuh's decoders are wildly
# heterogeneous, so only these well-known, structured fields are read -- never
# the free-text log body (`full_log` is never sent, guide Appendix C.2).
_DATA_OBSERVABLES = (
    ("srcip", ocsf.OBS_IP), ("dstip", ocsf.OBS_IP),
    ("srcuser", ocsf.OBS_USER_NAME), ("dstuser", ocsf.OBS_USER_NAME),
    ("srcport", ocsf.OBS_PORT), ("dstport", ocsf.OBS_PORT),
    ("url", ocsf.OBS_URL), ("hostname", ocsf.OBS_HOSTNAME),
)


def _ocsf_severity_id(level: Any) -> int:
    """rule.level -> OCSF severity_id. Unparseable -> Unknown rather than a guess."""
    try:
        value = int(level)
    except (TypeError, ValueError):
        return ocsf.SEVERITY_UNKNOWN
    for threshold, severity_id in _OCSF_SEVERITY_BUCKETS:
        if value <= threshold:
            return severity_id
    return ocsf.SEVERITY_CRITICAL


def _ocsf_attacks(mitre: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """rule.mitre -> OCSF attacks[], ids only.

    Wazuh gives three PARALLEL lists (id / technique name / tactic NAME) that are
    not positionally aligned -- there are often more tactics than techniques. So
    techniques and tactics are emitted as their own entries rather than zipped
    onto an unrelated partner; tactic names become `TA####` ids (Appendix B.9).
    """
    if not isinstance(mitre, dict):
        return []
    ids = [t for t in (mitre.get("id") or []) if isinstance(t, str)]
    tactics = [t for t in (mitre.get("tactic") or []) if isinstance(t, str)]
    out = [ocsf.attack(technique_uid=t) for t in ids if _MITRE_RE.match(t)]
    out += [ocsf.attack(tactic=t) for t in tactics]
    return ocsf.dedup_attacks(out)


def _vulnerabilities(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """`data.vulnerability` (the vulnerability-detector decoder) -> one entry."""
    vuln = data.get("vulnerability")
    if not isinstance(vuln, dict):
        return []
    entry = ocsf.vulnerability(vuln.get("cve"), vuln.get("severity"))
    return [entry] if entry else []


def alert_to_ocsf(hit: Dict[str, Any], *, tz_offset_hours: int = 0) -> Dict[str, Any]:
    """Map one Wazuh alert hit to a UzCORE alert (Appendix C.2).

    Raises KeyError/ValueError on unmappable input; the runtime catches both and
    counts the record rejected rather than shipping a malformed finding.
    """
    source = hit.get("_source") or {}
    rule = source.get("rule") or {}
    timestamp = source.get("timestamp") or source.get("@timestamp")
    time_ms = ocsf.epoch_ms(timestamp, tz_offset_hours)
    if time_ms is None:
        raise ValueError(f"wazuh alert {hit.get('_id')} has no parseable timestamp")

    description = str(rule.get("description") or "").strip()
    if not description:
        raise ValueError(f"wazuh alert {hit.get('_id')} has no rule.description")

    agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
    data = source.get("data") if isinstance(source.get("data"), dict) else {}
    syscheck = source.get("syscheck") if isinstance(source.get("syscheck"), dict) else {}

    observables = [ocsf.observable(ocsf.OBS_HOSTNAME, adapterlib.normalize_host(agent.get("name"))),
                   ocsf.observable(ocsf.OBS_IP, agent.get("ip"))]
    for field, type_id in _DATA_OBSERVABLES:
        observables.append(ocsf.observable(type_id, data.get(field)))
    observables.append(ocsf.observable(ocsf.OBS_HASH, syscheck.get("sha256_after")))
    vulns = _vulnerabilities(data)
    observables += [ocsf.observable(ocsf.OBS_CVE, v["cve"]["uid"]) for v in vulns]

    product: Dict[str, Any] = {"name": "Wazuh"}
    manager = source.get("manager") or {}
    # Only the MANAGER's version is the product version. `agent.version` is the
    # agent's build and is often present -- mapping it here would misreport the
    # detecting product's version, so it is deliberately not used.
    if isinstance(manager, dict) and manager.get("version"):
        product["version"] = str(manager["version"])[:60]

    firedtimes = rule.get("firedtimes")
    alert_id = str(hit.get("_id") or source.get("id") or "")
    return ocsf.detection_finding(
        time_ms=time_ms,
        severity_id=_ocsf_severity_id(rule.get("level")),
        product=product,
        finding_uid=alert_id,
        title=description,
        # Wazuh has no triage state: the guide says leave status_id out (B.2).
        attacks=_ocsf_attacks(rule.get("mitre")),
        device=ocsf.affected_device(agent.get("name"), agent.get("ip")),
        observables=observables,
        vulnerabilities=vulns,
        event_code=str(rule["id"])[:120] if rule.get("id") else None,
        # Guide Appendix C.2: rule.description is both the title and event_name.
        event_name=description,
        count=firedtimes if isinstance(firedtimes, int) else None,
    )


class WazuhAlertAdapter:
    name = "wazuh-alerts"
    finding_type = FindingType.ALERT

    def __init__(self, client: WazuhClient, tz_offset_hours: int = 0,
                 max_per_cycle: int = 0, min_severity_id: int = 0,
                 connector_name: str = "wazuh-alerts",
                 connector_version: str = "0.1.0"):
        self.client = client
        self.tz_offset_hours = int(tz_offset_hours)
        self.max_per_cycle = int(max_per_cycle)
        self.min_severity_id = int(min_severity_id)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "WazuhAlertAdapter":
        client = WazuhClient(
            base_url=cfg.wazuh_url,
            username=cfg.wazuh_username,
            password=cfg.wazuh_password,
            index=cfg.wazuh_index,
            verify=False if as_bool(cfg.wazuh_insecure) else (cfg.wazuh_ca_bundle or True),
        )
        return cls(client,
                   # Wazuh's own offset. This read cfg.copilot_tz_offset_hours
                   # until 2026-08-20 -- harmless while one deployment shared one
                   # timezone, incoherent once each tool owns its own config row.
                   tz_offset_hours=int(cfg.wazuh_tz_offset_hours),
                   **adapterlib.alert_tuning(cfg))

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Yield alerts newer than `since`, oldest first.

        Unlike the SOAR/CoPilot case adapters, `since` is honoured with a real
        server-side range query: alerts are append-only and immutable, so an
        incremental read can never miss a later edit -- there are no edits. That
        is the only reason this scales to the alert volume at all.

        `max_per_cycle` bounds a backfill so one cycle cannot pull an entire
        multi-month index into the outbox in a single pass.
        """
        seen = kept = 0
        for hit in self.client.search_alerts(since):
            seen += 1
            if self.min_severity_id:
                level = ((hit.get("_source") or {}).get("rule") or {}).get("level")
                if _ocsf_severity_id(level) < self.min_severity_id:
                    continue
            kept += 1
            yield RawEvent(source_id=str(hit.get("_id")), data=hit)
            if self.max_per_cycle and kept >= self.max_per_cycle:
                log.info("wazuh-alerts: stopping at max_per_cycle=%d; the next cycle "
                         "resumes from the watermark", self.max_per_cycle)
                break
        log.debug("wazuh-alerts collect: scanned=%d yielded=%d since=%s", seen, kept, since)

    def to_finding(self, raw: RawEvent) -> Finding:
        hit = raw.data
        body = alert_to_ocsf(hit, tz_offset_hours=self.tz_offset_hours)
        source = hit.get("_source") or {}
        observed_at = source.get("timestamp") or source.get("@timestamp")

        # An alert is immutable, so its source id alone is a complete identity --
        # no timestamp or content hash needed (invariant #5).
        key = stable_idempotency_key(self.name, str(raw.source_id))
        return Finding(
            finding_type=FindingType.ALERT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        """One search, one hit. `next()` and never `list()`: this generator
        paginates the whole index."""
        first = next(iter(self.client.search_alerts(None, size=1)), None)
        return ("reachable; alert index readable" if first is not None
                else "reachable; alert index readable but empty")
