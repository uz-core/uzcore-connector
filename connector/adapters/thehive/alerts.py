"""TheHive alerts -> UzCORE `alert` (OCSF 1.9.0 Detection Finding).

The detection layer beneath `incident_report`: an alert is what an analyst
triages into a case. The incident lists this alert's `_id` in its `alerts[]`;
the alert itself carries no link back (UzCORE's alert profile has no
`related_events`), so the join runs incident -> alert only.

Unlike cases, this telemetry really is `incremental`. Measured against a live
5.7.6-1: the server-side `_gte date` filter genuinely discriminates -- epoch 0
returns every alert and now+1y returns none. That was checked in BOTH
directions deliberately, because a filter the API accepts and silently ignores
also answers 200 with every record, so "it did not error" is not evidence.

TheHive alerts have no device field: the affected host is read from the
alert's `hostname`/`fqdn` observables, fetched per alert only when
`observableCount` is non-zero. An alert naming no host is sent with an empty
`device` (UzCORE 1.2.0 made `device.hostname` optional) -- never an invented one.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional

from ...config import Config, as_bool
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from .. import lib as adapterlib
from .client import TheHiveClient, thehive_base_url
from .common import alert_to_ocsf

log = logging.getLogger(__name__)


def _epoch_ms(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value) if value > 0 else None
    return None


def _since_ms(since: Optional[str]) -> Optional[int]:
    """Watermark (ISO) -> epoch ms for the server-side `date` filter.

    Returns None on anything unparseable rather than sending a filter we cannot
    trust: a bad filter value that the server accepts would report zero alerts,
    silently and forever (invariant #7). Collecting everything once is the
    recoverable failure; collecting nothing is not.
    """
    if not since:
        return None
    # `adapterlib.parse_dt`, never a local `fromisoformat`: it is the ONE
    # timestamp parser, it always returns an offset-aware value, and a naive
    # watermark compared against an aware one raises in `runtime`.
    moment = adapterlib.parse_dt(since)
    if moment is None:
        log.warning("unparseable thehive watermark %r; collecting without a date "
                    "filter rather than risking an empty read", since)
        return None
    return int(moment.timestamp() * 1000)


class TheHiveAlertAdapter:
    name = "thehive-alerts"
    finding_type = FindingType.ALERT

    def __init__(self, client: TheHiveClient, *, source_system: str = "TheHive",
                 include_observables: bool = True,
                 min_severity_id: int = 0,
                 connector_name: str = "thehive", connector_version: str = "0.1.0"):
        self.client = client
        self.source_system = source_system
        self.include_observables = bool(include_observables)
        self.min_severity_id = int(min_severity_id or 0)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "TheHiveAlertAdapter":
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
            source_system=cfg.thehive_source_system,
            min_severity_id=int(getattr(cfg, "alert_min_severity_id", 0) or 0),
        )

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        count = 0
        for alert in self.client.iter_alerts(_since_ms(since)):
            alert_id = alert.get("_id")
            if not alert_id:
                log.warning("skipping thehive alert with no _id (sourceRef=%s)",
                            alert.get("sourceRef"))
                continue
            count += 1
            yield RawEvent(source_id=str(alert_id), data=alert)
        log.debug("thehive alerts collect: %d since=%s", count, since)

    def to_finding(self, raw: RawEvent) -> Finding:
        alert = raw.data
        # The host lives among the observables. Fetched only when the alert
        # says it has some, so an observable-less alert costs no request.
        records = []
        if self.include_observables and alert.get("observableCount"):
            records = self.client.alert_observables(str(alert["_id"]))
        body = alert_to_ocsf(alert, source_system=self.source_system,
                             observables=records)
        observed_ms = _epoch_ms(alert.get("date")) or _epoch_ms(alert.get("_createdAt"))
        observed_at = (datetime.fromtimestamp(observed_ms / 1000, tz=timezone.utc)
                       .isoformat() if observed_ms else None)

        # The alert id alone is a complete identity: a TheHive alert is
        # append-only in the sense that matters here -- its detection content
        # does not change once ingested. Nothing volatile in the key
        # (invariant #5).
        key = stable_idempotency_key(self.name, str(alert["_id"]))
        return Finding(
            finding_type=FindingType.ALERT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        """ONE unauthenticated request, never a list walk."""
        info = self.client.status()
        version = (info.get("versions") or {}).get("TheHive", "?")
        return f"reachable; TheHive {version}"
