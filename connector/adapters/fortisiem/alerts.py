"""FortiSIEM incidents -> UzCORE `alert` (OCSF 1.9.0 Detection Finding).

A FortiSIEM *incident* is a correlation-rule trigger -- the detection layer,
which is what UzCORE calls an alert. FortiSIEM's *cases* are the analyst
workflow above it and are the future `incident_report` source; they are not
read here.

Incremental on `timeFrom`. The watermark is `incidentFirstSeen` (the envelope's
`observed_at`), never `incidentLastSeen`: if the server filters on last-seen,
a first-seen watermark only re-reads recurring incidents, which dedup absorbs;
the opposite pairing would skip incidents. Which field the server actually
filters on is still to be measured against live data.

The key is the incident id alone. A FortiSIEM incident is mutable -- its count
and last-seen grow, it clears -- but an alert is a one-shot detection record,
so the first observed state is what is reported (invariant #5: nothing volatile
in the key).
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Iterable, Optional

from ...config import Config
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from .. import lib as adapterlib
from .client import FortiSiemClient, client_from_config
from ..fortinet import incident_to_ocsf, severity_id

log = logging.getLogger(__name__)


def _since_ms(since: Optional[str]) -> Optional[int]:
    """Watermark (ISO) -> epoch ms. None on anything unparseable: collecting
    everything once is recoverable, a bad filter reporting nothing forever is
    not (invariant #7)."""
    if not since:
        return None
    moment = adapterlib.parse_dt(since)
    if moment is None:
        log.warning("unparseable fortisiem watermark %r; collecting without a "
                    "time filter rather than risking an empty read", since)
        return None
    return int(moment.timestamp() * 1000)


class FortiSiemAlertAdapter:
    name = "fortisiem-alerts"
    finding_type = FindingType.ALERT

    def __init__(self, client: FortiSiemClient, *, source_system: str = "FortiSIEM",
                 min_severity_id: int = 0, max_per_cycle: int = 5000,
                 connector_name: str = "fortisiem", connector_version: str = "0.1.0"):
        self.client = client
        self.source_system = source_system
        self.min_severity_id = int(min_severity_id or 0)
        self.max_per_cycle = int(max_per_cycle or 0)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "FortiSiemAlertAdapter":
        tuning = adapterlib.alert_tuning(cfg)
        return cls(client_from_config(cfg),
                   source_system=cfg.fortisiem_source_system or "FortiSIEM",
                   min_severity_id=int(tuning["min_severity_id"]),
                   max_per_cycle=int(tuning["max_per_cycle"]))

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        kept = 0
        for inc in self.client.iter_incidents(_since_ms(since)):
            inc_id = inc.get("incidentId")
            if inc_id in (None, ""):
                log.warning("skipping fortisiem incident with no incidentId (title=%s)",
                            inc.get("incidentTitle"))
                continue
            if self.min_severity_id and severity_id(inc) < self.min_severity_id:
                continue
            kept += 1
            yield RawEvent(source_id=str(inc_id), data=inc)
            if self.max_per_cycle and kept >= self.max_per_cycle:
                log.info("fortisiem-alerts: hit alert_max_per_cycle=%d; the next "
                         "cycle resumes from the watermark", self.max_per_cycle)
                return
        log.debug("fortisiem alerts collect: %d since=%s", kept, since)

    def to_finding(self, raw: RawEvent) -> Finding:
        inc = raw.data
        body = incident_to_ocsf(inc, source_system=self.source_system)
        first = inc.get("incidentFirstSeen") or inc.get("incidentLastSeen")
        observed_at = (datetime.fromtimestamp(int(first) / 1000, tz=timezone.utc)
                       .isoformat() if first else None)
        key = stable_idempotency_key(self.name, str(inc["incidentId"]))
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
