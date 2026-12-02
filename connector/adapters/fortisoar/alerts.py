"""FortiSOAR alerts -> UzCORE `alert`. See common.py for the uid fold."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Iterable, Optional


from ...config import Config
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from .. import lib as adapterlib
from .client import FortiSoarClient, client_from_config
from .common import alert_to_ocsf

log =  logging.getLogger(__name__)


class FortiSoarAlertAdapter:
    name="fortisoar-alerts"
    finding_type=FindingType.ALERT

    def __init__(
            self, 
            client: FortiSoarClient, 
            *, 
            source_system: str = "FortiSOAR", 
            connector_name: str = "fortisoar", 
            connector_version: str = "0.1.0"
        ):
        self.client = client
        self.source_system = source_system
        self.connector_name =  connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "FortiSoarAlertAdapter":
        return cls(client_from_config(cfg),
                   source_system=cfg.fortisoar_source_system or "FortiSOAR")

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        moment = adapterlib.parse_dt(since) if since else None
        for alert in self.client.iter_alerts(moment.timestamp() if moment else None):
            if not alert.get("uuid"):
                log.warning("skipping fortisoar alert with no uuid")
                continue
            yield RawEvent(source_id=str(alert["uuid"]), data=alert)

    def to_finding(self, raw: RawEvent) -> Finding:
        alert = raw.data
        created = alert.get("createDate")
        observed_at = (datetime.fromtimestamp(float(created), tz=timezone.utc).isoformat()
                       if created else None)

        return Finding(
            finding_type=FindingType.ALERT,
            body=alert_to_ocsf(alert, source_system=self.source_system),
            idempotency_key=stable_idempotency_key(self.name, str(alert["uuid"])),
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        return self.client.probe()