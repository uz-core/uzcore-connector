"""SOCFortress CoPilot alerts -> UzCORE `alert` (OCSF Detection Finding).

Per-org code only. The HTTP talks to CoPilot via the shared `CopilotClient`
(a network module, not an adapter, so importing it does not violate invariant
#2); the SDK core still owns platform auth/retry/outbox/delivery.

This is the DETECTION layer, beneath `incident_report`. CoPilot aggregates
several detection sources -- on the live deployment the alert stream is dominated
by `source: "Firewalls"`, which no other adapter sees at all.

WHAT COPILOT'S ALERT LIST DOES NOT GIVE US

  severity. There is no severity, rule id or level on `AlertOut`; the underlying
  rule only exists behind a per-alert `alert_context` fetch, which is an N+1
  against a six-figure alert store. So every CoPilot alert reports
  `severity_id: 0` (Unknown). That is the honest answer -- inventing a level
  would corrupt national severity distributions, and OCSF has a designated value
  for exactly this case. Wazuh-sourced alerts, which DO carry rule.level, are
  mapped properly by the Wazuh alert adapter.

  observables. Same root cause, same decision: the alert context is reachable
  but costs one GET per alert, so it is not fetched, and `observables` are
  sparse (empty on every firewall alert measured live). An alert with no asset
  has no `device.hostname`, which UzCORE requires -- such alerts fail edge
  validation and are counted rejected.

DUAL EMISSION: this runs alongside `--wazuh-alerts`, and CoPilot can itself carry
wazuh-sourced alerts. Both are reported; `metadata.product.name` attributes each one, and the
platform's alert identity is `org_id + product.name + finding_info.uid`
(guide §1.5), so a CoPilot-observed detection and a Wazuh-observed one never
overwrite each other.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, Iterable, Optional

from ...adapters import ocsf
from ...adapters.copilot.client import CopilotClient, _MISSING_CUSTOMER_CODE
from ...adapters import lib as adapterlib
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...config import Config, as_bool
# The mapping half lives in `common.py` so `cases.py` can embed detections in an
# incident through the SAME mapper -- see that module for why the layering
# forbids importing it from here.
from ...adapters.copilot.common import alert_to_ocsf

log = logging.getLogger(__name__)

class CopilotAlertAdapter:
    name = "copilot-alerts"
    finding_type = FindingType.ALERT

    def __init__(self, client: CopilotClient, customer_code: str,
                 tz_offset_hours: int = 0,
                 max_per_cycle: int = 0, min_severity_id: int = 0,
                 connector_name: str = "copilot-alerts", connector_version: str = "0.1.0"):
        if not customer_code or not str(customer_code).strip():
            raise ValueError(_MISSING_CUSTOMER_CODE)
        self.client = client
        self.customer_code = str(customer_code).strip().lower()
        self.tz_offset_hours = int(tz_offset_hours)
        self.max_per_cycle = int(max_per_cycle)
        self.min_severity_id = int(min_severity_id)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "CopilotAlertAdapter":
        client = CopilotClient(
            base_url=cfg.copilot_url,
            username=cfg.copilot_username,
            password=cfg.copilot_password,
            customer_code=cfg.copilot_customer_code,
            page_size=int(cfg.copilot_page_size),
            max_pages=int(cfg.copilot_max_pages),
            verify=False if as_bool(cfg.copilot_insecure) else (cfg.copilot_ca_bundle or True),
            timeout=float(cfg.copilot_timeout),
        )
        return cls(client,
                   customer_code=cfg.copilot_customer_code,
                   tz_offset_hours=int(cfg.copilot_tz_offset_hours),
                   **adapterlib.alert_tuning(cfg))

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Yield alerts newer than `since`.

        Honours the watermark with an early stop (see `CopilotClient.iter_alerts`)
        -- sound only because alerts are immutable detections. A CoPilot alert
        later closed by an analyst is NOT re-reported; that lifecycle belongs to
        the `incident_report` telemetry, which models it properly.
        """
        since_ms = ocsf.epoch_ms(since, self.tz_offset_hours) if since else None
        if self.min_severity_id > ocsf.SEVERITY_UNKNOWN:
            # Every CoPilot alert is severity_id 0, so any floor above Unknown
            # would silently discard the entire source rather than filter it.
            log.warning("alert_min_severity_id=%d would drop every CoPilot alert "
                        "(this source reports severity_id=0 Unknown); not filtering",
                        self.min_severity_id)
        kept = 0
        for alert in self.client.iter_alerts(since_ms=since_ms, max_alerts=self.max_per_cycle):
            kept += 1
            yield RawEvent(source_id=str(alert["id"]), data=alert)
        log.debug("copilot-alerts collect: yielded=%d since=%s", kept, since)

    def to_finding(self, raw: RawEvent) -> Finding:
        alert = raw.data
        body = alert_to_ocsf(alert, tz_offset_hours=self.tz_offset_hours)
        observed_at = alert.get("alert_creation_time")

        # An alert is immutable, so the source id alone is a complete identity --
        # no timestamp, no content hash (invariant #5).
        key = stable_idempotency_key(self.name, self.customer_code, str(alert["id"]))
        return Finding(
            finding_type=FindingType.ALERT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        """Authentication IS the probe here: CoPilot's password login is the
        thing most likely to be misconfigured, and it costs one request."""
        self.client._login()
        return "authenticated; token acquired"
