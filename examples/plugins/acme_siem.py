"""Template plugin: a source the declarative spec cannot express.

Copy this file, change the source calls, drop it in the connector's plugins
directory. NOTE WHAT IT DOES NOT DO -- no platform auth, no retry, no outbox, no
tenant handling. Those are the core's, built once and identical for every org
(invariant #2). This file reads a source and maps records; everything after that
is the same code path the built-in adapters use.

Before enabling it:

    python -m connector.cli check-adapter \
        --plugin  examples/plugins/acme_siem.py \
        --samples examples/acme-alerts.sample.json \
        --set acme_url=https://acme.example --no-store

(`--set` supplies config for the run, so a mapping can be checked before the
tool is configured. The probe check will fail against a URL that does not
resolve; that is the harness being honest, not a fault in the adapter.)

What justifies a plugin over a spec: this adapter computes `count` by
aggregating child records and repairs an impossible timestamp -- neither is a
field mapping, and a spec deliberately cannot express them.
"""
from __future__ import annotations

from typing import Any, Iterable, Optional

# Import from `connector` and nothing deeper. That top-level surface is the
# adapter API and is stable; anything below it is an internal path that will
# move, and a plugin that reaches into one breaks on an upgrade.
from connector import (Finding, FindingType, RawEvent, adapterlib, catalog,
                       ocsf, plugin_adapter, stable_idempotency_key)

normalize_host = adapterlib.normalize_host

_VERSION = "0.1.0"

_SEVERITY = {"critical": ocsf.SEVERITY_CRITICAL, "high": ocsf.SEVERITY_HIGH,
             "medium": ocsf.SEVERITY_MEDIUM, "low": ocsf.SEVERITY_LOW,
             "info": ocsf.SEVERITY_INFORMATIONAL}


class AcmeAlertAdapter:
    name = "acme-alerts"
    finding_type = FindingType.ALERT

    def __init__(self, client: Any, *, tz_offset_hours: int = 0):
        self.client = client
        self.tz_offset_hours = tz_offset_hours

    @classmethod
    def from_config(cls, cfg: Any) -> "AcmeAlertAdapter":
        url = getattr(cfg, "acme_url", "")
        if not url:
            raise ValueError("ACME SIEM: no URL configured")
        # Build your own client here; keep it in its own module if two adapters
        # share it, so neither adapter has to import the other.
        return cls(client=_AcmeClient(url, getattr(cfg, "acme_secret", "")),
                   tz_offset_hours=int(getattr(cfg, "acme_tz_offset_hours", 0) or 0))

    def probe(self) -> str:
        """ONE bounded read. Never consume a paginating generator here: `list()`
        or `len()` over one turns Test Connection into a full extract."""
        first = next(iter(self.client.alerts(since=None)), None)
        return "reachable" if first is not None else "reachable; no alerts yet"

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        for record in self.client.alerts(since=since):
            yield RawEvent(source_id=str(record["id"]), data=record)

    def to_finding(self, raw: RawEvent) -> Finding:
        d = raw.data
        time_ms = ocsf.epoch_ms(d.get("detected_at"), self.tz_offset_hours)
        stored_ms = ocsf.epoch_ms(d.get("received_at"), self.tz_offset_hours)
        # A repair, not a mapping: a detection reported as happening after the
        # tool stored it is impossible, and usually means a timezone was applied
        # twice. Fall back rather than ship a future timestamp.
        if time_ms and stored_ms and time_ms > stored_ms + 120_000:
            time_ms = stored_ms

        body = ocsf.detection_finding(
            time_ms=time_ms or stored_ms or 0,
            severity_id=_SEVERITY.get(str(d.get("severity", "")).lower(), 0),
            product={"name": "ACME SIEM", "vendor_name": "ACME"},
            finding_uid=str(d["id"]),
            title=d.get("rule_name"),
            device={"hostname": normalize_host(d.get("host"))},
            # Aggregation over child records -- also not a mapping.
            count=len(d.get("events") or []) or None,
        )
        return Finding(
            finding_type=FindingType.ALERT,
            body=body,
            idempotency_key=stable_idempotency_key(self.name, str(d["id"])),
            observed_at=d.get("detected_at"),
            connector_name=self.name,
            connector_version=_VERSION,
        )


class _AcmeClient:
    def __init__(self, base_url: str, token: str):
        self.base_url, self.token = base_url.rstrip("/"), token

    def alerts(self, since=None):
        import requests

        page, session = 1, requests.Session()
        session.headers["Authorization"] = f"Bearer {self.token}"
        while True:
            params = {"page": page, "per_page": 100}
            if since:
                params["after"] = since
            resp = session.get(f"{self.base_url}/api/alerts", params=params, timeout=30)
            resp.raise_for_status()
            batch = resp.json().get("data") or []
            if not batch:
                return
            yield from batch
            page += 1


TOOL = catalog.Tool(
    key="acme",
    label="ACME SIEM",
    description="Example plugin. Reads detections from the ACME SIEM API.",
    provenance=catalog.PLUGIN,
    fields=[
        catalog.Field("url", "URL", "acme_url", catalog.TEXT, required=True, column=True),
        catalog.Field("password", "API token", "acme_secret", catalog.PASSWORD,
                      required=True, column=True),
        catalog.Field("tz_offset_hours", "Timezone offset (hours)",
                      "acme_tz_offset_hours", catalog.NUMBER, default=0),
    ],
    telemetries={
        "alerts": catalog.Telemetry(
            "alerts", "Detections (OCSF alerts)",
            plugin_adapter(AcmeAlertAdapter), "alert", "poll_interval_seconds",
            mode="incremental",
        ),
    },
)
