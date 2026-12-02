"""Updive SIEM agents -> UzCORE `asset_inventory`.

The SIEM knows every endpoint it collects logs from, and reports each with an
address, a MAC, an OS family, an online/offline flag and — for those an operator
has labelled — a display name. That is a genuine estate snapshot, thinner than
Wazuh's (no software inventory, no CVEs) but covering whatever the SIEM sees.

The snapshot is keyed per `(org, UTC day)`, exactly as the Wazuh and CoPilot
inventories are, so only the first snapshot of each day is reported however
often the cycle runs. A faster cadence cannot make estate data fresher; it only
repeats the source-side work.

`asset_uid` goes through `adapterlib.normalize_host`, which is the join key
between an incident's `affected_asset_uids` and an inventory's assets. It must
never be re-implemented here — a divergent `.lower()` silently breaks national
correlation with no error anywhere.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional

from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...core.runtime import Config, as_bool
from .. import lib as adapterlib
from ...adapters.siem.client import SiemClient
from ...adapters.siem.common import host_key

log = logging.getLogger(__name__)

# os_type -> the hardware asset_type. The SIEM reports only a family, so
# everything is a server or an endpoint; guessing finer (a domain controller, a
# database) from an OS name would be inventing detail.
_ASSET_TYPE = {"windows": "endpoint", "linux": "server"}


def _agent_to_asset(agent: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Map one agent to an `assets[]` record, emitting only what is known."""
    # The normalised hostname when the SIEM has one, so this lines up with the
    # alert's device.hostname and an incident's asset uids; the agent uuid
    # otherwise, which is stable but joins only to this SIEM's own alerts.
    uid = host_key(agent)
    if not uid:
        return None
    meta = agent.get("metadata") if isinstance(agent.get("metadata"), dict) else {}
    os_type = str(agent.get("os_type") or "").lower()
    ips = []
    for value in (agent.get("ip"), agent.get("global_ip")):
        entry = adapterlib.ip_address(value)
        if entry and entry not in ips:
            ips.append(entry)
    mac = adapterlib.normalize_mac(agent.get("mac"))
    return adapterlib.hardware_asset(
        uid, _ASSET_TYPE.get(os_type, "endpoint"),
        {
            "hostname": str(meta.get("name"))[:253] if meta.get("name") else None,
            "os": {"type_id": adapterlib.os_type_id(os_type), "name": os_type or None},
            "ip_addresses": ips,
            "mac_addresses": [mac] if mac else [],
            # The SIEM does not describe network position: `internal`.
            "exposure": "internal",
        },
        provenance="discovered",
    )


class SiemAssetAdapter:
    name = "siem-assets"
    finding_type = FindingType.ASSET_INVENTORY

    def __init__(self, client: SiemClient, *, subject_org_id: str,
                 source_system: str = "UpdiveSIEM", connector_name: str = "siem-assets",
                 connector_version: str = "0.1.0"):
        if not subject_org_id:
            raise ValueError("org_id is required for asset_inventory "
                             "(set the Organization ID in the admin UI -- on the "
                             "General page, or on this connector)")
        self.client = client
        self.subject_org_id = subject_org_id
        self.source_system = source_system
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "SiemAssetAdapter":
        client = SiemClient(
            base_url=cfg.siem_url, username=cfg.siem_username,
            password=cfg.siem_password, page_size=int(cfg.siem_page_size),
            max_pages=int(cfg.siem_max_pages or 200),
            verify=False if as_bool(cfg.siem_insecure) else True,
            timeout=float(cfg.siem_timeout))
        return cls(client,
                   subject_org_id=cfg.subject_org_id or cfg.org_id,
                   source_system=cfg.siem_source_system)

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """One snapshot per call. `since` is ignored: an inventory is
        point-in-time state, not an append-only stream."""
        collected_at = adapterlib.now_z()
        agents = [a for a in self.client.iter_agents() if isinstance(a, dict)]
        yield RawEvent(source_id=collected_at,
                       data={"collected_at": collected_at, "agents": agents})

    def to_finding(self, raw: RawEvent) -> Finding:
        collected_at = raw.data["collected_at"]
        assets = [a for a in (_agent_to_asset(x) for x in raw.data.get("agents", []))
                  if a]
        body = adapterlib.asset_inventory_body(
            self.subject_org_id, assets, collected_at=collected_at,
            source_system=self.source_system)

        # One snapshot per (org, day): re-runs the same day dedup locally.
        snapshot_day = collected_at[:10]
        key = stable_idempotency_key(self.name, self.subject_org_id, snapshot_day)
        return Finding(
            finding_type=FindingType.ASSET_INVENTORY,
            body=body,
            idempotency_key=key,
            observed_at=collected_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        return self.client.probe()
