"""FortiSIEM CMDB devices -> UzCORE `asset_inventory`.

FortiSIEM discovers every device it receives logs from or has credentials for,
so its CMDB is an estate snapshot: name, access IP, vendor/model, a category,
and -- on the per-device detail -- interfaces with their MACs.

Keyed per `(org, UTC day)` like the Wazuh, CoPilot and Updive SIEM
inventories, so only the first snapshot of each day is reported.

`asset_uid` is `common.host_key`, i.e. `normalize_host` -- the join key to an
alert's `device.hostname`. A device whose only name is an IP has no hostname
(an IP is never a hostname, §2.4.7) and is left out, with a logged count rather
than silently.

The CMDB's category vocabulary was not observable on the lab (its one device
is the appliance itself, category `Appliance`), so `_CLASS_BY_CATEGORY` is
Fortinet's documented set and falls back to `hardware/endpoint`.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional

from ...config import Config, as_bool
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from .. import lib as adapterlib
from .client import FortiSiemClient, client_from_config
from ..fortinet import host_key

log = logging.getLogger(__name__)

# deviceType.category (lowercased, partial match) -> (asset_class, asset_type).
# Ordered: the first needle found wins, so "network ids" is tested as security
# before the bare "network".
_CLASS_BY_CATEGORY = (
    (("firewall", "ips", "ids", "waf", "utm", "vpn", "security", "appliance"),
     ("security_tool", "security_appliance")),
    (("router", "switch", "network", "wireless", "load balancer", "access point"),
     ("network", "active_network_device")),
    (("storage", "san", "nas"), ("hardware", "storage_system")),
    (("virtual", "hypervisor"), ("hardware", "virtual_machine")),
    (("server", "domain controller"), ("hardware", "server")),
    (("workstation", "desktop", "laptop", "endpoint"), ("hardware", "endpoint")),
)


def _as_list(value: Any) -> List[Any]:
    if value in (None, ""):
        return []
    return value if isinstance(value, list) else [value]


def _text(value: Any) -> Optional[str]:
    if isinstance(value, dict):
        value = value.get("#text") or value.get("name")
    return str(value).strip() if value not in (None, "") else None


def classify(device: Dict[str, Any]) -> tuple:
    dtype = device.get("deviceType") if isinstance(device.get("deviceType"), dict) else {}
    category = (_text(dtype.get("category")) or "").lower()
    for needles, result in _CLASS_BY_CATEGORY:
        if any(n in category for n in needles):
            return result
    # No category: an OS name still tells a server from an endpoint.
    model = f"{_text(dtype.get('vendor')) or ''} {_text(dtype.get('model')) or ''}".lower()
    return ("hardware", "server" if "server" in model else "endpoint")


def _interfaces(device: Dict[str, Any]) -> List[Dict[str, Any]]:
    holder = device.get("interfaces")
    if isinstance(holder, dict):
        return [i for i in _as_list(holder.get("interface")) if isinstance(i, dict)]
    return []


def device_to_asset(device: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One CMDB device -> one `assets[]` record, emitting only what is known."""
    uid = host_key(_text(device.get("name"))) or host_key(_text(device.get("naturalId")))
    if not uid:
        return None
    dtype = device.get("deviceType") if isinstance(device.get("deviceType"), dict) else {}
    vendor, model = _text(dtype.get("vendor")), _text(dtype.get("model"))
    version = _text(dtype.get("version"))
    asset_class, asset_type = classify(device)

    ips, macs = [], []
    candidates = [device.get("accessIp")]
    for iface in _interfaces(device):
        candidates += [iface.get("ipv4Addr"), iface.get("ipv6Addr"), iface.get("ipAddr")]
        mac = adapterlib.normalize_mac(_text(iface.get("macAddr") or iface.get("macAddress")))
        if mac and mac not in macs:
            macs.append(mac)
    for value in candidates:
        entry = adapterlib.ip_address(_text(value))
        if entry and entry not in ips:
            ips.append(entry)

    os_name = " ".join(x for x in (vendor, model) if x) or None
    os_type = adapterlib.os_type_id(os_name)
    technical = {
        "hostname": (_text(device.get("name")) or "")[:253] or None,
        "manufacturer": vendor[:120] if vendor else None,
        "model": model[:120] if model else None,
        # Only an OS-bearing device gets an `os`; a firewall's model is not one.
        "os": ({"type_id": os_type, "name": os_name[:120],
                "version": version[:60] if version and version != "ANY" else None}
               if os_type else None),
        "ip_addresses": ips[:100],
        "mac_addresses": macs[:50],
        # The CMDB does not describe network position; `internet_facing` is
        # only ever derived from a public address, never guessed.
        "exposure": "internal",
    }
    asset = adapterlib.hardware_asset(uid, asset_type, technical, provenance="discovered")
    asset["asset_class"] = asset_class
    return asset


class FortiSiemAssetAdapter:
    name = "fortisiem-assets"
    finding_type = FindingType.ASSET_INVENTORY

    def __init__(self, client: FortiSiemClient, *, subject_org_id: str,
                 source_system: str = "FortiSIEM", device_detail: bool = True,
                 max_devices: int = 0, connector_name: str = "fortisiem-assets",
                 connector_version: str = "0.1.0"):
        if not subject_org_id:
            raise ValueError("org_id is required for asset_inventory "
                             "(set the Organization ID in the admin UI -- on the "
                             "General page, or on this connector)")
        self.client = client
        self.subject_org_id = subject_org_id
        self.source_system = source_system
        self.device_detail = bool(device_detail)
        self.max_devices = int(max_devices or 0)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "FortiSiemAssetAdapter":
        return cls(client_from_config(cfg),
                   subject_org_id=cfg.subject_org_id or cfg.org_id,
                   source_system=cfg.fortisiem_source_system or "FortiSIEM",
                   device_detail=as_bool(cfg.fortisiem_device_detail),
                   max_devices=int(cfg.fortisiem_max_devices or 0))

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """One snapshot per call; `since` is ignored (point-in-time state)."""
        collected_at = adapterlib.now_z()
        devices = self.client.list_devices()
        if self.max_devices and len(devices) > self.max_devices:
            log.warning("fortisiem-assets: %d devices, detail limited to the first %d "
                        "(fortisiem_max_devices)", len(devices), self.max_devices)
        if self.device_detail:
            enriched = []
            for i, dev in enumerate(devices):
                ip = _text(dev.get("accessIp"))
                if ip and (not self.max_devices or i < self.max_devices):
                    try:
                        dev = self.client.device_detail(ip) or dev
                    except Exception as exc:          # noqa: BLE001 -- keep the list entry
                        log.warning("fortisiem-assets: detail for %s failed (%s); "
                                    "using the list entry", ip, exc)
                enriched.append(dev)
            devices = enriched
        yield RawEvent(source_id=collected_at,
                       data={"collected_at": collected_at, "devices": devices})

    def to_finding(self, raw: RawEvent) -> Finding:
        collected_at = raw.data["collected_at"]
        devices = raw.data.get("devices", [])
        assets, seen = [], set()
        for dev in devices:
            asset = device_to_asset(dev)
            # One asset per join key: two CMDB rows for one host would make
            # the inventory disagree with itself.
            if asset and asset["asset_uid"] not in seen:
                seen.add(asset["asset_uid"])
                assets.append(asset)
        skipped = len(devices) - len(assets)
        if skipped:
            log.info("fortisiem-assets: %d of %d CMDB devices left out (no hostname, "
                     "or a duplicate of one already listed)", skipped, len(devices))
        body = adapterlib.asset_inventory_body(
            self.subject_org_id, assets, collected_at=collected_at,
            source_system=self.source_system)
        key = stable_idempotency_key(self.name, self.subject_org_id, collected_at[:10])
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
