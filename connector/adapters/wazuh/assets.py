"""Wazuh asset adapter: read the org's estate from Wazuh, map to one
`asset_inventory` finding (a per-device snapshot).

Per-org code only. The HTTP here talks to the *source tool* (Wazuh's own
Indexer), never to the platform -- the SDK core owns auth/retry/tenant/outbox.

Design split so the valuable, source-independent mapping is unit-testable
without a network:

  * `collect()`  -- the network part. Reads Wazuh and yields ONE RawEvent whose
    `data` is a normalized snapshot: {"collected_at": iso, "agents": [bundle...]}.
    A `bundle` is a small dict with OUR intermediate keys (see `_AgentBundle`),
    so the Wazuh-specific parsing is confined here.
  * `to_finding()` -- pure mapping. bundle[] -> asset_inventory body (per-asset
    records + computed summary + envelope identity). No I/O; fully tested.

NOTE: the exact Wazuh Indexer index names / field paths used in `collect()`
depend on the deployment (Wazuh 4.8+ state indices vs. the Manager REST API).
Confirm them with `scripts/wazuh_discover.py` before trusting live output; the
`to_finding` mapping below is independent of that choice.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, Iterator, List, Optional

import requests

from ...adapters import lib as adapterlib
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...config import Config, as_bool

log = logging.getLogger(__name__)

# Shared with every other adapter -- see connector/adapterlib.py.
# Aliased rather than inlined so the call sites below read the same,
# but there is now exactly ONE implementation in the tree.
_cve_status = adapterlib.cve_status


# Wazuh 4.8+ Indexer state sub-indices (derived from the base inventory pattern).
# Each doc carries agent.id; we group by it. Confirm names via discovery.
_INV_SUBINDICES = ("system", "hardware", "packages", "ports", "networks", "interfaces")


# ---------------------------------------------------------------------------
# Pure mapping helpers (no I/O) -- exercised by tests.
# ---------------------------------------------------------------------------


def _asset_type(os_name: Optional[str]) -> str:
    """Coarse hardware `asset_type` (server/endpoint) from the OS name. Wazuh
    does not classify devices; this is a documented heuristic, defaulting to
    'endpoint'."""
    if not os_name:
        return "endpoint"
    n = os_name.lower()
    if "server" in n or "centos" in n or "red hat" in n or "rhel" in n or "ubuntu server" in n:
        return "server"
    return "endpoint"


def _bundle_to_asset(b: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Map one normalized agent bundle to a UzCORE `assets[]` record (class
    `hardware`, with its `technical` object). Only emits fields we actually
    have; keeps the payload minimal and valid.

    `asset_uid` is the NORMALISED HOSTNAME -- the same string the Wazuh alert
    reports as `device.hostname` and an incident lists in
    `affected_asset_uids` (guide §6, the join test). It used to be the Wazuh
    agent id, which joined to nothing; the agent id is now only the fallback
    for an agent with no name.
    """
    os_raw = b.get("os") or {}
    # `agent.name` first -- exactly what `wazuh/alerts.py` normalises into
    # `device.hostname` -- then the OS hostname, then the agent id.
    uid = (adapterlib.normalize_host(b.get("agent_name"))
           or adapterlib.normalize_host(b.get("hostname"))
           or (f"wazuh-agent-{b['agent_id']}" if b.get("agent_id") else None))
    if not uid:
        return None

    ips = []
    for raw_ip in b.get("ips") or []:
        entry = adapterlib.ip_address(raw_ip.get("value") if isinstance(raw_ip, dict) else raw_ip)
        if entry and entry not in ips:
            ips.append(entry)
    macs = []
    for m in b.get("macs") or []:
        mac = adapterlib.normalize_mac(m)
        if mac and mac not in macs:
            macs.append(mac)

    # The live backend requires `cpe` on every software_inventory entry (its
    # catalog key; optional in the UzCORE spec) and 422s one without. Wazuh's
    # package inventory carries no CPE, and a guessed CPE would mis-match CVEs,
    # so only entries that HAVE one are sent -- today, none. An empty list is
    # not sent either: "sent (even []) replaces the stored set".
    software = []
    for pkg in b.get("packages") or []:
        name = pkg.get("name") if isinstance(pkg, dict) else None
        cpe = pkg.get("cpe") if isinstance(pkg, dict) else None
        if not name or not isinstance(cpe, str) or not cpe.startswith("cpe:2.3:"):
            continue
        entry = {"product": str(name)[:200], "cpe": cpe[:200]}
        if pkg.get("version"):
            entry["version"] = str(pkg["version"])[:100]
        software.append(entry)

    cves = []
    seen_cves = set()
    for v in b.get("vulns") or []:
        cve_id = adapterlib.cve_id(v.get("cve") if isinstance(v, dict) else None)
        if not cve_id or cve_id in seen_cves:
            continue
        seen_cves.add(cve_id)
        entry: Dict[str, Any] = {"cve_id": cve_id}
        status = _cve_status(v.get("status") or v.get("condition"))
        if status:
            entry["status"] = status
        detected = adapterlib.iso_z(adapterlib.parse_dt(v.get("detected_at")))
        if detected:
            entry["detected_at"] = detected
        cves.append(entry)

    hw = b.get("hardware") or {}
    ports = sorted({p for p in (b.get("ports") or []) if isinstance(p, int) and 0 <= p <= 65535})
    return adapterlib.hardware_asset(
        uid, _asset_type(os_raw.get("name")),
        {
            "hostname": str(b["hostname"])[:253] if b.get("hostname") else None,
            "manufacturer": str(hw["manufacturer"])[:120] if hw.get("manufacturer") else None,
            "model": str(hw["model"])[:120] if hw.get("model") else None,
            "os": {"type_id": adapterlib.os_type_id(os_raw.get("name")),
                   "name": os_raw.get("name"), "version": os_raw.get("version"),
                   "build": os_raw.get("build")},
            "ip_addresses": ips,
            "mac_addresses": macs,
            "open_ports": ports[:1000],
            # Any public IP -> internet_facing, else internal (never guessed DMZ).
            "exposure": ("internet_facing" if any(ip["scope"] == "public" for ip in ips)
                         else "internal"),
            "software_inventory": software[:5000],
            "known_cves": cves[:5000],
        },
        first_seen=adapterlib.iso_z(adapterlib.parse_dt(b.get("date_add"))),
        last_seen=adapterlib.iso_z(adapterlib.parse_dt(b.get("last_keepalive"))),
        lifecycle_status="active",
        provenance="discovered",
    )



# ---------------------------------------------------------------------------
# Network layer: read Wazuh -> normalized bundles.
# ---------------------------------------------------------------------------

class WazuhInventoryClient:
    """Reads the Wazuh Indexer state indices and assembles one normalized
    bundle per agent. Confirm index/field names with scripts/wazuh_discover.py."""

    def __init__(self, base_url: str, username: str, password: str,
                 inventory_index: str, vuln_index: str,
                 verify: bool | str = True, timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.inventory_index = inventory_index
        self.vuln_index = vuln_index
        self.timeout = timeout
        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify

    def _scan(self, index: str) -> Iterator[Dict[str, Any]]:
        """Yield every `_source` in an index, paginating by _id with search_after."""
        body: Dict[str, Any] = {"size": 1000, "sort": [{"_id": "asc"}], "query": {"match_all": {}}}
        url = f"{self.base_url}/{index}/_search"
        while True:
            resp = self._session.post(url, json=body, timeout=self.timeout)
            resp.raise_for_status()
            hits = resp.json().get("hits", {}).get("hits", [])
            if not hits:
                return
            for hit in hits:
                yield hit.get("_source", {})
            if len(hits) < body["size"]:
                return
            body["search_after"] = hits[-1]["sort"]

    def _base_pattern(self) -> str:
        # "wazuh-states-inventory-*" -> "wazuh-states-inventory-"
        return self.inventory_index[:-1] if self.inventory_index.endswith("*") else self.inventory_index + "-"

    @staticmethod
    def _agent_id(doc: Dict[str, Any]) -> Optional[str]:
        agent = doc.get("agent") or {}
        return agent.get("id") if isinstance(agent, dict) else None

    def agent_bundles(self) -> List[Dict[str, Any]]:
        bundles: Dict[str, Dict[str, Any]] = {}

        def bundle_for(aid: str) -> Dict[str, Any]:
            return bundles.setdefault(aid, {
                "agent_id": aid, "hostname": None, "agent_name": None, "connection": None,
                "date_add": None, "last_keepalive": None, "agent_ip": None,
                "os": {}, "hardware": {}, "ips": [], "macs": [],
                "packages": [], "ports": [], "vulns": [],
            })

        base = self._base_pattern()
        # Sub-indices are named "<base><type>-<cluster>" (e.g. ...-system-wazuh);
        # the trailing "*" matches the cluster suffix regardless of its name.
        for sub in _INV_SUBINDICES:
            index = f"{base}{sub}*"
            try:
                for src in self._scan(index):
                    aid = self._agent_id(src)
                    if not aid:
                        continue
                    self._merge(bundle_for(aid), sub, src)
            except requests.RequestException as exc:
                log.warning("inventory sub-index %s unavailable: %s", index, exc)

        try:
            for src in self._scan(self.vuln_index):
                aid = self._agent_id(src)
                if not aid:
                    continue
                vuln = src.get("vulnerability") or {}
                cve = vuln.get("id")
                if not cve:
                    continue
                score = vuln.get("score")
                bundle_for(aid)["vulns"].append({
                    "cve": cve,
                    "cvss": score.get("base") if isinstance(score, dict) else None,
                    "status": "unpatched",   # present == currently detected/active
                })
        except requests.RequestException as exc:
            log.warning("vulnerability index %s unavailable: %s", self.vuln_index, exc)

        # Ensure the agent's own management IP is represented even if the networks
        # index didn't list it.
        for b in bundles.values():
            aip = b.pop("agent_ip", None)
            if aip and not any((ip.get("value") == aip) for ip in b["ips"]):
                b["ips"].append({"value": aip, "type": None})
        return list(bundles.values())

    @staticmethod
    def _merge(bundle: Dict[str, Any], sub: str, src: Dict[str, Any]) -> None:
        """Fold one Wazuh 4.8+ ECS state doc into the agent bundle. Missing
        fields are simply skipped."""
        agent = src.get("agent") or {}
        if agent.get("name") and not bundle["hostname"]:
            bundle["hostname"] = agent["name"]
        if agent.get("name") and not bundle.get("agent_name"):
            # Kept apart from `hostname` (which the system index overwrites
            # with the OS's own name): a Wazuh ALERT names its device by
            # `agent.name`, so that is the join key the asset must carry.
            bundle["agent_name"] = agent["name"]
        agent_ip = (agent.get("host") or {}).get("ip")
        if agent_ip and not bundle["agent_ip"]:
            bundle["agent_ip"] = agent_ip

        host = src.get("host") or {}
        if sub == "system":
            os_ = host.get("os") or {}
            bundle["os"] = {
                "name": os_.get("name"),
                "version": os_.get("version"),
                "build": (os_.get("kernel") or {}).get("release"),
            }
            if host.get("hostname"):
                bundle["hostname"] = host["hostname"]
        elif sub == "hardware":
            if host.get("serial_number"):
                bundle["hardware"] = {"serial": host["serial_number"]}
        elif sub == "packages":
            pkg = src.get("package") or {}
            if pkg.get("name"):
                bundle["packages"].append({"name": pkg["name"], "version": pkg.get("version")})
        elif sub == "ports":
            # A listening socket has a local (source) port and no remote peer.
            dest_port = (src.get("destination") or {}).get("port")
            src_port = (src.get("source") or {}).get("port")
            if isinstance(src_port, int) and src_port > 0 and not dest_port:
                bundle["ports"].append(src_port)
        elif sub == "networks":
            net = src.get("network") or {}
            value = net.get("ip")
            if value:
                t = (net.get("type") or "").lower()
                bundle["ips"].append({"value": value, "type": t if t in ("ipv4", "ipv6") else None})
        elif sub == "interfaces":
            mac = host.get("mac")
            if mac and mac != "00:00:00:00:00:00":
                bundle["macs"].append(mac)


def _dedupe_assets(assets) -> List[Dict[str, Any]]:
    """One record per `asset_uid`. Two agents with the same short hostname
    (a re-enrolled machine) would otherwise be two upserts of one asset in one
    request; the most recently seen one wins."""
    by_uid: Dict[str, Dict[str, Any]] = {}
    for asset in assets:
        if not asset:
            continue
        prior = by_uid.get(asset["asset_uid"])
        if prior is None or str(asset.get("last_seen") or "") > str(prior.get("last_seen") or ""):
            by_uid[asset["asset_uid"]] = asset
    return [by_uid[k] for k in sorted(by_uid)]


class WazuhAssetInventoryAdapter:
    name = "wazuh-assets"
    finding_type = FindingType.ASSET_INVENTORY

    def __init__(self, client: WazuhInventoryClient, subject_org_id: str,
                 connector_name: str = "wazuh-assets",
                 connector_version: str = "0.1.0"):
        if not subject_org_id:
            raise ValueError("subject_org_id is required for asset_inventory "
                             "(set the Organization ID in the admin UI -- on the General page, "
                             "or on this connector)")
        self.client = client
        self.subject_org_id = subject_org_id
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "WazuhAssetInventoryAdapter":
        client = WazuhInventoryClient(
            base_url=cfg.wazuh_url,
            username=cfg.wazuh_username,
            password=cfg.wazuh_password,
            inventory_index=cfg.wazuh_inventory_index,
            vuln_index=cfg.wazuh_vuln_index,
            verify=False if as_bool(cfg.wazuh_insecure) else (cfg.wazuh_ca_bundle or True),
        )
        # The data owner: ORG_ID unless reporting on behalf of another org.
        return cls(client, subject_org_id=cfg.subject_org_id or cfg.org_id)

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Full snapshot each run (`since` intentionally ignored -- an inventory is
        a point-in-time state, not an event stream; dedup is per-day via the key)."""
        collected_at = adapterlib.now_z()
        bundles = self.client.agent_bundles()
        yield RawEvent(source_id=collected_at[:10],   # snapshot day
                       data={"collected_at": collected_at, "agents": bundles})

    def to_finding(self, raw: RawEvent) -> Finding:
        collected_at = raw.data["collected_at"]
        assets = _dedupe_assets(_bundle_to_asset(b) for b in raw.data.get("agents", []))
        body = adapterlib.asset_inventory_body(
            self.subject_org_id, assets, collected_at=collected_at, source_system="Wazuh")

        # One snapshot per (org, day): re-runs the same day dedup server-side.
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
        """One page of one state index -- not the seven-index scan a real
        collect does."""
        first = next(iter(self.client._scan(self.client.inventory_index)), None)
        return ("reachable; inventory index readable" if first is not None
                else "reachable; inventory index readable but empty")
