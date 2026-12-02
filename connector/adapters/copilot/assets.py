"""SOCFortress CoPilot agents + CVEs -> UzCORE `asset_inventory`.

Split out of the case adapter, which held both telemetries in one 1040-line
module. They share a JWT client (`client.py`) and one timestamp helper
(`common.py`); nothing else.

The hostname this emits is the normalized short name from `adapterlib`, which
is THE join key to an incident's `technical.affected_asset_uids` and an alert's
`device.hostname`. Do not
reimplement it here.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Sequence

from ...adapters import lib as adapterlib
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...config import Config, as_bool

# Shared core helper, re-exported under the module-private name the rest of this
# file and scripts/copilot_discover.py already use. Config never type-coerces
# environment values, so every bool field must go through it -- see runtime.as_bool.
_as_bool = as_bool

log = logging.getLogger(__name__)

# Shared with every other adapter -- see connector/adapterlib.py.
# Aliased rather than inlined so the call sites below read the same,
# but there is now exactly ONE implementation in the tree.
_normalize_host = adapterlib.normalize_host
_cve_status = adapterlib.cve_status


_MISSING_CUSTOMER_CODE = (
    "copilot_customer_code is required: the connector reports for ONE org under "
    "one credential, and CoPilot is multi-customer. Set COPILOT_CUSTOMER_CODE in "
    ".env (the code must be the CoPilot customer that corresponds to ORG_ID)."
)


# ---------------------------------------------------------------------------
# Pure mapping helpers (no I/O) -- exercised by tests.
# ---------------------------------------------------------------------------



from .common import _iso_offsetaware
from .client import CopilotClient


def _asset_type(os_name: Optional[str]) -> str:
    """Coarse hardware `asset_type` from CoPilot's single free-text `os` string.

    Deliberately IDENTICAL logic to wazuh/assets._asset_type (a local copy;
    adapters must not import each other -- invariant #2), plus a `mobile`
    rule that can never fire on the Wazuh side. KEEP THE TWO IN SYNC: both
    adapters describe the SAME estate, and if they disagree the platform's
    server/endpoint counts flip depending on which snapshot it happens to read.
    tests/test_copilot_adapter.py asserts the agreement."""
    if not os_name:
        return "endpoint"
    n = os_name.lower()
    if "android" in n or "ios" in n:          # before the Linux rules
        return "mobile"
    if "server" in n or "centos" in n or "red hat" in n or "rhel" in n or "ubuntu server" in n:
        return "server"
    return "endpoint"


def _agent_to_asset(bundle: Dict[str, Any], tz_offset_hours: int = 0,
                    max_cves: int = 0) -> Dict[str, Any]:
    """Map one normalized CoPilot agent bundle to a UzCORE `assets[]` record
    (class `hardware`, with its `technical` object). Only emits fields we
    actually have."""
    hostname = bundle.get("hostname")
    uid = _normalize_host(hostname)
    if not uid:
        # Can't join to an incident, but must still be counted (asset_uid is
        # required with minLength 1).
        uid = f"copilot-agent-{bundle.get('agent_id')}"
        log.debug("copilot agent %s has no hostname; asset_uid falls back to %s",
                  bundle.get("agent_id"), uid)

    os_name = bundle.get("os")
    os_name = os_name.strip()[:120] if isinstance(os_name, str) and os_name.strip() else None
    ip = adapterlib.ip_address(bundle.get("ip"))
    ips = [ip] if ip else []
    return adapterlib.hardware_asset(
        uid, _asset_type(os_name),
        {
            # The FQDN is preserved for humans; the join uses the normalized uid.
            "hostname": hostname.strip()[:253] if isinstance(hostname, str) and hostname.strip() else None,
            # `name` (and the type id derived from it) only. CoPilot's `os` is
            # one free-text string whose format varies wildly; a regex-extracted
            # wrong os.version is worse than an absent one.
            "os": {"type_id": adapterlib.os_type_id(os_name), "name": os_name},
            "ip_addresses": ips,
            # Any public IP -> internet_facing, else internal.
            "exposure": "internet_facing" if any(i["scope"] == "public" for i in ips) else "internal",
            "known_cves": _known_cves(bundle.get("vulns") or [], max_cves),
        },
        # True -> "high" only. False is an unset flag, not a statement that the
        # asset is low-value. Never "crown_jewel": that top tier should be a
        # deliberate designation, not a boolean.
        criticality="high" if bundle.get("critical_asset") is True else None,
        last_seen=_iso_offsetaware(bundle.get("wazuh_last_seen"), tz_offset_hours),
        lifecycle_status="active",
        provenance="discovered",
    )


def _known_cves(vulns: Sequence[Any], max_per_asset: int = 0) -> List[Dict[str, Any]]:
    """CoPilot vulnerability rows -> known_cves[].

    Wazuh emits one row per affected package, so the same CVE repeats: dedup by
    cve_id. The CVSS score is read only to RANK (see `max_per_asset`) -- UzCORE's
    known_cves carries no score or KEV flag, so neither is sent.

    `max_per_asset` keeps only the highest-CVSS CVEs and drops the tail. This
    exists because the platform returns 413 on an oversized snapshot and
    known_cves dominates the payload: a live 18-agent estate produced 10,445
    CVEs / 0.45 MiB, which was rejected. Ranking by CVSS means what does get
    reported is the part that matters most, but the tail is genuinely NOT
    reported -- the schema has no field to signal truncation, so the adapter logs
    it instead. 0 disables the cap.
    """
    by_id: Dict[str, Dict[str, Any]] = {}
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        cve_id = adapterlib.cve_id(vuln.get("cve"))
        if not cve_id:
            continue
        entry: Dict[str, Any] = {"cve_id": cve_id}
        score = vuln.get("cvss3_score")
        if isinstance(score, str):
            try:
                score = float(score)
            except ValueError:
                score = None
        if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 10:
            entry["cvss_score"] = float(score)
        status = _cve_status(vuln.get("status"))
        if status:
            entry["status"] = status
        previous = by_id.get(entry["cve_id"])
        if previous is None or entry.get("cvss_score", -1.0) > previous.get("cvss_score", -1.0):
            by_id[entry["cve_id"]] = entry

    cves = [by_id[k] for k in sorted(by_id)]
    if max_per_asset and len(cves) > max_per_asset:
        # Rank by CVSS, keep the top N, then restore cve_id order so the emitted
        # list is deterministic for a given input.
        keep = sorted(cves, key=lambda c: (-c.get("cvss_score", -1.0), c["cve_id"]))[:max_per_asset]
        kept_ids = {c["cve_id"] for c in keep}
        cves = [c for c in cves if c["cve_id"] in kept_ids]
    # The score ranked; it is not part of the contract, so it does not ship.
    return [{k: v for k, v in c.items() if k != "cvss_score"} for c in cves[:5000]]


class CopilotAssetInventoryAdapter:
    name = "copilot-assets"
    finding_type = FindingType.ASSET_INVENTORY

    def __init__(self, client: CopilotClient, subject_org_id: str, customer_code: str,
                 source_system: str = "SOCFortress CoPilot", tz_offset_hours: int = 0, max_cves_per_asset: int = 0,
                 connector_name: str = "copilot-assets", connector_version: str = "0.1.0"):
        if not subject_org_id:
            raise ValueError("subject_org_id is required for asset_inventory "
                             "(set the Organization ID in the admin UI -- on the General page, "
                             "or on this connector)")
        if not customer_code or not str(customer_code).strip():
            raise ValueError(_MISSING_CUSTOMER_CODE)
        self.client = client
        self.subject_org_id = subject_org_id
        self.customer_code = str(customer_code).strip().lower()
        self.source_system = source_system
        self.tz_offset_hours = int(tz_offset_hours)
        self.max_cves_per_asset = int(max_cves_per_asset)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "CopilotAssetInventoryAdapter":
        client = CopilotClient(
            base_url=cfg.copilot_url,
            username=cfg.copilot_username,
            password=cfg.copilot_password,
            customer_code=cfg.copilot_customer_code,
            page_size=int(cfg.copilot_page_size),
            max_pages=int(cfg.copilot_max_pages),
            verify=False if _as_bool(cfg.copilot_insecure) else (cfg.copilot_ca_bundle or True),
            timeout=float(cfg.copilot_timeout),
            vuln_severity=cfg.copilot_vuln_severity,
            vuln_workers=int(cfg.copilot_vuln_workers),
            vuln_max_agents=int(cfg.copilot_vuln_max_agents),
            claim_unassigned_agents=_as_bool(cfg.copilot_claim_unassigned_agents),
        )
        return cls(
            client,
            subject_org_id=cfg.subject_org_id or cfg.org_id,
            customer_code=cfg.copilot_customer_code,
            source_system=cfg.copilot_source_system,
            tz_offset_hours=int(cfg.copilot_tz_offset_hours),
            max_cves_per_asset=int(cfg.copilot_max_cves_per_asset),
        )

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Full snapshot each run (`since` intentionally ignored -- an inventory is
        a point-in-time state, not an event stream; dedup is per-day via the key)."""
        collected_at = adapterlib.now_z()
        bundles = self.client.agent_bundles()
        yield RawEvent(source_id=collected_at[:10],      # snapshot day
                       data={"collected_at": collected_at, "agents": bundles})

    def to_finding(self, raw: RawEvent) -> Finding:
        collected_at = raw.data["collected_at"]
        bundles = raw.data.get("agents", [])
        assets = [_agent_to_asset(b, self.tz_offset_hours, self.max_cves_per_asset)
                  for b in bundles]
        if self.max_cves_per_asset:
            available = sum(len({str(v.get("cve") or "").strip()
                                 for v in (b.get("vulns") or []) if str(v.get("cve") or "").strip()})
                            for b in bundles)
            emitted = sum(len(a["technical"].get("known_cves") or []) for a in assets)
            if available > emitted:
                # The schema has no field to signal truncation, so say it here:
                # the dropped CVEs are genuinely not reported to the platform.
                log.warning("reporting %d of %d distinct CVE(s): capped at the %d "
                            "highest-CVSS per asset (copilot_max_cves_per_asset) to stay "
                            "under the platform's payload limit", emitted, available,
                            self.max_cves_per_asset)
        body = adapterlib.asset_inventory_body(
            self.subject_org_id, assets, collected_at=collected_at,
            source_system=self.source_system)

        # One snapshot per (org, day): re-runs the same day dedup server-side.
        # The adapter name is in the key, so this never collides with the
        # wazuh-assets snapshot for the same org and day (see DUAL EMISSION).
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
        """Authentication IS the probe: CoPilot's password login is the thing
        most likely to be misconfigured, and it costs one request."""
        self.client._login()
        return "authenticated; token acquired"
