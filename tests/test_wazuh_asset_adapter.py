"""Unit tests for the Wazuh asset adapter: bundle->asset mapping, schema
validity, summary counts, and snapshot idempotency -- fixtures/fakes, no network."""
from __future__ import annotations

from pathlib import Path

import pytest

from connector.adapters import lib as adapterlib
from connector.models import FindingType, RawEvent
from connector.schema import SchemaValidator
from connector.adapters.wazuh.assets import (
    WazuhAssetInventoryAdapter,
    _asset_type,
    _bundle_to_asset,
)

REPO = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO / "connector" / "schemas"
ORG = "b3f1c2a4-1d2e-4f56-9abc-1234567890ab"

# A server with a public IP, packages, a listening port and a CVE.
SERVER_BUNDLE = {
    "agent_id": "001",
    "agent_name": "WEB01",
    "hostname": "web01.corp.local",
    "connection": "active",
    "date_add": "2024-03-11T09:00:00+00:00",
    "last_keepalive": "2026-07-22T01:58:00+00:00",
    "os": {"name": "Ubuntu Server", "version": "22.04", "build": "5.15.0-101"},
    "hardware": {"serial": "CN-0XYZ12", "manufacturer": "Dell", "model": "PowerEdge R750"},
    "ips": [{"value": "192.0.2.3", "type": None}, {"value": "45.33.32.156", "type": None}],
    "macs": ["00:1A:2B:3C:4D:5E"],
    "packages": [{"name": "apache2", "version": "2.4.58"}, {"name": "openssl", "version": "3.0.2"}],
    "ports": [443, 22, 443],
    "vulns": [{"cve": "cve-2026-12345", "cvss": 9.8, "status": "Package vulnerable"}],
}

# A plain endpoint, internal-only.
ENDPOINT_BUNDLE = {
    "agent_id": "002",
    "hostname": "laptop-42",
    "connection": "disconnected",
    "os": {"name": "Windows 10 Pro", "version": "22H2"},
    "ips": [{"value": "192.0.2.20", "type": None}],
    "packages": [],
    "ports": [],
    "vulns": [],
}


def _adapter(subject=ORG):
    # client is unused by to_finding; pass a placeholder.
    return WazuhAssetInventoryAdapter(client=object(), subject_org_id=subject)


def _snapshot(*bundles):
    return RawEvent(source_id="2026-07-22",
                    data={"collected_at": "2026-07-22T02:00:00Z", "agents": list(bundles)})


def test_ip_scope_public_vs_private():
    assert adapterlib.ip_scope("45.33.32.156") == "public"
    assert adapterlib.ip_scope("192.0.2.3") == "internal"
    assert adapterlib.ip_scope("192.0.2.20") == "internal"
    assert adapterlib.ip_scope("127.0.0.1") == "internal"
    assert adapterlib.ip_scope("not-an-ip") == "internal"


def test_asset_type_heuristic():
    assert _asset_type("Ubuntu Server") == "server"
    assert _asset_type("Windows 10 Pro") == "endpoint"
    assert _asset_type(None) == "endpoint"


def test_bundle_maps_all_fields():
    a = _bundle_to_asset(SERVER_BUNDLE)
    # The join key: agent.name, normalised -- what the Wazuh ALERT reports as
    # device.hostname. Not the agent id (that joined to nothing).
    assert a["asset_uid"] == "web01"
    assert a["asset_class"] == "hardware" and a["asset_type"] == "server"
    t = a["technical"]
    assert t["hostname"] == "web01.corp.local"
    assert t["os"] == {"type_id": 200, "name": "Ubuntu Server", "version": "22.04",
                       "build": "5.15.0-101"}
    assert t["manufacturer"] == "Dell" and t["model"] == "PowerEdge R750"
    assert {"value": "45.33.32.156", "type": "ipv4", "scope": "public"} in t["ip_addresses"]
    assert {"value": "192.0.2.3", "type": "ipv4", "scope": "internal"} in t["ip_addresses"]
    assert t["mac_addresses"] == ["00:1a:2b:3c:4d:5e"]      # lowercase, guide §4.4.5
    assert t["exposure"] == "internet_facing"              # has a public IP
    assert t["open_ports"] == [22, 443]                    # deduped + sorted
    # The backend requires a CPE per entry and Wazuh packages carry none, so
    # nothing is sent rather than an entry the backend 422s.
    assert "software_inventory" not in t
    # Uppercased; no CVSS -- UzCORE's known_cves has no score field.
    assert t["known_cves"] == [{"cve_id": "CVE-2026-12345", "status": "unpatched"}]
    assert a["first_seen"] == "2024-03-11T09:00:00Z"
    assert a["last_seen"] == "2026-07-22T01:58:00Z"
    assert a["provenance"] == "discovered" and a["lifecycle_status"] == "active"
    assert "serial_number" not in a and "agent_status" not in a


def test_only_packages_with_a_cpe_reach_software_inventory():
    bundle = dict(SERVER_BUNDLE, packages=[
        {"name": "openssl", "version": "3.0.2"},
        {"name": "OpenSSH", "version": "9.6p1",
         "cpe": "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"}])
    assert _bundle_to_asset(bundle)["technical"]["software_inventory"] == [
        {"product": "OpenSSH", "cpe": "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*",
         "version": "9.6p1"}]


def test_internal_only_endpoint_is_not_internet_facing():
    a = _bundle_to_asset(ENDPOINT_BUNDLE)
    assert a["asset_uid"] == "laptop-42"          # no agent name -> the OS hostname
    assert a["technical"]["exposure"] == "internal"
    assert a["asset_type"] == "endpoint"
    assert "known_cves" not in a["technical"]
    assert "open_ports" not in a["technical"]


def test_an_agent_with_no_name_falls_back_to_its_id():
    a = _bundle_to_asset({"agent_id": "007", "os": {}, "ips": []})
    assert a["asset_uid"] == "wazuh-agent-007"


def test_the_asset_joins_to_the_alert_device_hostname():
    """Guide §6, the join test: asset_uid == alert device.hostname, character
    for character, for the same Wazuh agent."""
    from connector.adapters.wazuh.alerts import alert_to_ocsf

    hit = {"_id": "a1", "_source": {"timestamp": "2026-07-22T01:00:00Z",
                                    "rule": {"id": "5715", "level": 10,
                                             "description": "sshd: brute force"},
                                    "agent": {"id": "001", "name": "WEB01"}}}
    assert alert_to_ocsf(hit)["device"]["hostname"] == _bundle_to_asset(SERVER_BUNDLE)["asset_uid"]


def test_summary_counts():
    assets = [_bundle_to_asset(SERVER_BUNDLE), _bundle_to_asset(ENDPOINT_BUNDLE)]
    s = adapterlib.summarize_assets(assets)
    assert s == {"total_assets": 2, "servers": 1, "endpoints": 1,
                 "internet_facing": 1, "end_of_life": 0}


def test_to_finding_produces_schema_valid_payload():
    validator = SchemaValidator(SCHEMAS_DIR)
    finding = _adapter().to_finding(_snapshot(SERVER_BUNDLE, ENDPOINT_BUNDLE))
    payload = finding.to_payload()

    validator.validate_payload(payload)                 # raises if invalid
    assert payload["finding_type"] == "asset_inventory"
    assert payload["tier"] == "batch"
    body = payload["body"]
    assert body["telemetry_type"] == "asset_inventory"
    assert body["schema_version"] == "1.0"
    assert body["org_id"] == ORG
    assert body["tlp"] == "RED"                         # always, guide §4.1
    assert body["source_system"] == "Wazuh"
    assert body["summary"]["total_assets"] == 2
    assert len(body["assets"]) == 2
    assert "sender_id" not in body and "subject_org_id" not in body
    # Invariant #1 stays true at the ENVELOPE level: no tenant_id anywhere.
    assert "tenant_id" not in payload
    assert "tenant_id" not in body


def test_empty_estate_is_valid():
    validator = SchemaValidator(SCHEMAS_DIR)
    payload = _adapter().to_finding(_snapshot()).to_payload()
    validator.validate_payload(payload)
    assert payload["body"]["summary"]["total_assets"] == 0
    assert payload["body"]["assets"] == []


def test_finding_type_and_default_tier():
    finding = _adapter().to_finding(_snapshot(SERVER_BUNDLE))
    assert finding.finding_type == FindingType.ASSET_INVENTORY
    assert finding.resolved_tier().value == "batch"


def test_idempotency_key_stable_within_day_differs_across_days():
    adapter = _adapter()
    day1a = adapter.to_finding(_snapshot(SERVER_BUNDLE)).idempotency_key
    day1b = adapter.to_finding(  # different collected time, same day -> same key
        RawEvent(source_id="x", data={"collected_at": "2026-07-22T23:00:00Z", "agents": [SERVER_BUNDLE]})
    ).idempotency_key
    day2 = adapter.to_finding(
        RawEvent(source_id="x", data={"collected_at": "2026-07-23T02:00:00Z", "agents": [SERVER_BUNDLE]})
    ).idempotency_key
    assert day1a == day1b
    assert day1a != day2


def test_idempotency_key_differs_across_orgs():
    raw = _snapshot(SERVER_BUNDLE)
    a = _adapter(subject="org-a").to_finding(raw).idempotency_key
    b = _adapter(subject="org-b").to_finding(raw).idempotency_key
    assert a != b


def test_subject_org_id_is_required():
    with pytest.raises(ValueError):
        WazuhAssetInventoryAdapter(client=object(), subject_org_id="")


def test_collect_yields_single_snapshot_no_network():
    class FakeClient:
        def agent_bundles(self):
            return [SERVER_BUNDLE, ENDPOINT_BUNDLE]

    adapter = WazuhAssetInventoryAdapter(client=FakeClient(), subject_org_id=ORG)
    events = list(adapter.collect(since="ignored"))
    assert len(events) == 1
    assert len(events[0].data["agents"]) == 2
    assert events[0].data["collected_at"].endswith("Z")
    # to_finding on the collected snapshot is schema-valid end to end.
    SchemaValidator(SCHEMAS_DIR).validate_payload(adapter.to_finding(events[0]).to_payload())
