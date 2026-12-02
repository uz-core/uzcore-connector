"""Unit tests for the SOCFortress CoPilot adapters: mapping, tenancy, privacy,
identity, the state fingerprint, timestamps and the asset/incident join.

No network -- `to_finding` never touches the client (the adapters are built with
`client=object()`), and every client test drives an injected fake session.

The fixtures below are shaped like real CoPilot output: CaseOut with eager-loaded
AlertOut children (comments, assets, tags, iocs) and the Agents row from
app.db.universal_models.
"""
from __future__ import annotations

import copy
import json
import logging
from datetime import datetime
from pathlib import Path

import pytest
import requests

from connector import identity
from connector.adapters import lib as adapterlib
from connector.adapters.copilot.cases import CopilotClient, CopilotIncidentAdapter, _as_bool, _asset_uids, _case_activity_iso, _case_state_fingerprint, _status_id, _epoch_ms, _indicators, _normalize_host, _priority, _rsit, _severity, case_to_body

from connector.adapters.copilot.common import _iso_offsetaware, _report_id

from connector.adapters.copilot.assets import CopilotAssetInventoryAdapter, _agent_to_asset, _asset_type, _known_cves

_ip_scope = adapterlib.ip_scope
_summarize = adapterlib.summarize_assets
from connector.models import RawEvent, stable_idempotency_key
from connector.core.runtime import Config
from connector.schema import SchemaValidator

REPO = Path(__file__).resolve().parent.parent
ORG = "3fa85f64-5717-4562-b3fc-2c963f66afa6"     # platform org id (uuid)
CUST = "acme"                                     # CoPilot customer_code
TZ = 5

# --- fixtures ---------------------------------------------------------------

CASE_FULL = {
    "id": 42,
    "case_name": "Ransomware staging detected on DC-01",
    "case_description": "Suspicious encryption activity followed by shadow copy deletion.",
    "assigned_to": "A. Analyst",
    "case_status": "IN_PROGRESS",
    "case_creation_time": "2026-08-10T09:15:00",
    "customer_code": "ACME",
    "notification_invoked_number": 3,
    "escalated": False,
    "comments": [
        {"user_name": "A. Analyst", "case_id": 42, "id": 1,
         "comment": "Escalating to analyst@example.org for review", "created_at": "2026-08-10T10:00:00"},
    ],
    "alerts": [
        {
            "id": 900, "alert_creation_time": "2026-08-10T09:05:00", "time_closed": None,
            "alert_name": "Shadow copy deletion via vssadmin",
            "alert_description": "vssadmin delete shadows /all /quiet",
            "status": "OPEN", "customer_code": "ACME", "source": "wazuh",
            "assigned_to": "A. Analyst", "escalated": False,
            "comments": [{"user_name": "B. Responder", "alert_id": 900, "id": 7,
                          "comment": "confirmed", "created_at": "2026-08-10T09:30:00"}],
            "assets": [{"asset_name": "dc-01.example.org", "agent_id": "001",
                        "customer_code": "ACME", "index_id": "abc", "alert_linked": 1,
                        "id": 11, "alert_context_id": 55,
                        "velociraptor_id": "C.1234abcd", "index_name": "wazuh-alerts"}],
            "tags": [{"tag": "ransomware", "id": 3}, {"tag": "severity:high", "id": 4}],
            "linked_cases": [], "iocs": [
                {"value": "185.199.108.153", "type": "IP", "description": None, "id": 21},
                {"value": "evil.example.net", "type": "DOMAIN", "description": None, "id": 22},
                {"value": "a" * 64, "type": "HASH", "description": None, "id": 23},
                {"value": "d41d8cd98f00b204e9800998ecf8427e", "type": "HASH", "id": 24},
                {"value": "https://evil.example.net/p.ps1", "type": "URL", "id": 25},
                {"value": "ftp://evil.example.net/x", "type": "URL", "id": 26},
            ],
        },
        {
            "id": 901, "alert_creation_time": "2026-08-10T09:12:00", "time_closed": None,
            "alert_name": "Suspicious PowerShell exploiting CVE-2026-1234",
            "alert_description": "Encoded command execution",
            "status": "IN_PROGRESS", "customer_code": "ACME", "source": "wazuh",
            "assigned_to": None, "escalated": False, "comments": [],
            "assets": [{"asset_name": "WKS-07", "agent_id": "002", "customer_code": "ACME",
                        "index_id": "def", "alert_linked": 1, "id": 12,
                        "alert_context_id": 56, "velociraptor_id": None,
                        "index_name": "wazuh-alerts"}],
            "tags": [{"tag": "p2", "id": 5}], "linked_cases": [],
            "iocs": [{"value": "185.199.108.153", "type": "IP", "id": 27}],
        },
    ],
}

CASE_NO_ALERTS = {
    "id": 43, "case_name": "Manually opened review",
    "case_description": "", "assigned_to": None, "case_status": None,
    "case_creation_time": "2026-08-09T14:00:00", "customer_code": "ACME",
    "notification_invoked_number": 0, "escalated": False, "comments": [], "alerts": [],
}

CASE_CLOSED = {
    "id": 44, "case_name": "Phishing campaign against finance team",
    "case_description": "Credential harvesting mails, all blocked.",
    "assigned_to": "A. Analyst", "case_status": "CLOSED",
    "case_creation_time": "2026-08-01T08:00:00", "customer_code": "ACME",
    "notification_invoked_number": 1, "escalated": False, "comments": [],
    "alerts": [{
        "id": 902, "alert_creation_time": "2026-08-01T07:40:00",
        "time_closed": "2026-08-01T12:00:00", "alert_name": "Phishing mail delivered",
        "alert_description": "Known phishing sender", "status": "CLOSED",
        "customer_code": "ACME", "source": "office365", "assigned_to": None,
        "escalated": False, "comments": [], "assets": [], "tags": [], "linked_cases": [],
        "iocs": [],
    }],
}

CASE_ESCALATED_TAGGED = {
    "id": 45, "case_name": "Data exfiltration to unknown host",
    "case_description": "Large outbound transfer.", "assigned_to": None,
    "case_status": "open", "case_creation_time": "2026-08-11T06:00:00",
    "customer_code": "ACME", "notification_invoked_number": 0, "escalated": True,
    "comments": [],
    "alerts": [{
        "id": 903, "alert_creation_time": "2026-08-11T05:55:00", "time_closed": None,
        "alert_name": "Outbound transfer", "alert_description": "2 GB to 203.0.113.9",
        "status": "OPEN", "customer_code": "ACME", "source": "suricata",
        "assigned_to": None, "escalated": True, "comments": [], "assets": [],
        "tags": [{"tag": "severity:critical", "id": 8}, {"tag": "p1", "id": 9}],
        "linked_cases": [], "iocs": [],
    }],
}

CASE_FALSE_POSITIVE = {
    "id": 46, "case_name": "Scan from internal vulnerability scanner",
    "case_description": "Authorised scan.", "assigned_to": None,
    "case_status": "false_positive", "case_creation_time": "2026-08-05T11:00:00",
    "customer_code": "ACME", "notification_invoked_number": 0, "escalated": False,
    "comments": [], "alerts": [],
}

ALL_CASES = [CASE_FULL, CASE_NO_ALERTS, CASE_CLOSED, CASE_ESCALATED_TAGGED,
             CASE_FALSE_POSITIVE]

CASE_OTHER_CUSTOMER = dict(CASE_FULL, id=77, customer_code="OTHERCO")
CASE_NO_CUSTOMER = dict(CASE_FULL, id=78, customer_code=None)

AGENT_SERVER = {
    "agent_id": "001", "ip_address": "192.0.2.4", "hostname": "dc-01.example.org",
    "os": "Microsoft Windows Server 2019 10.0.17763.5576", "label": "dc",
    "critical_asset": True, "wazuh_last_seen": "2026-08-11T10:22:33",
    "wazuh_agent_status": "active", "wazuh_agent_version": "4.14.0",
    "customer_code": "ACME", "quarantined": False, "velociraptor_id": "C.1234abcd",
    "velociraptor_last_seen": "1970-01-01T00:00:00",
}
AGENT_ENDPOINT = {
    "agent_id": "002", "ip_address": "185.199.108.153", "hostname": "WKS-07",
    "os": "Microsoft Windows 10 Pro", "label": "", "critical_asset": False,
    "wazuh_last_seen": "2026-08-11T10:20:00", "wazuh_agent_status": "disconnected",
    "wazuh_agent_version": "4.14.0", "customer_code": "ACME", "quarantined": False,
    "velociraptor_id": None, "velociraptor_last_seen": None,
}
AGENT_NO_HOSTNAME = {
    "agent_id": "003", "ip_address": "not-an-ip", "hostname": "", "os": None,
    "label": None, "critical_asset": False, "wazuh_last_seen": "1970-01-01T00:00:00",
    "wazuh_agent_status": "never_connected", "wazuh_agent_version": "4.14.0",
    "customer_code": "ACME", "quarantined": False,
}
AGENT_OTHER_CUSTOMER = dict(AGENT_SERVER, agent_id="004", customer_code="OTHERCO")
# Observed on the live deployment: every synced Wazuh agent had a NULL customer.
AGENT_NULL_CUSTOMER = dict(AGENT_SERVER, agent_id="005", customer_code=None)

VULNS = [
    {"cve": "CVE-2026-1111", "cvss3_score": 7.5, "status": "Active", "severity": "High",
     "name": "openssl", "version": "1.1.1"},
    {"cve": "CVE-2026-1111", "cvss3_score": 9.8, "status": "Active", "severity": "Critical",
     "name": "openssl-libs", "version": "1.1.1"},
    {"cve": "CVE-2026-2222", "cvss3_score": None, "status": "Solved", "severity": "Low",
     "name": "curl", "version": "7.0"},
    {"cve": "CVE-2026-3333", "cvss3_score": 99.0, "status": "who-knows", "severity": "Low",
     "name": "bash", "version": "5.0"},
    {"cve": "", "cvss3_score": 5.0, "status": "Active", "name": "ignored", "version": "1"},
]


def _bundles(*agents, vulns=None):
    """Mirror CopilotClient._agent_bundle without touching the network."""
    out = []
    for agent in agents:
        bundle = CopilotClient._agent_bundle(agent)
        bundle["vulns"] = (vulns or {}).get(agent["agent_id"], [])
        out.append(bundle)
    return out


def _adapter(**kwargs):
    # client=object(): to_finding must never touch the network layer.
    opts = dict(client=object(), org_id=ORG, customer_code=CUST,
                source_system="SOCFortress CoPilot",
                tlp="AMBER", tz_offset_hours=TZ)
    opts.update(kwargs)
    return CopilotIncidentAdapter(**opts)


def _asset_adapter(**kwargs):
    opts = dict(client=object(), subject_org_id=ORG, customer_code=CUST,
                tz_offset_hours=TZ)
    opts.update(kwargs)
    return CopilotAssetInventoryAdapter(**opts)


def _body(case, **kwargs):
    opts = dict(org_id=ORG,
                source_system="SOCFortress CoPilot", tlp="AMBER", tz_offset_hours=TZ)
    opts.update(kwargs)
    return case_to_body(case, **opts)


def _finding(case, **kwargs):
    return _adapter(**kwargs).to_finding(RawEvent(source_id=str(case["id"]), data=case))


def _snapshot(*agents, vulns=None, collected_at="2026-08-11T12:00:00Z", **kwargs):
    raw = RawEvent(source_id=collected_at[:10],
                   data={"collected_at": collected_at,
                         "agents": _bundles(*agents, vulns=vulns)})
    return _asset_adapter(**kwargs).to_finding(raw)


def _validate(finding):
    SchemaValidator(REPO / "connector" / "schemas").validate_payload(finding.to_payload())
    return finding.to_payload()


# ----------------------------------------------------------- schema contract
@pytest.mark.parametrize("case", ALL_CASES, ids=lambda c: str(c["id"]))
def test_every_case_shape_produces_a_valid_payload(case):
    """The load-bearing test: whatever CoPilot hands us must validate at the edge,
    including a manually-opened case with no alerts and a null case_status."""
    _validate(_finding(case))


@pytest.mark.parametrize("agents", [
    (AGENT_SERVER, AGENT_ENDPOINT, AGENT_NO_HOSTNAME),
    (AGENT_NO_HOSTNAME,),
    (),
], ids=["estate", "hostname-less-only", "empty-estate"])
def test_every_agent_shape_produces_a_valid_snapshot(agents):
    _validate(_snapshot(*agents, vulns={"001": VULNS}))


def test_committed_sample_files_validate():
    cases = json.loads((REPO / "examples" / "copilot-cases.sample.json").read_text(encoding="utf-8"))
    for case in cases:
        _validate(_finding(case))

    inventory = json.loads((REPO / "examples" / "copilot-agents.sample.json").read_text(encoding="utf-8"))
    _validate(_snapshot(*inventory["agents"], vulns=inventory.get("vulns")))


def test_tenant_id_never_appears():
    """Invariant #1: the platform derives tenancy from the credential."""
    for payload in (_validate(_finding(CASE_FULL)),
                    _validate(_snapshot(AGENT_SERVER))):
        assert "tenant_id" not in payload
        assert "tenant_id" not in payload["body"]


# --------------------------------------------------------------- tenancy
@pytest.mark.parametrize("factory", [
    lambda: _adapter(customer_code=""),
    lambda: _adapter(customer_code="   "),
    lambda: _asset_adapter(customer_code=""),
], ids=["incident-empty", "incident-blank", "asset-empty"])
def test_adapters_hard_fail_without_a_customer_code(factory):
    """A permissive default would ship another org's data under this org's
    credential -- a cross-tenant breach the platform cannot detect."""
    with pytest.raises(ValueError, match="COPILOT_CUSTOMER_CODE"):
        factory()


def test_client_hard_fails_without_a_customer_code():
    with pytest.raises(ValueError, match="COPILOT_CUSTOMER_CODE"):
        CopilotClient("https://copilot.example", "svc", "pw", customer_code="",
                      session=object())


@pytest.mark.parametrize("case", [CASE_OTHER_CUSTOMER, CASE_NO_CUSTOMER],
                         ids=["foreign", "null"])
def test_foreign_and_null_customer_cases_are_dropped(case):
    """Fail closed: a missing customer_code is dropped, not kept."""
    client = _fake_client(cases_pages=[[dict(CASE_FULL), case]])
    ids = [raw.data["id"] for raw in _adapter(client=client).collect()]
    assert ids == [CASE_FULL["id"]]


def test_foreign_alert_nested_in_a_kept_case_is_dropped():
    """A case can link alerts across customers; the nested records need the same
    check as the top-level ones."""
    case = copy.deepcopy(CASE_FULL)
    case["alerts"][1]["customer_code"] = "OTHERCO"
    client = _fake_client(cases_pages=[[case]])
    collected = list(_adapter(client=client).collect())
    assert [a["id"] for a in collected[0].data["alerts"]] == [900]


def test_foreign_agents_are_dropped():
    client = _fake_client(agents=[AGENT_SERVER, AGENT_OTHER_CUSTOMER])
    assert [b["agent_id"] for b in client.agent_bundles()] == ["001"]


# --- the unassigned-agent escape hatch --------------------------------------
# Live CoPilot deployments can leave customer_code NULL on every synced Wazuh
# agent, which the strict filter drops into an empty snapshot.

def test_unassigned_agents_are_dropped_by_default():
    """Fail closed unless explicitly opted in."""
    client = _fake_client(agents=[AGENT_NULL_CUSTOMER, AGENT_SERVER])
    assert [b["agent_id"] for b in client.agent_bundles()] == ["001"]


def test_unassigned_agents_are_claimed_when_enabled():
    client = _fake_client(agents=[AGENT_NULL_CUSTOMER, AGENT_SERVER],
                          claim_unassigned_agents=True)
    assert [b["agent_id"] for b in client.agent_bundles()] == ["005", "001"]


def test_the_hatch_claims_null_but_never_foreign():
    """THE SAFETY PROPERTY. The flag means 'unassigned means mine', NOT 'accept
    everything'. A record belonging to another customer stays dropped even with
    the hatch wide open -- otherwise it would be a cross-tenant leak switch."""
    client = _fake_client(agents=[AGENT_NULL_CUSTOMER, AGENT_SERVER, AGENT_OTHER_CUSTOMER],
                          claim_unassigned_agents=True)
    assert [b["agent_id"] for b in client.agent_bundles()] == ["005", "001"]
    assert "004" not in [b["agent_id"] for b in client.agent_bundles()]


def test_the_hatch_never_relaxes_cases_or_alerts():
    """Agents only. An incident is what gets attributed to an org on the national
    timeline, so an unattributed one must never be claimed."""
    client = _fake_client(cases_pages=[[dict(CASE_FULL), CASE_NO_CUSTOMER]],
                          claim_unassigned_agents=True)
    ids = [raw.data["id"] for raw in _adapter(client=client).collect()]
    assert ids == [CASE_FULL["id"]]


def test_the_hatch_drops_the_server_side_filter():
    """CoPilot's customer_codes param is an exact match, so with NULL codes it
    returns nothing -- the hatch would be defeated server-side before the
    client-side check ever ran. Found on the live deployment: the raw /agents
    call returned 18 while the filtered one returned 0."""
    strict = _FakeSession(agents=[AGENT_SERVER])
    _fake_client(session=strict).agents()
    assert strict.gets[0][1] == {"customer_codes": [CUST]}

    claiming = _FakeSession(agents=[AGENT_SERVER])
    _fake_client(session=claiming, claim_unassigned_agents=True).agents()
    assert claiming.gets[0][1] is None, "must fetch unfiltered so NULL agents are visible"


def test_claiming_agents_is_logged_loudly(caplog):
    client = _fake_client(agents=[AGENT_NULL_CUSTOMER], claim_unassigned_agents=True)
    with caplog.at_level(logging.WARNING, logger="connector.adapters.copilot.assets"):
        client.agent_bundles()
    assert "claimed 1 agent(s) with no customer_code" in caplog.text
    assert "weakens the cross-tenant guard" in caplog.text


def test_a_fully_filtered_estate_warns_before_the_platform_rejects_it(caplog):
    """An empty snapshot is a 422 from the platform; say why locally first."""
    client = _fake_client(agents=[AGENT_NULL_CUSTOMER, AGENT_OTHER_CUSTOMER])
    with caplog.at_level(logging.WARNING, logger="connector.adapters.copilot.assets"):
        assert client.agent_bundles() == []
    assert "the snapshot will be empty" in caplog.text


# ------------------------------------------------------------------- privacy
def test_analyst_pii_never_leaves_the_org():
    """CoPilot's assigned_to and comment authors are named people. None of it --
    nor the free-text comment bodies, nor the internal re-identification ids --
    may reach the platform."""
    blob = json.dumps(_validate(_finding(CASE_FULL)))
    for pii in ("A. Analyst", "B. Responder", "analyst@example.org",
                "assigned_to", "user_name", "Escalating to", "confirmed",
                "C.1234abcd", "alert_context_id", "velociraptor_id"):
        assert pii not in blob, f"{pii!r} leaked into the payload"


def test_no_team_or_person_field_exists_in_the_body():
    """UzCORE has no assignee field at all; nothing about who works a case
    leaves the org."""
    assert "assignee" not in json.dumps(_body(CASE_FULL))


def test_fingerprint_hashes_assignment_as_a_boolean_not_a_name():
    """The idempotency key travels on the wire; a sha256 over a short personal
    name is a rainbow-table target. Re-assignment between analysts is also not a
    material national-level update."""
    alice = copy.deepcopy(CASE_FULL)
    alice["assigned_to"] = "Alice"
    bob = copy.deepcopy(alice)
    bob["assigned_to"] = "Bob"
    unassigned = copy.deepcopy(alice)
    unassigned["assigned_to"] = None

    assert _fp(alice) == _fp(bob)
    assert _fp(alice) != _fp(unassigned)


# ----------------------------------------------------------------- report_id
def test_the_legacy_report_id_golden_values():
    """The pre-UzCORE id, kept so what was delivered before 2026-10-08 can still
    be named. A namespace or input-format change must break loudly here."""
    import uuid as _uuid
    assert _report_id("acme", 42) == "27dae818-a482-5b9b-919f-eaed581605ab"
    assert _report_id("acme", 43) == "7923858e-a8a7-599f-a508-906c7e7d55e8"
    assert _report_id("otherco", 42) == "332ce81d-7ae7-5554-b608-8bbaf8df0236"
    assert _uuid.UUID(_report_id("acme", 42)).version == 5


def test_report_id_is_scoped_to_the_customer_code():
    """Two CoPilot tenants that both have case 42 must never collide."""
    assert _report_id("acme", 42) != _report_id("otherco", 42)


def test_report_id_is_stable_across_case_mutations():
    mutated = copy.deepcopy(CASE_FULL)
    mutated["case_status"] = "CLOSED"
    mutated["comments"].append({"user_name": "x", "case_id": 42, "id": 2,
                                "comment": "y", "created_at": "2026-08-10T11:00:00"})
    assert _body(mutated)["report_id"] == _body(CASE_FULL)["report_id"]


def test_the_report_id_follows_the_uzcore_formula():
    """§1.5: uuid5(UzCORE_NS, lower(org)|source_case_id). One connector
    instance is one customer and one org, so the case id is unique within it."""
    body = _body(CASE_FULL)
    assert body["source_case_id"] == "42"
    assert body["report_id"] == identity.uzcore_report_id(ORG, "42")


def test_an_update_is_never_its_own_related_report():
    """`related_report_ids` is for OTHER incidents; self-reference is a 422."""
    for case in ALL_CASES:
        assert "related_report_ids" not in _body(case)


# ------------------------------------------------------- state fingerprint
def _fp(case):
    return _case_state_fingerprint(case, case.get("alerts") or [])


def test_fingerprint_is_stable_across_recollection():
    """Invariant #5: re-collecting the same source case yields the same key."""
    assert _fp(CASE_FULL) == _fp(copy.deepcopy(CASE_FULL))
    assert _finding(CASE_FULL).idempotency_key == \
        _finding(copy.deepcopy(CASE_FULL)).idempotency_key


@pytest.mark.parametrize("mutate", [
    lambda c: c.update({"case_status": "CLOSED"}),
    lambda c: c["alerts"][0].update({"status": "CLOSED", "time_closed": "2026-08-10T18:00:00"}),
    lambda c: c["comments"].append({"user_name": "n", "case_id": 42, "id": 9,
                                    "comment": "progress", "created_at": "2026-08-10T12:00:00"}),
    lambda c: c.update({"escalated": True}),
    lambda c: c.update({"case_name": "Corrected title"}),
    lambda c: c["alerts"][0]["tags"].append({"tag": "severity:critical", "id": 99}),
], ids=["status", "alert-closed", "comment-added", "escalated", "retitled", "tag-added"])
def test_material_updates_change_the_fingerprint(mutate):
    """Anything that changes the emitted body must be re-delivered -- otherwise
    the correction is silently dropped (invariant #7)."""
    mutated = copy.deepcopy(CASE_FULL)
    mutate(mutated)
    assert _fp(mutated) != _fp(CASE_FULL)


@pytest.mark.parametrize("mutate", [
    lambda c: c["comments"][0].update({"comment": "totally different text"}),
    lambda c: c["comments"][0].update({"user_name": "Someone Else"}),
    lambda c: c.update({"notification_invoked_number": 99}),
    lambda c: c["alerts"].reverse(),
    lambda c: c["alerts"][0]["tags"].reverse(),
    lambda c: c["alerts"][0]["iocs"].reverse(),
], ids=["comment-text", "comment-author", "notifications", "alert-order",
        "tag-order", "ioc-order"])
def test_non_material_changes_do_not_change_the_fingerprint(mutate):
    """Comment content and author are PII and never reach the body;
    notification_invoked_number is webhook-retry noise; and CoPilot's
    selectinload guarantees no ordering, so order must not matter."""
    mutated = copy.deepcopy(CASE_FULL)
    mutate(mutated)
    assert _fp(mutated) == _fp(CASE_FULL)


def test_fingerprints_differ_across_cases():
    assert len({_fp(c) for c in ALL_CASES}) == len(ALL_CASES)


def test_asset_key_is_per_org_per_day():
    same_day = _snapshot(AGENT_SERVER, collected_at="2026-08-11T23:00:00+00:00")
    earlier = _snapshot(AGENT_SERVER, collected_at="2026-08-11T01:00:00+00:00")
    next_day = _snapshot(AGENT_SERVER, collected_at="2026-08-12T01:00:00+00:00")
    other_org = _snapshot(AGENT_SERVER, collected_at="2026-08-11T01:00:00+00:00",
                          subject_org_id="other-org")
    assert same_day.idempotency_key == earlier.idempotency_key
    assert same_day.idempotency_key != next_day.idempotency_key
    assert same_day.idempotency_key != other_org.idempotency_key


def test_copilot_and_wazuh_asset_snapshots_never_collide():
    """DUAL EMISSION: both adapters may run for the same org on the same day.
    The adapter name is in the key, so neither snapshot overwrites the other."""
    day = "2026-08-11"
    assert stable_idempotency_key("copilot-assets", ORG, day) != \
        stable_idempotency_key("wazuh-assets", ORG, day)
    assert _snapshot(AGENT_SERVER, collected_at=f"{day}T01:00:00+00:00").idempotency_key == \
        stable_idempotency_key("copilot-assets", ORG, day)


# -------------------------------------------------------------- timestamps
def test_activity_is_the_max_over_every_evidenced_instant():
    """CoPilot has no updated_at; the stand-in is the latest thing it can prove."""
    assert _case_activity_iso(CASE_FULL, CASE_FULL["alerts"], TZ) == \
        "2026-08-10T10:00:00+05:00"          # the case comment, later than both alerts
    closed = _case_activity_iso(CASE_CLOSED, CASE_CLOSED["alerts"], TZ)
    assert closed == "2026-08-01T12:00:00+05:00"     # the alert's time_closed


def test_observed_at_is_offset_aware_and_parseable():
    """runtime._max_observed_at compares via fromisoformat, and mixing naive with
    aware raises TypeError -- so this must never be naive."""
    observed = _finding(CASE_FULL).observed_at
    assert datetime.fromisoformat(observed).tzinfo is not None


def test_naive_timestamps_are_read_as_local_not_utc():
    assert _epoch_ms("2026-08-11 10:00:00", 5) == _epoch_ms("2026-08-11T05:00:00Z")
    assert _epoch_ms("2026-08-11T10:00:00", 5) == _epoch_ms("2026-08-11T05:00:00+00:00")


def test_detected_at_is_the_earliest_alert_then_falls_back_to_the_case():
    """It is the x-axis of every national trend chart: when tooling saw it, not
    when the analyst grouped the case."""
    body = _body(CASE_FULL)
    assert body["lifecycle"]["detected_at"] == "2026-08-10T04:05:00Z"   # 09:05 at +05:00
    assert body["lifecycle"]["detected_at"] < body["lifecycle"]["opened_at"]

    no_alerts = _body(CASE_NO_ALERTS)["lifecycle"]
    assert no_alerts["detected_at"] == no_alerts["opened_at"]


def test_closed_case_carries_closed_at_and_resolution_time():
    lifecycle = _body(CASE_CLOSED)["lifecycle"]
    assert lifecycle["status_id"] == 5
    assert lifecycle["closed_at"] == "2026-08-01T07:00:00Z"            # 12:00 at +05:00
    assert lifecycle["time_to_resolve_sec"] > 0


def test_unparseable_creation_time_is_rejected_not_shipped():
    broken = dict(CASE_FULL, case_creation_time="not a timestamp")
    with pytest.raises(ValueError, match="case_creation_time"):
        _body(broken)


def test_asset_timestamps_are_offset_aware():
    """THE TRAP: jsonschema here has no date-time checker (rfc3339-validator is
    not installed), so a naive value passes local validation and then 422s at the
    platform as a permanent outbox failure. Assert the tzinfo directly."""
    payload = _validate(_snapshot(AGENT_SERVER))
    body = payload["body"]
    # UzCORE goes further: every asset timestamp must be UTC with `Z`.
    assert body["collected_at"].endswith("Z")
    assert body["assets"][0]["last_seen"] == "2026-08-11T05:22:33Z"


@pytest.mark.parametrize("sentinel", [
    "1970-01-01T00:00:00",       # the zero default (velociraptor_last_seen)
    "1970-01-01T00:00:00+00:00",
    "9999-12-31T23:59:59",       # "never expires" -- seen live on Wazuh agent 000
    "2999-01-01T00:00:00",
], ids=lambda v: str(v))
def test_sentinel_timestamps_are_omitted_not_emitted(sentinel):
    """Both of CoPilot's no-observation markers would otherwise be reported to
    the platform as a genuine sighting -- one in 1970, one in the year 9999.
    The far-future case was found on the live deployment, not invented."""
    assert _iso_offsetaware(sentinel, TZ) is None
    bundle = dict(_bundles(AGENT_SERVER)[0], wazuh_last_seen=sentinel)
    assert "last_seen" not in _agent_to_asset(bundle, TZ)


def test_real_timestamps_survive_the_sentinel_filter():
    assert _iso_offsetaware("2026-08-11T12:43:52", TZ) == "2026-08-11T07:43:52Z"
    assert "last_seen" not in _agent_to_asset(_bundles(AGENT_NO_HOSTNAME)[0], TZ)


# ---------------------------------------------------------- classification
@pytest.mark.parametrize("tags, escalated, expected", [
    ([], False, "unknown"),
    ([], True, "high"),
    (["severity:critical"], False, "critical"),
    (["sev:low"], False, "low"),
    (["info"], False, "informational"),
    (["critical"], False, "critical"),
    (["severity:low"], True, "low"),          # an explicit tag beats `escalated`
    (["p1"], False, "critical"),
    (["p4"], False, "low"),
    (["low", "severity:high"], False, "high"),   # max across every tag
], ids=lambda v: str(v))
def test_severity_derivation(tags, escalated, expected):
    case = {"escalated": escalated}
    alerts = [{"tags": [{"tag": t} for t in tags]}]
    assert _severity(case, alerts) == expected


def test_severity_is_never_high_or_critical_without_an_explicit_signal():
    """A fabricated high severity inflates national distributions and can trigger
    advisories; with no signal at all the honest answer is Unknown (0)."""
    for case in (CASE_FULL, CASE_NO_ALERTS, CASE_CLOSED, CASE_FALSE_POSITIVE):
        if not case.get("escalated") and not any(
                a.get("tags") for a in (case.get("alerts") or [])):
            assert _body(case)["classification"]["severity_id"] == 0
    assert _body(CASE_NO_ALERTS)["classification"]["severity_id"] == 0
    assert _body(CASE_FULL)["classification"]["severity_id"] == 4       # severity:high tag


def test_a_priority_tag_still_informs_severity_but_is_never_sent():
    """UzCORE has no priority field; a pN tag remains a severity signal."""
    assert _body(CASE_ESCALATED_TAGGED)["classification"]["severity_id"] == 5
    assert "priority" not in _body(CASE_FULL)["classification"]
    assert "confidence" not in _body(CASE_FULL)["classification"]
    assert _priority({"p4", "p1"}) == "P1"                                  # P1 outranks


def test_rsit_prefers_tags_over_free_text():
    """Curated tags are lower-noise than rule names."""
    assert _rsit({"phish"}, "ransomware everywhere") == ("fraud", "phishing")
    assert _rsit(set(), "ransomware everywhere") == ("malicious_code", "infected_system")


@pytest.mark.parametrize("text, expected", [
    ("Ransomware staging", ("malicious_code", "infected_system")),
    ("Phishing mail delivered", ("fraud", "phishing")),
    ("SSH brute force", ("intrusion_attempts", "brute_force")),
    ("Port scan detected", ("information_gathering", "scanner")),
    ("Exploit attempt", ("intrusion_attempts", "exploit")),
    ("Beacon to C2 server", ("malicious_code", "c2_server")),
    ("Nothing recognisable here", ("other", "other")),
], ids=lambda v: str(v))
def test_rsit_keyword_table(text, expected):
    assert _rsit(set(), text) == expected


@pytest.mark.parametrize("raw, expected", [
    ("NEW", 1), ("OPEN", 1), ("IN_PROGRESS", 2),
    ("in progress", 2), ("on-hold", 3),
    ("CLOSED", 5), ("false_positive", 5), ("resolved", 4),
    ("something-nobody-mapped", 2),
], ids=lambda v: str(v))
def test_case_status_mapping(raw, expected):
    """UzCORE status_id, 1-5 only (B.5). An unknown label is In Progress --
    never dropped, and never the Unknown the contract does not have."""
    assert _status_id({"case_status": raw}, []) == expected


@pytest.mark.parametrize("alert_statuses, expected", [
    ([], 1),
    (["CLOSED", "CLOSED"], 5),
    (["OPEN", "IN_PROGRESS"], 2),
    (["OPEN"], 1),
], ids=lambda v: str(v))
def test_null_case_status_is_derived_from_the_alerts(alert_statuses, expected):
    """case_status is Optional in CoPilot; a null must not lose the lifecycle
    signal."""
    case = {"case_status": None}
    alerts = [{"status": s} for s in alert_statuses]
    assert _status_id(case, alerts) == expected


def test_the_verdict_is_set_only_on_an_explicit_statement():
    assert _body(CASE_FALSE_POSITIVE)["lifecycle"]["verdict_id"] == 1
    assert "verdict_id" not in _body(CASE_FULL)["lifecycle"]
    assert "verdict_id" not in _body(CASE_CLOSED)["lifecycle"]


def test_long_title_is_truncated_and_still_valid():
    case = dict(CASE_FULL, id=99, case_name="X" * 400, case_description="Y" * 5000)
    body = _body(case)
    assert len(body["classification"]["title"]) == 120
    assert len(body["classification"]["description"]) == 2000
    _validate(_finding(case))


def test_case_without_a_name_is_rejected():
    with pytest.raises(ValueError, match="case_name"):
        _body(dict(CASE_FULL, case_name="   "))


def test_impact_and_response_are_never_fabricated():
    """CoPilot carries no source for the CIA triad, services affected or
    containment state; inventing them would corrupt national metrics. (A
    case_status that literally SAYS contained/eradicated is the one source.)"""
    for case in ALL_CASES:
        body = _body(case)
        assert "impact" not in body
        assert "response" not in body
    contained = _body(dict(CASE_FULL, case_status="contained"))
    assert contained["response"] == {"containment_status": "contained"}
    assert contained["lifecycle"]["status_id"] == 2


def test_mitre_fields_are_never_emitted():
    """Unlike the SOAR, CoPilot exposes no MITRE data at all."""
    technical = _body(CASE_FULL).get("technical", {})
    for absent in ("mitre_attacks", "mitre_techniques", "kill_chain_phase",
                   "attack_vector", "malware_family", "threat_actor"):
        assert absent not in technical


# ---------------------------------------------------------------- join key
def test_incident_and_asset_sides_share_one_hostname_id_space():
    """THE PAYOFF. A case referencing dc-01.example.org and the agent row for the
    same box must produce the SAME asset_uid, so the platform's correlation views
    can finally join incident_report to asset_inventory."""
    incident = _validate(_finding(CASE_FULL))
    inventory = _validate(_snapshot(AGENT_SERVER, AGENT_ENDPOINT))

    affected = incident["body"]["technical"]["affected_asset_uids"]
    uids = [a["asset_uid"] for a in inventory["body"]["assets"]]

    assert affected[0] == "dc-01"
    assert uids[0] == "dc-01"
    assert set(affected) <= set(uids), "every affected asset must join to the inventory"
    # The FQDN survives for humans even though the join uses the short name.
    assert inventory["body"]["assets"][0]["technical"]["hostname"] == "dc-01.example.org"


def test_the_alert_device_joins_to_the_asset_too():
    """Guide §6: asset_uid == alert device.hostname == incident asset uid."""
    from connector.adapters.copilot.common import alert_to_ocsf

    alert = CASE_FULL["alerts"][0]
    inventory = _validate(_snapshot(AGENT_SERVER))
    assert alert_to_ocsf(alert, tz_offset_hours=TZ)["device"]["hostname"] == \
        inventory["body"]["assets"][0]["asset_uid"]


def test_asset_type_agrees_with_the_wazuh_adapter():
    """Both adapters describe the SAME estate. If they disagree, the platform's
    server/endpoint counts flip depending on which snapshot it reads. Imported in
    the TEST only -- adapters must never import each other (invariant #2)."""
    from connector.adapters.wazuh.assets import _asset_type as wazuh_asset_type
    for os_name in ["Microsoft Windows Server 2019 10.0.17763.5576",
                    "Microsoft Windows 10 Pro", "Ubuntu 22.04.3 LTS",
                    "CentOS Linux 7", "Red Hat Enterprise Linux 9",
                    "Debian GNU/Linux 12", None, ""]:
        assert _asset_type(os_name) == wazuh_asset_type(os_name), os_name


def test_normalize_host_strips_the_domain_and_lowercases():
    assert _normalize_host("dc-01.example.org") == "dc-01"
    assert _normalize_host("wks-07") == "wks-07"
    assert _normalize_host("") is None
    assert _normalize_host(None) is None


# -------------------------------------------------------------- indicators
def test_indicator_typing():
    indicators = _body(CASE_FULL)["technical"]["indicators"]
    by_value = {i["value"]: i["type"] for i in indicators}
    assert by_value["185.199.108.153"] == "ipv4"
    assert by_value["evil.example.net"] == "domain"
    assert by_value["https://evil.example.net/p.ps1"] == "url"
    assert "ftp://evil.example.net/x" not in by_value      # non-http(s) dropped
    assert len(indicators) == len(by_value)                # deduped across alerts


def test_a_hash_is_typed_by_its_length():
    """UzCORE has md5/sha1/sha256 slots; the digest's length says which, so an
    md5 is now reported -- as md5, never mislabelled sha256."""
    by_value = {i["value"]: i["type"] for i in _body(CASE_FULL)["technical"]["indicators"]}
    assert by_value["a" * 64] == "sha256"
    assert by_value["d41d8cd98f00b204e9800998ecf8427e"] == "md5"


def test_indicator_role_is_never_guessed():
    for indicator in _body(CASE_FULL)["technical"]["indicators"]:
        assert "role" not in indicator


def test_technical_always_carries_its_two_required_lists():
    """Required by the contract, empty when the source has nothing (§2.4.7)."""
    assert _body(CASE_NO_ALERTS)["technical"] == {"affected_asset_uids": [], "indicators": []}
    assert _body(CASE_CLOSED)["technical"] == {"affected_asset_uids": [], "indicators": []}


def test_there_are_no_cve_refs_in_an_incident():
    """UzCORE's incident has no cve_refs; CVEs travel on assets and alerts."""
    assert "cve_refs" not in _body(CASE_FULL)["technical"]


# ------------------------------------------------------------------ assets
@pytest.mark.parametrize("ip, scope", [
    ("185.199.108.153", "public"), ("8.8.8.8", "public"),
    ("192.0.2.4", "internal"), ("127.0.0.1", "internal"),
    ("192.0.2.21", "internal"), ("169.254.1.1", "internal"),
    ("2001:4860:4860::8888", "public"), ("fd00::1", "internal"),
    # RFC 5737 documentation ranges are NOT globally routable. Easy to get wrong
    # in a fixture, and the mistake would mark a lab host internet_facing.
    ("203.0.113.9", "internal"), ("198.51.100.10", "internal"), ("192.0.2.1", "internal"),
    ("not-an-ip", "internal"),
], ids=lambda v: str(v))
def test_ip_scope_classification(ip, scope):
    assert _ip_scope(ip) == scope


def test_exposure_follows_the_ip_scope():
    assets = _validate(_snapshot(AGENT_SERVER, AGENT_ENDPOINT))["body"]["assets"]
    by_uid = {a["asset_uid"]: a["technical"] for a in assets}
    assert by_uid["dc-01"]["exposure"] == "internal"        # 192.0.2.4
    assert by_uid["wks-07"]["exposure"] == "internet_facing"  # 185.199.108.153
    # dmz is never inferred -- it needs CMDB enrichment we don't have.
    assert all(a["technical"]["exposure"] != "dmz" for a in assets)


def test_criticality_only_asserts_the_positive_case():
    """An unset flag is not a statement that the asset is low-value."""
    assets = {a["asset_uid"]: a for a in
              _validate(_snapshot(AGENT_SERVER, AGENT_ENDPOINT))["body"]["assets"]}
    assert assets["dc-01"]["criticality"] == "high"
    assert "criticality" not in assets["wks-07"]


def test_known_cves_dedup_and_carry_no_score():
    """Wazuh emits one row per affected package, so CVEs repeat. UzCORE's
    known_cves has no CVSS (§4.6: a cvss_score is a 422), so none ships."""
    cves = {c["cve_id"]: c for c in _known_cves(VULNS)}
    assert cves["CVE-2026-1111"] == {"cve_id": "CVE-2026-1111", "status": "unpatched"}
    assert cves["CVE-2026-2222"]["status"] == "patched"
    assert "status" not in cves["CVE-2026-3333"]            # unknown -> omitted
    assert all("cvss_score" not in c for c in cves.values())
    assert len(cves) == 3                                    # the empty cve id is skipped


def test_cve_cap_keeps_the_highest_scoring():
    """The platform 413s an oversized snapshot and known_cves dominates the
    payload (a live 18-agent estate produced 10,445 CVEs / 0.45 MiB). Ranking by
    CVSS means what is reported is the part that matters most."""
    vulns = [{"cve": f"CVE-2026-{i:04d}", "cvss3_score": float(i % 10), "status": "Active"}
             for i in range(50)]
    capped = _known_cves(vulns, max_per_asset=5)
    assert len(capped) == 5
    # The five ranked highest are the ids ending in 9 (score 9.0).
    assert all(c["cve_id"].endswith("9") for c in capped)
    # Output stays in cve_id order so the emitted list is deterministic.
    assert [c["cve_id"] for c in capped] == sorted(c["cve_id"] for c in capped)


def test_cve_cap_of_zero_keeps_everything():
    vulns = [{"cve": f"CVE-2026-{i:04d}", "cvss3_score": 5.0} for i in range(50)]
    assert len(_known_cves(vulns, max_per_asset=0)) == 50
    assert len(_known_cves(vulns)) == 50


def test_cve_cap_is_stable_across_recollection():
    """Same input must yield the same capped list -- a ranking that reshuffled on
    ties would make every daily snapshot look different for no reason."""
    vulns = [{"cve": f"CVE-2026-{i:04d}", "cvss3_score": 7.0} for i in range(30)]
    assert _known_cves(vulns, 5) == _known_cves(list(reversed(vulns)), 5)


def test_cve_cap_flows_through_the_adapter():
    bundle_vulns = {"001": [{"cve": f"CVE-2026-{i:04d}", "cvss3_score": float(i % 10)}
                            for i in range(40)]}
    body = _validate(_snapshot(AGENT_SERVER, vulns=bundle_vulns,
                               max_cves_per_asset=3))["body"]
    assert len(body["assets"][0]["technical"]["known_cves"]) == 3
    uncapped = _validate(_snapshot(AGENT_SERVER, vulns=bundle_vulns))["body"]
    assert len(uncapped["assets"][0]["technical"]["known_cves"]) == 40


def test_truncated_cves_are_logged(caplog):
    """No schema field signals truncation, so the operator must hear it here."""
    bundle_vulns = {"001": [{"cve": f"CVE-2026-{i:04d}", "cvss3_score": 5.0}
                            for i in range(40)]}
    with caplog.at_level(logging.WARNING, logger="connector.adapters.copilot.assets"):
        _snapshot(AGENT_SERVER, vulns=bundle_vulns, max_cves_per_asset=3)
    assert "reporting 3 of 40 distinct CVE(s)" in caplog.text


def test_kev_listed_is_never_asserted():
    """CoPilot has no KEV field; the platform must not be told a CVE is absent
    from KEV when we simply do not know."""
    for cve in _known_cves(VULNS):
        assert "kev_listed" not in cve


def test_hostname_less_agent_still_counts():
    asset = _agent_to_asset(_bundles(AGENT_NO_HOSTNAME)[0], TZ)
    assert asset["asset_uid"] == "copilot-agent-003"
    assert "hostname" not in asset["technical"]
    assert "agent_status" not in asset             # no such field in UzCORE


def test_software_inventory_is_never_emitted():
    """Enrichment is scoped to agents + CVEs; syscollector would multiply the
    per-agent fan-out by another order of magnitude."""
    for asset in _validate(_snapshot(AGENT_SERVER, vulns={"001": VULNS}))["body"]["assets"]:
        assert "software_inventory" not in asset["technical"]
        assert "open_ports" not in asset["technical"]


def test_snapshot_summary_counts():
    body = _validate(_snapshot(AGENT_SERVER, AGENT_ENDPOINT, AGENT_NO_HOSTNAME))["body"]
    assert body["summary"] == {
        "total_assets": 3, "servers": 1, "endpoints": 2,
        "internet_facing": 1, "end_of_life": 0,
    }
    assert body["tlp"] == "RED" and body["telemetry_type"] == "asset_inventory"
    assert body["org_id"] == ORG
    assert "collection_method" not in body and "snapshot_mode" not in body


def test_empty_estate_is_valid():
    body = _validate(_snapshot())["body"]
    assert body["assets"] == []
    assert body["summary"]["total_assets"] == 0


def test_snapshot_is_a_batch_finding():
    finding = _snapshot(AGENT_SERVER)
    assert finding.finding_type.value == "asset_inventory"
    assert finding.resolved_tier().value == "batch"
    assert _finding(CASE_FULL).resolved_tier().value == "realtime"


def test_os_is_reported_as_a_single_name_field():
    """CoPilot's `os` format varies wildly; a regex-extracted wrong version is
    worse than an absent one, and the full string survives losslessly here."""
    asset = _agent_to_asset(_bundles(AGENT_SERVER)[0], TZ)
    assert asset["technical"]["os"] == {
        "type_id": 100, "name": "Microsoft Windows Server 2019 10.0.17763.5576"}


# ------------------------------------------------------------------ client
class _FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code}", response=self)


class _FakeSession:
    """Records every call so the auth/paging behaviour can be asserted offline."""

    def __init__(self, *, pages=None, agents=None, vulns=None, token_payload=None,
                 get_status=None):
        self.pages = pages or []
        self._agents = agents or []
        self._vulns = vulns or {}
        self.token_payload = token_payload or {"access_token": "tok-1", "token_type": "bearer"}
        self.get_status = get_status or (lambda path, n: 200)
        self.posts = []
        self.gets = []

    def post(self, url, data=None, timeout=None):
        self.posts.append((url, data))
        return _FakeResponse(self.token_payload)

    def get(self, url, params=None, timeout=None, headers=None):
        self.gets.append((url, params, headers))
        status = self.get_status(url, len(self.gets))
        if status != 200:
            return _FakeResponse({}, status_code=status)
        if "/incidents/db_operations/cases" in url:
            page = (params or {}).get("page", 1)
            cases = self.pages[page - 1] if page - 1 < len(self.pages) else []
            return _FakeResponse({"cases": cases, "total": sum(len(p) for p in self.pages)})
        if url.endswith("/agents"):
            return _FakeResponse({"agents": self._agents})
        if "/vulnerabilities/" in url:
            agent_id = url.split("/agents/")[1].split("/")[0]
            return _FakeResponse({"vulnerabilities": self._vulns.get(agent_id)})
        return _FakeResponse({})


def _fake_client(cases_pages=None, agents=None, vulns=None, session=None, **kwargs):
    session = session or _FakeSession(pages=cases_pages or [], agents=agents or [],
                                      vulns=vulns or {})
    opts = dict(page_size=100, vuln_workers=1, session=session)
    opts.update(kwargs)
    return CopilotClient("https://copilot.example", "svc", "pw",
                         customer_code=CUST, **opts)


def test_base_url_gets_the_api_prefix_once():
    for given in ("https://copilot.example", "https://copilot.example/",
                  "https://copilot.example/api", "https://copilot.example/api/"):
        client = CopilotClient(given, "svc", "pw", customer_code=CUST, session=object())
        assert client.base == "https://copilot.example/api"


def test_incident_collect_ignores_since():
    """CoPilot cases carry no updated_at, and a status-only flip moves no
    timestamp -- so any `since` filter would drop exactly the transitions the
    lifecycle model exists to report (invariant #7)."""
    client = _fake_client(cases_pages=[[dict(CASE_FULL), dict(CASE_CLOSED)]])
    adapter = _adapter(client=client)
    assert len(list(adapter.collect(since="2030-01-01T00:00:00+00:00"))) == 2
    assert len(list(adapter.collect(since=None))) == 2


def test_cases_are_paged_in_ascending_order():
    pages = [[dict(CASE_FULL, id=i) for i in range(3)],
             [dict(CASE_FULL, id=i) for i in range(3, 5)]]
    session = _FakeSession(pages=pages)
    client = _fake_client(session=session, page_size=3)
    assert [c["id"] for c in client.iter_cases()] == [0, 1, 2, 3, 4]
    assert all(params["order"] == "asc" for _, params, _ in session.gets)
    assert [params["page"] for _, params, _ in session.gets] == [1, 2]


def test_asset_collect_yields_exactly_one_snapshot_and_ignores_since():
    client = _fake_client(agents=[AGENT_SERVER, AGENT_ENDPOINT])
    events = list(_asset_adapter(client=client).collect(since="2030-01-01T00:00:00+00:00"))
    assert len(events) == 1
    assert [b["agent_id"] for b in events[0].data["agents"]] == ["001", "002"]


def test_a_failing_cve_lookup_degrades_one_asset_not_the_snapshot():
    """Mirrors how the Wazuh asset adapter tolerates a dead sub-index."""
    class _Flaky(_FakeSession):
        def get(self, url, params=None, timeout=None, headers=None):
            if "/agents/002/vulnerabilities/" in url:
                raise requests.ConnectionError("agent unreachable")
            return super().get(url, params=params, timeout=timeout, headers=headers)

    session = _Flaky(agents=[AGENT_SERVER, AGENT_ENDPOINT], vulns={"001": VULNS})
    bundles = _fake_client(session=session).agent_bundles()
    assert len(bundles) == 2
    assert bundles[0]["vulns"] and bundles[1]["vulns"] == []

    assets = {a["asset_uid"]: a for a in
              _validate(_snapshot(AGENT_SERVER, AGENT_ENDPOINT,
                                  vulns={"001": VULNS}))["body"]["assets"]}
    assert assets["dc-01"]["technical"]["known_cves"]
    assert "known_cves" not in assets["wks-07"]["technical"]


def test_a_401_triggers_exactly_one_relogin_then_propagates():
    """The retry flag is one-shot and never re-armed, so no retry loop is
    possible: a persistently-401ing credential must surface, not spin."""
    session = _FakeSession(agents=[AGENT_SERVER], get_status=lambda url, n: 401)
    client = _fake_client(session=session)
    with pytest.raises(requests.HTTPError):
        client.agents()
    assert len(session.posts) == 2, "expected exactly one re-login after the 401"
    assert len(session.gets) == 2, "expected exactly one retried GET"


def test_a_401_that_recovers_is_retried_once_and_succeeds():
    session = _FakeSession(agents=[AGENT_SERVER],
                           get_status=lambda url, n: 401 if n == 1 else 200)
    client = _fake_client(session=session)
    assert [a["agent_id"] for a in client.agents()] == ["001"]
    assert len(session.posts) == 2


def test_the_token_is_cached_across_calls():
    session = _FakeSession(agents=[AGENT_SERVER], pages=[[]])
    client = _fake_client(session=session)
    client.agents()
    client.agents()
    assert len(session.posts) == 1, "the token must not be re-fetched per request"


def test_two_factor_accounts_fail_loudly():
    """A 2FA-enabled account yields a token that would 403 downstream."""
    session = _FakeSession(token_payload={"access_token": "t", "requires_2fa": True})
    with pytest.raises(ValueError, match="2FA"):
        _fake_client(session=session).agents()


def test_credentials_and_tokens_never_reach_the_logs(caplog):
    """Invariant #10."""
    session = _FakeSession(agents=[AGENT_SERVER],
                           get_status=lambda url, n: 401 if n == 1 else 200)
    with caplog.at_level(logging.DEBUG):
        _fake_client(session=session).agents()
    blob = caplog.text
    assert "pw" not in blob.split() and "tok-1" not in blob
    assert "svc" not in blob


@pytest.mark.parametrize("raw, expected", [
    ("false", False), ("False", False), ("0", False), ("", False), ("no", False),
    ("true", True), ("True", True), ("1", True), ("yes", True), (True, True), (False, False),
], ids=lambda v: str(v))
def test_as_bool_parses_environment_strings(raw, expected):
    """Config values from the environment are never type-coerced, so the string
    "false" would otherwise be truthy and silently disable TLS verification."""
    assert _as_bool(raw) is expected


# ------------------------------------------------------------- TLS resolution
def _cfg(**kwargs):
    opts = dict(base_url="https://platform.example", hmac_key="test-key",
                copilot_url="https://copilot.example", copilot_username="svc",
                copilot_password="pw", copilot_customer_code=CUST, org_id=ORG)
    opts.update(kwargs)
    return Config(**opts)


@pytest.mark.parametrize("build", [
    CopilotIncidentAdapter.from_config,
    CopilotAssetInventoryAdapter.from_config,
], ids=["incident", "asset"])
@pytest.mark.parametrize("insecure, ca_bundle, expected", [
    # THE BUG THIS PINS: Config.load copies env vars in verbatim, so
    # CONNECTOR_COPILOT_INSECURE=false arrives as the *string* "false". A naive
    # `if cfg.copilot_insecure` is truthy on it and silently turns verification
    # OFF -- failing open, the wrong direction.
    ("false", "", True),
    ("False", "", True),
    ("0", "", True),
    (False, "", True),
    ("true", "", False),
    (True, "", False),
    (False, "./certs/copilot.pem", "./certs/copilot.pem"),
    # An explicit insecure flag still beats a configured bundle.
    (True, "./certs/copilot.pem", False),
], ids=lambda v: str(v))
def test_from_config_resolves_tls_verification(build, insecure, ca_bundle, expected):
    client = build(_cfg(copilot_insecure=insecure, copilot_ca_bundle=ca_bundle)).client
    assert client._session.verify == expected
    if expected is True:
        assert client._session.verify is not False, "verification must not fail open"


def test_disabled_tls_is_logged_loudly_once(caplog):
    """Verification being off must never be something you only discover by
    reading config -- but it must also not be one line per request."""
    with caplog.at_level(logging.WARNING, logger="connector.adapters.copilot.assets"):
        CopilotClient("https://copilot.example", "svc", "pw", customer_code=CUST,
                      verify=False)
    warnings_logged = [r for r in caplog.records if "TLS verification is DISABLED" in r.message]
    assert len(warnings_logged) == 1
    assert warnings_logged[0].levelno == logging.WARNING
    blob = caplog.text
    assert "copilot.example" in blob          # names the host
    assert "pw" not in blob.split()           # never the credential


def test_verified_client_logs_no_tls_warning(caplog):
    with caplog.at_level(logging.WARNING, logger="connector.adapters.copilot.assets"):
        CopilotClient("https://copilot.example", "svc", "pw", customer_code=CUST,
                      verify=True)
    assert "TLS verification is DISABLED" not in caplog.text


@pytest.mark.parametrize("field, build", [
    ("wazuh_insecure", "wazuh-alerts"),
    ("wazuh_insecure", "wazuh-assets"),
    ("soar_insecure", "soar"),
], ids=lambda v: str(v))
def test_sibling_adapters_also_coerce_their_insecure_flag(field, build):
    """Same one-line defect, same fail-open consequence. These only behaved
    because config.json happens to hold real JSON booleans; an env-driven
    deployment (deploy/connector.env.example) would have hit it."""
    from connector.adapters.soar.cases import SoarIncidentAdapter
    from connector.adapters.wazuh.alerts import WazuhAlertAdapter
    from connector.adapters.wazuh.assets import WazuhAssetInventoryAdapter

    cfg = _cfg(**{field: "false"}, wazuh_url="https://wazuh.example",
               wazuh_username="u", wazuh_password="p",
               soar_url="https://soar.example/cases", soar_key="k",
               subject_org_id=ORG)
    factory = {"wazuh-alerts": WazuhAlertAdapter,
               "wazuh-assets": WazuhAssetInventoryAdapter,
               "soar": SoarIncidentAdapter}[build]
    assert factory.from_config(cfg).client._session.verify is not False


def test_no_insecure_flag_is_read_without_coercion():
    """A source guard, because this fail-open defect recurred at SEVEN call sites
    across the adapters and the discovery scripts -- and the scripts have no other
    test coverage. Any `cfg.*_insecure` not wrapped in as_bool()/_as_bool() is a
    silent TLS bypass waiting for an env-driven deploy."""
    import re
    pattern = re.compile(r"(?<!bool\()cfg\.\w*_insecure")
    offenders = []
    for path in sorted((REPO / "connector").glob("*.py")) + sorted((REPO / "scripts").glob("*.py")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if pattern.search(code):
                offenders.append(f"{path.relative_to(REPO)}:{lineno}: {line.strip()}")
    assert not offenders, (
        "these read an *_insecure config value without as_bool(); an env value of "
        "the string \"false\" is truthy and would disable TLS verification:\n  "
        + "\n  ".join(offenders))


# --- incidents[].alerts: the link to the alert telemetry ------------------
# UzCORE lists the alerts a case was opened from by their `finding_info.uid`
# (§2.4.4); the detections themselves travel as the alert telemetry. CoPilot
# eager-loads them with the case, so the list costs no request.

def test_the_incident_lists_its_alert_ids():
    assert _body(CASE_FULL)["alerts"] == ["900", "901"]


def test_each_listed_id_is_the_alert_telemetrys_finding_uid():
    from connector.adapters.copilot.alerts import CopilotAlertAdapter

    adapter = CopilotAlertAdapter(client=object(), customer_code=CUST, tz_offset_hours=TZ)
    listed = _body(CASE_FULL)["alerts"]
    for record in CASE_FULL["alerts"]:
        uid = adapter.to_finding(RawEvent(source_id=str(record["id"]),
                                          data=record)).body["finding_info"]["uid"]
        assert uid in listed


def test_a_case_with_no_alerts_emits_no_empty_array():
    assert "alerts" not in _body(CASE_NO_ALERTS)


def test_the_order_does_not_depend_on_how_copilot_loaded_them():
    """CoPilot uses selectinload and guarantees no ordering, so an
    order-sensitive array would produce different bytes every collect."""
    case = copy.deepcopy(CASE_FULL)
    forward = _body(case)["alerts"]
    case["alerts"].reverse()
    assert _body(case)["alerts"] == forward


def test_a_new_alert_on_the_case_re_delivers_the_incident():
    case = copy.deepcopy(CASE_FULL)
    before = _case_state_fingerprint(case, case["alerts"])
    case["alerts"].append(dict(case["alerts"][1], id=999))
    assert _case_state_fingerprint(case, case["alerts"]) != before


# --- activity[] -------------------------------------------------------------

def test_the_trail_is_what_the_case_record_proves():
    """Opened, each comment written (the fact and time only -- never the text),
    and closed. CoPilot keeps no status history."""
    activity = _body(CASE_FULL)["activity"]
    assert activity == [{"time": "2026-08-10T04:15:00Z", "type": "case_opened"},
                        {"time": "2026-08-10T05:00:00Z", "type": "comment_added"}]
    assert "Escalating" not in json.dumps(_body(CASE_FULL))
    closed = _body(CASE_CLOSED)["activity"]
    assert closed[-1] == {"time": "2026-08-01T07:00:00Z", "type": "case_closed"}


def test_a_new_comment_re_delivers_the_incident():
    """It adds an activity[] entry, so the body changed."""
    case = copy.deepcopy(CASE_FULL)
    before = _case_state_fingerprint(case, case["alerts"])
    case["comments"].append({"user_name": "x", "case_id": 42, "id": 2,
                             "comment": "y", "created_at": "2026-08-10T11:00:00"})
    assert _case_state_fingerprint(case, case["alerts"]) != before


# --- guide v1.0.1 alignment ----------------------------------------------------

def test_no_estimated_acknowledge_time():
    """CoPilot records no analyst action; detection -> case open is an
    estimate, and guide §2.4 says to leave time_to_* empty rather than guess."""
    for case in (CASE_FULL, CASE_CLOSED):
        assert "time_to_acknowledge_sec" not in _body(case)["lifecycle"]


def test_the_description_is_scrubbed():
    case = {**CASE_FULL, "case_description": "Callback to 198.51.100.16 from ops@corp.example"}
    desc = _body(case)["classification"]["description"]
    assert "198.51.100.16" not in desc and "ops@corp.example" not in desc
