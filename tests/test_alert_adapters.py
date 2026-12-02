"""Unit tests for the OCSF `alert` telemetry: schema conformance, the Wazuh and
CoPilot mappings, and the two deliberate deviations from the OCSF standard.

No network -- `to_finding` never touches a client, and `collect` is driven by
fakes. The fixtures are trimmed copies of records probed from the live Wazuh
indexer and CoPilot deployment on 2026-08-12.
"""
from __future__ import annotations

import copy
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from connector.adapters import ocsf
from connector.adapters.copilot.alerts import CopilotAlertAdapter
# The mapping half moved to copilot/common.py so cases.py can embed detections
# through the same mapper; see that module's docstring.
from connector.adapters.copilot.common import (_host, _observables, _status_id,
                                               alert_to_ocsf as copilot_alert_to_ocsf)
from connector.models import RawEvent, stable_idempotency_key
from connector.schema import SchemaValidator
from connector.adapters.soar.alerts import SoarAlertAdapter
# The mapping half moved to soar/common.py so cases.py can embed detections
# through the same mapper; see that module's docstring.
from connector.adapters.soar.common import (_detection_time_ms, _severity_id,
                                            alert_to_ocsf as soar_alert_to_ocsf)
from connector.adapters.wazuh.alerts import (WazuhAlertAdapter, _ocsf_attacks,
                                     _ocsf_severity_id,
                                     alert_to_ocsf as wazuh_alert_to_ocsf)

REPO = Path(__file__).resolve().parent.parent
CUST = "acme"
TZ = 5

# --- fixtures: real shapes ---------------------------------------------------

WAZUH_ALERT = {
    "_id": "hUNz9pcBpOOPtV_TQ7mR",
    "_source": {
        "timestamp": "2026-08-12T17:07:20.199+0500",
        "@timestamp": "2026-08-12T12:07:20.199Z",
        "id": "1786547240.123456",
        "manager": {"name": "wazuh-manager"},
        "location": "EventChannel",
        "decoder": {"name": "windows_eventchannel"},
        "agent": {"id": "001", "name": "workstation-01.example.org", "ip": "192.0.2.15"},
        "rule": {
            "id": "60106",
            "level": 3,
            "description": "Windows Logon Success",
            "groups": ["windows", "windows_security", "authentication_success"],
            "firedtimes": 3,
            "mitre": {
                "id": ["T1078"],
                "technique": ["Valid Accounts"],
                "tactic": ["Defense Evasion", "Persistence", "Privilege Escalation"],
            },
            "pci_dss": ["10.2.5"],
            "gdpr": ["IV_32.2"],
        },
        "data": {"srcip": "192.0.2.6", "srcuser": "administrator", "dstport": "3389"},
        "full_log": "An account was successfully logged on. Subject: ...",
    },
}

WAZUH_CRITICAL = copy.deepcopy(WAZUH_ALERT)
WAZUH_CRITICAL["_id"] = "critical-1"
WAZUH_CRITICAL["_source"]["rule"].update(
    {"level": 13, "description": "Multiple authentication failures", "id": "5720",
     "groups": ["authentication_failures"], "mitre": {"id": ["T1110.001"],
                                                      "technique": ["Password Guessing"],
                                                      "tactic": ["Credential Access"]}})

WAZUH_NO_MITRE = copy.deepcopy(WAZUH_ALERT)
WAZUH_NO_MITRE["_id"] = "no-mitre-1"
WAZUH_NO_MITRE["_source"]["rule"].pop("mitre")
WAZUH_NO_MITRE["_source"].pop("data")

ALL_WAZUH = [WAZUH_ALERT, WAZUH_CRITICAL, WAZUH_NO_MITRE]

COPILOT_ALERT = {
    "id": 135555,
    "alert_creation_time": "2026-08-12T12:09:34.000Z",
    "time_closed": None,
    "alert_name": "Tor tarmog'iga ulanish (ma'lum portlar): 192.0.2.6 - count(source_ip)=3.0",
    "alert_description": "Ichki host Tor kirish nuqtasiga ulandi",
    "status": "OPEN",
    "customer_code": "ACME",
    "source": "Firewalls",
    "assigned_to": None,
    "escalated": False,
    "comments": [],
    "assets": [{"asset_name": "No asset found", "agent_id": None, "customer_code": "ACME",
                "index_id": "not_applicable", "alert_linked": 135555, "id": 137185,
                "alert_context_id": 137185, "velociraptor_id": None,
                "index_name": "not_applicable"}],
    "tags": [],
    "linked_cases": [],
    "iocs": [],
}

COPILOT_RICH = {
    "id": 135600,
    "alert_creation_time": "2026-08-12T12:44:34.000Z",
    "time_closed": None,
    "alert_name": "Shadow copy deletion via vssadmin",
    "alert_description": "vssadmin delete shadows /all /quiet",
    "status": "IN_PROGRESS",
    "customer_code": "ACME",
    "source": "wazuh",
    "assigned_to": "A. Analyst",
    "escalated": True,
    "comments": [{"user_name": "A. Analyst", "alert_id": 135600, "id": 1,
                  "comment": "checking", "created_at": "2026-08-12T13:00:00"}],
    "assets": [{"asset_name": "dc-01.example.org", "agent_id": "001", "customer_code": "ACME",
                "index_id": "i1", "alert_linked": 135600, "id": 1, "alert_context_id": 1,
                "velociraptor_id": "C.1234abcd", "index_name": "wazuh-alerts"}],
    "tags": [{"tag": "ransomware", "id": 1}],
    "linked_cases": [{"case_name": "Ransomware staging", "case_description": "d",
                      "case_creation_time": "2026-08-12T13:00:00", "case_status": "OPEN",
                      "assigned_to": None, "id": 42}],
    "iocs": [
        {"value": "185.199.108.153", "type": "IP", "description": None, "id": 1},
        {"value": "evil.example.net", "type": "DOMAIN", "id": 2},
        {"value": "a" * 64, "type": "HASH", "id": 3},
        {"value": "d41d8cd98f00b204e9800998ecf8427e", "type": "HASH", "id": 4},
        {"value": "https://evil.example.net/p.ps1", "type": "URL", "id": 5},
        {"value": "ftp://evil.example.net/x", "type": "URL", "id": 6},
    ],
}

COPILOT_CLOSED = dict(COPILOT_RICH, id=135601, status="CLOSED",
                      time_closed="2026-08-12T18:00:00.000Z")
COPILOT_FOREIGN = dict(COPILOT_ALERT, id=999, customer_code="OTHERCO")
COPILOT_NULL_CUSTOMER = dict(COPILOT_ALERT, id=998, customer_code=None)

ALL_COPILOT = [COPILOT_ALERT, COPILOT_RICH, COPILOT_CLOSED]


def _wazuh(**kwargs):
    opts = dict(client=object(), tz_offset_hours=TZ)
    opts.update(kwargs)
    return WazuhAlertAdapter(**opts)


def _copilot(**kwargs):
    opts = dict(client=object(), customer_code=CUST, tz_offset_hours=TZ)
    opts.update(kwargs)
    return CopilotAlertAdapter(**opts)


def _validate(finding):
    payload = finding.to_payload()
    SchemaValidator(REPO / "connector" / "schemas").validate_payload(payload)
    return payload


def _wazuh_finding(hit, **kwargs):
    return _wazuh(**kwargs).to_finding(RawEvent(source_id=hit["_id"], data=hit))


def _copilot_finding(alert, **kwargs):
    return _copilot(**kwargs).to_finding(RawEvent(source_id=str(alert["id"]), data=alert))


# --- fixtures: SOAR alerts -------------------------------------------------
# Trimmed copies of records probed from the live SOAR on 2026-08-19. The two
# shapes matter: `updive-siem` stamps first_seen_at with a Z it has not earned
# (local wall-clock, 5h ahead of its own created_at), `UpdiveEDR` is honest UTC.
SOAR_SIEM_ALERT = {
    "id": "feffbf0f-f40c-4d29-be13-89531cff86fe",
    "fingerprint": "770547dc-f09a-4a7a-9757-7ac3c2cb7dc2",
    "workspace_name": "Default Workspace",
    "title": "Suspicious mail relay", "description": "Zimbra audit anomaly.",
    "severity": "medium", "source": "updive-siem", "triage_status": "pending",
    "score": 3.0, "confidence": 50, "seen_count": 1,
    "observable_count": 2, "ioc_hit_count": 0, "case_id": None,
    "tags": ["updive-siem"],
    # The trap: first_seen_at is 11:39:17"Z" while created_at is 06:42:12Z.
    "first_seen_at": "2026-07-30T11:39:17Z",
    "last_seen_at": "2026-07-30T11:39:17Z",
    "created_at": "2026-07-30T06:42:12.440454Z",
    "updated_at": "2026-07-30T06:45:03.031190Z",
    "raw_payload": {
        "host": {"ip": ["192.0.2.7", "fe80::20c:29ff:fe4e:4a0a"], "name": "host-01.example.org"},
        "agent": {"id": 13, "ip": "192.0.2.7", "mac": "00:0c:29:4e:4a:0a",
                  "os_type": "linux", "agent_id": "e2cd4d56-b2c1-48ac-dda7-cfec624e4a0a"},
        "siem_id": 1353839, "siem_index": ".ds-logs-zimbra.audit-main-2026.06.29-000001",
        "detected_at": "2026-07-30 11:39:17", "siem_status": "open",
        "siem_alert_id": "770547dc-f09a-4a7a-9757-7ac3c2cb7dc2",
        "detection_rule": {"id": 990, "name": "Zimbra audit anomaly", "type": "esql",
                           "rule_id": "de641e75-2ddb-4e42-97c3-5d7d74c75282",
                           "mitre": [{"tactic_id": "TA0011", "tactic_name": "Command and Control",
                                      "technique_id": "T1092",
                                      "technique_name": "Communication Through Removable Media"}]},
        "matched_documents": [{"_source": {"full_log": "SECRET LOG LINE, must never ship"}}],
    },
}

SOAR_EDR_ALERT = {
    "id": "3f2a91cc-1d44-4a01-9a1e-2b7c55e0a111",
    "fingerprint": "9c1f77aa-0b22-4e30-8f0d-77e2b1c4d900",
    "workspace_name": "Default Workspace",
    "title": "Unusual Executable File Creation by a System Critical Process",
    "description": "Identifies an unexpected executable written by a system process.",
    "severity": "high", "source": "UpdiveEDR", "triage_status": "true_positive",
    "score": 7.5, "confidence": 50, "seen_count": 2,
    "observable_count": 1, "ioc_hit_count": 0, "case_id": None, "tags": [],
    # Honest UTC: first_seen_at precedes created_at, as it must.
    "first_seen_at": "2026-07-25T09:30:08.469000Z",
    "last_seen_at": "2026-07-25T09:30:10.980422Z",
    "created_at": "2026-07-25T09:30:10.979186Z",
    "updated_at": "2026-07-25T09:30:10.979186Z",
    "raw_payload": {
        "time": 1784971808469, "is_alert": True, "class_uid": 2004, "type_uid": 200401,
        "category_uid": 2, "activity_id": 1, "severity_id": 4, "technique_id": "T1211",
        "metadata": {"product": {"name": "UpdiveEDR", "vendor_name": "UpdiveEDR"},
                     "version": "1.8.0", "source_tool_id": "tool_625cd13248c34b46"},
        "finding_info": {"uid": "4a0ab26c7f7c476c28a2971b62f86dacce22342a",
                         "title": "Unusual Executable File Creation",
                         "desc": "Identifies an unexpected executable file being created.",
                         "attacks": [{"tactic": {"uid": "TA0005", "name": "Defense Evasion"},
                                      "technique": {"uid": "T1211",
                                                    "name": "Exploitation for Defense Evasion"}}]},
        "resources": [{"ip": "192.0.2.25", "uid": "ae0a2f39-a69b-42bb-82c7-51d5807e237e",
                       "type": "Device", "hostname": "DESKTOP-MI1C3RS"}],
    },
}

SOAR_LINKED_ALERT = dict(SOAR_SIEM_ALERT,
                         id="7d0e1b93-5c2f-4a88-9e31-0c4a6b2f1d55",
                         case_id="b0691b65-c770-4ca0-9843-25b421c5e9d6")

SOAR_UNKNOWN_SEVERITY = dict(SOAR_EDR_ALERT,
                             id="11111111-2222-3333-4444-555555555555",
                             severity="catastrophic", triage_status="weird", score=None)

ALL_SOAR = [SOAR_SIEM_ALERT, SOAR_EDR_ALERT, SOAR_LINKED_ALERT, SOAR_UNKNOWN_SEVERITY]


def _soar(**kwargs):
    return SoarAlertAdapter(client=object(), tz_offset_hours=TZ, **kwargs)


def _soar_finding(alert, **kwargs):
    return _soar(**kwargs).to_finding(RawEvent(str(alert["id"]), alert))


# ------------------------------------------------------- schema contract
@pytest.mark.parametrize("hit", ALL_WAZUH, ids=lambda h: h["_id"])
def test_wazuh_alerts_validate(hit):
    _validate(_wazuh_finding(hit))


@pytest.mark.parametrize("alert", ALL_COPILOT, ids=lambda a: str(a["id"]))
def test_copilot_alerts_validate_with_or_without_a_host(alert):
    """UzCORE 1.2.0 made `device.hostname` optional. CoPilot's "No asset found"
    placeholder names no host, so such an alert is sent with no hostname --
    never with an invented one."""
    body = _copilot_finding(alert).body
    _validate(_copilot_finding(alert))
    if not _host(alert):
        assert "hostname" not in body["device"]


@pytest.mark.parametrize("alert", ALL_SOAR, ids=lambda a: str(a["id"])[:8])
def test_soar_alerts_validate(alert):
    _validate(_soar_finding(alert))


def test_committed_sample_files_validate():
    # (copilot-alerts.sample.json is all firewall alerts on CoPilot's "No asset
    # found" placeholder -- no host; valid since UzCORE 1.2.0.)
    for name, builder in (("wazuh-alerts.sample.json", _wazuh_finding),
                          ("soar-alerts.sample.json", _soar_finding),
                          ("copilot-alerts.sample.json", _copilot_finding)):
        records = json.loads((REPO / "examples" / name).read_text(encoding="utf-8"))
        assert records, name
        for record in records:
            _validate(builder(record))


# --------------------------------------------------- OCSF conformance
@pytest.mark.parametrize("body", [
    wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ),
    copilot_alert_to_ocsf(COPILOT_RICH, tz_offset_hours=TZ),
    soar_alert_to_ocsf(SOAR_SIEM_ALERT, tz_offset_hours=TZ),
    soar_alert_to_ocsf(SOAR_EDR_ALERT, tz_offset_hours=TZ),
], ids=["wazuh", "copilot", "soar-siem", "soar-edr"])
def test_ocsf_class_identity(body):
    """The Detection Finding identity triple, and OCSF's own arithmetic rule
    type_uid = class_uid * 100 + activity_id."""
    assert body["class_uid"] == 2004
    assert body["category_uid"] == 2
    assert body["activity_id"] == 1
    assert body["type_uid"] == body["class_uid"] * 100 + body["activity_id"] == 200401
    assert body["metadata"]["version"] == "1.9.0"
    # UzCORE keeps no caption strings or OCSF extras (`is_alert`, `*_name`).
    for absent in ("is_alert", "class_name", "category_name", "activity_name",
                   "type_name", "severity", "message", "raw_data", "unmapped"):
        assert absent not in body


def test_type_uid_constant_is_derived_not_typed():
    assert ocsf.TYPE_UID_CREATE == ocsf.CLASS_UID_DETECTION_FINDING * 100 + ocsf.ACTIVITY_ID_CREATE


@pytest.mark.parametrize("body", [
    wazuh_alert_to_ocsf(h, tz_offset_hours=TZ) for h in ALL_WAZUH
] + [
    copilot_alert_to_ocsf(a, tz_offset_hours=TZ) for a in ALL_COPILOT
])
def test_every_emitted_enum_value_is_a_real_ocsf_value(body):
    # UzCORE Appendix B: no 6 (Fatal) for severity, no 6 (Deleted) for status.
    assert body["severity_id"] in {0, 1, 2, 3, 4, 5, 99}
    if "status_id" in body:
        assert body["status_id"] in {0, 1, 2, 3, 4, 5, 99}
    assert "confidence_id" not in body
    for obs in body.get("observables", []):
        assert obs["type_id"] in {0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 18, 99}


def test_tenant_uid_is_never_emitted():
    """DELIBERATE DEVIATION: OCSF marks metadata.tenant_uid Recommended, but
    invariant #1 forbids tenancy in a payload -- the platform derives it from the
    credential. The schema also refuses it via additionalProperties: false."""
    for finding in [_wazuh_finding(h) for h in ALL_WAZUH] + \
                   [_copilot_finding(a) for a in ALL_COPILOT if _host(a)]:
        blob = json.dumps(_validate(finding))
        assert "tenant_uid" not in blob
        assert "tenant_id" not in blob


def test_the_schema_rejects_tenant_uid_outright():
    body = wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ)
    body["metadata"]["tenant_uid"] = "org-1"
    finding = _wazuh_finding(WAZUH_ALERT)
    finding.body = body
    with pytest.raises(Exception):
        SchemaValidator(REPO / "connector" / "schemas").validate_payload(finding.to_payload())


def test_activity_is_always_create():
    """Alerts are immutable detections; Update/Close lifecycle lives in
    incident_report. Anything else would need a schema change (the value is const)."""
    for body in [wazuh_alert_to_ocsf(h, tz_offset_hours=TZ) for h in ALL_WAZUH]:
        assert body["activity_id"] == ocsf.ACTIVITY_ID_CREATE


# ------------------------------------------------------------- Wazuh mapping
@pytest.mark.parametrize("level, expected", [
    (0, ocsf.SEVERITY_INFORMATIONAL), (3, ocsf.SEVERITY_INFORMATIONAL),
    (4, ocsf.SEVERITY_LOW), (6, ocsf.SEVERITY_LOW),
    (7, ocsf.SEVERITY_MEDIUM), (9, ocsf.SEVERITY_MEDIUM),
    (10, ocsf.SEVERITY_HIGH), (12, ocsf.SEVERITY_HIGH),
    (13, ocsf.SEVERITY_CRITICAL), (15, ocsf.SEVERITY_CRITICAL),
    (None, ocsf.SEVERITY_UNKNOWN), ("junk", ocsf.SEVERITY_UNKNOWN),
], ids=lambda v: str(v))
def test_wazuh_rule_level_maps_across_the_whole_range(level, expected):
    assert _ocsf_severity_id(level) == expected


def test_wazuh_mitre_parallel_lists_are_not_zipped_blindly():
    """Wazuh returns id/technique/tactic as three PARALLEL lists of different
    lengths. Pairing them positionally would attach 'Persistence' to a technique
    it has nothing to do with."""
    attacks = _ocsf_attacks(WAZUH_ALERT["_source"]["rule"]["mitre"])
    techniques = [a for a in attacks if "technique" in a]
    tactics = [a for a in attacks if "tactic" in a and "technique" not in a]
    assert techniques == [{"technique": {"uid": "T1078"}}]       # ids only (§3.4.5)
    # Wazuh gives tactic NAMES; UzCORE wants ids (Appendix B.9).
    assert [t["tactic"]["uid"] for t in tactics] == ["TA0005", "TA0003", "TA0004"]


def test_a_wazuh_sub_technique_is_split_onto_its_parent():
    body = wazuh_alert_to_ocsf(WAZUH_CRITICAL, tz_offset_hours=TZ)
    assert {"technique": {"uid": "T1110"}, "sub_technique": {"uid": "T1110.001"}} \
        in body["finding_info"]["attacks"]


def test_wazuh_alert_without_mitre_emits_no_attacks():
    body = wazuh_alert_to_ocsf(WAZUH_NO_MITRE, tz_offset_hours=TZ)
    assert "attacks" not in body["finding_info"]


def test_wazuh_device_uses_the_normalized_short_hostname():
    """THE JOIN KEY: must match asset_inventory.assets[].asset_uid."""
    device = wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ)["device"]
    # From workstation-01.example.org; UzCORE's device is hostname/ip/mac only.
    assert device == {"hostname": "workstation-01", "ip": "192.0.2.15"}


def test_wazuh_structured_data_fields_become_observables():
    body = wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ)
    by_value = {o["value"]: o["type_id"] for o in body["observables"]}
    assert by_value["192.0.2.6"] == ocsf.OBS_IP
    assert by_value["administrator"] == ocsf.OBS_USER_NAME
    assert by_value["3389"] == ocsf.OBS_PORT
    assert by_value["workstation-01"] == ocsf.OBS_HOSTNAME


def test_wazuh_timestamp_offset_is_honoured():
    body = wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ)
    assert body["time"] == ocsf.epoch_ms("2026-08-12T12:07:20.199+00:00")


def test_wazuh_full_log_never_ships():
    """Guide Appendix C.2: `full_log` is not sent, for privacy."""
    blob = json.dumps(wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ))
    assert "successfully logged on" not in blob and "full_log" not in blob


def test_wazuh_firedtimes_is_the_count_and_rule_id_the_event_code():
    body = wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ)
    assert body["count"] == 3
    assert body["metadata"]["event_code"] == "60106"
    assert "status_id" not in body          # Wazuh has no triage state (B.2)


def test_wazuh_alert_without_a_timestamp_or_description_is_rejected():
    for mutate, match in ((lambda h: h["_source"].pop("timestamp") and
                           h["_source"].pop("@timestamp"), "timestamp"),
                          (lambda h: h["_source"]["rule"].pop("description"), "description")):
        broken = copy.deepcopy(WAZUH_ALERT)
        mutate(broken)
        with pytest.raises((ValueError, KeyError)):
            wazuh_alert_to_ocsf(broken, tz_offset_hours=TZ)


# ------------------------------------------------- enrichment (source-backed)
#
# The platform's bulk-alerts contract accepts a much richer OCSF body than the
# required minimum. These lock in the rule that only fields with a REAL source
# value are filled -- an invented analytic or risk level would be worse than an
# absent one, because the platform cannot tell the difference.

def test_timezone_offset_falls_back_to_config_only_when_naive():
    """The fallback must match what epoch_ms assumes for the same string, or the
    reported offset would contradict the reported time."""
    assert ocsf.tz_offset_minutes("2026-08-12T17:07:20", 5) == 300
    assert ocsf.tz_offset_minutes("2026-08-12T17:07:20+0500", 0) == 300
    assert ocsf.tz_offset_minutes("2026-08-12T12:07:20Z", 5) == 0
    assert ocsf.tz_offset_minutes(None, 5) is None
    assert ocsf.tz_offset_minutes("not a date", 5) is None


def test_wazuh_product_version_is_the_managers_not_the_agents():
    """agent.version is the AGENT's build. Reporting it as the product version
    would misstate which Wazuh produced the detection."""
    hit = copy.deepcopy(WAZUH_ALERT)
    hit["_source"]["agent"]["version"] = "Wazuh v4.7.2"
    body = wazuh_alert_to_ocsf(hit, tz_offset_hours=TZ)
    assert "version" not in body["metadata"]["product"]

    hit["_source"]["manager"]["version"] = "4.9.0"
    assert wazuh_alert_to_ocsf(hit, tz_offset_hours=TZ)["metadata"]["product"]["version"] == "4.9.0"


def test_copilot_emits_no_analytic_or_evidence_it_cannot_source():
    """CoPilot's alert list has no rule id, level or decoder -- the same gap that
    forces severity_id 0. Absent is the honest report."""
    body = copilot_alert_to_ocsf(COPILOT_RICH, tz_offset_hours=TZ)
    assert "analytic" not in body["finding_info"]
    assert "data_sources" not in body["finding_info"]
    assert "evidences" not in body


@pytest.mark.parametrize("finding", [_wazuh_finding(h) for h in ALL_WAZUH]
                         + [_copilot_finding(a) for a in ALL_COPILOT if _host(a)])
def test_enriched_bodies_still_pass_the_schema(finding):
    _validate(finding)


# ----------------------------------------------------------- CoPilot mapping
def test_copilot_severity_is_honestly_unknown():
    """CoPilot's alert list carries NO severity and the rule level is only behind
    a per-alert N+1 fetch against a 135k store. 0/Unknown is the honest report;
    inventing a level would corrupt national severity distributions."""
    for alert in ALL_COPILOT:
        body = copilot_alert_to_ocsf(alert, tz_offset_hours=TZ)
        assert body["severity_id"] == ocsf.SEVERITY_UNKNOWN


@pytest.mark.parametrize("status, expected", [
    ("OPEN", ocsf.STATUS_NEW), ("IN_PROGRESS", ocsf.STATUS_IN_PROGRESS),
    ("CLOSED", ocsf.STATUS_ARCHIVED), ("something-else", ocsf.STATUS_UNKNOWN),
    (None, ocsf.STATUS_UNKNOWN),
], ids=lambda v: str(v))
def test_copilot_status_mapping(status, expected):
    assert _status_id(status) == expected


def test_copilot_no_asset_placeholder_produces_no_hostname():
    """CoPilot attaches a literal 'No asset found' asset when it cannot resolve a
    host. Emitting it would create a fake national asset by that name, so the
    device goes out empty (`device` is required, `hostname` is not)."""
    assert _host(COPILOT_ALERT) is None
    assert copilot_alert_to_ocsf(COPILOT_ALERT, tz_offset_hours=TZ)["device"] == {}


def test_copilot_real_asset_uses_the_join_key():
    device = copilot_alert_to_ocsf(COPILOT_RICH, tz_offset_hours=TZ)["device"]
    assert device == {"hostname": "dc-01"}          # from dc-01.example.org


def test_copilot_ioc_typing():
    by_value = {o["value"]: o["type_id"] for o in _observables(COPILOT_RICH)}
    assert by_value["185.199.108.153"] == ocsf.OBS_IP
    assert by_value["evil.example.net"] == ocsf.OBS_HOSTNAME
    assert by_value["https://evil.example.net/p.ps1"] == ocsf.OBS_URL
    assert by_value["a" * 64] == ocsf.OBS_HASH
    assert "d41d8cd98f00b204e9800998ecf8427e" not in by_value   # md5 dropped
    assert "ftp://evil.example.net/x" not in by_value           # non-http(s) dropped


def test_a_link_is_omitted_rather_than_emitted_wrong():
    """Without customer_code the uuid cannot be derived -- two tenants may both
    have case 42. A dangling uid is worse than an absent one: absent is visibly
    missing, wrong silently attaches a detection to nothing."""
    body = copilot_alert_to_ocsf(COPILOT_RICH, tz_offset_hours=TZ)
    assert "related_events" not in body["finding_info"]


def test_copilot_analyst_pii_never_leaves_the_org():
    blob = json.dumps(_validate(_copilot_finding(COPILOT_RICH)))
    for pii in ("A. Analyst", "assigned_to", "user_name", "checking",
                "C.1234abcd", "alert_context_id"):
        assert pii not in blob, f"{pii!r} leaked"


def test_copilot_alert_without_id_or_name_is_rejected():
    with pytest.raises(ValueError, match="id"):
        copilot_alert_to_ocsf(dict(COPILOT_ALERT, id=None), tz_offset_hours=TZ)
    with pytest.raises(ValueError, match="alert_name"):
        copilot_alert_to_ocsf(dict(COPILOT_ALERT, alert_name="  "), tz_offset_hours=TZ)


# --------------------------------------------------------------- idempotency
def test_alert_keys_are_source_id_only():
    """An alert is immutable, so its source id is a complete identity -- no
    timestamp, no content hash (invariant #5)."""
    first = _wazuh_finding(WAZUH_ALERT).idempotency_key
    assert first == _wazuh_finding(copy.deepcopy(WAZUH_ALERT)).idempotency_key

    mutated = copy.deepcopy(WAZUH_ALERT)
    mutated["_source"]["rule"]["level"] = 15          # content changed, id did not
    assert _wazuh_finding(mutated).idempotency_key == first


def test_alert_keys_are_unique_per_alert_and_per_source():
    keys = {_wazuh_finding(h).idempotency_key for h in ALL_WAZUH}
    keys |= {_copilot_finding(a).idempotency_key for a in ALL_COPILOT}
    assert len(keys) == len(ALL_WAZUH) + len(ALL_COPILOT)


def test_the_alert_sources_never_collide():
    """Every adapter may report the same underlying detection; their keys must
    differ so none overwrites another in the outbox."""
    keys = {_wazuh_finding(WAZUH_ALERT).idempotency_key,
            _copilot_finding(COPILOT_RICH).idempotency_key,
            _soar_finding(SOAR_SIEM_ALERT).idempotency_key}
    assert len(keys) == 3


def test_alerts_are_realtime_tier():
    assert _wazuh_finding(WAZUH_ALERT).resolved_tier().value == "realtime"
    assert _copilot_finding(COPILOT_ALERT).finding_type.value == "alert"


# ------------------------------------------------------------ raw data opt-in
def test_raw_data_is_omitted_by_default():
    """The standing rule: findings flow up, raw logs do not. A Wazuh event body
    carries usernames, paths and command lines."""
    body = wazuh_alert_to_ocsf(WAZUH_ALERT, tz_offset_hours=TZ)
    assert "raw_data" not in body
    assert "unmapped" not in body


RAW_HEAVY = copy.deepcopy(WAZUH_ALERT)
RAW_HEAVY["_id"] = "raw-heavy-1"
RAW_HEAVY["_source"]["full_log"] = "SENSITIVE FREE TEXT " * 200
RAW_HEAVY["_source"]["data"]["win"] = {"eventdata": {"commandLine": "x" * 4000},
                                       "system": {"eventID": "4624"}}
RAW_HEAVY["_source"]["syscheck"] = {"path": "C:/Windows/System32/drivers/etc/hosts",
                                    "sha1_after": "b" * 40}
RAW_HEAVY["_source"]["predecoder"] = {"program_name": "sshd", "timestamp": "Aug 12 17:07:20"}


def _raw(hit, **kwargs):
    body = wazuh_alert_to_ocsf(hit, tz_offset_hours=TZ, include_raw=True, **kwargs)
    return body, json.loads(body["raw_data"])


class _FakeWazuhClient:
    def __init__(self, hits):
        self.hits = hits
        self.since = "unset"

    def search_alerts(self, since, size=500):
        self.since = since
        return iter(self.hits)


class _FakeCopilotClient:
    def __init__(self, alerts):
        self.alerts = alerts
        self.calls = []

    def iter_alerts(self, since_ms=None, max_alerts=0):
        self.calls.append((since_ms, max_alerts))
        for n, alert in enumerate(self.alerts, 1):
            yield alert
            if max_alerts and n >= max_alerts:
                return


def test_wazuh_collect_passes_since_to_the_server():
    """Unlike the case adapters, alerts use a real server-side range filter --
    sound because alerts are append-only and immutable."""
    client = _FakeWazuhClient(ALL_WAZUH)
    events = list(_wazuh(client=client).collect(since="2026-08-12T00:00:00+05:00"))
    assert client.since == "2026-08-12T00:00:00+05:00"
    assert len(events) == 3


def test_wazuh_collect_honours_max_per_cycle():
    """A backfill must not pull a whole multi-month index into the outbox at once."""
    client = _FakeWazuhClient(ALL_WAZUH)
    assert len(list(_wazuh(client=client, max_per_cycle=2).collect())) == 2


def test_wazuh_collect_honours_the_severity_floor():
    client = _FakeWazuhClient(ALL_WAZUH)
    events = list(_wazuh(client=client, min_severity_id=ocsf.SEVERITY_CRITICAL).collect())
    assert [e.source_id for e in events] == ["critical-1"]


def test_copilot_collect_converts_since_to_epoch_ms():
    client = _FakeCopilotClient(ALL_COPILOT)
    list(_copilot(client=client).collect(since="2026-08-12T00:00:00+00:00"))
    since_ms, _ = client.calls[0]
    assert since_ms == ocsf.epoch_ms("2026-08-12T00:00:00+00:00")


def test_copilot_severity_floor_warns_instead_of_silently_emptying(caplog):
    """Every CoPilot alert is severity_id 0, so a floor above Unknown would drop
    the entire source rather than filter it. Say so; do not silently comply."""
    client = _FakeCopilotClient(ALL_COPILOT)
    with caplog.at_level(logging.WARNING, logger="connector.adapters.copilot.alerts"):
        events = list(_copilot(client=client, min_severity_id=3).collect())
    assert len(events) == len(ALL_COPILOT)
    assert "would drop every CoPilot alert" in caplog.text


def test_copilot_adapter_requires_a_customer_code():
    with pytest.raises(ValueError, match="COPILOT_CUSTOMER_CODE"):
        _copilot(customer_code="")


# ------------------------------------------------------------- ocsf helpers
def test_prune_removes_nulls_and_empties_because_the_schema_forbids_them():
    body = ocsf.detection_finding(
        time_ms=1, severity_id=0, product={"name": "X"}, finding_uid="u",
        title=None, device={}, observables=[], attacks=[], vulnerabilities=[])
    assert "observables" not in body
    # ...except `device`, which UzCORE requires even when it names nothing.
    assert body["device"] == {}
    assert "vulnerabilities" not in body and "attacks" not in body["finding_info"]
    # A title is REQUIRED by UzCORE, so with none the rule code or product
    # name stands in rather than the finding being lost.
    assert body["finding_info"]["title"] == "X"


def test_event_name_is_the_rule_name_and_is_capped():
    body = ocsf.detection_finding(time_ms=1, severity_id=1, product={"name": "X"},
                                  finding_uid="u", title="t", event_code="5715",
                                  event_name="  " + "n" * 400)
    assert body["metadata"]["event_name"] == "n" * 300
    blank = ocsf.detection_finding(time_ms=1, severity_id=1, product={"name": "X"},
                                   finding_uid="u", title="t", event_name="  ")
    assert "event_name" not in blank["metadata"]


@pytest.mark.parametrize("hit", ALL_WAZUH, ids=lambda h: h["_id"])
def test_wazuh_event_name_is_rule_description(hit):
    """Guide Appendix C.2: rule.description -> finding_info.title AND metadata.event_name."""
    body = _wazuh_finding(hit).body
    assert body["metadata"]["event_name"] == hit["_source"]["rule"]["description"].strip()


def test_an_ip_passed_as_hostname_becomes_device_ip():
    assert ocsf.affected_device("198.51.100.13") == {"ip": "198.51.100.13"}
    assert ocsf.affected_device("198.51.100.13", "198.51.100.14") == {"ip": "198.51.100.14"}


def test_fatal_and_out_of_range_values_fold_into_the_contract():
    body = ocsf.detection_finding(time_ms=1, severity_id=6, status_id=6,
                                  product={"name": "X"}, finding_uid="u", title="t")
    assert body["severity_id"] == ocsf.SEVERITY_CRITICAL
    assert body["status_id"] == ocsf.STATUS_OTHER


def test_end_time_without_start_time_is_dropped_not_sent():
    """`end_time` requires `start_time` (a 422 otherwise, §3.4.2)."""
    body = ocsf.detection_finding(time_ms=1, severity_id=1, product={"name": "X"},
                                  finding_uid="u", title="t", end_time_ms=5)
    assert "end_time" not in body
    body = ocsf.detection_finding(time_ms=1, severity_id=1, product={"name": "X"},
                                  finding_uid="u", title="t", start_time_ms=2, end_time_ms=5)
    assert (body["start_time"], body["end_time"]) == (2, 5)


def test_names_and_extra_keys_from_older_shapes_are_stripped():
    """A plugin or a declarative spec written for the richer nSOC OCSF body
    must still produce a UzCORE-valid one."""
    body = ocsf.detection_finding(
        time_ms=1, severity_id=3, product={"name": "X", "vendor_name": "V", "uid": "u"},
        finding_uid="u", title="t",
        attacks=[{"technique": {"uid": "T1059.001", "name": "PowerShell",
                                "src_url": "https://attack.mitre.org/x"},
                  "tactic": {"name": "Execution"}}],
        observables=[{"type_id": 3, "name": "agent.mac", "value": "00-1A-2B-3C-4D-5E"}],
        device={"hostname": "Web014.corp", "uid": "1", "name": "x", "mac": "00-1A-2B-3C-4D-5E"})
    assert body["metadata"]["product"] == {"name": "X"}
    assert body["finding_info"]["attacks"] == [
        {"technique": {"uid": "T1059"}, "sub_technique": {"uid": "T1059.001"},
         "tactic": {"uid": "TA0002"}}]
    assert body["observables"] == [{"type_id": 3, "value": "00:1a:2b:3c:4d:5e"}]
    assert body["device"] == {"hostname": "web014", "mac": "00:1a:2b:3c:4d:5e"}


def test_attack_returns_none_when_nothing_usable():
    """OCSF requires at least one of technique/sub_technique/tactic, so an empty
    entry would be schema-invalid."""
    assert ocsf.attack() is None
    assert ocsf.attack(technique_uid="not-a-technique") is None
    assert ocsf.attack(technique_uid="T1078") == {"technique": {"uid": "T1078"}}
    assert ocsf.attack(tactic="Persistence") == {"tactic": {"uid": "TA0003"}}


def test_observable_rejects_empty_and_oversized_values():
    assert ocsf.observable(ocsf.OBS_IP, None) is None
    assert ocsf.observable(ocsf.OBS_IP, "   ") is None
    assert ocsf.observable(ocsf.OBS_IP, "x" * 2049) is None


def test_dedup_observables_keeps_first_seen_order():
    items = [ocsf.observable(ocsf.OBS_IP, "1.1.1.1"),
             ocsf.observable(ocsf.OBS_IP, "1.1.1.1"),
             None,
             ocsf.observable(ocsf.OBS_HOSTNAME, "host")]
    assert [o["value"] for o in ocsf.dedup_observables(items)] == ["1.1.1.1", "host"]


def test_epoch_ms_reads_naive_timestamps_as_local():
    assert ocsf.epoch_ms("2026-08-12 10:00:00", 5) == ocsf.epoch_ms("2026-08-12T05:00:00Z")


# ------------------------------------------------------------ SOAR alert mapping
# The timezone tests are the load-bearing ones. Measured on the live SOAR
# (2026-08-19): all 806 `updive-siem` alerts reported first_seen_at 4.94-5.00h
# AFTER their own created_at, which is physically impossible -- that `Z` is
# Tashkent local. All 392 `UpdiveEDR` alerts were honest to +-0.00h.

def _ms(iso):
    from datetime import datetime
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)


def test_siem_shape_local_time_is_corrected_not_trusted():
    """first_seen_at claims 11:39:17Z but the SOAR stored the alert at 06:42:12Z.
    Read as UTC it lands 5 hours in the future; corrected it lands ~3 minutes
    before ingest, which is what actually happened."""
    body = soar_alert_to_ocsf(SOAR_SIEM_ALERT, tz_offset_hours=TZ)
    created = _ms(SOAR_SIEM_ALERT["created_at"])
    assert body["time"] < created, "a detection cannot post-date its own ingest"
    assert body["time"] == _ms("2026-07-30T06:39:17Z")


def test_edr_shape_utc_is_left_alone():
    """The same code path must not 'correct' a source that was already honest."""
    body = soar_alert_to_ocsf(SOAR_EDR_ALERT, tz_offset_hours=TZ)
    assert body["time"] == SOAR_EDR_ALERT["raw_payload"]["time"] == _ms(
        SOAR_EDR_ALERT["first_seen_at"])


def test_detection_time_never_exceeds_ingest_for_any_fixture():
    """The invariant the correction is built on, asserted over every shape."""
    for alert in ALL_SOAR:
        body = soar_alert_to_ocsf(alert, tz_offset_hours=TZ)
        assert body["time"] <= _ms(alert["created_at"]) + 120_000, alert["id"]


def test_correction_does_not_key_off_the_source_name():
    """The live deployment already has a third source ('Test Corp'); the rule is
    the physical invariant, not a hardcoded list of source strings."""
    renamed = dict(SOAR_SIEM_ALERT, source="Some New Tool", id="aaaa-renamed")
    assert _detection_time_ms(renamed, TZ) == _detection_time_ms(SOAR_SIEM_ALERT, TZ)


def test_watermark_rides_created_at_not_detection_time():
    """observed_at drives the watermark. Using the (locally-stamped) detection
    time would walk it 5 hours forward and skip real alerts on the next poll."""
    finding = _soar_finding(SOAR_SIEM_ALERT)
    assert finding.observed_at == SOAR_SIEM_ALERT["created_at"]


def test_severity_is_read_from_the_source():
    """Unlike CoPilot's alerts, this source HAS a severity -- report it."""
    assert soar_alert_to_ocsf(SOAR_SIEM_ALERT, tz_offset_hours=TZ)["severity_id"] == ocsf.SEVERITY_MEDIUM
    assert soar_alert_to_ocsf(SOAR_EDR_ALERT, tz_offset_hours=TZ)["severity_id"] == ocsf.SEVERITY_HIGH


def test_unknown_severity_is_unknown_not_guessed():
    assert _severity_id(SOAR_UNKNOWN_SEVERITY) == ocsf.SEVERITY_UNKNOWN


def test_triage_status_maps_onto_the_alert_status_scale():
    body = soar_alert_to_ocsf(SOAR_EDR_ALERT, tz_offset_hours=TZ)
    assert body["status_id"] == ocsf.STATUS_RESOLVED
    assert "status_code" not in body          # no slot for it in UzCORE


def test_false_positive_is_suppressed_not_resolved():
    """OCSF Resolved says the finding was actioned, not that it was dismissed."""
    assert _status_id_soar("false_positive") == ocsf.STATUS_SUPPRESSED
    assert _status_id_soar("true_positive") == ocsf.STATUS_RESOLVED


def _status_id_soar(triage):
    from connector.adapters.soar.common import _status_id as sid
    return sid({"triage_status": triage})


def test_unknown_triage_status_emits_no_status_id():
    body = soar_alert_to_ocsf(SOAR_UNKNOWN_SEVERITY, tz_offset_hours=TZ)
    assert "status_id" not in body


def test_mitre_is_read_from_both_shapes():
    siem = soar_alert_to_ocsf(SOAR_SIEM_ALERT, tz_offset_hours=TZ)["finding_info"]["attacks"]
    edr = soar_alert_to_ocsf(SOAR_EDR_ALERT, tz_offset_hours=TZ)["finding_info"]["attacks"]
    assert siem[0] == {"technique": {"uid": "T1092"}, "tactic": {"uid": "TA0011"}}
    assert edr[0]["technique"]["uid"] == "T1211"


def test_hostname_is_normalized_for_the_asset_join():
    body = soar_alert_to_ocsf(SOAR_SIEM_ALERT, tz_offset_hours=TZ)
    assert body["device"]["hostname"] == "host-01"       # short, lowercase
    assert "name" not in body["device"]                   # hostname/ip/mac only


def test_finding_uid_is_present_for_per_item_settlement():
    """transport._finding_uid reads finding_info.uid to settle each row from its
    own verdict; without it every row in an accepted batch would be retried."""
    from connector.core.transport import _finding_uid

    class _Row:
        payload = _soar_finding(SOAR_SIEM_ALERT).to_payload()
    assert _finding_uid(_Row()) == SOAR_SIEM_ALERT["raw_payload"]["siem_alert_id"]


# --- one detection, one uid: ACME_SIEM and ACME_SOAR (decisions.md M22) -------
# The SOAR receives every SIEM alert. Measured live 2026-11-03: the SOAR record
# carries the SIEM's `alert_id` as raw_payload.finding_info.uid (and fingerprint),
# and the SIEM's numeric id as raw_payload.unmapped.alert_db_id.
_SIEM_ALERT_ID = "5b7b5a8e-2dd4-4bbb-bab0-1dfcff14c8e7"
_SIEM_RECORD = {"id": 1424817, "alert_id": _SIEM_ALERT_ID, "title": "Windows Logon Success",
                "detected_at": "2026-11-03T10:00:00", "severity": "high",
                "agent": {"agent_id": "a1", "ip": "198.51.100.1"}}
_SOAR_COPY = {"id": "feffbf0f-f40c-4d29-be13-89531cff86fe", "source": "SIEM",
              "fingerprint": _SIEM_ALERT_ID, "title": "Windows Logon Success",
              "severity": "high", "created_at": "2026-11-03T05:00:01Z",
              "first_seen_at": "2026-11-03T05:00:00Z",
              "raw_payload": {"finding_info": {"uid": _SIEM_ALERT_ID,
                                               "title": "Windows Logon Success"},
                              "metadata": {"uid": _SIEM_ALERT_ID},
                              "unmapped": {"alert_db_id": 1424817}}}


def test_siem_and_soar_report_one_detection_under_one_uid():
    from connector.adapters.siem.alerts import alert_to_ocsf as siem_ocsf

    siem_uid = siem_ocsf(_SIEM_RECORD)["finding_info"]["uid"]
    soar_uid = soar_alert_to_ocsf(_SOAR_COPY, tz_offset_hours=TZ)["finding_info"]["uid"]
    assert siem_uid == soar_uid == _SIEM_ALERT_ID


def test_soar_alert_uid_rules():
    from connector.adapters.soar.common import alert_uid

    assert alert_uid(_SOAR_COPY) == _SIEM_ALERT_ID
    # the older record shape and source label
    old = {"id": "s1", "source": "updive-siem", "raw_payload": {"siem_alert_id": "x-1"}}
    assert alert_uid(old) == "x-1"
    # an EDR alert never came through the SIEM: it keeps the SOAR's own id,
    # even though its raw payload is OCSF with a finding_info.uid of its own
    edr = {"id": "s2", "source": "UpdiveEDR", "raw_payload": {"finding_info": {"uid": "edr-9"}}}
    assert alert_uid(edr) == "s2"
    # a SIEM alert with no usable link falls back to the SOAR id, never ""
    assert alert_uid({"id": "s3", "source": "SIEM", "raw_payload": {}}) == "s3"


def test_soar_alert_idempotency_key_still_uses_the_soar_id():
    """The uid moved; the outbox key must not, or every delivered SOAR alert
    would be re-collected as new (invariant #5)."""
    finding = _soar_finding(_SOAR_COPY)
    assert finding.idempotency_key == stable_idempotency_key("soar-alerts", _SOAR_COPY["id"])


def test_raw_data_is_off_by_default():
    assert "raw_data" not in soar_alert_to_ocsf(SOAR_SIEM_ALERT, tz_offset_hours=TZ)


def test_alert_with_no_id_or_title_is_rejected_not_shipped():
    with pytest.raises(ValueError):
        soar_alert_to_ocsf(dict(SOAR_SIEM_ALERT, id=None), tz_offset_hours=TZ)
    with pytest.raises(ValueError):
        soar_alert_to_ocsf(dict(SOAR_SIEM_ALERT, title=""), tz_offset_hours=TZ)


class _FakeSoarAlertClient:
    """Records both server-side bounds. `older` is what the backfill phase sees
    when it asks for created_before=<floor>."""

    def __init__(self, alerts, older=()):
        self.alerts = alerts
        self.older = list(older)
        self.created_after = "unset"
        self.created_before = "unset"
        self.calls = []

    def iter_alerts(self, created_after=None, created_before=None):
        self.calls.append((created_after, created_before))
        if created_before is not None:
            self.created_before = created_before
            return iter(self.older)
        self.created_after = created_after
        return iter(self.alerts)


def test_collect_passes_the_watermark_to_the_server_side_filter():
    """The alert endpoint honours created_after; that is why ~20k alerts are
    pollable incrementally while cases must full-scan."""
    client = _FakeSoarAlertClient(ALL_SOAR)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ, backfill_done=True)
    events = list(adapter.collect("2026-07-01T00:00:00Z"))
    assert client.created_after == "2026-07-01T00:00:00Z"
    assert [e.source_id for e in events] == [str(a["id"]) for a in ALL_SOAR]


def test_collect_honours_max_per_cycle():
    adapter = SoarAlertAdapter(_FakeSoarAlertClient(ALL_SOAR), tz_offset_hours=TZ,
                               max_per_cycle=2)
    assert len(list(adapter.collect(None))) == 2


def test_collect_applies_the_severity_floor():
    adapter = SoarAlertAdapter(_FakeSoarAlertClient(ALL_SOAR), tz_offset_hours=TZ,
                               min_severity_id=ocsf.SEVERITY_HIGH, backfill_done=True)
    kept = [e.data["severity"] for e in adapter.collect(None)]
    assert kept == ["high"]        # medium/medium dropped, unknown dropped


def test_collect_skips_an_alert_with_no_id():
    adapter = SoarAlertAdapter(_FakeSoarAlertClient([{"fingerprint": "x"}, SOAR_EDR_ALERT]),
                               tz_offset_hours=TZ, backfill_done=True)
    assert [e.source_id for e in adapter.collect(None)] == [SOAR_EDR_ALERT["id"]]


# ------------------------------------------------- automatic backfill (no --since)
# The operator must never have to pass --since. With no watermark the adapter
# reads the newest alerts, then walks backwards a bounded chunk per cycle until
# the history runs out. The endpoint bounds BOTH sides server-side, which is
# what makes the walk cheap and resumable.

OLDER = [dict(SOAR_SIEM_ALERT, id=f"old-{i}",
              created_at=f"2026-07-0{i}T00:00:00.000000Z") for i in (5, 4, 3)]


def test_cold_start_reads_the_newest_page_with_no_filter():
    """No watermark, no --since: an unfiltered read, newest first."""
    client = _FakeSoarAlertClient(ALL_SOAR)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ, backfill_batch=0)
    events = list(adapter.collect(None))
    assert client.calls[0] == (None, None)          # genuinely unfiltered
    assert len(events) == len(ALL_SOAR)


def test_cold_start_seeds_the_backfill_floor_from_what_it_read():
    client = _FakeSoarAlertClient(ALL_SOAR)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ, backfill_batch=0)
    list(adapter.collect(None))
    oldest = min(a["created_at"] for a in ALL_SOAR)
    assert adapter.backfill_next_floor == oldest


def test_backfill_walks_older_than_the_floor():
    client = _FakeSoarAlertClient(ALL_SOAR, older=OLDER)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor="2026-07-25T00:00:00Z", backfill_batch=10)
    ids = [e.source_id for e in adapter.collect("2026-07-25T00:00:00Z")]
    assert client.created_before == "2026-07-25T00:00:00Z"
    assert [i for i in ids if i.startswith("old-")] == ["old-5", "old-4", "old-3"]
    # DESC order: the floor advances to the OLDEST reached, so the next cycle
    # continues from there rather than re-reading the same chunk.
    assert adapter.backfill_next_floor == "2026-07-03T00:00:00.000000Z"


def test_backfill_stops_at_its_batch_size():
    client = _FakeSoarAlertClient([], older=OLDER)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor="2026-07-25T00:00:00Z", backfill_batch=2)
    assert len(list(adapter.collect("2026-07-25T00:00:00Z"))) == 2
    assert adapter.backfill_done is False


def test_backfill_marks_itself_done_when_history_runs_out():
    client = _FakeSoarAlertClient([], older=[])
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor="2026-01-01T00:00:00Z", backfill_batch=10)
    assert list(adapter.collect("2026-07-25T00:00:00Z")) == []
    assert adapter.backfill_done is True


def test_completion_is_re_checked_every_cycle_never_latched():
    """The bug this replaces: completion was persisted, so ONE empty pass stopped
    the walk permanently -- 101 boundary alerts re-read forever while 19,584 were
    never reported. Completion must be re-derived from the source each cycle."""
    client = _FakeSoarAlertClient([], older=[])
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ, backfill_done=True,
                               backfill_floor="2026-07-25T00:00:00Z", backfill_batch=10)
    list(adapter.collect("2026-07-25T00:00:00Z"))
    assert any(before is not None for _, before in client.calls), \
        "a stored done-flag must not stop the adapter from asking again"

    # ...and once the source does have older data, the walk resumes on its own.
    client.older = OLDER
    resumed = list(adapter.collect("2026-07-25T00:00:00Z"))
    assert [e.source_id for e in resumed] == ["old-5", "old-4", "old-3"]


def test_a_truncated_catch_up_defers_the_backfill():
    """If catching up already filled the cycle, do not also walk history -- that
    would double the work on the busiest cycles."""
    client = _FakeSoarAlertClient(ALL_SOAR, older=OLDER)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ, max_per_cycle=2,
                               backfill_floor="2026-07-25T00:00:00Z", backfill_batch=10)
    events = list(adapter.collect("2026-07-01T00:00:00Z"))
    assert len(events) == 2
    assert all(before is None for _, before in client.calls)   # backfill deferred


def test_the_floor_steps_past_a_timestamp_tie():
    """`created_before` is INCLUSIVE, and the oldest 111 live alerts share one
    created_at -- so a floor landing on it returns the same rows forever. The
    floor has to step back a microsecond to reach anything genuinely older."""
    tied = [dict(SOAR_SIEM_ALERT, id=f"tie-{i}",
                 created_at="2026-06-10T04:19:25.133367Z") for i in range(3)]
    client = _FakeSoarAlertClient([], older=tied)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor="2026-06-10T04:19:25.133367Z",
                               backfill_batch=10)
    assert len(list(adapter.collect("2026-07-25T00:00:00Z"))) == 3
    assert adapter.backfill_next_floor == "2026-06-10T04:19:25.133366Z"


def test_a_tie_wider_than_one_batch_is_drained_before_stepping_past_it():
    """Stepping past a half-read tie would strand the rest of it forever, so the
    batch limit yields rather than cutting a shared timestamp in half."""
    tied = [dict(SOAR_SIEM_ALERT, id=f"tie-{i}",
                 created_at="2026-06-10T04:19:25.133367Z") for i in range(5)]
    client = _FakeSoarAlertClient([], older=tied)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor="2026-06-10T04:19:25.133367Z",
                               backfill_batch=2)
    events = list(adapter.collect("2026-07-25T00:00:00Z"))
    assert len(events) == 5, "the whole tie must be read before the floor moves"
    assert adapter.backfill_next_floor == "2026-06-10T04:19:25.133366Z"


def test_the_batch_limit_still_applies_once_the_tie_ends():
    """Draining a tie must not become an excuse to ignore the batch size."""
    older = ([dict(SOAR_SIEM_ALERT, id=f"tie-{i}",
                   created_at="2026-06-10T04:19:25.133367Z") for i in range(3)]
             + [dict(SOAR_SIEM_ALERT, id=f"older-{i}",
                     created_at=f"2026-06-0{i}T00:00:00.000000Z") for i in (9, 8)])
    client = _FakeSoarAlertClient([], older=older)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor="2026-06-10T04:19:25.133367Z",
                               backfill_batch=2)
    events = list(adapter.collect("2026-07-25T00:00:00Z"))
    assert [e.source_id for e in events] == ["tie-0", "tie-1", "tie-2", "older-9"]
    assert adapter.backfill_next_floor == "2026-06-09T00:00:00.000000Z"


# --- the raw budget is BYTES, in every adapter ------------------------------
# Wazuh measured len(text) -- characters -- while the SOAR adapter measured
# len(text.encode()). The platform's request limit is bytes, and Cyrillic costs
# two bytes per character, so the character count under-estimated a request by
# up to half and shipped an alert over the cap it was meant to respect.
# Uzbek here is Latin-script, which is why this never showed up in production.

CYRILLIC = "Подозрительная сетевая активность обнаружена на узле "


def _ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def test_the_backfill_stops_at_the_age_limit():
    """An uncapped walk never finishes: it enqueues history at `backfill_batch`
    a cycle forever. That, plus a delivery ceiling below the collection rate, is
    what grew the outbox to 250,491 undelivered alerts in nineteen hours."""
    client = _FakeSoarAlertClient([], older=OLDER)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor=_ago(120), backfill_batch=1000,
                               backfill_max_age_days=30)
    assert list(adapter.collect(None)) == []
    assert adapter.backfill_done is True
    # ...and it did not even ASK the source for older records.
    assert all(before is None for _, before in client.calls), client.calls


def test_a_floor_inside_the_window_keeps_walking():
    client = _FakeSoarAlertClient([], older=OLDER)
    adapter = SoarAlertAdapter(client, tz_offset_hours=TZ,
                               backfill_floor=_ago(5), backfill_batch=10,
                               backfill_max_age_days=30)
    assert len(list(adapter.collect(None))) > 0
    assert adapter.backfill_done is False


def test_the_age_cap_is_off_by_default_in_the_constructor():
    """The 30-day policy comes from Config, not from the mechanism -- so an
    adapter built directly still walks as far as the source allows, which is
    what the tie-stepping and batch-size tests above depend on."""
    assert SoarAlertAdapter(_FakeSoarAlertClient([])).backfill_max_age_days == 0


# --- guide v1.0.1 alignment ----------------------------------------------------

def test_observables_are_refanged_and_hostnames_lowercased():
    """Guide §3.4.7: external values refanged, domains lowercase."""
    assert ocsf.observable(ocsf.OBS_HOSTNAME, "EVIL[dot]Example[.]com") == \
        {"type_id": ocsf.OBS_HOSTNAME, "value": "evil.example.com"}
    assert ocsf.observable(ocsf.OBS_URL, "hXXps://evil[.]com/Path")["value"] == \
        "https://evil.com/Path"
    assert ocsf.observable(ocsf.OBS_IP, "8.8.8[.]8")["value"] == "8.8.8.8"


def test_siem_closed_alert_is_archived_not_resolved():
    from connector.adapters.siem.alerts import _STATUS_ID
    assert _STATUS_ID["closed"] == ocsf.STATUS_ARCHIVED
    assert _STATUS_ID["resolved"] == ocsf.STATUS_RESOLVED


@pytest.mark.parametrize("stage", ["FalsePositive", "Duplicate"])
def test_thehive_false_positive_is_suppressed(stage):
    from connector.adapters.thehive.common import _ALERT_STATUS_ID
    assert _ALERT_STATUS_ID[stage] == ocsf.STATUS_SUPPRESSED


@pytest.mark.parametrize("value, expected", [(None, 0), ("", 0), (7, 0), ("x", 0),
                                              (1, 2), (4, 5)])
def test_thehive_never_invents_a_severity(value, expected):
    from connector.adapters.thehive.common import _severity_id
    assert _severity_id(value) == expected
