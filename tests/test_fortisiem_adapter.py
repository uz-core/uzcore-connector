"""FortiSIEM adapters.

The alert mapping is written against Fortinet's published incident shape (the
lab held no incidents when it was built), so these tests pin the behaviour that
does not depend on the live field set: the join key, IP-is-never-a-hostname,
key stability, paging, and that both bodies validate. The CMDB list XML below
is the one the lab appliance actually returned on 2026-10-27.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from connector.adapters.fortisiem.alerts import FortiSiemAlertAdapter
from connector.adapters.fortisiem.assets import (FortiSiemAssetAdapter, classify,
                                                 device_to_asset)
from connector.adapters.fortisiem.client import (FortiSiemClient, fortisiem_base_url,
                                                 parse_devices)
from connector.adapters.fortinet import (affected, incident_to_ocsf, parse_kv,
                                                 severity_id, status_id)
from connector.models import RawEvent
from connector.schema import SchemaValidator

ROOT = Path(__file__).resolve().parent.parent
ORG = "11111111-2222-3333-4444-555555555555"
INCIDENTS = json.loads((ROOT / "examples/fortisiem-alerts.sample.json").read_text())["data"]

# Verbatim from the lab's GET /phoenix/rest/cmdbDeviceInfo/devices.
LIVE_DEVICES_XML = (
    '<?xml version="1.0" encoding="UTF-8" standalone="no"?><devices><device>'
    '<organization id="1" name="Super"/><accessIp>198.51.100.17</accessIp>'
    '<name>fortisiem.siem</name><naturalId>fortisiem.siem</naturalId>'
    '<approved>false</approved><unmanaged>false</unmanaged><snmpEngineId/>'
    '<deviceType><vendor>Fortinet</vendor><model>FortiSIEM</model>'
    '<version>ANY</version></deviceType></device></devices>')

SERVER_DETAIL_XML = (
    '<device><name>WIN-DC01.corp.example</name><accessIp>198.51.100.3</accessIp>'
    '<deviceType><vendor>Microsoft</vendor><model>Windows Server 2019</model>'
    '<version>10.0</version><category>Server</category></deviceType>'
    '<interfaces><interface><macAddr>00:50:56:AB:CD:EF</macAddr>'
    '<ipv4Addr>198.51.100.3</ipv4Addr></interface>'
    '<interface><macAddr>00-50-56-11-22-33</macAddr></interface></interfaces>'
    '</device>')


def _validator():
    return SchemaValidator(str(ROOT / "connector" / "schemas"))


class _FakeClient:
    def __init__(self, incidents=None, devices=None, detail=None):
        self._incidents = incidents if incidents is not None else INCIDENTS
        self._devices = devices if devices is not None else []
        self._detail = detail or {}
        self.since = []

    def iter_incidents(self, time_from_ms=None, time_to_ms=None):
        self.since.append(time_from_ms)
        return iter(self._incidents)

    def list_devices(self):
        return list(self._devices)

    def device_detail(self, ip):
        return self._detail.get(ip)

    def probe(self):
        return "reachable"


# --- parsing -----------------------------------------------------------------

def test_parse_kv_reads_fortisiem_src_target_strings():
    kv = parse_kv("srcIpAddr:198.51.100.1,hostName:WS-01,user:corp\\bob,")
    assert kv == {"srcIpAddr": "198.51.100.1", "hostName": "WS-01", "user": "corp\\bob"}
    # First colon only: an IPv6 value survives.
    assert parse_kv("srcIpAddr:fe80::1,")["srcIpAddr"] == "fe80::1"
    assert parse_kv(None) == {} and parse_kv("") == {}


def test_live_cmdb_list_parses():
    devices = parse_devices(LIVE_DEVICES_XML)
    assert len(devices) == 1
    d = devices[0]
    assert d["name"] == "fortisiem.siem" and d["accessIp"] == "198.51.100.17"
    assert d["deviceType"]["vendor"] == "Fortinet"
    assert d["organization"] == {"id": "1", "name": "Super"}


def test_base_url_trims_pasted_paths():
    for raw in ("https://s.example/", "https://s.example/phoenix",
                "https://s.example/phoenix/rest/"):
        assert fortisiem_base_url(SimpleNamespace(fortisiem_url=raw)) == "https://s.example"


def test_login_is_prefixed_with_the_organization_once():
    c = FortiSiemClient("https://x", "admin", "p", session=SimpleNamespace())
    assert c._session.auth == ("super/admin", "p")
    c = FortiSiemClient("https://x", "cust1/admin", "p", organization="super",
                        session=SimpleNamespace())
    assert c._session.auth == ("cust1/admin", "p")


# --- paging ------------------------------------------------------------------

class _Resp:
    def __init__(self, body, status=200, ctype="application/json"):
        self._body, self.status_code = body, status
        self.headers = {"Content-Type": ctype}
        self.ok = status < 400
        self.text = json.dumps(body) if not isinstance(body, str) else body

    def json(self):
        return self._body

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError(self.status_code)


class _Session:
    def __init__(self, pages):
        self.pages, self.bodies = list(pages), []

    def post(self, url, json=None, **kw):
        self.bodies.append(json)
        return self.pages.pop(0)


def test_incident_paging_stops_on_a_short_page():
    s = _Session([_Resp({"total": 3, "data": [{"incidentId": 1}, {"incidentId": 2}]}),
                  _Resp({"total": 3, "data": [{"incidentId": 3}]})])
    c = FortiSiemClient("https://x", "u", "p", page_size=2, session=s)
    assert [r["incidentId"] for r in c.iter_incidents(1000, 2000)] == [1, 2, 3]
    assert [b["start"] for b in s.bodies] == [0, 2]
    assert s.bodies[0]["timeFrom"] == 1000 and s.bodies[0]["descending"] is False


def test_incident_paging_warns_at_max_pages(caplog):
    s = _Session([_Resp({"data": [{"incidentId": i}]}) for i in range(5)])
    c = FortiSiemClient("https://x", "u", "p", page_size=1, max_pages=2, session=s)
    with caplog.at_level(logging.WARNING):
        assert len(list(c.iter_incidents())) == 2
    assert "max_pages" in caplog.text


def test_time_from_is_never_zero():
    # FortiSIEM answers timeFrom 0 with no incidents at all (measured
    # 2026-11-24: 0 -> total 0, 1 -> all 9), so "no watermark" must not send 0.
    s = _Session([_Resp({"total": 0, "data": []})])
    c = FortiSiemClient("https://x", "u", "p", session=s)
    list(c.iter_incidents(None))
    assert s.bodies[0]["timeFrom"] == 1


def test_a_400_is_an_error_not_an_empty_source():
    s = _Session([_Resp("invalid parameter", status=400, ctype="text/plain")])
    c = FortiSiemClient("https://x", "u", "p", session=s)
    with pytest.raises(ValueError, match="400"):
        list(c.iter_incidents())


# --- alert mapping -----------------------------------------------------------

# Shape of a live FortiSIEM 7.x incident (lab, 2026-11-24), values masked.
LIVE_INCIDENT = {
    "incidentId": 3, "incidentFirstSeen": 1793339100000, "incidentLastSeen": 1793339580000,
    "eventName": "Multiple Logon Failures: Server",
    "incidentTitle": "6 login failures for user test from 192.0.2.10 on server ubuntu1",
    "incidentReso": "Open", "incidentStatus": 0,
    "eventSeverityCat": "MEDIUM", "eventSeverity": "Medium",
    "incidentSrc": "srcIpAddr:192.0.2.10, srcGeoCountry:, ",
    "incidentTarget": "destName:ubuntu1, destIpAddr:198.51.100.1, user:test, ",
    "incidentDetail": '{"incidentCount":6}',
    "attackTechnique": '[{"name": "Brute Force", "techniqueid": "T1110"}]',
    "attackTactic": "Credential Access", "eventType": "PH_RULE_LOGON_FAILURE", "count": 6,
    "phIncidentCategory": "Security", "phSubIncidentCategory": "Credential Access",
}


def test_live_title_is_the_rule_name_and_the_incident_text_is_desc():
    body = incident_to_ocsf(LIVE_INCIDENT)
    assert body["finding_info"]["title"] == "Multiple Logon Failures: Server"
    assert body["finding_info"]["desc"] == LIVE_INCIDENT["incidentTitle"]
    assert body["device"]["hostname"] == "ubuntu1"
    assert body["status_id"] == 1
    _validator().validate_body("alert", body)


def test_desc_is_not_the_title_again():
    # An incident with no eventName falls back to incidentTitle as the title,
    # and then the same text is not repeated as desc.
    inc = dict(LIVE_INCIDENT, eventName=None)
    fi = incident_to_ocsf(inc)["finding_info"]
    assert fi["title"] == LIVE_INCIDENT["incidentTitle"]
    assert "desc" not in fi


def test_a_device_named_only_by_ip_is_not_blamed_on_the_reporter():
    # "No logs from a device" (live, 2026-11-24): the quiet device is named by
    # IP only, and the incident is REPORTED by FortiSIEM itself.
    inc = {"incidentId": 5, "incidentFirstSeen": 1793340540000,
           "eventName": "No logs from a device",
           "incidentTitle": "High log receiving delay from monitored device 198.51.100.9",
           "incidentTarget": "hostIpAddr:198.51.100.9, ",
           "incidentRptDevName": "fortisiem.siem", "incidentRptIp": "192.0.2.1",
           "incidentStatus": 3, "incidentReso": "True Positive",
           "eventSeverityCat": "MEDIUM", "phIncidentCategory": "Availability"}
    assert affected(inc) == {"hostname": None, "ip": "198.51.100.9"}
    body = incident_to_ocsf(inc)
    assert body["device"] == {"ip": "198.51.100.9"}
    _validator().validate_body("alert", body)


def test_the_reporter_is_the_host_when_the_target_is_itself_or_empty():
    # Host-based rule: no target address, or the target IS the reporter.
    assert affected({"incidentRptDevName": "fortisiem.siem", "incidentRptIp": "192.0.2.1"}) \
        == {"hostname": "fortisiem", "ip": "192.0.2.1"}
    assert affected({"incidentTarget": "hostIpAddr:192.0.2.1, ",
                     "incidentRptDevName": "fortisiem.siem", "incidentRptIp": "192.0.2.1"}) \
        == {"hostname": "fortisiem", "ip": "192.0.2.1"}


def test_resolution_arrives_as_a_word():
    assert status_id({"incidentStatus": 0, "incidentReso": "False Positive"}) == 3
    assert status_id({"incidentStatus": 0, "incidentReso": "Open"}) == 1
    assert status_id({"incidentStatus": 3, "incidentReso": "True Positive"}) == 5
    assert status_id({"incidentReso": "Open"}) is None

def test_every_sample_incident_validates():
    ad = FortiSiemAlertAdapter(_FakeClient())
    v = _validator()
    for inc in INCIDENTS:
        v.validate_payload(ad.to_finding(RawEvent(str(inc["incidentId"]), inc)).to_payload())


def test_target_host_is_the_device_and_the_join_key():
    body = incident_to_ocsf(INCIDENTS[0])
    assert body["device"]["hostname"] == "win-dc01"
    assert body["device"]["ip"] == "198.51.100.3"
    assert body["finding_info"]["uid"] == "41203"
    assert body["finding_info"]["title"] == "Windows: Brute Force Logon Success"


def test_an_ip_is_never_a_hostname():
    inc = {"incidentId": 9, "incidentFirstSeen": 1793050000000,
           "incidentTarget": "hostName:198.51.100.13,hostIpAddr:198.51.100.13,"}
    assert affected(inc)["hostname"] is None
    # ... the address is still reported, as device.ip, and since UzCORE 1.2.0
    # an alert with no hostname is valid -- sent without one, never an invented one.
    body = incident_to_ocsf(inc)
    assert body["device"] == {"ip": "198.51.100.13"}
    _validator().validate_payload(
        FortiSiemAlertAdapter(_FakeClient()).to_finding(RawEvent("9", inc)).to_payload())


def test_source_host_is_the_fallback():
    assert affected(INCIDENTS[1])["hostname"] == "ws-acct-07"


def test_severity_and_status():
    assert severity_id({"eventSeverityCat": "HIGH"}) == 4
    assert severity_id({"eventSeverity": 3}) == 2
    assert severity_id({"eventSeverity": 7}) == 3
    assert severity_id({"eventSeverity": 10}) == 4
    assert severity_id({}) == 0
    assert status_id({"incidentStatus": 0}) == 1
    assert status_id({"incidentStatus": 2}) == 5          # cleared -> archived
    assert status_id({"incidentStatus": 0, "incidentReso": 3}) == 3  # FP
    assert status_id({}) is None


def test_mitre_technique_carries_its_tactic():
    attacks = incident_to_ocsf(INCIDENTS[1])["finding_info"]["attacks"]
    assert any(a.get("sub_technique", {}).get("uid") == "T1071.001"
               and a.get("tactic", {}).get("uid") == "TA0011" for a in attacks)


def test_key_is_stable_and_ignores_mutable_fields():
    ad = FortiSiemAlertAdapter(_FakeClient())
    inc = dict(INCIDENTS[0])
    k1 = ad.to_finding(RawEvent("41203", inc)).idempotency_key
    inc.update(count=99, incidentLastSeen=1793099999000, incidentStatus=2)
    assert ad.to_finding(RawEvent("41203", inc)).idempotency_key == k1


def test_watermark_becomes_time_from_and_garbage_means_no_filter():
    client = _FakeClient(incidents=[])
    ad = FortiSiemAlertAdapter(client)
    list(ad.collect("2026-10-27T00:00:00Z"))
    list(ad.collect("not a time"))
    assert client.since == [1793059200000, None]


# --- assets ------------------------------------------------------------------

def test_server_detail_maps_to_a_hardware_server():
    asset = device_to_asset(parse_devices(SERVER_DETAIL_XML)[0])
    assert asset["asset_uid"] == "win-dc01"
    assert (asset["asset_class"], asset["asset_type"]) == ("hardware", "server")
    tech = asset["technical"]
    assert tech["mac_addresses"] == ["00:50:56:ab:cd:ef", "00:50:56:11:22:33"]
    assert tech["os"]["type_id"] == 100
    assert tech["ip_addresses"] == [{"value": "198.51.100.3", "type": "ipv4",
                                     "scope": "internal"}]


def test_categories_classify():
    assert classify({"deviceType": {"category": "Firewall"}}) == ("security_tool",
                                                                   "security_appliance")
    assert classify({"deviceType": {"category": "Router/Switch"}}) == (
        "network", "active_network_device")
    assert classify({"deviceType": {"model": "Ubuntu Server"}}) == ("hardware", "server")
    assert classify({}) == ("hardware", "endpoint")


def test_ip_named_devices_are_left_out_not_invented():
    assert device_to_asset({"name": "198.51.100.11", "naturalId": "198.51.100.11"}) is None


def test_snapshot_validates_and_is_keyed_per_day():
    live = parse_devices(LIVE_DEVICES_XML)
    server = parse_devices(SERVER_DETAIL_XML)[0]
    client = _FakeClient(devices=live + [{"name": "WIN-DC01", "accessIp": "198.51.100.3"},
                                         {"name": "198.51.100.11"}],
                         detail={"198.51.100.3": server})
    ad = FortiSiemAssetAdapter(client, subject_org_id=ORG)
    raw = next(iter(ad.collect()))
    finding = ad.to_finding(raw)
    _validator().validate_payload(finding.to_payload())
    uids = [a["asset_uid"] for a in finding.body["assets"]]
    assert uids == ["fortisiem", "win-dc01"]
    assert finding.body["tlp"] == "RED"
    again = ad.to_finding(RawEvent(raw.source_id, raw.data))
    assert again.idempotency_key == finding.idempotency_key


# --- cases (web UI h5 API) -----------------------------------------------------

from connector.adapters.fortisiem.cases import (FortiSiemIncidentAdapter,  # noqa: E402
                                                case_to_body, _fingerprint)

CASES = json.loads((ROOT / "examples/fortisiem-cases.sample.json").read_text())["data"]


def _case_adapter():
    return FortiSiemIncidentAdapter(_FakeClient(), org_id=ORG)


def test_light_values_rows_are_zipped_by_column_name():
    page = {"headerData": {"methodNames": ["priority", "id", "state"]},
            "lightValueObjects": [{"data": ["High", 7, "New"], "custId": 1}],
            "totalCount": 1}
    assert FortiSiemClient.rows_from_light_values(page) == [
        {"priority": "High", "id": 7, "state": "New", "_custId": 1}]


def test_every_sample_case_validates():
    ad, v = _case_adapter(), _validator()
    for rec in CASES:
        v.validate_payload(ad.to_finding(RawEvent(str(rec["case"]["id"]), rec)).to_payload())


def test_open_case_links_alerts_hosts_mitre_and_verdict():
    body = case_to_body(CASES[0]["case"], org_id=ORG, incidents=CASES[0]["incidents"])
    assert body["source_case_id"] == "1001"
    assert body["alerts"] == ["41203"]                 # == the alert's finding_info.uid
    assert body["technical"]["affected_asset_uids"] == ["win-dc01"]
    assert body["technical"]["indicators"] == [{"type": "ipv4", "value": "185.220.101.4"}]
    assert body["technical"]["mitre_attacks"][0]["techniques"][0]["uid"] == "T1110"
    assert body["lifecycle"]["status_id"] == 2 and body["lifecycle"]["verdict_id"] == 2
    assert body["classification"]["severity_id"] == 4
    # detected_at is the incident's first-seen, before the case was opened.
    assert body["lifecycle"]["detected_at"] < body["lifecycle"]["opened_at"]
    assert "closed_at" not in body["lifecycle"]


def test_closed_case_carries_scrubbed_note_and_never_people():
    body = case_to_body(CASES[1]["case"], org_id=ORG, incidents=CASES[1]["incidents"])
    lc = body["lifecycle"]
    assert lc["status_id"] == 5 and lc["verdict_id"] == 1    # all incidents FP
    assert lc["time_to_resolve_sec"] == 3600
    note = body["response"]["closing_note"]
    assert "app-srv-02" not in note and "198.51.100.6" not in note
    assert "analyst1" not in json.dumps(body) and "admin" not in json.dumps(
        body["classification"])


def test_case_key_ignores_people_but_moves_on_state():
    rec = json.loads(json.dumps(CASES[0]))
    base = _fingerprint(rec["case"], rec["incidents"])
    rec["case"]["assigneeName"] = "someone-else"
    rec["case"]["elapsed"] = 999
    assert _fingerprint(rec["case"], rec["incidents"]) == base
    rec["case"]["state"] = "Closed"
    assert _fingerprint(rec["case"], rec["incidents"]) != base


def test_case_without_incidents_falls_back_to_its_own_incident_column():
    body = case_to_body(dict(CASES[0]["case"]), org_id=ORG, incidents=[])
    assert body["alerts"] == ["41203"]


def test_h5_session_is_renewed_once_on_451():
    class _Sess:
        def __init__(self):
            self.cookies, self.verify, self.logins, self.calls = {}, True, 0, 0
        def post(self, url, json=None, **kw):
            self.logins += 1
            self.cookies["s"] = f"tok{self.logins}"
            return _Resp("success", ctype="application/json")
        def request(self, method, url, **kw):
            self.calls += 1
            return _Resp("x", status=451, ctype="text/html") if self.calls == 1 else _Resp({"ok": 1})
    c = FortiSiemClient("https://x", "u", "p", session=SimpleNamespace(auth=None, verify=True))
    c._h5 = _Sess()
    assert c._h5_call("GET", "/p") == {"ok": 1}
    assert c._h5.logins == 2
