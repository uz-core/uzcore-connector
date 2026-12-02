"""FortiSOAR adapters, against measured (masked) FortiSOAR 7.6.1 records.

The property everything here protects is THE FOLD (decisions.md M22): a
FortiSOAR alert pulled in from FortiSIEM must reach the platform under the
FortiSIEM incidentId -- the uid the FortiSIEM connector already sent it under --
with the same body, or one detection arrives twice under two uids.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from connector.adapters.fortinet import incident_to_ocsf
from connector.adapters.fortisoar import common
from connector.adapters.fortisoar.alerts import FortiSoarAlertAdapter
from connector.adapters.fortisoar.cases import FortiSoarIncidentAdapter, incident_to_body
from connector.adapters.fortisoar.client import FortiSoarClient, fortisoar_base_url
from connector.models import RawEvent
from connector.schema import SchemaValidator

ROOT = Path(__file__).resolve().parent.parent
ORG = "11111111-2222-3333-4444-555555555555"


def _data(name):
    return json.loads((ROOT / "examples" / name).read_text())["data"]


ALERTS = _data("fortisoar-alerts.sample.json")
CASES = _data("fortisoar-cases.sample.json")


def _alert(soar_id):
    return copy.deepcopy(next(a for a in ALERTS if a["id"] == soar_id))


def _case(soar_id):
    return copy.deepcopy(next(c for c in CASES if c["id"] == soar_id))


def _validator():
    return SchemaValidator(str(ROOT / "connector" / "schemas"))


def _alert_finding(alert):
    return FortiSoarAlertAdapter(client=None).to_finding(RawEvent(alert["uuid"], alert))


def _case_finding(incident):
    ad = FortiSoarIncidentAdapter(client=None, org_id=ORG)
    return ad.to_finding(RawEvent(incident["uuid"], incident))


# --- the fold ----------------------------------------------------------------

def test_a_fortisiem_alert_is_sent_under_the_fortisiem_incident_id():
    """FortiSOAR alert #3 is FortiSIEM incident 4 (measured live)."""
    alert = _alert(3)
    assert alert["sourceId"] == "4"
    assert _alert_finding(alert).body["finding_info"]["uid"] == "4"


def test_the_body_is_fortisiems_own_except_product_and_triage():
    """Built by FortiSIEM's mapper from sourcedata, so the two copies of one
    detection cannot drift apart: same title, desc, MITRE, device, times."""
    for alert in ALERTS:
        ours = _alert_finding(copy.deepcopy(alert)).body
        siem = incident_to_ocsf(json.loads(alert["sourcedata"])["incident_data"])
        assert ours["metadata"]["product"] == {"name": "FortiSOAR"}
        for body in (ours, siem):
            body["metadata"].pop("product")
            body.pop("status_id", None)
        assert ours == siem, alert["id"]


def test_the_analysts_status_replaces_fortisiems():
    alert = _alert(1)
    alert["status"] = {"itemValue": "Closed"}
    assert _alert_finding(alert).body["status_id"] == 5          # Appendix B: closed -> 5
    alert["closureReason"] = {"itemValue": "False Positive"}
    assert _alert_finding(alert).body["status_id"] == 3


def test_the_key_is_fortisoars_uuid_not_the_folded_uid():
    """Two FortiSOAR alerts can fold onto one uid; their outbox rows must not
    collide, and the key must not move when the uid rule does."""
    a, b = _alert(1), _alert(2)
    assert _alert_finding(a).idempotency_key != _alert_finding(b).idempotency_key
    moved = _alert(1)
    moved["sourceId"] = "999"
    assert _alert_finding(moved).idempotency_key == _alert_finding(a).idempotency_key


def test_a_native_alert_uses_its_uuid_never_its_small_id():
    """FortiSOAR ids are 1, 2, 3 -- the same range as FortiSIEM's incident ids.
    Using one would fold an unrelated alert onto a FortiSIEM detection."""
    alert = _alert(1)
    alert.update(source="Manual", sourceId=None, sourcedata=None,
                 computerName="WS-01.corp.example")
    body = _alert_finding(alert).body
    assert body["finding_info"]["uid"] == alert["uuid"]
    assert body["finding_info"]["uid"] not in {"1", "3"}
    assert body["metadata"]["product"] == {"name": "FortiSOAR"}
    assert body["device"]["hostname"] == "ws-01"
    _validator().validate_payload(_alert_finding(alert).to_payload())


def test_a_forwarded_alert_with_unreadable_sourcedata_still_folds():
    """The uid comes from sourceId, so the fold holds even when the body has to
    be built from FortiSOAR's own fields."""
    alert = _alert(3)
    alert["sourcedata"] = "not json"
    body = _alert_finding(alert).body
    assert body["finding_info"]["uid"] == "4"
    _validator().validate_payload(_alert_finding(alert).to_payload())


@pytest.mark.parametrize("soar_id", [1, 2, 3])
def test_every_sample_alert_is_valid(soar_id):
    _validator().validate_payload(_alert_finding(_alert(soar_id)).to_payload())


# --- small mappers -----------------------------------------------------------

def test_picklists_arrive_as_objects_or_words():
    assert common.word({"itemValue": " High "}) == "high"
    assert common.word("Open") == "open"
    assert common.word(None) == ""


def test_severity_words():
    assert common.severity_id({"itemValue": "Minimal"}) == 1
    assert common.severity_id({"itemValue": "Critical"}) == 5
    assert common.severity_id({"itemValue": "High"}) == 4
    assert common.severity_id(None) == 0


@pytest.mark.parametrize("status,expected", [
    ("Open", 1), ("Re-Opened", 1), ("Investigating", 2), ("Pending", 2),
    ("Closed", 5), ("Something new", None)])
def test_alert_status(status, expected):
    assert common.alert_status_id({"status": {"itemValue": status}}) == expected


def test_html_descriptions_are_cleaned():
    assert common.clean_text('<div class="x"><p>a &amp; b</p>\n<p>c</p></div>') == "a & b c"
    assert common.clean_text("<p> </p>") is None
    assert common.clean_text(None) is None


def test_seconds_become_milliseconds():
    assert common.sec_to_ms(1794289427.511607) == 1794289427511
    assert common.sec_to_ms(0) is None
    assert common.sec_to_ms("x") is None


# --- incidents ---------------------------------------------------------------

@pytest.mark.parametrize("soar_id", [1, 2])
def test_every_sample_incident_is_valid(soar_id):
    _validator().validate_payload(_case_finding(_case(soar_id)).to_payload())


def test_an_incident_lists_exactly_the_uids_its_alerts_were_sent_under():
    """UzCORE links an incident to its alerts by these strings, so they must be
    the uids the alert telemetry used -- here the FortiSIEM ids."""
    for incident in CASES:
        sent = [_alert_finding(copy.deepcopy(a)).body["finding_info"]["uid"]
                for a in incident["alerts"]]
        assert _case_finding(copy.deepcopy(incident)).body["alerts"] == sent
    assert _case_finding(_case(1)).body["alerts"] == ["3"]
    assert _case_finding(_case(2)).body["alerts"] == ["7"]


def test_the_analysts_category_wins_over_mitre():
    """Incident #2's alert is a failed logon (TA0006 -> brute_force), but the
    analyst filed it as Data Exfiltration; the analyst's call is reported."""
    cls = _case_finding(_case(2)).body["classification"]
    assert (cls["event_category"], cls["event_type"]) == (
        "information_content_security", "unauthorised_information_access")
    unknown = _case(2)
    unknown["category"] = {"itemValue": "Something Custom"}
    cls = _case_finding(unknown).body["classification"]
    assert (cls["event_category"], cls["event_type"]) == ("intrusion_attempts", "brute_force")


def test_mitre_and_hosts_come_from_the_linked_fortisiem_incidents():
    tech = _case_finding(_case(1)).body["technical"]
    assert tech["affected_asset_uids"] == ["ubuntu1"]
    assert tech["mitre_attacks"][0]["tactic"]["uid"] == "TA0006"


def test_detected_at_is_fortisiems_first_seen():
    """FortiSOAR's eventTime is later than FortiSIEM's first sighting."""
    incident = _case(1)
    inc = json.loads(incident["alerts"][0]["sourcedata"])["incident_data"]
    lifecycle = _case_finding(incident).body["lifecycle"]
    from connector.adapters import lib
    assert lifecycle["detected_at"] == lib.iso_z(int(inc["incidentFirstSeen"]))


def test_an_inactive_incident_is_closed_at_its_last_phase():
    incident = _case(2)
    incident["status"] = {"itemValue": "Inactive"}
    lifecycle = _case_finding(incident).body["lifecycle"]
    from connector.adapters import lib
    assert lifecycle["status_id"] == 5
    assert lifecycle["closed_at"] == lib.iso_z(int(incident["recoveryDate"]) * 1000)
    assert lifecycle["time_to_resolve_sec"] > 0
    assert any(a["type"] == "case_closed" for a in _case_finding(incident).body["activity"])


def test_an_open_incident_has_no_close_and_no_estimated_mtta():
    """assigneddate is set by a playbook ~1 s after creation: not an analyst
    action, so it is never reported as time-to-acknowledge."""
    lifecycle = _case_finding(_case(2)).body["lifecycle"]
    assert lifecycle["status_id"] == 1
    assert "closed_at" not in lifecycle
    assert "time_to_acknowledge_sec" not in lifecycle
    assert lifecycle["time_to_contain_sec"] > 0


def test_the_case_key_moves_on_a_state_change_only():
    base = _case_finding(_case(1)).idempotency_key
    assert _case_finding(_case(1)).idempotency_key == base          # deterministic
    people = _case(1)
    people["incidentLead"] = "/api/3/people/someone-else"
    people["modifyDate"] = people["modifyDate"] + 60
    assert _case_finding(people).idempotency_key == base            # not a state change
    for field, value in (("status", {"itemValue": "In Progress"}),
                         ("severity", {"itemValue": "Critical"}),
                         ("phase", {"itemValue": "Containment"})):
        changed = _case(1)
        changed[field] = value
        assert _case_finding(changed).idempotency_key != base, field


def test_the_report_id_is_uzcores_and_stable():
    from connector import identity
    incident = _case(1)
    body = _case_finding(incident).body
    assert body["report_id"] == identity.uzcore_report_id(ORG, incident["uuid"])
    assert body["source_case_id"] == incident["uuid"]


def test_no_person_is_ever_sent():
    incident = _case(1)
    incident["incidentLead"] = "/api/3/people/3451141c"
    incident["closureNotes"] = "closed by jdoe@example.org"
    text = json.dumps(incident_to_body(incident, org_id=ORG))
    assert "/api/3/people" not in text and "jdoe" not in text


# --- client ------------------------------------------------------------------

class _Resp:
    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self._body


class _Session:
    def __init__(self, pages):
        self.pages, self.calls, self.headers = list(pages), [], {}

    def get(self, url, params=None, **kw):
        self.calls.append((url, dict(params or {})))
        members = self.pages.pop(0) if self.pages else []
        return _Resp({"hydra:member": members, "hydra:totalItems": 3})


def _client(pages, page_size=2):
    c = FortiSoarClient("https://soar.example/", "secret", page_size=page_size)
    c._session = _Session(pages)
    return c


def test_the_api_key_header():
    c = FortiSoarClient("https://soar.example", "secret")
    assert c._session.headers["Authorization"] == "API-KEY secret"


def test_alerts_are_read_oldest_first_from_the_watermark_with_relationships():
    c = _client([[{"uuid": "a"}, {"uuid": "b"}], [{"uuid": "c"}]])
    got = [a["uuid"] for a in c.iter_alerts(1794289000.0)]
    assert got == ["a", "b", "c"]
    url, params = c._session.calls[0]
    assert url == "https://soar.example/api/3/alerts"
    # An ISO date in UTC, never the epoch number: the server answers a number
    # with a 400 DriverException (measured 2026-11-26).
    assert params["createDate$gte"] == "2026-11-10T05:36:40Z"
    assert params["$orderby"] == "createDate"
    assert params["$relationships"] == "true"
    assert [p["$page"] for _, p in c._session.calls] == [1, 2]   # short page stops


def test_no_watermark_means_no_date_filter():
    c = _client([[]])
    list(c.iter_alerts(None))
    assert "createDate$gte" not in c._session.calls[0][1]


def test_the_page_guard_warns_instead_of_truncating_silently(caplog):
    c = _client([[{"uuid": str(i)}] for i in range(10)], page_size=1)
    c.max_pages = 3
    with caplog.at_level("WARNING"):
        assert len(list(c.iter_incidents())) == 3
    assert "max_pages" in caplog.text


def test_the_probe_is_one_bounded_request():
    c = _client([[{"uuid": "a"}]])
    assert "3 alerts" in c.probe()
    assert len(c._session.calls) == 1 and c._session.calls[0][1]["$limit"] == 1


@pytest.mark.parametrize("url", ["https://soar.example", "https://soar.example/",
                                 "https://soar.example/api/3", "https://soar.example/api"])
def test_a_pasted_api_url_is_trimmed_to_the_root(url):
    class Cfg:
        fortisoar_url = url
    assert fortisoar_base_url(Cfg) == "https://soar.example"
