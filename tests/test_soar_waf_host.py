"""SOAR WAF alerts and cases: the protected site, full FQDN; never the
WAF Server or the attacker (issue #8)."""
import copy
import json
from pathlib import Path

import pytest

from connector.adapters import lib as adapterlib
from connector.adapters import ocsf
from connector.adapters.soar import cases
from connector.adapters.soar.common import alert_to_ocsf
from connector.schema import SchemaValidator

ROOT = Path(__file__).resolve().parent.parent
_EDR = json.loads((ROOT / "examples" / "soar-alerts.sample.json").read_text())[1]
SITE_IP, ATTACKER_IP, WAF_IP = "203.0.113.10", "198.51.100.7", "203.0.113.2"

FILLED = {"type": "Website", "hostname": "www.example.org", "ip": SITE_IP}
EMPTY = {"type": "Website"}                       # reason=unknown_host


def _waf(website):
    """The two live SOAR WAF shapes: Website, Attacker, WAF Server; no host/agent."""
    a = copy.deepcopy(_EDR)
    a["raw_payload"]["resources"] = [
        website,
        {"type": "Attacker", "ip": ATTACKER_IP, "country": "BE"},
        {"type": "WAF Server", "hostname": "ubuntu", "ip": WAF_IP},
    ]
    return a


# --- alerts ----------------------------------------------------------------

def test_site_is_sent_as_its_full_hostname():
    body = alert_to_ocsf(_waf(FILLED))
    assert body["device"] == {"hostname": "www.example.org", "ip": SITE_IP}
    SchemaValidator().validate_body("alert", body)


def test_unknown_host_sends_no_device_not_the_waf_server():
    body = alert_to_ocsf(_waf(EMPTY))
    assert body["device"] == {}
    SchemaValidator().validate_body("alert", body)


@pytest.mark.parametrize("website", [FILLED, EMPTY])
def test_neither_attacker_nor_waf_server_becomes_the_device(website):
    device = alert_to_ocsf(_waf(website))["device"]
    assert ATTACKER_IP not in device.values()
    assert WAF_IP not in device.values()
    assert device.get("hostname") != "ubuntu"


@pytest.mark.parametrize("raw_name", ["WWW.EXAMPLE.ORG", "www.example.org."])
def test_site_name_is_normalised(raw_name):
    body = alert_to_ocsf(_waf(dict(FILLED, hostname=raw_name)))
    assert body["device"]["hostname"] == "www.example.org"


@pytest.mark.parametrize("raw_name", ["203.0.113.10", "203.0.113.10:80", "www-example-org", ""])
def test_a_site_that_is_not_an_fqdn_is_not_sent(raw_name):
    body = alert_to_ocsf(_waf(dict(FILLED, hostname=raw_name)))
    assert "hostname" not in body["device"]


def test_observable_carries_the_full_site_name():
    values = [o["value"] for o in alert_to_ocsf(_waf(FILLED))["observables"]
              if o["type_id"] == ocsf.OBS_HOSTNAME]
    assert "www.example.org" in values
    assert "sm" not in values


# --- cases -----------------------------------------------------------------

def test_case_names_the_site_in_full():
    assert cases._asset_uids(_waf(FILLED)["raw_payload"]) == ["www.example.org"]


def test_case_with_unknown_host_names_no_asset():
    assert cases._asset_uids(_waf(EMPTY)["raw_payload"]) == []


def test_case_and_alert_agree_on_the_join_key():
    a = _waf(FILLED)
    assert cases._asset_uids(a["raw_payload"]) == [alert_to_ocsf(a)["device"]["hostname"]]


def test_edr_case_is_unchanged():
    raw = _EDR["raw_payload"]
    expected = [adapterlib.normalize_host(r["hostname"])
                for r in raw["resources"] if r.get("hostname")]
    assert cases._asset_uids(raw) == expected
