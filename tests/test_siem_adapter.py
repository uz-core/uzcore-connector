"""Updive SIEM adapters.

The load-bearing test in this file is `test_naive_local_time_is_converted_to_utc`.
The SIEM reports detection times as naive local wall clock at UTC+05:00 with no
offset marker, so a regression to "treat it as UTC" places every finding five
hours in the future, and nothing else in the suite would notice.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from connector.adapters.siem.alerts import (SiemAlertAdapter, _second_before,
                                            _to_utc_iso, alert_to_ocsf)
from connector.adapters.siem.assets import SiemAssetAdapter, _agent_to_asset
from connector.adapters.siem.client import MAX_PER_PAGE, SiemClient
from connector.models import RawEvent
from connector.schema import SchemaValidator

ROOT = Path(__file__).resolve().parent.parent
ORG = "11111111-2222-3333-4444-555555555555"
ALERTS = json.loads((ROOT / "examples/siem-alerts.sample.json").read_text())
AGENTS = json.loads((ROOT / "examples/siem-agents.sample.json").read_text())


class _FakeClient:
    """Records what was asked for, so paging and caching can be asserted."""

    def __init__(self, alerts=None, agents=None, rule=None):
        self._alerts = alerts if alerts is not None else ALERTS
        self._agents = agents if agents is not None else AGENTS
        self._rule = rule or {}
        self.alert_calls = []
        self.rule_calls = []

    def iter_alerts(self, detected_from=None, detected_to=None, order="desc"):
        self.alert_calls.append({"detected_from": detected_from,
                                 "detected_to": detected_to, "order": order})
        return iter(self._alerts)

    def iter_agents(self):
        return iter(self._agents)

    def rule(self, rule_id):
        self.rule_calls.append(rule_id)
        return self._rule

    def probe(self):
        return "reachable"


def _adapter(**kw):
    return SiemAlertAdapter(_FakeClient(), **kw)


# --- timestamps: the trap ----------------------------------------------------

def test_naive_local_time_is_converted_to_utc():
    """`2026-09-07 18:06:11` local (+05:00) is `13:06:11Z`.

    Verified against the live deployment: the newest alert read 18:06:11 while
    UTC was 13:06:11. Reading it as UTC would date every finding five hours
    ahead, and the platform would accept it silently.
    """
    got = _to_utc_iso("2026-09-07 18:06:11", 5)
    assert datetime.fromisoformat(got).astimezone(timezone.utc).isoformat() == \
        "2026-09-07T13:06:11+00:00"


def test_the_ocsf_time_carries_the_same_offset():
    alert = dict(ALERTS[0], detected_at="2026-09-07 18:06:11")
    body = alert_to_ocsf(alert, {}, tz_offset_hours=5)
    expected_ms = int(datetime(2026, 9, 7, 13, 6, 11, tzinfo=timezone.utc).timestamp() * 1000)
    assert body["time"] == expected_ms


def test_observed_at_is_utc_but_the_watermark_stays_in_source_format():
    """The envelope needs real UTC; the watermark is fed back as `detected_from`
    and must stay in the SIEM's own naive-local format, or the read position
    jumps five hours and skips alerts."""
    ad = _adapter(tz_offset_hours=5)
    raw = RawEvent(source_id="1", data=dict(ALERTS[0], detected_at="2026-09-07 18:06:11"))
    assert ad.to_finding(raw).observed_at.startswith("2026-09-07T13:06:11")

    list(ad.collect(since="2026-09-07 18:00:00"))
    assert ad.client.alert_calls[0]["detected_from"] == "2026-09-07 18:00:00"


def test_a_zero_offset_deployment_is_not_shifted():
    assert _to_utc_iso("2026-09-07 18:06:11", 0).startswith("2026-09-07T18:06:11")


# --- identity ----------------------------------------------------------------

def test_the_key_is_the_source_id_and_is_stable():
    ad = _adapter()
    raw = RawEvent(source_id=str(ALERTS[0]["id"]), data=ALERTS[0])
    first, second = ad.to_finding(raw), ad.to_finding(raw)
    assert first.idempotency_key == second.idempotency_key


def test_a_mutated_non_identity_field_does_not_re_key():
    """An alert is immutable; status changing must not re-send it."""
    ad = _adapter()
    a = ALERTS[0]
    k1 = ad.to_finding(RawEvent(source_id=str(a["id"]), data=a)).idempotency_key
    k2 = ad.to_finding(RawEvent(source_id=str(a["id"]),
                                data=dict(a, status="closed",
                                          resolved_at="2026-09-08 10:00:00"))).idempotency_key
    assert k1 == k2


def test_distinct_alerts_get_distinct_keys():
    ad = _adapter()
    keys = {ad.to_finding(RawEvent(source_id=str(a["id"]), data=a)).idempotency_key
            for a in ALERTS}
    assert len(keys) == len(ALERTS)


# --- mapping -----------------------------------------------------------------

@pytest.mark.parametrize("alert", ALERTS, ids=lambda a: str(a["id"]))
def test_every_sample_alert_validates(alert):
    v = SchemaValidator(str(ROOT / "connector" / "schemas"))
    ad = _adapter()
    v.validate_payload(ad.to_finding(RawEvent(source_id=str(alert["id"]),
                                              data=alert)).to_payload())


def test_mitre_comes_from_the_rule_not_the_alert():
    rule = {"mitre_attack_associations": [
        {"tactic_external_id": "TA0004", "technique_external_id": "T1078",
         "tactic": {"name": "Privilege Escalation"},
         "technique": {"name": "Valid Accounts"}}]}
    body = alert_to_ocsf(ALERTS[0], rule)
    # OCSF nests these under finding_info, not at the top level -- ids only
    # in the UzCORE profile (no names, no src_url).
    attacks = body["finding_info"]["attacks"]
    assert attacks == [{"technique": {"uid": "T1078"}, "tactic": {"uid": "TA0004"}}]


def test_a_rule_is_fetched_once_however_many_alerts_reference_it():
    """~500 rules against ~1M alerts: per-alert lookup would be one request per
    finding. The client memoises, and the adapter must not defeat that."""
    ad = _adapter()
    same_rule = [dict(a, detection_rule_id=906) for a in ALERTS]
    for a in same_rule:
        ad.to_finding(RawEvent(source_id=str(a["id"]), data=a))
    assert set(ad.client.rule_calls) == {906}


def test_severity_maps_to_the_ocsf_scale():
    for sev, expected in (("low", 2), ("medium", 3), ("high", 4), ("critical", 5)):
        body = alert_to_ocsf(dict(ALERTS[0], severity=sev), {})
        assert body["severity_id"] == expected


def test_an_alert_without_a_usable_timestamp_is_refused_not_guessed():
    with pytest.raises(ValueError, match="detected_at"):
        alert_to_ocsf(dict(ALERTS[0], detected_at=None), {})


# --- backfill ----------------------------------------------------------------

def test_the_floor_steps_back_by_one_second_past_a_tie():
    """`detected_to` is inclusive and the SIEM reports whole seconds, so a floor
    resting on a shared second returns the same rows for ever. At ~200 alerts a
    minute, ties are the normal case, not an edge one."""
    assert _second_before("2026-09-07 18:06:11") == "2026-09-07 18:06:10"

    tied = [dict(ALERTS[0], id=i, detected_at="2026-09-07 18:06:11") for i in (1, 2, 3)]
    ad = SiemAlertAdapter(_FakeClient(alerts=tied), backfill_batch=2,
                          backfill_floor="2026-09-07 18:06:11")
    list(ad.collect(since="2026-09-07 00:00:00"))
    assert ad.backfill_next_floor == "2026-09-07 18:06:10"


def test_backfill_done_is_re_derived_not_latched():
    """Latching completion once made an equivalent adapter abandon most of its
    history after a single empty pass."""
    ad = SiemAlertAdapter(_FakeClient(alerts=[]), backfill_batch=10,
                          backfill_floor="2026-09-07 18:00:00", backfill_done=True)
    list(ad.collect())
    assert ad.backfill_done is True          # genuinely empty now

    ad2 = SiemAlertAdapter(_FakeClient(), backfill_batch=10,
                           backfill_floor="2026-09-07 18:00:00", backfill_done=True)
    list(ad2.collect())
    assert ad2.backfill_done is False, "a non-empty walk must clear the flag"


def test_a_severity_floor_drops_below_the_threshold():
    ad = _adapter(min_severity_id=5)          # critical only
    kept = list(ad.collect())
    assert kept and all(r.data["severity"] == "critical" for r in kept)


# --- client ------------------------------------------------------------------

def test_page_size_is_clamped_to_the_server_ceiling():
    """The SIEM rejects per_page > 100 with a validation error, which would read
    as an outage rather than a misconfiguration."""
    class _S:  # session-shaped stub; the client sets .verify on it
        verify = True
    c = SiemClient("http://x", "u", "p", page_size=500, session=_S())
    assert c.page_size == MAX_PER_PAGE


def test_a_missing_url_or_credential_names_the_admin_ui():
    with pytest.raises(ValueError, match="admin UI"):
        SiemClient("", "u", "p")
    with pytest.raises(ValueError, match="admin UI"):
        SiemClient("http://x", "", "")


def test_a_login_405_from_the_web_ui_names_the_wrong_url():
    """Live 2026-10-13: the URL pointed at the web UI's nginx, which answers the
    login POST with 405 -- a bare HTTPError that reads like a credential fault."""
    class _R:
        status_code = 405
        headers = {"Content-Type": "text/html"}
        text = "<html><head><title>405 Not Allowed</title></head></html>"

    class _S:
        verify = True
        def post(self, *a, **kw):
            return _R()

    c = SiemClient("http://x:8086", "u", "p", session=_S())
    with pytest.raises(ValueError, match="web UI"):
        c._login()


# --- assets ------------------------------------------------------------------

def test_agents_become_a_valid_asset_inventory():
    v = SchemaValidator(str(ROOT / "connector" / "schemas"))
    ad = SiemAssetAdapter(_FakeClient(), subject_org_id=ORG)
    raw = next(iter(ad.collect()))
    v.validate_payload(ad.to_finding(raw).to_payload())


def test_the_snapshot_key_is_per_org_and_day():
    ad = SiemAssetAdapter(_FakeClient(), subject_org_id=ORG)
    a = ad.to_finding(RawEvent(source_id="x", data={
        "collected_at": "2026-09-07T10:00:00+00:00", "agents": AGENTS}))
    b = ad.to_finding(RawEvent(source_id="y", data={
        "collected_at": "2026-09-07T22:00:00+00:00", "agents": AGENTS}))
    assert a.idempotency_key == b.idempotency_key, "same day -> one snapshot"
    c = ad.to_finding(RawEvent(source_id="z", data={
        "collected_at": "2026-09-08T01:00:00+00:00", "agents": AGENTS}))
    assert c.idempotency_key != a.idempotency_key


def test_the_asset_uid_uses_the_shared_join_key():
    """asset_uid must line up with an incident's affected_asset_uids, so it goes
    through adapterlib.normalize_host and is never re-implemented."""
    from connector.adapters import lib as adapterlib

    named = {"id": 7, "agent_id": "a-7", "os_type": "linux",
             "metadata": {"name": "WEB-01.example.org"}}
    assert _agent_to_asset(named)["asset_uid"] == adapterlib.normalize_host("WEB-01.example.org")


def test_an_unnamed_agent_still_gets_a_stable_uid():
    unnamed = {"id": 9, "agent_id": "a-9", "os_type": "windows", "metadata": None}
    assert _agent_to_asset(unnamed)["asset_uid"] == "a-9"


def test_asset_inventory_needs_an_org():
    with pytest.raises(ValueError, match="admin UI"):
        SiemAssetAdapter(_FakeClient(), subject_org_id="")


# --- WAF alerts: the device is a website (issue #8) --------------------------
#
# Shapes taken from the live SIEM on 2026-11-19 (attacker IPs replaced by
# documentation addresses). A WAF alert has `agent: null`; the protected site is
# in `source_device`. The WAF changed format on 2026-11-18:
#   new: {"hostname": <site FQDN>, "ip": <our web server>}
#   old: {"ip": <ATTACKER>, "uid": <ATTACKER>, "name": ..., "hostname"?: ...}

def _waf(source_device, description="GET /.env; blocked; client_ip=203.0.113.7; "
                                    "reason=attack-lfi"):
    return dict(ALERTS[0], id=20333459, source="waf", agent=None,
                title="Restricted File Access Attempt",
                description=description, source_device=source_device)


def _validates(alert):
    """Map through the adapter AND pass the edge validator, like production."""
    v = SchemaValidator(str(ROOT / "connector" / "schemas"))
    finding = _adapter().to_finding(RawEvent(source_id=str(alert["id"]), data=alert))
    v.validate_payload(finding.to_payload())
    return finding.body


@pytest.mark.parametrize("site", ["www.example.org", "vc.example.org", "ctf.example.net"])
def test_a_waf_alert_keeps_the_full_multi_label_hostname(site):
    """Issue #8: `www.example.org` arrived on the platform as `sm`."""
    body = _validates(_waf({"hostname": site, "ip": "198.51.100.18"}))
    assert body["device"] == {"hostname": site, "ip": "198.51.100.18"}
    assert {"type_id": 1, "value": site} in body["observables"]


def test_a_waf_hostname_is_lowercased_and_loses_a_trailing_dot():
    body = alert_to_ocsf(_waf({"hostname": " WWW.Example.ORG. ", "ip": "198.51.100.18"}))
    assert body["device"]["hostname"] == "www.example.org"


def test_the_attacker_ip_never_becomes_the_device_ip():
    """Old format: source_device.ip/uid is the CLIENT (== client_ip= in the
    description in every live record)."""
    old = {"hostname": "www.example.org", "ip": "203.0.113.7", "uid": "203.0.113.7",
           "name": "www.example.org"}
    assert _validates(_waf(old))["device"] == {"hostname": "www.example.org"}


def test_an_ip_equal_to_client_ip_is_dropped_even_without_a_uid():
    body = alert_to_ocsf(_waf({"hostname": "www.example.org", "ip": "203.0.113.7"}))
    assert "ip" not in body["device"]


@pytest.mark.parametrize("hostname", ["www-example-org", "ubuntu", "203.0.113.4",
                                      "203.0.113.4:80", "", None])
def test_a_waf_hostname_that_is_not_a_fqdn_is_not_sent(hostname):
    """Dashed `www-example-org` would make one site two devices; an IP is never a
    hostname (§2.4.7)."""
    body = _validates(_waf({"hostname": hostname, "ip": "198.51.100.18"}))
    assert "hostname" not in body["device"]


@pytest.mark.parametrize("source_device", [None, {}, "garbage"])
def test_a_waf_alert_without_a_site_is_sent_with_an_empty_device(source_device):
    assert _validates(_waf(source_device))["device"] == {}


def test_agent_alerts_keep_the_first_label_join_key():
    """Machines still join to asset_inventory by the short name."""
    alert = dict(ALERTS[0], agent={"id": 1, "agent_id": "a-1", "ip": "198.51.100.1",
                                   "metadata": {"name": "DC-01.example.org"}})
    assert alert_to_ocsf(alert)["device"]["hostname"] == "dc-01"


def test_the_detection_finding_safety_net_still_cuts_a_machine_name():
    """Only an explicit website keeps the FQDN; a plugin passing a raw dict
    still gets the first-label join key."""
    from connector.adapters import ocsf
    common = dict(time_ms=1, severity_id=3, product={"name": "x"}, finding_uid="u")
    machine = ocsf.detection_finding(device={"hostname": "PC-01.corp.local"}, **common)
    site = ocsf.detection_finding(device={"hostname": "www.example.org"},
                                  device_is_website=True, **common)
    assert machine["device"] == {"hostname": "pc-01"}
    assert site["device"] == {"hostname": "www.example.org"}
