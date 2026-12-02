"""The `/api/organization/cases/detailed` endpoint.

The SOAR grew a detailed case endpoint that embeds the case's whole `alerts`
list plus tasks, events and merge links. Two separate wins are covered here:

  * the case body now reflects EVERY detection on the case, not just whichever
    single alert happened to be stamped into `payload`
  * four fields that were on the case list all along and never mapped --
    `verdict`, the SLA breach clocks, `merged_into_case_id`, and completed tasks

Every expectation below was measured against the live deployment on 2026-08-21;
`examples/soar-cases-detailed.sample.json` is that response with the verbatim
log content and every personal name removed.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from connector.adapters.soar.alerts import SoarAlertAdapter, soar_alerts_url
from connector.adapters.soar.common import alert_to_ocsf
from connector import identity
from connector.adapters.soar.cases import (SoarIncidentAdapter, _actions_taken,
                                           _alert_records, _alert_uids,
                                           _case_state_fingerprint, _merge_asset_uids,
                                           _merge_attacks, _merge_indicators,
                                           _raw_payloads, _verdict_id, case_to_body,
                                           soar_cases_url)
from connector.config import Config
from connector.models import RawEvent
from connector.schema import SchemaValidator

ROOT = Path(__file__).resolve().parent.parent
ORG = "11111111-2222-3333-4444-555555555555"
BODY = dict(org_id=ORG, source_system="UpdiveSOAR", tlp="AMBER")


def _cases():
    return json.loads((ROOT / "examples/soar-cases-detailed.sample.json").read_text())["items"]


def _case(short_id):
    return next(c for c in _cases() if c["short_id"] == short_id)


# --- the endpoints -----------------------------------------------------------
# `soar_url` is the SOAR's ROOT. The two API paths are constants, because they
# are a property of the product rather than of a deployment.

def test_the_endpoints_are_built_from_the_root():
    cfg = Config(soar_url="http://h")
    assert soar_cases_url(cfg) == "http://h/api/organization/cases/detailed"
    assert soar_alerts_url(cfg) == "http://h/api/organization/alerts"


@pytest.mark.parametrize("configured", [
    "http://h",
    "http://h/",
    # What this field MEANT before it meant a root. `.env` and `config.json`
    # cannot be migrated -- the live deployment has the first of these in its
    # `.env` -- so an old value must resolve to the same two endpoints rather
    # than being concatenated into a 404 that looks like an empty source.
    "http://h/api/organization/cases",
    "http://h/api/organization/cases/detailed",
    "http://h/api/organization/alerts",
])
def test_every_spelling_of_the_setting_resolves_the_same(configured):
    cfg = Config(soar_url=configured)
    assert soar_cases_url(cfg) == "http://h/api/organization/cases/detailed"
    assert soar_alerts_url(cfg) == "http://h/api/organization/alerts"


def test_a_path_prefix_is_preserved():
    """A known API suffix is trimmed, not everything after the host: a SOAR
    served under a prefix would otherwise lose it and 404."""
    cfg = Config(soar_url="https://host/soar/api/organization/cases")
    assert soar_cases_url(cfg) == "https://host/soar/api/organization/cases/detailed"
    assert soar_alerts_url(cfg) == "https://host/soar/api/organization/alerts"


def test_an_unset_url_yields_no_endpoint():
    """Not a bare path. `SoarClient` raises on an empty base_url with a message
    naming the setting; a bare "/api/organization/..." would instead be a
    request to nowhere."""
    assert soar_cases_url(Config(soar_url="")) == ""
    assert soar_alerts_url(Config(soar_url="")) == ""


def test_the_alert_endpoint_is_not_configurable():
    """The override field is gone. It existed to point alerts elsewhere, and its
    derivation had already produced one silent failure -- a `/cases/detailed`
    case URL left no trailing `/cases` to swap, so the alert adapter paged the
    CASE endpoint and collected nothing, with no error."""
    from connector.core import catalog

    keys = {f.key for f in catalog.tool("soar").fields}
    assert "alerts_url" not in keys
    assert not hasattr(Config(), "soar_alerts_url")


# --- every alert on the case, not just one -----------------------------------

def test_both_alert_sources_are_read():
    """The list AND the legacy single `payload`. They disagree in practice: a
    case merged away keeps its own stale `payload` while its alerts move to the
    parent, so reading only the list loses data the connector reports today."""
    case = _case("CASE-0009")
    assert not case.get("alerts"), "CASE-0009 was merged away; its alerts moved"
    assert case.get("payload"), "but it still carries the legacy single payload"
    assert _merge_attacks(case)[0], "the techniques from `payload` must survive"


def test_a_multi_alert_case_reports_all_of_its_techniques():
    """CASE-0003 has two alerts and no `payload`, so it reported no MITRE
    technique at all before this."""
    techniques, _ = _merge_attacks(_case("CASE-0003"))
    assert set(techniques) == {"T1068", "T1203", "T1211", "T1486"}


def test_assets_and_indicators_come_from_every_alert():
    case = _case("CASE-0010")            # 205 alerts live, no `payload`
    assert _merge_asset_uids(case) == ["host-01"]
    # Its only address is internal, and UzCORE never takes an internal
    # indicator (§2.4.7) -- so none at all, rather than a false campaign key.
    assert "192.0.2.7" not in {i["value"] for i in _merge_indicators(case)}


def test_the_join_key_is_normalised_across_alerts():
    """Two alerts naming `dc-01.example.org` and `dc-01` are one asset. The
    normalisation is what makes affected_asset_uids line up with the asset
    telemetry -- adapters must not reimplement it."""
    case = copy.deepcopy(_case("CASE-0003"))
    case["alerts"] = [
        {"raw_payload": {"host": {"name": "dc-01.example.org"}}},
        {"raw_payload": {"host": {"name": "dc-01"}}},
    ]
    case["payload"] = None
    assert _merge_asset_uids(case) == ["dc-01"]


def test_duplicate_techniques_across_alerts_collapse():
    case = copy.deepcopy(_case("CASE-0003"))
    case["alerts"] = case["alerts"] + copy.deepcopy(case["alerts"])
    techniques, _ = _merge_attacks(case)
    assert len(techniques) == len(set(techniques))


def test_raw_payloads_skips_malformed_alerts():
    case = {"alerts": [{"raw_payload": None}, "not-a-dict", {"raw_payload": {"host": {}}}]}
    assert len(_raw_payloads(case)) == 1


# --- fields that were always there and never mapped --------------------------

def test_the_analyst_verdict_becomes_the_verdict_id():
    assert _verdict_id(_case("CASE-0012")) == 2            # true_positive


def test_an_unrecognised_verdict_is_dropped_not_shipped():
    """`verdict_id` is what the national side counts false positives with."""
    assert _verdict_id({"verdict": "something-new"}) is None


def test_a_merged_case_is_a_duplicate_pointing_at_its_parent():
    case = _case("CASE-0009")
    body = case_to_body(case, **BODY)
    assert body["lifecycle"]["verdict_id"] == 10
    assert body["related_report_ids"] == [
        identity.uzcore_report_id(ORG, case["merged_into_case_id"])]


def test_related_report_ids_name_the_parents_own_report_id():
    """The parent is reported under uuid5(org|its case id); the child's link
    must be exactly that value, or it points at nothing."""
    child = case_to_body(_case("CASE-0009"), **BODY)
    parent_id = _case("CASE-0009")["merged_into_case_id"]
    target = next((c for c in _cases() if c["id"] == parent_id), None)
    if target:
        assert child["related_report_ids"] == [case_to_body(target, **BODY)["report_id"]]


def test_sla_breach_has_no_field_in_the_contract():
    body = case_to_body(dict(_case("CASE-0004"),
                             sla_resolve_breached_at="2026-08-21T00:00:00Z"), **BODY)
    assert "sla" not in json.dumps(body)


# --- tasks -------------------------------------------------------------------

def test_only_completed_tasks_are_reported_as_actions_taken():
    case = {"tasks": [{"title": "block the IP", "status": "done"},
                      {"title": "check the network", "status": "todo"},
                      {"title": "in flight", "status": "in_progress"}]}
    assert _actions_taken(case) == ["block the IP"]


def test_a_task_assignee_never_reaches_the_body():
    """`task.assignee` is a real person; only the task title may leave."""
    case = {"tasks": [{"title": "block the IP", "status": "done",
                       "assignee": {"first_name": "Real", "last_name": "Person",
                                    "email": "real.person@example.org"}}]}
    body = case_to_body(dict(_case("CASE-0004"), **case), **BODY)
    assert "Real" not in json.dumps(body) and "example.uz" not in json.dumps(body)


def test_live_data_reports_no_actions_because_none_are_finished():
    """11 todo and 1 in_progress on the live deployment. Reporting a `todo` as
    an action taken would tell the national reader that containment happened."""
    finished = [c for c in _cases() if _actions_taken(c)]
    assert len(finished) <= 1, "the sample deliberately marks exactly one task done"


# --- the change fingerprint --------------------------------------------------
# Each new body field must move the fingerprint, or the change it represents is
# silently never delivered (invariant #7). Nothing else may move it, or every
# case re-sends every cycle.

@pytest.mark.parametrize("label,mutate", [
    ("a verdict is reached", lambda c: c.update(verdict="false_positive")),
    ("the case is merged away",
     lambda c: c.update(merged_into_case_id="24af9633-f7d3-4541-896d-18ff7beced33")),
    ("a task is completed",
     lambda c: c.update(tasks=[{"title": "block the IP", "status": "done"}])),
    ("an alert is added to the case",
     lambda c: c.update(alerts=(c.get("alerts") or [])
                        + [{"raw_payload": {"detection_rule": {"mitre": [{"technique_id": "T9999"}]}}}])),
])
def test_a_body_changing_edit_moves_the_fingerprint(label, mutate):
    case = _case("CASE-0004")
    before = _case_state_fingerprint(case)
    edited = copy.deepcopy(case)
    mutate(edited)
    assert _case_state_fingerprint(edited) != before, f"{label} would never be delivered"


@pytest.mark.parametrize("label,mutate", [
    ("a comment is added",
     lambda c: c.update(comments=[{"content": "note", "user": {"first_name": "A"}}])),
    ("someone views the case",
     lambda c: c.update(events=(c.get("events") or []) + [{"type": "case_viewed"}])),
    ("a watcher subscribes",
     lambda c: c.update(watchers=[{"user_id": "x", "subscribed": True}])),
    ("a task is created but not done",
     lambda c: c.update(tasks=[{"title": "later", "status": "todo"}])),
])
def test_a_non_body_edit_leaves_the_fingerprint_alone(label, mutate):
    """None of these reaches the body, so moving on them would re-deliver every
    case on every cycle -- and `case_viewed` fires constantly."""
    case = _case("CASE-0004")
    before = _case_state_fingerprint(case)
    edited = copy.deepcopy(case)
    mutate(edited)
    assert _case_state_fingerprint(edited) == before, f"{label} re-sends the case for nothing"


# --- end to end --------------------------------------------------------------

def test_every_detailed_case_still_validates():
    adapter = SoarIncidentAdapter(client=None, org_id=ORG,
                                  source_system="UpdiveSOAR", tlp="AMBER", tz_offset_hours=5)
    validator = SchemaValidator()
    for case in _cases():
        finding = adapter.to_finding(RawEvent(source_id=case["id"], data=case))
        validator.validate_payload(finding.to_payload())


def test_no_personal_data_reaches_any_body():
    """The detailed payload carries comments, watchers, assignees and task
    owners -- real names and emails. None may leave the organisation."""
    adapter = SoarIncidentAdapter(client=None, org_id=ORG, source_system="S",
                                  tlp="AMBER", tz_offset_hours=5)
    blob = json.dumps([adapter.to_finding(RawEvent(source_id=c["id"], data=c)).body
                       for c in _cases()])
    # ("comment" itself may appear: `comment_added` is an activity TYPE. The
    # comment's text -- its `content` -- may not.)
    for banned in ("first_name", "last_name", "@", "watcher", "content"):
        assert banned not in blob, f"{banned!r} reached an incident body"


def test_the_incident_carries_alert_ids_never_alert_bodies():
    """UzCORE `alerts[]` is a list of `finding_info.uid` strings (§2.4.4): the
    detections themselves travel as the alert telemetry. So the incident never
    grows with the alert count and never carries raw alert content."""
    body = case_to_body(_case("CASE-0010"), **BODY)
    blob = json.dumps(body)
    assert all(isinstance(uid, str) for uid in body["alerts"])
    assert "raw_payload" not in blob and "fingerprint" not in blob
    assert len(blob) < 8000, "an incident body should not grow with the alert count"


# --- incidents[].alerts: the link to the alert telemetry --------------------

def test_each_listed_id_is_the_alert_telemetrys_finding_uid():
    """The join only works if the incident names the alert exactly as the
    alert telemetry does. Both come from the SOAR alert id."""
    adapter = SoarAlertAdapter(client=None, source_system="UpdiveSOAR", tz_offset_hours=5)
    checked = 0
    for case in _cases():
        listed = case_to_body(case, **BODY).get("alerts", [])
        for record in _alert_records(case):
            uid = adapter.to_finding(RawEvent(source_id=str(record["id"]),
                                              data=record)).body["finding_info"]["uid"]
            assert uid in listed
            checked += 1
    assert checked == 14, "the live sample carries 14 detections across its cases"


def test_the_merged_away_case_still_lists_its_own_alert():
    """CASE-0009 was merged into another, so the SOAR moved its alerts to the
    parent while `payload` kept the original. Reading only `alerts[]` would
    list nothing for it."""
    case = _case("CASE-0009")
    assert case.get("alerts") == []
    assert case_to_body(case, **BODY)["alerts"] == [case["payload"]["alert_id"]]


def test_a_case_with_no_alerts_emits_no_empty_array():
    assert "alerts" not in case_to_body(_case("CASE-0004"), **BODY)


def test_the_order_does_not_depend_on_what_order_the_server_returned():
    """An order-sensitive array would produce different bytes every collect."""
    case = copy.deepcopy(_case("CASE-0010"))
    forward = _alert_uids(case)
    case["alerts"].reverse()
    assert _alert_uids(case) == forward


def test_an_incident_names_its_alerts_by_the_uid_they_were_delivered_under():
    """A SIEM-forwarded alert is delivered under the SIEM's id (decisions.md
    M22), so the incident must list THAT id, not the SOAR's -- otherwise the
    incident joins to nothing on the platform."""
    case = copy.deepcopy(_case("CASE-0010"))
    for alert in case["alerts"]:
        alert["source"] = "SIEM"                         # the current record shape
        raw = alert.setdefault("raw_payload", {})
        raw.pop("siem_alert_id", None)
        raw["finding_info"] = {"uid": "siem-" + alert["id"]}
    uids = set(_alert_uids(case))
    for alert in case["alerts"]:
        assert alert_to_ocsf(alert)["finding_info"]["uid"] == "siem-" + alert["id"]
        assert "siem-" + alert["id"] in uids and alert["id"] not in uids


def test_a_new_alert_on_the_case_re_delivers_the_incident():
    case = copy.deepcopy(_case("CASE-0010"))
    before = _case_state_fingerprint(case)
    case["alerts"].append(dict(case["alerts"][0], id="new-alert-id"))
    assert _case_state_fingerprint(case) != before


def test_an_alert_triage_change_does_not_re_deliver_the_incident():
    """The incident lists the alert's id, not its state."""
    case = copy.deepcopy(_case("CASE-0010"))
    before = _case_state_fingerprint(case)
    case["alerts"][0].update(triage_status="escalated", score=9.5)
    assert _case_state_fingerprint(case) == before


def test_validation_against_the_official_schema_never_touches_the_network():
    """The item schema is a `$ref` INTO the official UzCORE file by URI. A remote
    $ref that is not pre-loaded would be FETCHED -- a network call per finding,
    inside the edge validator. The registry in schema.py is what stops that."""
    import socket

    original = socket.socket
    socket.socket = lambda *a, **k: pytest.fail("validation reached the network")
    try:
        validator = SchemaValidator()
        body = case_to_body(_case("CASE-0010"), **BODY)
        validator.validate_body("incident_report", body)
        body["not_a_uzcore_field"] = True
        with pytest.raises(Exception) as exc:
            validator.validate_body("incident_report", body)
        assert "not_a_uzcore_field" in str(exc.value)
    finally:
        socket.socket = original
