"""TheHive mapping, pinned to what a live 5.7.6-1 actually returns.

Every assertion here corresponds to something MEASURED in the lab rather than
read in the documentation, and several correspond to a guess that was wrong.
`labs/thehive/README.md` records the measurements; `labs/thehive/probe.py`
reproduces them against any deployment.

The tests are deliberately about the traps, not about happy-path plumbing --
`test_conformance` already proves the adapter produces schema-valid payloads
with stable keys.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from connector.adapters.thehive import cases as thc
from connector.adapters.thehive import common as thcommon
from connector.schema import SchemaValidator

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORG = "11111111-2222-3333-4444-555555555555"


def _samples():
    return json.loads((ROOT / "examples" / "thehive-cases.sample.json")
                      .read_text(encoding="utf-8"))


def _case(**over):
    base = {"_id": "~4336", "number": 24, "title": "Ransomware on file server",
            "description": "Encryption detected.", "severity": 3,
            "startDate": 1788519949716, "_createdAt": 1788865560810,
            "tags": ["ransomware", "t1486"], "tlp": 2, "tlpLabel": "AMBER",
            "pap": 2, "papLabel": "AMBER", "status": "New", "stage": "New",
            "customFields": [], "extraData": {}}
    base.update(over)
    return base


# --- the vocabularies that were measured, not assumed ------------------------

def test_stage_not_status_drives_the_lifecycle():
    """`listCaseStatus` returns instance-configurable OBJECTS, not an enum: a
    deployment can add its own status. Mapping on `value` would emit nothing for
    a custom one, so the structural `stage` axis is what maps."""
    assert thc._status_id(_case(stage="New", status="New")) == 1
    assert thc._status_id(_case(stage="InProgress", status="InProgress")) == 2
    assert thc._status_id(_case(stage="Closed", status="TruePositive")) == 5


def test_a_custom_status_still_maps_through_its_stage():
    """The point of the previous test, stated as the failure it prevents."""
    exotic = _case(stage="Closed", status="EscalatedToRegulator")
    assert thc._status_id(exotic) == 5
    # ...and refuses to invent a verdict it was never told.
    assert thc._verdict_id(exotic) is None


def test_the_verdict_follows_appendix_b6():
    """UzCORE Appendix B.6 names TheHive's values: TruePositive 2,
    FalsePositive 1, Duplicated 10, Indeterminate 0 (Unknown). `Other` has no
    honest verdict and is omitted rather than forced into one."""
    assert thc._verdict_id(_case(status="Other")) is None
    assert thc._verdict_id(_case(status="Indeterminate")) == 0
    assert thc._verdict_id(_case(status="TruePositive")) == 2
    assert thc._verdict_id(_case(status="FalsePositive")) == 1
    assert thc._verdict_id(_case(status="Duplicated")) == 10


def test_case_says_duplicated_while_an_alert_says_duplicate():
    """Two words for one idea, in the same product. Measured."""
    assert thc._verdict_id(_case(status="Duplicated")) == 10
    assert "Duplicate" in thcommon._ALERT_STATUS_ID
    assert "Duplicated" not in thcommon._ALERT_STATUS_ID


def test_tlp_and_pap_do_not_share_a_range():
    """MEASURED: tlp accepts 0-4, pap accepts 0-3. tlp=4 is AMBER+STRICT and
    valid; pap=4 is a 400. An adapter treating them symmetrically rejects every
    case at the top of the scale."""
    body = thc.case_to_body(_case(tlp=4, tlpLabel="AMBER+STRICT", pap=3),
                            org_id=ORG)
    assert body["tlp"] == "AMBER+STRICT"
    assert "AMBER+STRICT" in thcommon.TLP_LABELS


def test_an_unknown_tlp_label_falls_back_rather_than_failing_validation():
    body = thc.case_to_body(_case(tlpLabel="MAUVE"), org_id=ORG, default_tlp="GREEN")
    assert body["tlp"] == "GREEN"


# --- timestamps --------------------------------------------------------------

def test_durations_never_become_timestamps():
    """`timeToAcknowledge` is a duration in MILLISECONDS and a 20-day one sits
    inside the plausible epoch-seconds range, so treating it as an instant reads
    as a 2004 timestamp. It must land in *_sec, never in a *_at."""
    case = _case(timeToAcknowledge=1_728_008_054, timeToResolve=86_400_000,
                 timeToDetect=345_611_090)
    body = thc.case_to_body(case, org_id=ORG)
    life = body["lifecycle"]
    assert life["time_to_acknowledge_sec"] == 1_728_008
    assert life["time_to_resolve_sec"] == 86_400
    for key in ("detected_at", "opened_at", "updated_at"):
        assert life[key] not in (1_728_008_054, 345_611_090)


def test_timestamps_are_passed_through_without_a_timezone_repair():
    """TheHive is epoch-ms UTC with no skew (measured). The SOAR and Wazuh paths
    each shipped a five-hour error from repairing what did not need repair, so
    this pins that no offset is applied here."""
    case = _case(startDate=1788519949716, _createdAt=1788865560810)
    body = thc.case_to_body(case, org_id=ORG)
    # UzCORE wants ISO-8601 UTC with `Z`; the instant is unchanged.
    assert body["lifecycle"]["detected_at"] == "2026-09-04T11:05:49.716Z"
    assert body["lifecycle"]["opened_at"] == "2026-09-08T11:06:00.810Z"


# --- indicators and the asset join ------------------------------------------

def test_attacker_domains_never_become_organisation_assets():
    """`affected_asset_uids` is the join to the org's own estate. An early draft
    accepted `domain` observables, so a ransomware case's `pay-decrypt.example`
    became the asset `pay-decrypt` -- telling the platform an attacker domain was
    one of the organisation's machines."""
    obs = [{"dataType": "domain", "data": "pay-decrypt.example"},
           {"dataType": "fqdn", "data": "evil.example.com"},
           {"dataType": "hostname", "data": "WEB01.corp.local"}]
    assert thc._asset_uids(obs) == ["web01"]


def test_a_hash_is_typed_by_its_length():
    """UzCORE has md5/sha1/sha256 slots; a hex digest's length says which, and
    anything else is dropped rather than mislabelled."""
    got = thc._indicators([{"dataType": "hash", "data": "a" * 64, "ioc": True},
                           {"dataType": "hash", "data": "B" * 32, "ioc": True},
                           {"dataType": "hash", "data": "c" * 40, "ioc": True},
                           {"dataType": "hash", "data": "d" * 50, "ioc": True}])
    assert got == [{"type": "sha256", "value": "a" * 64},
                   {"type": "md5", "value": "b" * 32},
                   {"type": "sha1", "value": "c" * 40}]


def test_only_observables_flagged_ioc_become_indicators():
    """Guide Appendix C.1: from TheHive, only `ioc: true` observables. The rest
    is case context, and internal addresses are never sent at all."""
    got = thc._indicators([{"dataType": "filename", "data": "invoice.pdf.exe", "ioc": True},
                           {"dataType": "registry", "data": "HKLM\\Run", "ioc": True},
                           {"dataType": "ip", "data": "45.33.32.156", "ioc": True},
                           {"dataType": "ip", "data": "8.8.8.8"},
                           {"dataType": "ip", "data": "198.51.100.1", "ioc": True}])
    assert got == [{"type": "file_name", "value": "invoice.pdf.exe"},
                   {"type": "registry_key", "value": "HKLM\\Run"},
                   {"type": "ipv4", "value": "45.33.32.156"}]


# --- the change signal -------------------------------------------------------

def test_the_fingerprint_moves_when_reported_content_moves():
    """It is the change signal for a full scan, not a backstop -- without it
    every cycle re-enqueues every case."""
    base = _case()
    same = thc._case_state_fingerprint(base, [], [])
    assert thc._case_state_fingerprint(_case(), [], []) == same
    assert thc._case_state_fingerprint(_case(severity=4), [], []) != same
    assert thc._case_state_fingerprint(_case(status="TruePositive"), [], []) != same
    assert thc._case_state_fingerprint(base, [{"dataType": "ip", "data": "1.2.3.4"}], []) != same


def test_reassigning_a_case_does_not_re_deliver_it():
    """`assignee` is personal data: banned from the body, and therefore banned
    from the fingerprint too. Hashing it would re-deliver a case whose reported
    content did not change."""
    a = thc._case_state_fingerprint(_case(assignee="alice@example.org"), [], [])
    b = thc._case_state_fingerprint(_case(assignee="bob@example.org"), [], [])
    assert a == b


def test_no_personal_data_reaches_the_body():
    body = thc.case_to_body(_case(assignee="alice@example.org"), org_id=ORG)
    assert "alice@example.org" not in json.dumps(body)
    assert "assignee" not in json.dumps(body)


# --- shapes that crash a careless reader ------------------------------------

def test_custom_fields_is_a_list_not_a_dict():
    """Measured: TheHive returns `customFields: []`. A `.get(...)` written for a
    dict raises on the first real case."""
    body = thc.case_to_body(_case(customFields=[]), org_id=ORG)
    assert body["report_id"]


def test_an_awkward_title_survives():
    """Non-ASCII, a colon and leading whitespace -- what the nsoc-1 canonical
    string rules exist for, and what a merged case's `A / B` title looks like."""
    case = _case(title="  Tŏshkent: qayta ishlangan / Unclassified anomaly")
    body = thc.case_to_body(case, org_id=ORG)
    title = body["classification"]["title"]
    # Trimmed -- leading whitespace is an artefact of data entry, not content --
    # but the non-ASCII characters and the colon are preserved exactly. A `/`
    # in the middle is what TheHive writes when two cases are MERGED.
    assert title == "Tŏshkent: qayta ishlangan / Unclassified anomaly"


def test_a_case_with_no_title_is_refused_loudly():
    with pytest.raises(ValueError, match="no title"):
        thc.case_to_body(_case(title="   "), org_id=ORG)


# --- the incident -> alert link ----------------------------------------------

def test_the_incident_lists_its_alerts_by_their_finding_uid():
    """UzCORE `alerts[]` is the alerts' `finding_info.uid` strings -- for
    TheHive the alert `_id`, exactly what the alert telemetry reports."""
    alert = {"_id": "~61672", "title": "LSASS access", "date": 1788854763842,
             "severity": 4, "tags": ["t1003"], "status": "Imported",
             "stage": "Imported", "caseId": "~4336", "source": "lab-edr"}
    body = thc.case_to_body(_case(), org_id=ORG, alerts=[alert])
    assert body["alerts"] == ["~61672"]
    assert thcommon.alert_to_ocsf(alert)["finding_info"]["uid"] == "~61672"


def test_no_alerts_fetched_means_no_alerts_field():
    assert "alerts" not in thc.case_to_body(_case(), org_id=ORG)


def test_the_report_id_follows_the_uzcore_formula():
    from connector import identity

    body = thc.case_to_body(_case(), org_id=ORG)
    assert body["report_id"] == identity.uzcore_report_id(ORG, "~4336")
    assert body["source_case_id"] == "~4336"


# --- the committed samples ---------------------------------------------------

def test_every_sample_case_validates_against_the_national_schema():
    validator = SchemaValidator(str(ROOT / "connector" / "schemas"))
    for record in _samples():
        body = thc.case_to_body(record["case"], org_id=ORG,
                                observables=record.get("observables"),
                                alerts=record.get("alerts"))
        validator.validate_body("incident_report", body)


def test_the_samples_cover_more_than_one_stage():
    """A fixture that only holds New cases proves nothing about the lifecycle."""
    stages = {r["case"].get("stage") for r in _samples()}
    assert len(stages) >= 3, f"samples cover only {stages}"


# --- guide v1.0.1 alignment ----------------------------------------------------

def test_closed_at_is_never_before_the_case_opened():
    """An analyst-edited endDate before _createdAt would contradict
    detected_at <= opened_at <= closed_at; the SOAR clamps, so does TheHive."""
    case = _case(stage="Closed", status="TruePositive", endDate=1788000000000)
    life = thc.case_to_body(case, org_id=ORG)["lifecycle"]
    assert life["closed_at"] >= life["opened_at"]


def test_the_description_is_scrubbed():
    """Guide §2.4: no IPs or e-mail addresses in classification.description."""
    case = _case(description="Seen from 198.51.100.13, reported by ana@corp.example")
    desc = thc.case_to_body(case, org_id=ORG)["classification"]["description"]
    assert "198.51.100.13" not in desc and "ana@corp.example" not in desc
