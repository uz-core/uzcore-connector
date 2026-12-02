"""Unit tests for the SOAR incident_report adapter: mapping, classification,
timestamps, privacy, idempotency and paging. No network -- `to_finding` never
touches the client, and `collect` is driven by a fake.

The fixtures below are trimmed copies of the two raw-payload shapes the live
SOAR actually produces, plus the two degenerate cases (payload absent, raw alert
absent) that a manually-opened case yields.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from connector.models import RawEvent
from connector.schema import SchemaValidator
from connector import identity
from connector.adapters import lib as adapterlib
from connector.adapters.soar.cases import (SoarIncidentAdapter, _asset_uids, _attacks,
                                    _case_state_fingerprint,
                                    _epoch_ms, _indicators, _normalize_host,
                                    _rsit, _status_id, case_to_body)

REPO = Path(__file__).resolve().parent.parent
ORG = "b3f1c2a4-1d2e-4f56-9abc-1234567890ab"

# --- fixtures: EDR-shape case (OCSF-ish alert under alert_raw_payload) -------
EDR_CASE = {
    "id": "b0691b65-c770-4ca0-9843-25b421c5e9d6",
    "short_id": "CASE-0009",
    "workspace_name": "Default Workspace",
    "summary": "Execution",
    "description": "Unexpected executable written by a system process.",
    "status": "new",
    "priority": "medium",
    "severity": "high",
    "assignee": {"id": "9cea3af4", "email": "analyst@example.org",
                 "role": "basic", "first_name": "Alex", "last_name": "Tier Two"},
    "payload": {
        "alert_id": "e01f9f58-37c9-4d93-983b-d1d7f32f9b8f",
        "alert_score": 7.5,
        "alert_title": "Unusual Executable File Creation by a System Critical Process",
        "alert_source": "UpdiveEDR",
        "alert_severity": "high",
        "alert_raw_payload": {
            "time": 1784892602737,
            "resources": [{"ip": "192.0.2.22", "uid": "a323d2ed",
                           "type": "Device", "hostname": "wks-lab01"}],
            "finding_info": {
                "uid": "eac071bd",
                "title": "Unusual Executable File Creation by a System Critical Process",
                "attacks": [
                    {"tactic": {"uid": "TA0005", "name": "Defense Evasion"},
                     "technique": {"uid": "T1211", "name": "Exploitation for Defense Evasion"}},
                    {"tactic": {"uid": "TA0002", "name": "Execution"},
                     "technique": {"uid": "T1203", "name": "Exploitation for Client Execution"}},
                ],
            },
            "technique_id": "T1211",
            "detection_rule": {"mitre": [{"technique_id": "T1211"}, {"technique_id": "T1068"}]},
        },
    },
    "created_at": "2026-07-24T11:31:02.674954Z",
    "updated_at": "2026-07-24T11:32:04.804120Z",
}

# --- fixtures: SIEM-shape case (naive local detected_at, ECS-ish fields) -----
SIEM_CASE = {
    "id": "81d241ad-efc0-4c4c-8bd7-b04f13acbd11",
    "short_id": "CASE-0007",
    "workspace_name": "Default Workspace",
    "summary": "Lateral movement",
    "description": "Windows lateral movement via service, stage 1.",
    "status": "on_hold",
    "priority": "critical",
    "severity": "medium",
    "assignee": None,
    "payload": {
        "alert_id": "4441e264",
        "alert_score": 2.0,
        "alert_title": "Chain: Windows Lateral Movement via Service",
        "alert_source": "updive-siem",
        "alert_severity": "low",
        "alert_raw_payload": {
            "host": {"ip": ["192.0.2.2"], "name": "SRVDC01.example.local"},
            "user": {"name": "j.doe"},
            "agent": {"name": "SRVDC01"},
            "source": {"ip": "45.33.32.156"},
            "detected_at": "2026-06-29 17:33:01",
            "detection_rule": {
                "mitre": [{"tactic_id": "TA0008", "technique_id": "T1021",
                           "subtechnique_id": "T1021.002"}],
            },
        },
    },
    "created_at": "2026-07-15T10:42:37.098520Z",
    "updated_at": "2026-07-16T05:24:25.370334Z",
}

# --- fixtures: degenerate cases ---------------------------------------------
NO_PAYLOAD_CASE = {
    "id": "618a367f-6cc2-4542-9d63-b8f10a26d275",
    "short_id": "CASE-0004",
    "workspace_name": "Default Workspace",
    "summary": "Privilege escalation attempt",
    "description": "Opened by hand.",
    "status": "closed",
    "priority": "medium",
    "severity": "medium",
    "payload": None,
    "created_at": "2026-07-08T10:43:44.665901Z",
    "updated_at": "2026-07-15T09:14:59.722241Z",
}

MINIMAL_PAYLOAD_CASE = {
    "id": "24af9633-f7d3-4541-896d-18ff7beced33",
    "short_id": "CASE-0003",
    "workspace_name": "Default Workspace",
    "summary": "Ransom action",
    "description": "Encryption behaviour reported by the endpoint tool.",
    "status": "closed",
    "priority": "medium",
    "severity": "critical",
    "payload": {"alert_id": "6b48ec8b", "alert_source": "Test Corp",
                "alert_fingerprint": "edr-test-1783502008781"},
    "created_at": "2026-07-08T09:16:24.000610Z",
    "updated_at": "2026-07-15T09:15:23.787269Z",
}

ALL_CASES = [EDR_CASE, SIEM_CASE, NO_PAYLOAD_CASE, MINIMAL_PAYLOAD_CASE]


class FakeClient:
    """Stands in for SoarClient. `pages` is a list of case-lists; iter_cases
    flattens them the way cursor paging does."""
    def __init__(self, pages):
        self.pages = pages

    def iter_cases(self):
        for page in self.pages:
            for case in page:
                yield case


def _adapter(**kwargs):
    # client=object(): to_finding must never touch the network layer.
    opts = dict(client=object(), org_id=ORG,
                source_system="UpdiveSOAR", tlp="AMBER", tz_offset_hours=5)
    opts.update(kwargs)
    return SoarIncidentAdapter(**opts)


def _body(case, **kwargs):
    opts = dict(org_id=ORG,
                source_system="UpdiveSOAR", tlp="AMBER", tz_offset_hours=5)
    opts.update(kwargs)
    return case_to_body(case, **opts)


# ----------------------------------------------------------- schema contract
@pytest.mark.parametrize("case", ALL_CASES, ids=lambda c: c["short_id"])
def test_every_case_shape_produces_a_valid_payload(case):
    """The load-bearing test: whatever the SOAR hands us must validate at the
    edge, including the manually-opened cases with no alert behind them."""
    finding = _adapter().to_finding(RawEvent(source_id=case["id"], data=case))
    SchemaValidator(REPO / "connector" / "schemas").validate_payload(finding.to_payload())


def test_committed_sample_file_validates():
    cases = json.loads((REPO / "examples" / "soar-cases.sample.json").read_text(encoding="utf-8"))
    validator = SchemaValidator(REPO / "connector" / "schemas")
    adapter = _adapter()
    for case in cases:
        validator.validate_payload(
            adapter.to_finding(RawEvent(source_id=case["id"], data=case)).to_payload())


def test_tenant_id_never_appears():
    """Invariant #1: the platform derives tenancy from the credential."""
    payload = _adapter().to_finding(RawEvent(source_id=EDR_CASE["id"], data=EDR_CASE)).to_payload()
    assert "tenant_id" not in payload
    assert "tenant_id" not in payload["body"]


def test_assignee_pii_never_leaves_the_org():
    """The platform's own spec requires a team, never an individual. The case
    carries a real person's name and email; none of it may be reported."""
    payload = _adapter().to_finding(RawEvent(source_id=EDR_CASE["id"], data=EDR_CASE)).to_payload()
    blob = json.dumps(payload)
    for pii in ("analyst@example.org", "Alex", "Tier Two", "assignee", "9cea3af4"):
        assert pii not in blob


def test_there_is_no_sender_or_org_id_inside_the_item():
    """UzCORE: the data owner is the REQUEST envelope's org_id, once; the sender
    is the signing x-org-id. Either inside an incident item is a 422 (§2.7)."""
    body = _body(EDR_CASE)
    assert "org_id" not in body and "sender_id" not in body
    assert "telemetry_type" not in body


# ----------------------------------------------------------- identity + idempotency
def test_idempotency_key_is_stable_across_recollection():
    adapter = _adapter()
    k1 = adapter.to_finding(RawEvent(EDR_CASE["id"], EDR_CASE)).idempotency_key
    k2 = adapter.to_finding(RawEvent(EDR_CASE["id"], copy.deepcopy(EDR_CASE))).idempotency_key
    assert k1 == k2


def test_idempotency_key_changes_on_update_but_report_id_does_not():
    """The whole lifecycle model rests on this: an updated case must be a new
    delivery (new key) that the platform still recognises as the same incident
    (same report_id)."""
    adapter = _adapter()
    original = adapter.to_finding(RawEvent(EDR_CASE["id"], EDR_CASE))

    updated_case = copy.deepcopy(EDR_CASE)
    updated_case["status"] = "contained"
    updated_case["updated_at"] = "2026-07-26T09:00:00.000000Z"
    updated = adapter.to_finding(RawEvent(EDR_CASE["id"], updated_case))

    assert updated.idempotency_key != original.idempotency_key
    assert updated.body["report_id"] == original.body["report_id"] == \
        identity.uzcore_report_id(ORG, EDR_CASE["id"])
    # An update is NOT a related report: `related_report_ids` names OTHER
    # incidents only, and the case's own id there is a 422 (§2.7).
    assert "related_report_ids" not in updated.body


# ------------------------------------------------- the state fingerprint (safety net)
# The SOAR does bump updated_at, so the fingerprint exists for the case where it
# does NOT -- a severity corrected in place, a bulk status flip, a workspace
# rename. Every test below FREEZES updated_at, so only the fingerprint can tell
# the two collections apart.

def _key_with(**changes):
    case = copy.deepcopy(EDR_CASE)
    for path, value in changes.items():
        target, _, leaf = path.rpartition(".")
        node = case
        for part in target.split("."):
            if part:
                node = node[part]
        node[leaf] = value
    assert case["updated_at"] == EDR_CASE["updated_at"], "the test must not move updated_at"
    return _adapter().to_finding(RawEvent(case["id"], case)).idempotency_key


BASE_KEY_INPUTS = {
    "status": "contained",
    "severity": "critical",
    "summary": "Execution (retitled by the analyst)",
    "description": "Corrected after triage.",
}


@pytest.mark.parametrize("field,value", sorted(BASE_KEY_INPUTS.items()))
def test_material_change_with_frozen_updated_at_still_redelivers(field, value):
    """Each of these changes the emitted body, so it MUST produce a new key --
    otherwise the outbox swallows the correction and it is never reported
    (invariant #7)."""
    baseline = _adapter().to_finding(RawEvent(EDR_CASE["id"], EDR_CASE)).idempotency_key
    assert _key_with(**{field: value}) != baseline


def test_payload_fallbacks_are_material_only_when_they_are_used():
    """alert_title/alert_severity are fallbacks behind the case's own summary and
    severity. Changing one while the case field wins changes no byte of the body,
    so it must NOT re-deliver; changing one the body actually reads must."""
    shadowed = copy.deepcopy(EDR_CASE)                      # summary + severity present
    shadowed["payload"]["alert_title"] = "A different alert title"
    shadowed["payload"]["alert_severity"] = "low"
    assert _case_state_fingerprint(shadowed) == _case_state_fingerprint(EDR_CASE)

    bare = copy.deepcopy(EDR_CASE)                          # now the fallbacks are load-bearing
    bare.pop("summary")
    bare.pop("severity")
    changed = copy.deepcopy(bare)
    changed["payload"]["alert_title"] = "A different alert title"
    changed["payload"]["alert_severity"] = "low"
    assert _case_state_fingerprint(changed) != _case_state_fingerprint(bare)


def test_raw_payload_changes_with_frozen_updated_at_still_redeliver():
    """The raw alert feeds MITRE, assets and indicators into the body, so a
    change there is material too."""
    baseline = _adapter().to_finding(RawEvent(EDR_CASE["id"], EDR_CASE)).idempotency_key
    moved_host = copy.deepcopy(EDR_CASE)
    moved_host["payload"]["alert_raw_payload"]["resources"][0]["hostname"] = "wks-lab99"
    assert _adapter().to_finding(
        RawEvent(EDR_CASE["id"], moved_host)).idempotency_key != baseline


NON_MATERIAL = {
    "assignee reassigned": lambda c: c.update(
        {"assignee": {"id": "other", "email": "someone.else@example.org",
                      "first_name": "Sam", "last_name": "Other"}}),
    "unmapped extra field": lambda c: c.update({"notification_count": 17}),
    # No longer in the body: workspace (assignee_team), confidence, priority.
    "workspace renamed": lambda c: c.update({"workspace_name": "SOC Tier 2"}),
    "alert score moved": lambda c: c["payload"].update({"alert_score": 2.0}),
    "priority changed": lambda c: c.update({"priority": "critical"}),
}


@pytest.mark.parametrize("label", sorted(NON_MATERIAL))
def test_non_material_change_does_not_redeliver(label):
    """A field that reaches no part of the body must not mint a new key, or the
    connector re-sends every case on every poll forever."""
    case = copy.deepcopy(EDR_CASE)
    NON_MATERIAL[label](case)
    baseline = _adapter().to_finding(RawEvent(EDR_CASE["id"], EDR_CASE)).idempotency_key
    assert _adapter().to_finding(RawEvent(case["id"], case)).idempotency_key == baseline


def test_fingerprint_ordering_is_not_material():
    """Raw-alert collections arrive in whatever order the source serialized
    them; an order-sensitive hash would re-deliver every case every cycle."""
    reordered = copy.deepcopy(EDR_CASE)
    attacks = reordered["payload"]["alert_raw_payload"]["finding_info"]["attacks"]
    attacks.reverse()
    assert _case_state_fingerprint(reordered) == _case_state_fingerprint(EDR_CASE)


def test_fingerprint_never_sees_the_assignee():
    """PII is banned from the body and must not be hashed either: the key
    travels on the wire, and a sha256 over a real name is a rainbow-table
    target."""
    anonymous = copy.deepcopy(EDR_CASE)
    anonymous.pop("assignee")
    assert _case_state_fingerprint(anonymous) == _case_state_fingerprint(EDR_CASE)


def test_fingerprint_is_stable_across_recollection():
    assert _case_state_fingerprint(copy.deepcopy(EDR_CASE)) == _case_state_fingerprint(EDR_CASE)


def test_fingerprint_tolerates_a_case_with_no_payload():
    assert _case_state_fingerprint(NO_PAYLOAD_CASE)


def test_report_id_survives_every_fingerprint_change():
    """New key, same incident: the platform must still recognise the update as
    the same report."""
    case = copy.deepcopy(EDR_CASE)
    case["status"] = "contained"
    finding = _adapter().to_finding(RawEvent(case["id"], case))
    assert finding.body["report_id"] == identity.uzcore_report_id(ORG, EDR_CASE["id"])


def test_the_uzcore_key_epoch_moves_every_case_key_once():
    """`uzcore-1` is folded into every case key, deliberately: the move to the
    UzCORE 1.0 shape re-sends each case once (docs/decisions.md M17)."""
    from connector.models import stable_idempotency_key
    from connector.adapters.soar import cases as soar_cases

    key = _adapter().to_finding(RawEvent(EDR_CASE["id"], EDR_CASE)).idempotency_key
    pre_uzcore = stable_idempotency_key("soar", EDR_CASE["id"], EDR_CASE["updated_at"],
                                        soar_cases._case_state_fingerprint(EDR_CASE))
    assert key != pre_uzcore
    assert soar_cases._KEY_EPOCH == "uzcore-1"


def test_idempotency_key_differs_across_cases():
    adapter = _adapter()
    keys = {adapter.to_finding(RawEvent(c["id"], c)).idempotency_key for c in ALL_CASES}
    assert len(keys) == len(ALL_CASES)


def test_observed_at_tracks_the_update_time():
    finding = _adapter().to_finding(RawEvent(EDR_CASE["id"], EDR_CASE))
    assert finding.observed_at == EDR_CASE["updated_at"]


def test_report_id_follows_the_uzcore_formula_over_the_case_uuid():
    """§1.5: uuid5(UzCORE_NS, lower(org_id)|source_case_id). The source case id
    is the SOAR's case uuid -- stable for life, and the value a merged case's
    `merged_into_case_id` names."""
    body = _body(EDR_CASE)
    assert body["source_case_id"] == EDR_CASE["id"]
    assert body["report_id"] == identity.uzcore_report_id(ORG, EDR_CASE["id"])


# ----------------------------------------------------------- lifecycle status_id
def test_a_closed_case_carries_status_5_and_its_close_time():
    life = _body(NO_PAYLOAD_CASE)["lifecycle"]
    assert life["status_id"] == 5
    assert life["closed_at"] == life["updated_at"]
    assert life["time_to_resolve_sec"] > 0


def test_an_open_case_omits_closed_at():
    """Not null: the live backend types closed_at string-only and 422s a null
    (the UzCORE schema allows both); omitted is valid under both."""
    assert "closed_at" not in _body(EDR_CASE)["lifecycle"]


def test_unknown_soar_status_falls_back_to_in_progress_not_dropped():
    """UzCORE has no Unknown status (0 and 99 are 422s); a case nobody can
    classify is, operationally, being worked."""
    case = copy.deepcopy(EDR_CASE)
    case["status"] = "escalated_to_vendor"
    assert _body(case)["lifecycle"]["status_id"] == 2


def test_on_hold_is_on_hold():
    """UzCORE has an On Hold (3); it used to be folded into in_progress."""
    assert _body(SIEM_CASE)["lifecycle"]["status_id"] == 3


@pytest.mark.parametrize("soar,expected", [
    ("new", 1), ("open", 1), ("in_progress", 2), ("contained", 2), ("eradicated", 2),
    ("on_hold", 3), ("resolved", 4), ("closed", 5)])
def test_status_table(soar, expected):
    assert _status_id(soar) == expected


@pytest.mark.parametrize("soar,containment", [("contained", "contained"),
                                              ("eradicated", "eradicated")])
def test_a_nist_phase_is_reported_as_containment_not_as_status(soar, containment):
    """`status_id` is the workflow; `containment_status` the technical state
    (guide B.7). Contain/Eradicate are In Progress plus a containment."""
    case = copy.deepcopy(EDR_CASE)
    case["status"] = soar
    body = _body(case)
    assert body["lifecycle"]["status_id"] == 2
    assert body["response"]["containment_status"] == containment


# ----------------------------------------------------------- timestamps
def test_epoch_ms_accepts_iso_with_z():
    assert _epoch_ms("2026-07-24T11:31:02.674954Z") == 1784892662674


def test_epoch_ms_passes_through_existing_epoch_ms():
    assert _epoch_ms(1784892602737) == 1784892602737


def test_naive_timestamps_are_read_as_local_not_utc():
    """The SIEM writes local wall-clock time. Reading it as UTC would misplace
    every SIEM-sourced incident by the offset on the national timeline."""
    assert _epoch_ms("2026-06-29 17:33:01", 5) == _epoch_ms("2026-06-29T12:33:01Z")


def test_epoch_ms_rejects_garbage():
    assert _epoch_ms("not a timestamp") is None
    assert _epoch_ms(None) is None
    assert _epoch_ms(True) is None


def test_detected_at_prefers_the_alert_over_the_case():
    body = _body(EDR_CASE)
    lifecycle = body["lifecycle"]
    assert lifecycle["detected_at"] == adapterlib.iso_z(1784892602737)   # raw alert `time`
    assert lifecycle["opened_at"] == adapterlib.iso_z(_epoch_ms(EDR_CASE["created_at"]))
    assert lifecycle["detected_at"] < lifecycle["opened_at"]
    # No activity trail -> no MTTA. Detection -> case open (59 s here) is an
    # estimate, and guide §2.4 says to leave time_to_* empty rather than guess.
    assert "time_to_acknowledge_sec" not in lifecycle


def test_every_lifecycle_time_is_iso_utc_with_z():
    """UzCORE §1.4: incidents carry ISO-8601 UTC with `Z`, never epoch ms and
    never `+05:00` (the trend charts would shift five hours)."""
    for case in ALL_CASES:
        life = _body(case)["lifecycle"]
        for key in ("detected_at", "opened_at", "updated_at"):
            assert isinstance(life[key], str) and life[key].endswith("Z")


def test_detected_at_falls_back_to_case_open_when_no_alert():
    lifecycle = _body(NO_PAYLOAD_CASE)["lifecycle"]
    assert lifecycle["detected_at"] == lifecycle["opened_at"]


def test_siem_naive_detected_at_is_converted():
    lifecycle = _body(SIEM_CASE)["lifecycle"]
    assert lifecycle["detected_at"] == "2026-06-29T12:33:01Z"


def test_unparseable_case_timestamps_are_rejected_not_shipped():
    case = copy.deepcopy(EDR_CASE)
    case["created_at"] = "yesterday-ish"
    with pytest.raises(ValueError):
        _body(case)


# ----------------------------------------------------------- MITRE + classification
def test_mitre_extracted_from_edr_shape():
    techniques, tactics = _attacks(EDR_CASE["payload"]["alert_raw_payload"])
    assert techniques == ["T1211", "T1203", "T1068"]     # attacks[], then detection_rule
    assert tactics == ["TA0005", "TA0002"]


def test_mitre_extracted_from_siem_shape_including_subtechnique():
    techniques, tactics = _attacks(SIEM_CASE["payload"]["alert_raw_payload"])
    assert techniques == ["T1021", "T1021.002"]
    assert tactics == ["TA0008"]


def test_malformed_technique_ids_are_filtered_out():
    raw = {"detection_rule": {"mitre": [{"technique_id": "TA0002"},
                                        {"technique_id": "not-a-technique"},
                                        {"technique_id": "T1486"}]}}
    techniques, _ = _attacks(raw)
    assert techniques == ["T1486"]


def test_rsit_prefers_mitre_over_title_keywords():
    # Title says "Execution"; the techniques say exploitation. IDs win.
    body = _body(EDR_CASE)
    assert body["classification"]["event_category"] == "intrusion_attempts"
    assert body["classification"]["event_type"] == "exploit"


def test_rsit_falls_back_to_title_keywords_without_mitre():
    body = _body(MINIMAL_PAYLOAD_CASE)               # "Ransom action" / "Encryption behaviour"
    assert body["classification"]["event_category"] == "malicious_code"
    assert body["classification"]["event_type"] == "infected_system"


def test_rsit_last_resort_is_other():
    assert _rsit([], [], "something entirely unremarkable") == ("other", "other")


def test_lateral_movement_classified_as_an_intrusion():
    body = _body(SIEM_CASE)
    assert body["classification"]["event_category"] == "intrusions"
    assert "attack_vector" not in body["technical"]


def test_mitre_is_nested_tactic_technique_sub_technique():
    """The source pairs T1021.002 with TA0008, so it sits under that tactic as
    a sub-technique of T1021 -- never as a bare technique (§2.4.7)."""
    assert _body(SIEM_CASE)["technical"]["mitre_attacks"] == [
        {"tactic": {"uid": "TA0008"},
         "techniques": [{"uid": "T1021", "sub_techniques": [{"uid": "T1021.002"}]}]}]


def test_a_technique_the_source_gives_no_tactic_takes_the_tables():
    """T1068 arrives with no tactic; ATT&CK puts it under Privilege
    Escalation, and no technique is ever sent without one."""
    groups = _body(EDR_CASE)["technical"]["mitre_attacks"]
    by_tactic = {g["tactic"]["uid"]: {t["uid"] for t in g["techniques"]} for g in groups}
    assert by_tactic["TA0005"] >= {"T1211"}
    assert by_tactic["TA0002"] >= {"T1203"}
    assert "T1068" in by_tactic["TA0004"]
    assert all(g["techniques"] for g in groups)


def test_there_is_no_kill_chain_any_more():
    """UzCORE drops Lockheed kill-chain entirely: the tactic says the same,
    more precisely (§2.4.7)."""
    assert "kill_chain_phase" not in json.dumps([_body(c) for c in ALL_CASES])


@pytest.mark.parametrize("soar,expected", [
    ("critical", 5), ("high", 4), ("medium", 3), ("low", 2), ("informational", 1),
    ("fatal", 5), ("catastrophic", 0)])
def test_severity_is_a_uzcore_severity_id(soar, expected):
    """One scale for alerts and incidents (B.1). A word the SOAR invents is
    Unknown (0) -- reported honestly, not guessed as medium."""
    case = copy.deepcopy(EDR_CASE)
    case["severity"] = soar
    assert _body(case)["classification"]["severity_id"] == expected


def test_confidence_and_priority_are_gone():
    cls = _body(EDR_CASE)["classification"]
    assert "confidence" not in cls and "priority" not in cls and "severity" not in cls


def test_title_is_truncated_to_the_platform_limit():
    case = copy.deepcopy(EDR_CASE)
    case["summary"] = "x" * 400
    body = _body(case)
    assert len(body["classification"]["title"]) == 120
    SchemaValidator(REPO / "connector" / "schemas").validate_payload(
        _adapter().to_finding(RawEvent(case["id"], case)).to_payload())


def test_case_without_any_title_is_rejected():
    case = copy.deepcopy(NO_PAYLOAD_CASE)
    case["summary"] = "   "
    with pytest.raises(ValueError):
        _body(case)


# ----------------------------------------------------------- assets + indicators
def test_asset_uids_normalized_to_short_lowercase_hostname():
    assert _normalize_host("SRVDC01.example.local") == "srvdc01"
    assert _asset_uids(SIEM_CASE["payload"]["alert_raw_payload"]) == ["srvdc01"]
    assert _asset_uids(EDR_CASE["payload"]["alert_raw_payload"]) == ["wks-lab01"]


def test_affected_asset_uids_are_the_join_keys():
    technical = _body(EDR_CASE)["technical"]
    assert technical["affected_asset_uids"] == ["wks-lab01"]
    assert "affected_asset_count" not in technical


def test_indicators_typed_and_deduped_no_guessed_role():
    indicators = _indicators(SIEM_CASE["payload"]["alert_raw_payload"])
    # source.ip only: host.ip (192.0.2.2) is the victim, not an IOC (App. C.1).
    assert indicators == [{"type": "ipv4", "value": "45.33.32.156"}]
    assert all("role" not in i for i in indicators)


def test_a_victims_public_ip_is_not_an_indicator():
    """Guide Appendix C.1: "Entity != IOC. Exclude the victim host." A public
    victim address would read as a cross-organisation campaign IOC."""
    raw = {"resources": [{"ip": "203.0.113.7"}], "host": {"ip": ["198.51.100.9"]},
           "source": {"ip": "45.33.32.156"}}
    assert _indicators(raw) == [{"type": "ipv4", "value": "45.33.32.156"}]


def test_the_description_is_scrubbed_like_the_closing_note():
    """Guide §2.4: no IPs or e-mail addresses in classification.description."""
    case = {**SIEM_CASE, "description": "Beacon from 192.0.2.2 reported by bob@corp.example"}
    desc = _body(case)["classification"]["description"]
    assert "192.0.2.2" not in desc and "bob@corp.example" not in desc
    assert "[ip]" in desc and "[email]" in desc


def test_internal_addresses_never_reach_the_body():
    """§2.4.7: RFC 1918 indicators are not sent."""
    assert _body(SIEM_CASE)["technical"]["indicators"] == [
        {"type": "ipv4", "value": "45.33.32.156"}]


def test_non_ip_indicator_values_are_skipped():
    assert _indicators({"source": {"ip": "not-an-ip"}}) == []


def test_technical_always_carries_its_two_required_lists():
    """`affected_asset_uids` and `indicators` are required in `technical`
    (an empty list is allowed when the source has nothing)."""
    technical = _body(NO_PAYLOAD_CASE)["technical"]
    assert technical == {"affected_asset_uids": [], "indicators": []}


def test_impact_and_containment_are_never_fabricated():
    """No source data exists for these; inventing them would corrupt national
    metrics, so they must stay absent."""
    for case in ALL_CASES:
        body = _body(case)
        assert "impact" not in body
        assert "containment_status" not in body.get("response", {})


# ----------------------------------------------------------- collect / paging
def test_collect_flattens_pages():
    adapter = _adapter(client=FakeClient([[EDR_CASE, SIEM_CASE], [NO_PAYLOAD_CASE]]))
    events = list(adapter.collect(None))
    assert [e.source_id for e in events] == [EDR_CASE["id"], SIEM_CASE["id"], NO_PAYLOAD_CASE["id"]]


def test_collect_filters_on_updated_at_not_created_at():
    """A case opened long ago but touched today must still be collected -- the
    API orders by created_at, so filtering on the wrong field loses updates."""
    adapter = _adapter(client=FakeClient([ALL_CASES]))
    kept = [e.data["short_id"] for e in adapter.collect("2026-07-16T00:00:00Z")]
    # CASE-0007 was created 2026-07-15 but updated 2026-07-16T05:24 -> kept.
    assert kept == ["CASE-0009", "CASE-0007"]


def test_collect_keeps_a_case_updated_exactly_at_the_watermark():
    """The watermark is set to the highest updated_at we saw, so a <= filter
    would drop a second case updated in that same millisecond, forever. Dedup
    absorbs the re-yield; a lost case is unrecoverable."""
    adapter = _adapter(client=FakeClient([ALL_CASES]))
    kept = [e.data["short_id"] for e in adapter.collect(EDR_CASE["updated_at"])]
    assert "CASE-0009" in kept


def test_collect_with_no_since_returns_everything():
    adapter = _adapter(client=FakeClient([ALL_CASES]))
    assert len(list(adapter.collect(None))) == len(ALL_CASES)


def test_collect_skips_cases_without_an_id():
    adapter = _adapter(client=FakeClient([[{"short_id": "CASE-X", "summary": "no id"}, EDR_CASE]]))
    assert [e.source_id for e in adapter.collect(None)] == [EDR_CASE["id"]]


def test_adapter_requires_an_org_id():
    with pytest.raises(ValueError):
        SoarIncidentAdapter(client=object(), org_id="")


# --- a slow page --------------------------------------------------------------
# The case scan is all-or-nothing, so one timed-out page of `/cases/detailed`
# costs every case, every cycle, while alerts keep flowing. The error has to say
# where it stopped and what to change -- and stay a requests exception, which
# scripts/soar_discover.py catches.

def test_a_timed_out_page_names_the_page_and_the_remedy():
    import requests
    from connector.adapters.soar.client import SoarClient

    class _Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"items": [{"id": "a"}, {"id": "b"}], "next_cursor": "c2", "has_more": True}

    class _Session:
        calls = 0

        def get(self, url, params=None, timeout=None):
            _Session.calls += 1
            if _Session.calls == 2:
                raise requests.ReadTimeout("read timed out")
            return _Resp()

    client = SoarClient("http://soar/api/organization/cases/detailed", "k", timeout=30.0)
    client._session = _Session()
    with pytest.raises(requests.ReadTimeout) as exc:
        list(client.iter_cases())
    msg = str(exc.value)
    assert "page 2" in msg and "after 2 item(s)" in msg
    assert "Request timeout" in msg and "Page size" in msg
