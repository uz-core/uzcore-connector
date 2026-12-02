"""The UzCORE 1.0 contract, checked against the OFFICIAL files.

The platform publishes its guide and three JSON Schemas at `SOURCE_URL`. The
connector vendors those schemas into `connector/schemas/` and validates every
item against them by `$ref`. These tests pin the vendored copies to the
published bytes (by SHA-256, so no network) and run the connector's real
output -- assembled into the request the transport would send -- through them.
`scripts/uzcore_schema_check.py` re-fetches the site and compares.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from connector import identity
from connector.adapters import lib as adapterlib
from connector.core.transport import build_request

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "connector" / "schemas"
SOURCE_URL = "https://rakhmatillo.github.io/uzcore-docs/schemas/1.2.0/"
ORG = "b3f1c2a4-1d2e-4f56-9abc-1234567890ab"

VENDORED = {
    "alert.schema.json": "uzcore.alert.schema.json",
    "incident-report.schema.json": "uzcore.incident-report.schema.json",
    "asset-inventory.schema.json": "uzcore.asset-inventory.schema.json",
}

# SHA-256 of the files published at SOURCE_URL (UzCORE docs v1.2.0, 2026-11-02; 1.1.0 and 1.2.0 changed only alert).
PUBLISHED_SHA256 = {
    "alert.schema.json":
        "83d67f3fb95b6ab41385763451e5a1c222edadb7130e5e5d054c6c1ff552922d",
    "incident-report.schema.json":
        "b71bc2c007cbf65ca96c8830b1e7ce595ae648c2ebf7d4e348f5f7b9ce7f965c",
    "asset-inventory.schema.json":
        "663bb0415de50ad063608228c59ba6d81d16d1022283baac91d1b6808adc5c36",
}


def _strip_desc(bodies):
    out = json.loads(json.dumps(bodies))
    for b in out:
        b["finding_info"].pop("desc", None)
    return out


def _official(name):
    return Draft202012Validator(json.loads(
        (SCHEMAS / VENDORED[name]).read_text(encoding="utf-8")))


def _assert_valid(validator, doc):
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"/{'/'.join(map(str, e.path))}: {e.message}"
                                 for e in errors[:10])


# --- the vendored copies are the official files ------------------------------

@pytest.mark.parametrize("official,vendored", sorted(VENDORED.items()))
def test_the_vendored_schema_is_byte_identical_to_the_published_one(official, vendored):
    """A hand-edited copy would let the connector validate against something
    the platform never published. Replace the file from SOURCE_URL and update
    the hash together, never one."""
    digest = hashlib.sha256((SCHEMAS / vendored).read_bytes()).hexdigest()
    assert digest == PUBLISHED_SHA256[official], \
        f"{vendored} differs from {SOURCE_URL}{official}"


def test_the_schemas_directory_holds_only_the_published_files():
    """`connector/schemas/` is the published contract and nothing else. The
    connector's own outbox-row envelope lives in `connector/schema.py`, and row
    bodies are checked by JSON pointer into these files -- so a local schema
    here would be something the platform never published."""
    assert sorted(p.name for p in SCHEMAS.glob("*")) == sorted(VENDORED.values())


# --- report_id (guide §1.5) ----------------------------------------------------

def test_report_id_matches_the_guides_worked_examples():
    assert identity.uzcore_report_id(ORG, "CASE-2026-0441") == \
        "8f339179-64ae-5763-99ab-2a0c6562203e"
    assert identity.uzcore_report_id(ORG, "CASE-2026-0442") == \
        "99a3488d-1523-5499-85e7-afa2a6595466"


def test_report_id_normalisation_rules():
    """§1.5.2: the org id is lowercased and stripped; the case id ONLY stripped."""
    assert identity.uzcore_report_id(f"  {ORG.upper()} ", " CASE-2026-0441 ") == \
        identity.uzcore_report_id(ORG, "CASE-2026-0441")
    assert identity.uzcore_report_id(ORG, "case-2026-0441") != \
        identity.uzcore_report_id(ORG, "CASE-2026-0441")


# --- RSIT: every table row satisfies the schema's category -> type rule -------

def _schema_rsit_pairs():
    doc = json.loads((SCHEMAS / VENDORED["incident-report.schema.json"])
                     .read_text(encoding="utf-8"))
    cls = doc["properties"]["incidents"]["items"]["properties"]["classification"]
    return {rule["if"]["properties"]["event_category"]["const"]:
            tuple(rule["then"]["properties"]["event_type"]["enum"])
            for rule in cls["allOf"]}


def test_the_rsit_catalogue_is_the_schemas():
    assert adapterlib.RSIT_TYPES == _schema_rsit_pairs()


@pytest.mark.parametrize("techniques,tactics,expected", [
    (["T1486"], ["TA0040"], ("malicious_code", "infected_system")),
    (["T1110", "T1110.001"], ["TA0006"], ("intrusion_attempts", "brute_force")),
    (["T1190"], ["TA0001"], ("intrusions", "application_compromise")),
])
def test_rsit_follows_the_guides_worked_examples(techniques, tactics, expected):
    """Appendix A.1. T1190 under TA0001 was filed as fraud/phishing because the
    phishing row matched the tactic before the T1190 row was reached."""
    assert adapterlib.rsit(techniques, tactics) == expected


def test_initial_access_alone_is_not_phishing():
    assert adapterlib.rsit([], ["TA0001"]) != ("fraud", "phishing")


def _all_rsit_rows():
    from connector.adapters.copilot.cases import _RSIT_BY_KEYWORD as copilot_rows

    rows = [(c, t) for _, c, t in adapterlib.RSIT_BY_ATTACK]
    rows += [(c, t) for _, c, t in adapterlib.RSIT_BY_KEYWORD]
    rows += [(c, t) for _, c, t in copilot_rows]
    return sorted(set(rows + [("other", "other")]))


@pytest.mark.parametrize("category,event_type", _all_rsit_rows())
def test_every_rsit_table_row_is_a_valid_pair(category, event_type):
    """A typo here would 422 every case it classifies."""
    assert event_type in _schema_rsit_pairs()[category]


# --- MITRE ----------------------------------------------------------------------

def test_the_attack_table_covers_exactly_the_contracts_tactics():
    """UzCORE Appendix B.9 lists 14 Enterprise tactics; the packaged table is
    pinned to the ATT&CK release with that same set."""
    tactics = {t for ts in adapterlib._attack_table().values() for t in ts}
    assert tactics == {tid for tid, _ in adapterlib.TACTICS}


def test_mitre_attacks_rules():
    """§2.4.7: every technique under a tactic; sub-techniques under their
    parent; no duplicates at any level; a tactic never sent empty."""
    got = adapterlib.mitre_attacks([
        ("T1110.001", None), ("T1110.001", "TA0006"), ("T1110.003", None),
        ("T1078", "TA0001"),            # the source says which tactic
        (None, "TA0040"),               # a tactic alone: a hint, never an entry
        ("not-a-technique", "TA0002"),
    ])
    assert got == [
        {"tactic": {"uid": "TA0001"}, "techniques": [{"uid": "T1078"}]},
        {"tactic": {"uid": "TA0006"},
         "techniques": [{"uid": "T1110", "sub_techniques": [{"uid": "T1110.001"},
                                                             {"uid": "T1110.003"}]}]},
    ]


def test_a_tactic_the_source_mentions_narrows_the_tables_choice():
    """T1078 belongs to four tactics; if the case names one of them, that one."""
    got = adapterlib.mitre_attacks([("T1078", None), (None, "TA0003")])
    assert got == [{"tactic": {"uid": "TA0003"}, "techniques": [{"uid": "T1078"}]}]
    every = adapterlib.mitre_attacks([("T1078", None)])
    assert [g["tactic"]["uid"] for g in every] == ["TA0001", "TA0003", "TA0004", "TA0005"]


# --- shared normalisers -----------------------------------------------------

@pytest.mark.parametrize("kind,value,expected", [
    ("ip", "45.33.32.156", {"type": "ipv4", "value": "45.33.32.156"}),
    ("ipv4", "192.0.2.1", None),                         # RFC 1918
    ("ip", "192.0.2.21", None),
    ("ip", "2001:4860:4860::8888", {"type": "ipv6", "value": "2001:4860:4860::8888"}),
    ("domain", "Evil[.]Example.COM", {"type": "domain", "value": "evil.example.com"}),
    ("url", "hxxp://evil.example/p", {"type": "url", "value": "http://evil.example/p"}),
    ("sha256", "A" * 64, {"type": "sha256", "value": "a" * 64}),
    ("email_address", "X@Y.Z", {"type": "email", "value": "x@y.z"}),
    ("hostname", "web014", {"type": "domain", "value": "web014"}),
    ("cookie", "x", None),                               # not an indicator type
])
def test_indicator_normalisation(kind, value, expected):
    assert adapterlib.indicator(kind, value) == expected


@pytest.mark.parametrize("value,expected", [
    (1786594364512, "2026-08-13T04:12:44.512Z"),
    (1786594364000, "2026-08-13T04:12:44Z"),
    (None, None), ("2026-08-13", None),
])
def test_iso_z(value, expected):
    assert adapterlib.iso_z(value) == expected


@pytest.mark.parametrize("name,expected", [
    ("Ubuntu 22.04", 200), ("Red Hat Enterprise Linux 9", 200), ("Android 14", 201),
    ("Microsoft Windows Server 2022", 100), ("macOS 14", 300), ("iOS 17", 301),
    ("FreeBSD 14", 99), ("BIOS thing", 0), (None, None),
])
def test_os_type_id_never_calls_linux_android(name, expected):
    assert adapterlib.os_type_id(name) == expected


# --- the wire request, against the UNMODIFIED official files -----------------

def _items(name):
    raw = json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))
    return raw if isinstance(raw, list) else raw.get("items") or raw.get("alerts") or raw


def test_incident_requests_validate_against_the_official_file():
    from connector.adapters.copilot.cases import case_to_body as copilot_case
    from connector.adapters.soar.cases import case_to_body as soar_case
    from connector.adapters.thehive.cases import case_to_body as thehive_case

    bodies = [soar_case(c, org_id=ORG, source_system="UpdiveSOAR", tlp="AMBER",
                        tz_offset_hours=5)
              for name in ("soar-cases.sample.json", "soar-cases-detailed.sample.json")
              for c in _items(name)]
    bodies += [thehive_case(r["case"], org_id=ORG, observables=r["observables"],
                            alerts=r["alerts"]) for r in _items("thehive-cases.sample.json")]
    bodies += [copilot_case(c, org_id=ORG, source_system="CoPilot", tlp="AMBER",
                            tz_offset_hours=5) for c in _items("copilot-cases.sample.json")]
    validator = _official("incident-report.schema.json")
    # One case per request, exactly as the transport sends them...
    for body in bodies:
        _assert_valid(validator, build_request("incident_report", ORG, [body]))
    # ...and the contract's 200-per-request ceiling holds for a full batch too.
    _assert_valid(validator, build_request("incident_report", ORG, bodies[:200]))


def _alert_bodies():
    """Alert bodies from the built-in samples, as the adapters produce them."""
    from connector.adapters.siem.alerts import alert_to_ocsf as siem
    from connector.adapters.soar.common import alert_to_ocsf as soar
    from connector.adapters.wazuh.alerts import alert_to_ocsf as wazuh

    hits = json.loads((ROOT / "examples" / "wazuh-alerts.sample.json").read_text())
    bodies = [wazuh(h, tz_offset_hours=5) for h in hits]
    bodies += [soar(a, tz_offset_hours=5) for a in _items("soar-alerts.sample.json")]
    bodies += [siem(a) for a in _items("siem-alerts.sample.json")]
    return bodies


def test_alert_requests_validate_against_the_official_file():
    # The ONLY difference from the published UzCORE file is the platform
    # extension (finding_info.desc). Without it, the bodies must still be
    # valid against the file exactly as published.
    _assert_valid(_official("alert.schema.json"),
                  build_request("alert", ORG, _strip_desc(_alert_bodies())))


def test_alert_requests_validate_with_the_platform_extension():
    # What actually goes on the wire, desc included, against the published
    # file plus connector.schema._PLATFORM_EXTENSIONS.
    from connector.schema import read_schema

    bodies = _alert_bodies()
    assert any("desc" in b["finding_info"] for b in bodies), \
        "no sample alert carries a desc, so this test proves nothing"
    validator = Draft202012Validator(read_schema(SCHEMAS / "uzcore.alert.schema.json"))
    _assert_valid(validator, build_request("alert", ORG, bodies))


def test_no_alert_sends_the_old_description_name():
    # nsoc-backend#36: OCSF names it finding_info.desc. The platform accepts
    # the old name only during the switch -- nothing may still send it.
    assert not [b["finding_info"]["uid"] for b in _alert_bodies()
                if "description" in b["finding_info"]]


def test_asset_requests_validate_against_the_official_file():
    from connector.adapters.siem.assets import SiemAssetAdapter
    from connector.adapters.wazuh.assets import WazuhAssetInventoryAdapter
    from connector.models import RawEvent

    validator = _official("asset-inventory.schema.json")
    wazuh = json.loads((ROOT / "examples" / "wazuh-inventory.sample.json").read_text())
    body = WazuhAssetInventoryAdapter(object(), subject_org_id=ORG).to_finding(
        RawEvent("d", {"collected_at": "2026-08-13T02:00:00Z",
                       "agents": wazuh["agents"]})).body
    _assert_valid(validator, body)
    siem = json.loads((ROOT / "examples" / "siem-agents.sample.json").read_text())
    body = SiemAssetAdapter(object(), subject_org_id=ORG).to_finding(
        RawEvent("d", {"collected_at": "2026-08-13T02:00:00Z", "agents": siem})).body
    _assert_valid(validator, body)


def test_the_join_test_holds_across_all_three_telemetries():
    """Guide §6, "the most important" check: one asset's uid appears,
    character for character, as the alert's device.hostname and in an
    incident's affected_asset_uids."""
    from connector.adapters.soar.cases import case_to_body
    from connector.adapters.soar.common import alert_to_ocsf

    case = next(c for c in _items("soar-cases-detailed.sample.json")
                if c.get("short_id") == "CASE-0010")
    incident_hosts = set(case_to_body(case, org_id=ORG, source_system="S", tlp="AMBER",
                                      tz_offset_hours=5)["technical"]["affected_asset_uids"])
    alert = dict(case["alerts"][0], title="t")
    assert alert_to_ocsf(alert, tz_offset_hours=5)["device"]["hostname"] in incident_hosts


# --- the one-time outbox migration -----------------------------------------------

def test_the_migration_deletes_only_undelivered_pre_uzcore_rows(tmp_path):
    from connector.core.outbox import SqliteOutbox
    from connector.schema import SchemaValidator

    outbox = SqliteOutbox(str(tmp_path / "o.db"))
    validator = SchemaValidator()

    def payload(key, ftype, body):
        return {"schema_version": "0.1.0", "finding_type": ftype, "finding_id": key,
                "idempotency_key": key, "tier": "realtime",
                "observed_at": "2026-01-01T00:00:00Z", "reported_at": "2026-01-01T00:00:00Z",
                "connector": {"name": "t", "version": "0"}, "body": body}

    old_alert = {"class_uid": 2004, "class_name": "Detection Finding",
                 "finding_info": {"uid": "x"}}
    new_alert = {"class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401,
                 "time": 1, "severity_id": 1,
                 "metadata": {"version": "1.9.0", "product": {"name": "W"}},
                 "finding_info": {"uid": "y", "title": "t"}, "device": {"hostname": "h"}}
    old_case = {"telemetry_type": "incident_report", "report_id": "r"}
    for key, ftype, body in (("k-old-alert", "alert", old_alert),
                             ("k-new-alert", "alert", new_alert),
                             ("k-old-case", "incident_report", old_case),
                             ("k-sent-old", "alert", old_alert)):
        outbox.enqueue(payload(key, ftype, body), adapter="t")
    sent_id = next(r.id for r in outbox.claim_due(10) if r.idempotency_key == "k-sent-old")
    outbox.mark_sent(sent_id)

    assert outbox.contract_version() == 0
    assert outbox.purge_pre_uzcore(validator.validate_body, dry_run=True) == \
        {"alert": 1, "incident_report": 1}
    assert {r.idempotency_key for r in outbox.claim_due(10)} == \
        {"k-old-alert", "k-new-alert", "k-old-case"}          # dry run changed nothing

    assert outbox.migrate_contract(validator.validate_body) == \
        {"alert": 1, "incident_report": 1}
    assert [r.idempotency_key for r in outbox.claim_due(10)] == ["k-new-alert"]
    assert outbox.contract_version() == SqliteOutbox.CONTRACT_VERSION
    # The SENT row's dedup key survives, so a re-collection is still a duplicate.
    assert outbox.enqueue(payload("k-sent-old", "alert", new_alert), adapter="t") is False
    # And it runs once: a later old-shape row is not swept by the migration.
    assert outbox.migrate_contract(validator.validate_body) == {}


# --- configuration -----------------------------------------------------------------

def test_a_non_uuid_data_owner_refuses_to_start():
    """Every request would 422 on its org_id pattern; failing at start says why."""
    from connector.config import Config

    cfg = Config(base_url="https://p", org_id="org-test", hmac_key="k")
    with pytest.raises(ValueError, match="not a UUID"):
        cfg.validate()
    Config(base_url="https://p", org_id=ORG, hmac_key="k").validate()
    with pytest.raises(ValueError, match="not a UUID"):
        Config(base_url="https://p", org_id=ORG, hmac_key="k",
               subject_org_id="sector-soc").validate()


def test_sub_techniques_are_capped_at_the_schemas_maximum():
    pairs = [(f"T1059.{i:03d}", "TA0002") for i in range(1, 61)]
    [group] = adapterlib.mitre_attacks(pairs)
    assert len(group["techniques"][0]["sub_techniques"]) == 50
