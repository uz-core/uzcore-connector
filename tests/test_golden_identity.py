"""Frozen identity values. The artefact that protects the live outbox.

An idempotency key is `sha256(adapter.name | source ids)`, and `adapter.name` is
a class-attribute string literal. So moving a module cannot change a key -- but
a rename that tidies "wazuh-alerts" into "wazuh_alerts" while moving the file
would re-key every finding, and the platform would ingest ~19,700 duplicates
that its own dedup cannot catch, because dedup is on the same key.

Nothing here asserts that a key is *correct*. It asserts the keys have not
MOVED, which is the only property a refactor can break. Update this file only
when a key is deliberately changed, and say why in the commit.

Deliberate changes so far:
  2026-08-21  soar/cases -- the state fingerprint gained `disposition`,
              `merged_into_case_id`, the SLA breach flag and completed tasks
              when the adapter moved to /cases/detailed. Every open case
              re-sends ONCE; `report_id` is untouched, so the platform folds
              each into the incident it already holds.
  2026-09-14  soar/cases -- the SOAR's /cases/detailed changed (v2): the
              fingerprint gained the RSIT class, the close-event time, the
              first analyst action and whether the case has a trail, because
              each now drives the body. Same consequence: every case re-sends
              ONCE under its unchanged `report_id`. See docs/decisions.md.
  2026-10-08  soar/cases, thehive/cases, copilot/cases, file/incidents -- the
              move to the UzCORE 1.0 contract. A constant `uzcore-1` is folded
              into every case key and `report_id` is now UzCORE's
              uuid5(org_id|source_case_id), so every case re-sends ONCE in the
              new shape -- decided with the operator (docs/decisions.md M17).
              Alert and asset keys did NOT move. golden_bodies.json was
              regenerated for the UzCORE alert profile in the same change.
  2026-11-03  soar/cases -- a SIEM-forwarded alert is now reported under the
              SIEM's `alert_id` (`soar/common.alert_uid`), so ACME_SIEM and
              ACME_SOAR stop sending one detection under two uids. A case's
              `alerts[]` lists those uids and is part of its state
              fingerprint, so every case with a SIEM alert re-sends ONCE under
              its unchanged `report_id`. SOAR ALERT keys did NOT move -- only
              their `finding_info.uid` (docs/decisions.md M22).
  2026-11-20  soar/alerts -- finding_info.description (the platform API's new
              optional field) added to alert bodies; golden_bodies.json
              regenerated for soar. CoPilot unchanged: its alert_description
              repeats alert_name, which is never sent twice. No key moved.
  2026-11-24  soar/alerts -- finding_info.description renamed to desc, the
              OCSF name (nsoc-backend#36). golden_bodies.json updated; no key
              moved.

Same reasoning for the watermark/cadence key names: renaming
`soar-alerts:lastrun` silently resets the SOAR backfill floor, and losing a
watermark makes `resolve_since` start at *now* -- so the connector stops
reporting new alerts and still looks healthy.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from connector.core import catalog
from connector.models import RawEvent, stable_idempotency_key
from connector.core.runtime import Config

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = json.loads((Path(__file__).parent / "golden_identity.json").read_text())
ORG = "11111111-2222-3333-4444-555555555555"

SOURCE_FILE = {
    "wazuh/alerts": "wazuh-alerts.sample.json",
    "soar/cases": "soar-cases.sample.json",
    "soar/alerts": "soar-alerts.sample.json",
    "copilot/cases": "copilot-cases.sample.json",
    "copilot/alerts": "copilot-alerts.sample.json",
    "thehive/cases": "thehive-cases.sample.json",
    "thehive/alerts": "thehive-alerts.sample.json",
    "fortisoar/alerts": "fortisoar-alerts.sample.json",
    "fortisoar/cases": "fortisoar-cases.sample.json",
}


class _OnePage:
    """A client whose every read yields one item and stops."""
    def search_alerts(self, *a, **k): yield {"_id": "1", "_source": {}}
    def iter_items(self, *a, **k): yield {"id": "1"}
    def status(self, *a, **k): return {"versions": {"TheHive": "5.7.6-1"}}
    def case_observables(self, *a, **k): return []
    def case_alerts(self, *a, **k): return []
    def iter_alerts(self, *a, **k): yield {"id": "1", "detected_at": "2026-09-07 18:06:11",
                                          "severity": "high", "alert_id": "a-1"}
    def iter_agents(self, *a, **k): yield {"id": 1, "agent_id": "a-1", "os_type": "linux"}
    def rule(self, *a, **k): return {}
    def probe(self): return "reachable"
    def _login(self): return "token"


def _cfg():
    return Config(org_id=ORG, subject_org_id=ORG, copilot_customer_code="c1",
                  wazuh_url="http://x", soar_url="http://x/api/cases",
                  copilot_url="http://x", soar_key="k",
                  wazuh_username="u", wazuh_password="p",
                  copilot_username="u", copilot_password="p",
                  thehive_url="http://x", thehive_key="k",
                  fortisoar_url="http://x", fortisoar_api_key="k")


def _records(name):
    raw = json.loads((ROOT / "examples" / name).read_text())
    if isinstance(raw, list):
        return raw
    return raw.get("data") or raw.get("alerts") or raw.get("hits", {}).get("hits", []) or [raw]


@pytest.mark.parametrize("label", sorted(SOURCE_FILE))
def test_idempotency_keys_have_not_moved(label):
    tool_key, tel_key = label.split("/")
    adapter = catalog.telemetry(tool_key, tel_key).load().from_config(_cfg())
    adapter.client = _OnePage()
    expected = GOLDEN[label]
    assert adapter.name == expected["adapter_name"], (
        "adapter.name is the first component of every idempotency key; changing "
        "it re-sends every finding this adapter has ever delivered")
    assert adapter.finding_type.value == expected["finding_type"]

    got = {}
    for record in _records(SOURCE_FILE[label])[:3]:
        inner = record.get("case") if isinstance(record.get("case"), dict) else record
        sid = (inner.get("id") or inner.get("_id") or inner.get("case_id") or "0")
        got[str(sid)] = adapter.to_finding(RawEvent(source_id=str(sid), data=record)).idempotency_key
    assert got == {sid: key for sid, key in expected["keys"]}


@pytest.mark.parametrize("label", ["wazuh/assets", "copilot/assets"])
def test_snapshot_key_formula_has_not_moved(label):
    """These key on (name, org, UTC day), so a per-record golden would change
    daily. Pinning the formula with a fixed day still catches a rename."""
    expected = GOLDEN[label]
    day, key = expected["keys"][0]
    assert stable_idempotency_key(expected["adapter_name"], ORG, day) == key


def test_the_file_adapter_keys_and_report_ids_have_not_moved():
    """`_FILE_REPORT_NS` is uuid5 of a URL string literal -- tidying that URL
    would change every report_id the file adapter has ever produced."""
    from connector.adapters import FileIncidentReportAdapter

    adapter = FileIncidentReportAdapter(str(ROOT / "examples/incidents.sample.json"),
                                        org_id=ORG)
    expected = GOLDEN["file/incidents"]
    assert adapter.name == expected["adapter_name"]
    got = []
    for raw in list(adapter.collect(None))[:3]:
        finding = adapter.to_finding(raw)
        got.append([str(raw.source_id), finding.idempotency_key,
                    finding.body.get("report_id")])
    assert got == expected["keys"]


def test_the_cadence_key_namespace_has_not_moved():
    live = sorted({catalog.lastrun_key(t.key, x.key) for t, x in catalog.telemetries()})
    assert live == GOLDEN["_keys"]["lastrun"]


def test_every_adapter_name_is_accounted_for():
    """A new built-in telemetry must be added to the goldens, not silently
    escape them."""
    names = set()
    for tool, tel in catalog.telemetries():
        names.add(tel.load().name)
    names.add("file-incident")
    assert names == set(GOLDEN["_keys"]["adapter_names"])


# --- body goldens -----------------------------------------------------------
# The keys above prove a refactor did not change WHICH finding is which. These
# prove it did not change what is IN one. Kept separate because they are allowed
# to move for a deliberate mapping change, while the keys are not.

BODIES = json.loads((Path(__file__).parent / "golden_bodies.json").read_text())


@pytest.mark.parametrize("source", ["wazuh", "soar", "copilot"])
def test_alert_bodies_are_byte_identical(source):
    from connector.adapters.copilot.alerts import alert_to_ocsf as copilot_ocsf
    from connector.adapters.soar.alerts import alert_to_ocsf as soar_ocsf
    from connector.adapters.wazuh.alerts import alert_to_ocsf as wazuh_ocsf

    build = {
        "wazuh": lambda r: wazuh_ocsf(r, tz_offset_hours=5),
        "soar": lambda r: soar_ocsf(r, source_system="UpdiveSOAR", tz_offset_hours=5),
        "copilot": lambda r: copilot_ocsf(r, tz_offset_hours=5),
    }[source]
    sample = {"wazuh": "wazuh-alerts.sample.json", "soar": "soar-alerts.sample.json",
              "copilot": "copilot-alerts.sample.json"}[source]

    got = [build(r) for r in _records(sample)]
    assert json.dumps(got, sort_keys=True) == json.dumps(BODIES[source], sort_keys=True)
