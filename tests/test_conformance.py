"""The bar third-party adapters must clear -- applied to our own.

If the built-in adapters cannot pass this harness, it is the wrong harness. That
is the whole reason this file exists: it stops the conformance rules drifting
into something stricter than we actually practise, which is how a plugin
ecosystem ends up with a checklist nobody can satisfy.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from connector.adapters.conformance import check_adapter
from connector.adapters.copilot.alerts import CopilotAlertAdapter
from connector.models import Finding, FindingType, RawEvent, stable_idempotency_key
from connector.adapters.soar.alerts import SoarAlertAdapter
from connector.adapters.wazuh.alerts import WazuhAlertAdapter

ROOT = Path(__file__).resolve().parent.parent


def _samples(name):
    raw = json.loads((ROOT / "examples" / name).read_text())
    if isinstance(raw, list):
        return raw
    return raw.get("data") or raw.get("alerts") or raw.get("hits", {}).get("hits", [])


class _OnePage:
    """A client whose every read returns one item and stops."""
    def search_alerts(self, *a, **k): yield {"_id": "1", "_source": {}}
    def iter_items(self, *a, **k): yield {"id": "1"}
    def iter_alerts(self, *a, **k): yield {"id": "1", "detected_at": "2026-09-07 18:06:11",
                                          "severity": "high", "alert_id": "a-1"}
    def iter_agents(self, *a, **k): yield {"id": 1, "agent_id": "a-1", "os_type": "linux"}
    def rule(self, *a, **k): return {}
    # TheHive probes the unauthenticated /api/status instead of walking a list.
    # That is the better shape -- `probe()` must make a BOUNDED number of
    # requests, and every client here paginates to exhaustion, so a probe that
    # reads a list is one refactor away from a full extract.
    def status(self, *a, **k): return {"versions": {"TheHive": "5.7.6-1"}}
    def case_observables(self, *a, **k): return []
    def alert_observables(self, *a, **k):
        return [{"dataType": "hostname", "data": "web014.lab.local"}]
    def case_alerts(self, *a, **k): return []
    def iter_cases(self, *a, **k): yield {"_id": "~1", "number": 1, "title": "t",
                                          "severity": 2, "stage": "New",
                                          "status": "New", "_createdAt": 1788865560810}
    def case_incidents(self, *a, **k): return []
    def iter_incidents(self, *a, **k): yield {"incidentId": 1,
                                              "incidentFirstSeen": 1793050000000,
                                              "incidentTarget": "hostName:h1,"}
    def probe(self): return "reachable"
    def _login(self): return "token"


# Which committed sample feeds which telemetry. A telemetry with no entry is
# reported by the test below rather than quietly skipped -- an adapter that
# nobody checks is exactly the one that drifts.
SAMPLES = {
    "wazuh/alerts": "wazuh-alerts.sample.json",
    "wazuh/assets": None,          # snapshot: built from a live index scan, not a record list
    "soar/cases": "soar-cases.sample.json",
    "soar/alerts": "soar-alerts.sample.json",
    "copilot/cases": "copilot-cases.sample.json",
    "copilot/assets": None,        # snapshot: agents + a per-agent CVE fan-out
    "copilot/alerts": "copilot-alerts.sample.json",
    "siem/alerts": "siem-alerts.sample.json",
    "thehive/cases": "thehive-cases.sample.json",
    "thehive/alerts": "thehive-alerts.sample.json",
    "siem/assets": None,           # snapshot: the agent list, not a record stream
    # Documented-shape sample until the lab holds incidents; see its `_note`.
    "fortisiem/alerts": "fortisiem-alerts.sample.json",
    "fortisiem/assets": None,      # snapshot: the CMDB device list
    "fortisiem/cases": "fortisiem-cases.sample.json",
    # Measured FortiSOAR 7.6.1 records, masked; see their `_note`.
    "fortisoar/alerts": "fortisoar-alerts.sample.json",
    "fortisoar/cases": "fortisoar-cases.sample.json",
}

# The committed TheHive and CoPilot alert samples are measured records that
# name NO host (lab alerts with no observables; CoPilot firewall alerts on its
# "No asset found" placeholder). They validate since UzCORE 1.2.0, but then the
# host paths (observable fetch, asset join key) would go unexercised, so
# conformance runs on host-bearing variants.
def _with_host(label, records):
    import copy

    records = copy.deepcopy(records)
    for rec in records:
        if label == "thehive/alerts":
            rec["observableCount"] = 1          # -> one alert_observables() read
        elif label == "copilot/alerts":
            rec["assets"] = [{"asset_name": "fw-edge01", "agent_id": "001"}]
    return records


ORG = "11111111-2222-3333-4444-555555555555"


def _cfg():
    from connector.config import Config

    return Config(org_id=ORG, subject_org_id=ORG, copilot_customer_code="c1",
                  wazuh_url="http://x", soar_url="http://x/api/cases",
                  copilot_url="http://x", soar_key="k", wazuh_username="u",
                  wazuh_password="p", copilot_username="u", copilot_password="p",
                  siem_url="http://x", siem_username="u", siem_password="p",
                  thehive_url="http://x", thehive_key="k",
                  fortisiem_url="http://x", fortisiem_username="u",
                  fortisiem_password="p",
                  fortisoar_url="http://x", fortisoar_api_key="k")


def _catalog_pairs():
    from connector.core import catalog

    return [(f"{t.key}/{tel.key}", t, tel) for t, tel in catalog.telemetries()]


def test_every_catalog_telemetry_is_accounted_for():
    """Adding a tool must not quietly add an unchecked adapter."""
    labels = {label for label, _, _ in _catalog_pairs()}
    assert labels <= set(SAMPLES), (
        f"telemetries with no SAMPLES entry: {sorted(labels - set(SAMPLES))}. "
        f"Add a committed sample, or None with the reason.")


@pytest.mark.parametrize("label", [l for l, _, _ in _catalog_pairs()])
def test_every_built_in_adapter_is_conformant(label):
    """Driven from the catalog, so a new source tool is held to this bar the
    moment it is registered -- not when someone remembers to list it here."""
    sample = SAMPLES.get(label)
    if sample is None:
        pytest.skip(f"{label} has no record-list sample (see SAMPLES)")
    _, _, tel = next(x for x in _catalog_pairs() if x[0] == label)
    adapter = tel.load().from_config(_cfg())
    adapter.client = _OnePage()
    records = _with_host(label, _samples(sample))
    assert records, f"{label}: {sample} contains no records"
    report = check_adapter(adapter, records,
                           schemas_dir=str(ROOT / "connector" / "schemas"))
    assert report.ok, f"{label}\n{report}"


def test_the_declarative_adapter_is_conformant():
    from connector.adapters import declarative as d

    spec = d.validate_spec((ROOT / "examples/specs/soar-alerts.spec.json").read_text())
    adapter = d.DeclarativeAdapter(spec, d.RestSource("http://x", spec.fetch),
                                   tz_offset_hours=5)
    adapter.source.pages = lambda extra=None: iter([[{"id": "1"}]])
    report = check_adapter(adapter, _samples("soar-alerts.sample.json"),
                           schemas_dir=str(ROOT / "connector" / "schemas"))
    assert report.ok, str(report)


# --- the harness must actually catch things ---------------------------------

def _finding(key, body=None):
    return Finding(finding_type=FindingType.ALERT, body=body or {},
                   idempotency_key=key, observed_at="2026-01-01T00:00:00Z",
                   connector_name="t", connector_version="0")


class _Volatile:
    """A key built from the clock: stable within a cycle, re-sends on the next."""
    name = "volatile"
    finding_type = FindingType.ALERT

    def to_finding(self, raw):
        import time
        return _finding(stable_idempotency_key("v", raw.source_id, str(time.time())))


class _Colliding:
    name = "colliding"
    finding_type = FindingType.ALERT

    def to_finding(self, raw):
        return _finding(stable_idempotency_key("c", "always-the-same"))


class _Leaky:
    """A readable key. Keys outlive payloads: retention blanks the body and
    keeps the key forever, so anything in it outlives every retention policy."""
    name = "leaky"
    finding_type = FindingType.ALERT

    def to_finding(self, raw):
        return _finding(f"leaky:{raw.data.get('hostname')}")


@pytest.mark.parametrize("cls,expected", [
    (_Volatile, "stable across re-collection"),
    (_Colliding, "distinct keys"),
    (_Leaky, "opaque"),
])
def test_the_harness_fails_the_things_it_exists_to_catch(cls, expected):
    samples = [{"id": "1", "hostname": "pc-01"}, {"id": "2", "hostname": "pc-02"}]
    report = check_adapter(cls(), samples, schemas_dir=str(ROOT / "connector" / "schemas"))
    assert not report.ok
    assert any(expected in f for f in report.failed), report.failed


def test_an_unbounded_probe_fails_rather_than_hanging():
    """The rule that made the last Test-connection bug fixable: the Wazuh probe
    once made one HTTP request per alert in the index, without end."""
    class _Endless:
        name = "endless"
        finding_type = FindingType.ALERT

        def to_finding(self, raw):
            return _finding(stable_idempotency_key("e", raw.source_id))

        def probe(self):
            while True:
                pass

    report = check_adapter(_Endless(), [{"id": "1"}], schemas_dir=str(ROOT / "connector" / "schemas"))
    assert any("probe" in f for f in report.failed), report.failed


def test_a_mutable_source_that_ignores_edits_is_caught():
    """Only checked when the caller says the source is mutable -- for an
    append-only detection, a key that does NOT move is the correct behaviour."""
    class _Frozen:
        name = "frozen"
        finding_type = FindingType.ALERT

        def to_finding(self, raw):
            return _finding(stable_idempotency_key("f", raw.source_id))

    samples = [{"id": "1", "status": "open"}]
    # (this stub emits an empty body, so ignore the schema check and look only
    # at the one under test)
    immutable = check_adapter(_Frozen(), samples, schemas_dir=str(ROOT / "connector" / "schemas"))
    assert "a mutable record re-keys when it changes" in immutable.skipped
    mutable = check_adapter(_Frozen(), samples, schemas_dir=str(ROOT / "connector" / "schemas"),
                            mutable=True)
    assert any("same key" in f for f in mutable.failed), mutable.failed
