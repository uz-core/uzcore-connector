"""Adapters supplied as data.

Two things are being defended here. First, that a spec cannot do anything a
pasted document should not be able to do. Second -- and this is the part that
fails silently in production rather than loudly in a test -- that the DERIVED
change fingerprint tracks exactly the fields that reach the body: too narrow and
edits are dropped (invariant #7), too wide and every cycle re-sends everything.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from connector.core import catalog
from connector.adapters import declarative as d
from connector.models import RawEvent
from connector.schema import SchemaValidator

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "examples/specs/soar-alerts.spec.json"
SAMPLE_PATH = ROOT / "examples/soar-alerts.sample.json"

MINIMAL = {
    "spec_version": 1, "key": "acme", "label": "ACME SIEM",
    "telemetry": {"key": "alerts", "label": "Detections", "finding_type": "alert"},
    "fetch": {"path": "/alerts", "id_path": "id"},
    "map": {"title": {"path": "name"}},
}


@pytest.fixture
def clean_catalog():
    before = dict(catalog.TOOLS)
    yield
    catalog.TOOLS.clear()
    catalog.TOOLS.update(before)
    d._SPECS.clear()


def _samples():
    raw = json.loads(SAMPLE_PATH.read_text())
    return raw if isinstance(raw, list) else raw["data"]


def _soar_spec():
    return d.validate_spec(SPEC_PATH.read_text())


def _adapter(spec):
    return d.DeclarativeAdapter(spec, d.RestSource("http://x", spec.fetch),
                                tz_offset_hours=5, product_name="UpdiveSOAR")


# --- paths ------------------------------------------------------------------

@pytest.mark.parametrize("path,expected", [
    ("a", {"b": 1}), ("a.b", 1), ("l.[1]", "y"), ("l.[9]", None),
    ("a.nope", None), ("nope.deep.deeper", None), ("", {"a": {"b": 1}, "l": ["x", "y"]}),
    ("a.b.c", None),                       # descending into a scalar
])
def test_dig_never_raises(path, expected):
    """A source that omits a field is ordinary; a spec must not be able to kill
    a collect cycle by naming one."""
    assert d.dig({"a": {"b": 1}, "l": ["x", "y"]}, path) == expected


# --- rules ------------------------------------------------------------------

def test_default_fills_a_missing_value():
    assert d.apply_rule({"path": "nope", "default": "medium"}, {}, {}) == "medium"


def test_default_does_not_replace_a_present_falsy_value():
    """A severity of 0 and an absent severity mean different things. Collapsing
    them is how a spec silently reports every unknown record as Informational."""
    assert d.apply_rule({"path": "s", "default": 9}, {"s": 0}, {}) == 0


def test_enum_default_covers_an_unknown_source_value():
    rule = {"path": "s", "enum": {"high": 4}, "enum_default": 0}
    assert d.apply_rule(rule, {"s": "high"}, {}) == 4
    assert d.apply_rule(rule, {"s": "unheard-of"}, {}) == 0


def test_enum_lookup_is_case_and_space_insensitive():
    assert d.apply_rule({"path": "s", "enum": {"high": 4}}, {"s": " High "}, {}) == 4


def test_paths_takes_the_first_that_is_present():
    rule = {"paths": ["a", "b", "c"]}
    assert d.apply_rule(rule, {"b": "second", "c": "third"}, {}) == "second"


def test_transforms_chain_left_to_right():
    assert d.apply_rule({"path": "v", "transforms": ["strip", "upper"]},
                        {"v": "  x  "}, {}) == "X"


def test_a_missing_value_skips_the_transforms():
    """Transforms must not have to defend against None individually."""
    assert d.apply_rule({"path": "nope", "transforms": ["int", "epoch_ms"]}, {}, {}) is None


def test_the_join_key_transform_is_the_shared_one():
    """Adapters may not reimplement the join key -- neither may specs."""
    from connector.adapters import lib as adapterlib

    assert d.TRANSFORMS["normalize_host"]("PC-01.corp.local", {}) == \
        adapterlib.normalize_host("PC-01.corp.local")


def test_naive_timestamps_use_the_configured_offset():
    a = d.apply_rule({"path": "t", "transforms": ["epoch_ms"]},
                     {"t": "2026-08-18T10:00:00"}, {"tz_offset_hours": 5})
    b = d.apply_rule({"path": "t", "transforms": ["epoch_ms"]},
                     {"t": "2026-08-18T10:00:00"}, {"tz_offset_hours": 0})
    assert b - a == 5 * 3600 * 1000


def test_fields_with_a_missing_base_produces_nothing(caplog):
    """Not an object built from its constants. A phantom observable that has a
    name and a type but no value looks like data, which is worse than an
    omission."""
    rule = {"path": "host", "fields": {"value": {"path": ""}, "type_id": {"const": 1}}}
    assert d.apply_rule(rule, {}, {}) is None
    assert d.apply_rule(rule, {"host": "h"}, {}) == {"value": "h", "type_id": 1}


def test_dotted_field_keys_nest():
    """OCSF uses `technique.uid`, not `technique_uid`."""
    rule = {"fields": {"technique.uid": {"path": "t"}, "technique.name": {"path": "n"}}}
    assert d.apply_rule(rule, {"t": "T1092", "n": "Comms"}, {}) == \
        {"technique": {"uid": "T1092", "name": "Comms"}}


def test_concat_merges_several_locations_into_one_list():
    rule = {"concat": [{"path": "a"}, {"path": "b"}, {"path": "missing"}]}
    assert d.apply_rule(rule, {"a": [1, 2], "b": 3}, {}) == [1, 2, 3]


def test_list_of_drops_items_that_map_to_nothing():
    rule = {"path": "l", "list_of": {"fields": {"v": {"path": "x"}}}}
    assert d.apply_rule(rule, {"l": [{"x": 1}, {"y": 2}, {"x": 3}]}, {}) == \
        [{"v": 1}, {"v": 3}]


# --- what a pasted document may not do --------------------------------------

def test_a_spec_may_only_call_allow_listed_transforms():
    """The whole safety argument: a spec never becomes Python. Every operation
    it can request is a name looked up in a table this module owns."""
    doc = copy.deepcopy(MINIMAL)
    doc["map"]["title"]["transforms"] = ["os.system"]
    with pytest.raises(d.SpecError, match="transforms"):
        d.validate_spec(doc)


@pytest.mark.parametrize("key", ["wazuh", "soar", "copilot"])
def test_a_spec_cannot_take_a_built_in_key(key):
    """Config fields map onto flat `Config` attributes BY NAME, so a spec with a
    built-in's key would inherit that tool's stored URL and credential."""
    doc = copy.deepcopy(MINIMAL)
    doc["key"] = key
    with pytest.raises(d.SpecError, match="built-in"):
        d.validate_spec(doc)


@pytest.mark.parametrize("key", ["../etc", "A", "x", "has space", "with.dot", "1st"])
def test_a_spec_key_must_be_a_plain_identifier(key):
    """It reaches store rows, watermark keys and the UI."""
    doc = copy.deepcopy(MINIMAL)
    doc["key"] = key
    with pytest.raises(d.SpecError):
        d.validate_spec(doc)


def test_unknown_top_level_keys_are_refused():
    """A typo'd section that is silently ignored is a spec that looks configured
    and is not."""
    doc = copy.deepcopy(MINIMAL)
    doc["maps"] = doc.pop("map")
    with pytest.raises(d.SpecError):
        d.validate_spec(doc)


def test_a_rule_that_reads_nothing_is_refused():
    doc = copy.deepcopy(MINIMAL)
    doc["map"]["oops"] = {"max_len": 10}
    with pytest.raises(d.SpecError, match="path"):
        d.validate_spec(doc)


def test_full_scan_may_not_also_filter_by_since():
    """`full_scan` exists for sources that mutate records without moving any
    timestamp. A since filter would drop exactly the edits it exists to report."""
    doc = copy.deepcopy(MINIMAL)
    doc["telemetry"]["mode"] = "full_scan"
    doc["fetch"]["since"] = {"style": "server_param", "param": "after"}
    with pytest.raises(d.SpecError, match="full_scan"):
        d.validate_spec(doc)


@pytest.mark.parametrize("since,missing", [
    ({"style": "server_param"}, "param"),
    ({"style": "client_filter"}, "time_path"),
    ({"style": "client_early_stop"}, "time_path"),
])
def test_a_since_style_must_bring_what_it_needs(since, missing):
    doc = copy.deepcopy(MINIMAL)
    doc["fetch"]["since"] = since
    with pytest.raises(d.SpecError, match=missing):
        d.validate_spec(doc)


def test_cursor_pagination_needs_a_cursor_path():
    doc = copy.deepcopy(MINIMAL)
    doc["fetch"]["pagination"] = {"style": "cursor"}
    with pytest.raises(d.SpecError, match="cursor_path"):
        d.validate_spec(doc)


def test_bad_json_says_so_readably():
    with pytest.raises(d.SpecError, match="not valid JSON"):
        d.validate_spec("{oops")


def test_the_error_names_the_offending_location():
    doc = copy.deepcopy(MINIMAL)
    doc["telemetry"]["finding_type"] = "not_a_type"
    with pytest.raises(d.SpecError, match="telemetry/finding_type"):
        d.validate_spec(doc)


# --- the derived change fingerprint -----------------------------------------
# The one thing a human spec author reliably gets wrong, and the reason the
# mapping is data in the first place.

def test_read_paths_are_derived_from_the_mapping():
    spec = _soar_spec()
    paths = spec.read_paths()
    assert "triage_status" in paths and "raw_payload.detection_rule.mitre" in paths
    assert paths == sorted(set(paths))


def test_read_paths_are_rooted_at_the_record():
    """Sub-rules under `list_of` are relative to the ITEM. Hashing them from the
    root reads None for every record -- a constant in the hash that looks like
    coverage."""
    spec = _soar_spec()
    assert "technique_id" not in spec.read_paths()
    assert "" not in spec.read_paths()


def test_an_edit_to_a_mapped_field_moves_the_fingerprint():
    spec, rec = _soar_spec(), _samples()[0]
    changed = copy.deepcopy(rec)
    changed["triage_status"] = "resolved"
    assert spec.fingerprint(changed) != spec.fingerprint(rec)


def test_an_edit_below_a_mapped_container_moves_the_fingerprint():
    """Naming a container covers its whole subtree."""
    spec, rec = _soar_spec(), _samples()[0]
    changed = copy.deepcopy(rec)
    changed["raw_payload"]["detection_rule"]["mitre"][0]["technique_name"] = "Changed"
    assert spec.fingerprint(changed) != spec.fingerprint(rec)


def test_an_edit_to_an_unmapped_field_does_not(caplog):
    """Or every cycle re-sends every record forever."""
    spec, rec = _soar_spec(), _samples()[0]
    changed = copy.deepcopy(rec)
    changed["workspace_name"] = "Renamed"
    assert spec.fingerprint(changed) == spec.fingerprint(rec)


def test_the_fingerprint_is_stable_across_re_collection():
    spec, rec = _soar_spec(), _samples()[0]
    assert spec.fingerprint(copy.deepcopy(rec)) == spec.fingerprint(rec)


def test_key_order_does_not_move_the_fingerprint():
    """JSON object order is not information; a source that reserialises must not
    look like an edit."""
    spec, rec = _soar_spec(), _samples()[0]
    shuffled = dict(reversed(list(rec.items())))
    assert spec.fingerprint(shuffled) == spec.fingerprint(rec)


# --- idempotency keys are core-owned ----------------------------------------

def test_the_key_is_built_by_the_core_not_the_spec():
    """A spec influences the key only by choosing `id_path`, so a supplied
    adapter cannot collide into another tool's dedup namespace."""
    spec = _soar_spec()
    ad = _adapter(spec)
    rec = _samples()[0]
    f = ad.to_finding(RawEvent(source_id=str(rec["id"]), data=rec))
    again = ad.to_finding(RawEvent(source_id=str(rec["id"]), data=copy.deepcopy(rec)))
    assert f.idempotency_key == again.idempotency_key


def test_an_incremental_source_keys_on_identity_alone():
    """An append-only detection is immutable; its key must not move."""
    spec = _soar_spec()
    assert spec.mode == "incremental"
    ad = _adapter(spec)
    rec = _samples()[0]
    edited = copy.deepcopy(rec)
    edited["triage_status"] = "resolved"
    assert ad.to_finding(RawEvent(source_id="1", data=rec)).idempotency_key == \
        ad.to_finding(RawEvent(source_id="1", data=edited)).idempotency_key


def test_a_full_scan_source_folds_in_the_fingerprint():
    """A mutable record must re-deliver when it changes, and only then."""
    doc = json.loads(SPEC_PATH.read_text())
    doc["key"] = "mutable-src"
    doc["telemetry"]["mode"] = "full_scan"
    doc["fetch"].pop("since", None)
    spec = d.validate_spec(doc)
    ad = _adapter(spec)
    rec = _samples()[0]
    edited = copy.deepcopy(rec)
    edited["triage_status"] = "resolved"
    untouched = copy.deepcopy(rec)
    untouched["workspace_name"] = "Renamed"          # not mapped
    base = ad.to_finding(RawEvent(source_id="1", data=rec)).idempotency_key
    assert ad.to_finding(RawEvent(source_id="1", data=edited)).idempotency_key != base
    assert ad.to_finding(RawEvent(source_id="1", data=untouched)).idempotency_key == base


# --- end to end -------------------------------------------------------------

def test_every_sample_produces_a_schema_valid_payload():
    """The trust boundary. Whatever a supplied adapter emits must pass the
    national schemas before it can reach the outbox (invariant #3)."""
    spec, ad = _soar_spec(), None
    ad = _adapter(spec)
    validator = SchemaValidator(str(ROOT / "connector" / "schemas"))
    samples = _samples()
    assert samples
    for rec in samples:
        payload = ad.to_finding(RawEvent(source_id=str(rec["id"]), data=rec)).to_payload()
        validator.validate_payload(payload)


def test_a_bad_mapping_is_rejected_locally_not_by_the_platform():
    """Invariant #3 again, from the other side: a spec that maps a value the
    national schema does not allow must fail here, with a message naming it."""
    doc = json.loads(SPEC_PATH.read_text())
    doc["key"] = "bad-map"
    doc["map"]["vulnerabilities"] = {"fields": {"cve.uid": {"const": "not-a-cve"}}}
    ad = _adapter(d.validate_spec(doc))
    rec = _samples()[0]
    validator = SchemaValidator(str(ROOT / "connector" / "schemas"))
    from connector.schema import ValidationError

    with pytest.raises(ValidationError, match="not-a-cve"):
        validator.validate_payload(
            ad.to_finding(RawEvent(source_id="1", data=rec)).to_payload())


def test_no_tenant_id_reaches_the_payload():
    """Invariant #1. A supplied spec must not be a way around it."""
    ad = _adapter(_soar_spec())
    for rec in _samples():
        blob = json.dumps(ad.to_finding(RawEvent(source_id="1", data=rec)).to_payload())
        assert "tenant_id" not in blob


def test_a_scalar_in_a_list_field_is_coerced_not_iterated():
    """A list-typed argument (`vulnerabilities`) mapped to ONE object must be
    wrapped, not iterated key by key into a list of nonsense."""
    doc = json.loads(SPEC_PATH.read_text())
    doc["key"] = "scalar-list"
    doc["map"]["vulnerabilities"] = {"fields": {"cve.uid": {"const": "CVE-2024-6387"}}}
    ad = _adapter(d.validate_spec(doc))
    body = ad.to_finding(RawEvent(source_id="1", data=_samples()[0])).body
    assert body["vulnerabilities"] == [{"cve": {"uid": "CVE-2024-6387"}}]


def test_collect_skips_records_without_the_declared_id(caplog):
    """No id means no stable key, and a key built from something volatile
    re-sends the record forever."""
    spec = _soar_spec()
    ad = _adapter(spec)
    ad.source.pages = lambda extra=None: iter([[{"no_id": 1}, {"id": "keep"}]])
    got = list(ad.collect(None))
    assert [r.source_id for r in got] == ["keep"]


def test_client_early_stop_stops_at_the_first_old_record():
    spec_doc = json.loads(SPEC_PATH.read_text())
    spec_doc["key"] = "early-stop"
    spec_doc["fetch"]["since"] = {"style": "client_early_stop"}
    ad = _adapter(d.validate_spec(spec_doc))
    ad.source.pages = lambda extra=None: iter([[
        {"id": "new", "first_seen_at": "2026-08-18T10:00:00Z"},
        {"id": "old", "first_seen_at": "2020-01-01T00:00:00Z"},
        {"id": "also-new", "first_seen_at": "2026-08-19T10:00:00Z"},
    ]])
    assert [r.source_id for r in ad.collect("2026-08-01T00:00:00Z")] == ["new"]


def test_client_filter_keeps_scanning_past_an_old_record():
    """Unlike early-stop: the source is not claimed to be ordered."""
    spec_doc = json.loads(SPEC_PATH.read_text())
    spec_doc["key"] = "filtered"
    spec_doc["fetch"]["since"] = {"style": "client_filter"}
    ad = _adapter(d.validate_spec(spec_doc))
    ad.source.pages = lambda extra=None: iter([[
        {"id": "new", "first_seen_at": "2026-08-18T10:00:00Z"},
        {"id": "old", "first_seen_at": "2020-01-01T00:00:00Z"},
        {"id": "also-new", "first_seen_at": "2026-08-19T10:00:00Z"},
    ]])
    assert [r.source_id for r in ad.collect("2026-08-01T00:00:00Z")] == ["new", "also-new"]


def test_probe_reads_one_page_only():
    """The protocol's hard rule. Test Connection once became a full extract."""
    calls = []
    ad = _adapter(_soar_spec())

    def pages(extra=None):
        for i in range(10_000):
            calls.append(i)
            yield [{"id": i}]
    ad.source.pages = pages
    detail = ad.probe()
    assert len(calls) == 1
    assert "reachable" in detail


# --- registration -----------------------------------------------------------

def test_a_registered_spec_is_an_ordinary_catalog_tool(clean_catalog):
    """No second code path: the runner iterates it, the UI renders it and the
    store overlays it exactly as for a built-in."""
    tool = d.register_spec(copy.deepcopy(MINIMAL))
    assert tool.provenance == catalog.DECLARATIVE
    assert ("acme", "alerts") in [(t.key, x.key) for t, x in catalog.telemetries()]
    tel = catalog.telemetry("acme", "alerts")
    assert tel.load() is not None                      # dotted resolution works
    assert catalog.lastrun_key("acme", "alerts")       # has a cadence gate


def test_a_registered_spec_builds_its_adapter_from_config(clean_catalog):
    from connector.core.runtime import Config

    d.register_spec(copy.deepcopy(MINIMAL))
    cfg = Config()
    cfg.acme_url = "https://acme.example"              # what the store overlay sets
    cfg.acme_secret = "s3cret"
    adapter = catalog.telemetry("acme", "alerts").load().from_config(cfg)
    assert adapter.name == "acme-alerts"
    assert adapter.source.base_url == "https://acme.example"


def test_an_unconfigured_spec_says_so_rather_than_failing_obscurely(clean_catalog):
    from connector.core.runtime import Config

    d.register_spec(copy.deepcopy(MINIMAL))
    with pytest.raises(ValueError, match="no URL configured"):
        catalog.telemetry("acme", "alerts").load().from_config(Config())


def test_unregistering_removes_it_from_the_catalog(clean_catalog):
    d.register_spec(copy.deepcopy(MINIMAL))
    d.unregister_spec("acme")
    assert catalog.tool("acme") is None
    assert d.spec_for("acme") is None


# --- how far mapping-as-data actually reaches -------------------------------
# The plan asked for the SOAR alert adapter re-expressed as a spec, asserting
# byte-identical bodies. It is not byte-identical, and that result is the point
# of the exercise: it says precisely which mapping work a spec CANNOT do, so we
# know what plugins are for instead of guessing. `examples/specs/soar-alerts.spec.json`
# is that re-expression, and this pins the boundary so it cannot drift in
# silence -- if a later change makes the DSL reach further, this test fails and
# the list gets shorter on purpose.

# Produced only by the hand-written adapter, each for a stated reason.
UNREACHABLE_BY_MAPPING = {
    # the hand-written adapter reads a second, differently-shaped mitre source
    "finding_info.attacks",
    # the hand-written adapter merges more sources than the spec reads
    "observables",
}

# Present in both but not equal, each because of a repair the DSL cannot express.
DIFFERS_BY_DESIGN = {
    # `_detection_time_ms` validates the parsed time for impossibility and falls
    # back to a different source field -- a validate/re-parse/re-validate loop,
    # not a mapping
    "metadata.event_code", "observables",
    # `soar/common.alert_uid`: a SIEM-forwarded alert reports the SIEM's id, so
    # the SIEM and SOAR connectors name one detection the same way -- a rule
    # conditional on `source`, which a path mapping cannot express (M22).
    "finding_info.uid",
}


def _leaves(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _leaves(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _leaves(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj


def test_the_declarative_soar_spec_matches_the_hand_written_adapter_where_it_can():
    from connector.adapters.soar.alerts import alert_to_ocsf

    ad = _adapter(_soar_spec())
    identical = differing = hand_only = 0
    unexpected_diff, unexpected_missing = set(), set()

    for rec in _samples():
        hand = dict(_leaves(alert_to_ocsf(rec, source_system="UpdiveSOAR",
                                          tz_offset_hours=5)))
        spec = dict(_leaves(ad.to_finding(RawEvent(source_id=str(rec["id"]),
                                                   data=rec)).body))
        for key in set(hand) | set(spec):
            root = key.split("[")[0]
            if key in hand and key in spec:
                if hand[key] == spec[key]:
                    identical += 1
                else:
                    differing += 1
                    if root not in DIFFERS_BY_DESIGN:
                        unexpected_diff.add(key)
            elif key in hand:
                hand_only += 1
                if root not in UNREACHABLE_BY_MAPPING:
                    unexpected_missing.add(key)

    assert not unexpected_diff, f"spec diverged where it should not: {sorted(unexpected_diff)}"
    assert not unexpected_missing, \
        f"spec lost fields it should reach: {sorted(unexpected_missing)}"
    # Roughly half the leaf fields of a real adapter, which is the honest number
    # to quote to anyone deciding between a spec and a plugin.
    covered = identical / (identical + differing + hand_only)
    assert 0.45 <= covered <= 0.75, f"coverage moved to {covered:.0%}; update this test"
