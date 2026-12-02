"""The `nsoc-1` identity standard, held to its own published vectors.

`docs/identity-vectors.json` is what a third-party integrator tests against. If
this file only checked the implementation against itself, the published vectors
could go stale and nobody would find out until someone else's connector produced
ids the platform did not recognise. So the vectors are the input here: the file
that ships IS the file under test.

The other job is guarding the two copies that exist during the cutover -- the
legacy namespaces (needed to compute `old -> new`) and `normalize_host` (which
still lives in `adapters/lib.py` until Stage 3). Both are asserted equal to their
originals, so neither can drift while both exist.
"""
from __future__ import annotations

import json
import pathlib
import unicodedata
import uuid

import pytest

from connector import identity as I

VECTORS = json.loads(
    (pathlib.Path(__file__).resolve().parent.parent / "docs" / "identity-vectors.json")
    .read_text(encoding="utf-8"))


# --- the published vectors ---------------------------------------------------

def test_the_namespace_is_the_published_one():
    """Every id in the scheme hangs off this uuid. If it moves, all of them do."""
    assert str(I.NSOC_NS) == VECTORS["_about"]["namespace_uuid"]
    assert I.NSOC_NS == uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.csec.uz/ns/nsoc-1")


@pytest.mark.parametrize("row", VECTORS["canonical_string"],
                         ids=lambda r: r["input"]["source_event_id"][:24])
def test_canonical_string_vectors(row):
    assert I.canonical_string(**row["input"]) == row["canonical_string"]


@pytest.mark.parametrize("row", VECTORS["report_id"], ids=lambda r: r["input"]["source_type"])
def test_report_id_vectors(row):
    assert I.report_id(**row["input"]) == row["expected"]


@pytest.mark.parametrize("row", VECTORS["alert_uid"], ids=lambda r: r["input"]["source_type"])
def test_alert_uid_vectors(row):
    assert I.alert_uid(**row["input"]) == row["expected"]


@pytest.mark.parametrize("row", VECTORS["asset_uid"], ids=lambda r: str(r["input"].get("hostname")))
def test_asset_uid_vectors(row):
    assert I.asset_uid(**row["input"]) == row["expected"]


@pytest.mark.parametrize("row", VECTORS["delivery_key"], ids=lambda r: sorted(r["body"])[0])
def test_delivery_key_vectors(row):
    assert I.delivery_key(row["body"]) == row["expected"]


# --- the properties the vectors are evidence OF ------------------------------

def test_the_encoding_is_injective():
    """The whole reason fields are percent-encoded. With a naive ':' join,
    ("a:b","c") and ("a","b:c") are the same string, so one org's case id
    silently computes another event's id."""
    a = I.canonical_string("incident_report", "ORG-001", "wazuh", "c", source_instance="a:b")
    b = I.canonical_string("incident_report", "ORG-001", "wazuh", "b:c", source_instance="a")
    assert a != b
    assert a == VECTORS["injectivity"]["a"] and b == VECTORS["injectivity"]["b"]


def test_only_the_unreserved_set_survives_literally():
    """RFC 3986 unreserved, and nothing else. JavaScript's encodeURIComponent
    leaves !'()* alone, so this is exactly where a second implementation drifts."""
    assert I.pct("a~b.c_d-e") == "a~b.c_d-e"
    for ch in "!'()*:/?#[]@+%&= ":
        assert "%" in I.pct(f"x{ch}y"), f"{ch!r} was not encoded"


def test_source_type_names_the_product_not_the_category():
    """Two SIEMs at one org with the same event id must not collide -- the bug a
    category vocabulary ("siem") would have introduced silently."""
    assert I.report_id("ORG-001", "wazuh", "42") != I.report_id("ORG-001", "updive-siem", "42")


def test_a_category_name_is_refused():
    """...and refused loudly, so nobody reintroduces it."""
    with pytest.raises(ValueError, match="invalid source_type"):
        I.report_id("ORG-001", "siem", "42")


def test_unregistered_vendors_are_not_blocked():
    """An org must never have to wait for a registry entry to report."""
    assert I.report_id("ORG-001", "com.example.product", "7")
    with pytest.raises(ValueError):
        I.report_id("ORG-001", "Com.Example", "7")        # must be lowercase
    with pytest.raises(ValueError):
        I.report_id("ORG-001", "nodots", "7")             # neither slug nor reverse-DNS


def test_unicode_is_normalized():
    """The same name composed two ways is one id."""
    precomposed = unicodedata.normalize("NFC", "örnek")
    decomposed = unicodedata.normalize("NFD", "örnek")
    assert precomposed != decomposed                       # genuinely different bytes
    assert I.report_id("ORG-001", "wazuh", precomposed) == I.report_id("ORG-001", "wazuh", decomposed)


def test_the_org_is_part_of_the_identity():
    """Tenant isolation: two orgs reporting the same source event hold two
    reports, not one shared row."""
    assert I.report_id("ORG-001", "wazuh", "42") != I.report_id("ORG-002", "wazuh", "42")


def test_telemetries_do_not_share_ids():
    """An incident and an alert with the same source id are different events."""
    assert I.report_id("ORG-001", "wazuh", "42") != I.alert_uid("ORG-001", "wazuh", "42")


def test_an_event_with_no_source_id_is_refused():
    """Invariant #5 read backwards: no source identity means no stable id, so
    inventing one (a uuid4, a timestamp) would break determinism silently."""
    for bad in ("", "   ", None):
        with pytest.raises(ValueError, match="source_event_id"):
            I.report_id("ORG-001", "wazuh", bad)
    with pytest.raises(ValueError, match="org_id"):
        I.report_id("", "wazuh", "42")


# --- the delivery key --------------------------------------------------------

def test_delivery_key_ignores_key_order_and_float_spelling():
    """Two implementations building the same body must agree. Insertion order is
    a property of whoever built the dict, and 7 vs 7.0 of whoever parsed it."""
    a = {"b": 2, "a": 1, "n": 7.0}
    b = {"a": 1, "n": 7, "b": 2}
    assert I.delivery_key(a) == I.delivery_key(b)


def test_delivery_key_moves_when_content_moves():
    """It is the *version* key. A key that ignored content would strand updates."""
    assert I.delivery_key({"a": 1}) != I.delivery_key({"a": 2})


def test_canonical_json_sorts_where_the_hmac_serializer_does_not():
    """`transport._json_compact` deliberately preserves insertion order -- the
    HMAC must cover the bytes actually sent. `canonical_json` must NOT, or the
    delivery key depends on dict construction order."""
    from connector.core.transport import _json_compact

    obj = {"b": 1, "a": 2}
    assert I.canonical_json(obj) == '{"a":2,"b":1}'
    assert _json_compact(obj) == '{"b":1,"a":2}'


def test_transport_and_identity_share_one_number_formatter():
    """Two copies of the JS-number rule would drift, and the failure would be an
    HMAC mismatch at the platform with no local symptom."""
    from connector.core import transport

    assert transport._js_numbers is I.js_numbers


# --- the copies that exist only during the cutover ---------------------------

def test_legacy_namespaces_match_what_the_adapters_still_compute():
    """`legacy_report_id` builds the `old -> new` migration table. If its
    namespaces drift from the adapters', the table maps from ids that were never
    delivered and the platform loses the history it was meant to preserve."""
    from connector.adapters import _FILE_REPORT_NS
    from connector.adapters.copilot.common import _COPILOT_REPORT_NS

    assert I._LEGACY_FILE_NS == _FILE_REPORT_NS
    assert I._LEGACY_COPILOT_NS == _COPILOT_REPORT_NS


def test_legacy_report_id_reproduces_each_adapters_current_derivation():
    from connector.adapters.copilot.common import _report_id

    assert I.legacy_report_id("copilot", 42, customer_code="acme") == _report_id("acme", 42)
    # the SOAR passed its case uuid through untouched
    assert I.legacy_report_id("soar", "0f8b7d4e-1c2a-4f5b-9a3d-7e6c5b4a3d2f") == \
        "0f8b7d4e-1c2a-4f5b-9a3d-7e6c5b4a3d2f"
    assert uuid.UUID(I.legacy_report_id("file", "rec-1", org_id="ORG-001"))


def test_normalize_host_agrees_with_the_adapter_library():
    """Two copies exist until Stage 3 collapses them. `normalize_host` is THE
    correlation join key, so a divergence would be a silent, per-host failure."""
    from connector.adapters.lib import normalize_host as lib_normalize

    corpus = ["DC-01.example.org", "dc-01", "  web-01  ", "WEB-01.corp.local",
              "", "   ", "host.with.many.dots", "ÜBER.example.org", None, 42, "no asset found"]
    for value in corpus:
        assert I.normalize_host(value) == lib_normalize(value), f"diverged on {value!r}"
    assert I.normalize_host("no asset found", ["no asset found"]) is None
    assert lib_normalize("no asset found", ["no asset found"]) is None


@pytest.mark.parametrize("value", ["192.0.2.3", " 192.0.2.21 ", "fe80::1",
                                   "[2001:db8::1]", "fe80::1%eth0"])
def test_an_ip_address_is_never_a_hostname(value):
    """UzCORE §2.4.7. Splitting "192.0.2.3" on "." gave "10", so every host on
    that network became one asset on the platform."""
    assert I.normalize_host(value) is None


def test_a_hostname_that_merely_starts_with_digits_is_kept():
    assert I.normalize_host("10web.corp.local") == "10web"
    assert I.normalize_host("2001-db.example.org") == "2001-db"


# --- the standard vs the tools actually shipped ------------------------------

def test_every_catalog_tool_has_a_registered_source_type():
    """A tool the connector ships but the standard cannot name would have to
    invent a source_type at cutover, which is how id-spaces fork."""
    from connector.core import catalog

    expected = {"wazuh": "wazuh", "soar": "updive-soar",
                "siem": "updive-siem", "copilot": "socfortress-copilot",
                "thehive": "thehive", "fortisiem": "fortisiem",
                "fortisoar": "fortisoar"}
    assert set(catalog.TOOLS) == set(expected), (
        "a tool was added or renamed; give it a source_type in identity.SOURCE_TYPES "
        "and add it here")
    for slug in expected.values():
        assert slug in I.SOURCE_TYPES
