"""The `nsoc-1` identity standard: how a report or event gets its id.

The rule this exists to make true:

    The same real-world event yields the same id, whoever computed it.

That has to hold for this connector, for a rewrite of it, and for an
organisation that integrates with the platform without using it at all. It did
not hold before. Each adapter had invented its own recipe -- the SOAR passed the
case uuid through untouched, CoPilot hashed `copilot:{customer_code}:{case_id}`
under one namespace, the file adapter hashed `file:{org_id}:{source_id}` under a
different one, and the tool name ended up encoded twice, inconsistently. None of
it was written down, so nobody outside this package could reproduce an id even
in principle.

Two ids, and the difference matters
-----------------------------------
* **Entity id** (`report_id`, `metadata.uid`, `asset_uid`) -- *which thing is
  this?* Stable for the life of the case, reused by every update to it. The
  schema says so: "reused for every update. The platform's idempotency key."
* **Delivery key** (the `Idempotency-Key` header) -- *have I already got this
  version of it?* Changes whenever the content changes. See `delivery_key`.

Conflating them is the classic failure: an id that changes on update makes every
edit a new incident, and an id that never changes makes an updated incident
indistinguishable from a replay.

Why the encoding is fussy
-------------------------
Fields are NFC-normalized, trimmed, and percent-encoded before they are joined
with ":". The percent-encoding is not decoration. Without it the join is not
injective -- ("a:b", "c") and ("a", "b:c") produce the same string, so a case id
or hostname containing a colon silently computes some other event's id. See
`canonical_string`.

Deliberate asymmetry: assets are not uuids
------------------------------------------
`report_id` and an alert's `metadata.uid` are uuid5 values. `asset_uid` is a
normalized hostname. That is not an oversight. An asset is a *thing in the
world* with a natural key that two different tools can independently arrive at;
an incident is a *record*, and only its source has a name for it. `asset_uid` is
also the documented human-readable join to
`incident_report.technical.affected_asset_uids`, which hashing would destroy.

The spec text published for integrators is `docs/identity-standard.md`, and the
conformance vectors both it and `tests/test_identity.py` are checked against are
`docs/identity-vectors.json`.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import unicodedata
import uuid
from typing import Any, Iterable, Optional
from urllib.parse import quote

SCHEME = "nsoc-1"

# The one published namespace, replacing the two per-tool ones. Unlike those,
# this domain is current and is expected to stay: it names the platform the
# standard belongs to. It is still a uuid5 input, so it is frozen for the life
# of the scheme -- a new domain means `nsoc-2`, not an edit here.
NSOC_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.csec.uz/ns/nsoc-1")

# `source_type` names the PRODUCT, not the category.
#
# The obvious design -- a category vocabulary ("siem", "soar", "edr") -- is
# broken, and quietly. An organisation running both Wazuh and Updive SIEM would
# give both `source_type = "siem"`, and with `source_instance` empty on each,
# alert 42 from either tool computes the SAME id. Two unrelated detections, one
# identity, no error anywhere. What defines an id-space is the product that
# issued the id, so that is what the field carries.
#
# It also replaces `adapter.name` ("copilot-cases", "soar-alerts"), a private
# string a third-party integrator has no way to guess.
#
# Registered slugs are short. Anything not registered MUST use a reverse-DNS
# identifier owned by the vendor (`com.example.product`), which is globally
# unique without anyone having to run a registry -- so an organisation is never
# blocked waiting for a slug. A tool that IS registered must use its slug: two
# spellings of one product would mean two id-spaces, which is the bug this
# field exists to prevent.
SOURCE_TYPES = frozenset({
    "wazuh",                # Wazuh Indexer
    "updive-soar",          # Updive SOAR (case management)
    "updive-siem",          # Updive SIEM
    "socfortress-copilot",  # SOCFortress CoPilot
    "thehive",              # StrangeBee TheHive 5
    "fortisiem",            # Fortinet FortiSIEM
    "fortisoar",            # Fortinet FortiSOAR
    "file",                 # the offline / file-drop fallback path
})

# Reverse-DNS escape hatch: at least one dot, lowercase, no delimiter clash.
_REVERSE_DNS = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

TELEMETRIES = frozenset({"incident_report", "alert", "asset_inventory"})


def valid_source_type(value: str) -> bool:
    """A registered slug, or a vendor-owned reverse-DNS name."""
    return value in SOURCE_TYPES or bool(_REVERSE_DNS.match(value or ""))


# --- encoding ----------------------------------------------------------------

def pct(value: Any) -> str:
    """One field, made safe to join: NFC, trimmed, percent-encoded.

    Only the RFC 3986 unreserved set (`A-Za-z0-9-._~`) survives literally;
    everything else, ":" included, becomes %XX. That is what makes
    `canonical_string` injective.

    NFC matters for real inputs: a hostname typed with a combining accent and
    the same hostname with the precomposed character are the same name to a
    human and different bytes to sha256.
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    return quote(unicodedata.normalize("NFC", text).strip(), safe="")


def canonical_string(telemetry: str, org_id: str, source_type: str,
                     source_event_id: str, source_instance: str = "") -> str:
    """The exact string that gets hashed. Six fields, ":"-joined, each `pct`-encoded.

        nsoc-1:<telemetry>:<org_id>:<source_type>:<source_instance>:<source_event_id>

    `org_id` is the **subject** org -- whose estate the finding is about -- never
    the sender. The two differ under the sectoral-SOC relay model, where one
    sender reports for many orgs; keying on the sender would give the same
    incident two identities depending on who relayed it.

    `source_instance` is empty for the ordinary single-instance case and carries
    an operator-declared label when one organisation runs two of the same tool.

    `source_event_id` is trimmed but never lowercased: source ids are frequently
    case-sensitive, and folding case would merge two distinct cases.
    """
    if telemetry not in TELEMETRIES:
        raise ValueError(f"unknown telemetry {telemetry!r}; expected one of {sorted(TELEMETRIES)}")
    if not valid_source_type(source_type):
        raise ValueError(
            f"invalid source_type {source_type!r}: use a registered slug "
            f"({', '.join(sorted(SOURCE_TYPES))}) or a vendor-owned reverse-DNS name "
            f"such as 'com.example.product'.")
    if not str(source_event_id or "").strip():
        raise ValueError("source_event_id is required: an event with no source id has no identity")
    if not str(org_id or "").strip():
        raise ValueError("org_id is required")
    return ":".join((SCHEME, pct(telemetry), pct(org_id), pct(source_type),
                     pct(source_instance), pct(source_event_id)))


# --- entity ids --------------------------------------------------------------

def report_id(org_id: str, source_type: str, source_event_id: str,
              source_instance: str = "") -> str:
    """`incident_report.report_id` -- stable for the life of the case."""
    return str(uuid.uuid5(NSOC_NS, canonical_string(
        "incident_report", org_id, source_type, source_event_id, source_instance)))


# UzCORE 1.0 (guide §1.5.1): the namespace every organisation uses, published
# by the platform and never to be changed. `report_id` is RECOMPUTED, never
# stored, from (org_id, source_case_id) -- so two connectors reporting the same
# case of the same org converge on one id.
UZCORE_NS = uuid.UUID("17e9f2a9-2473-5a70-b622-f121ae871cb0")


def uzcore_report_id(org_id: str, source_case_id: str) -> str:
    """`incidents[].report_id` per UzCORE §1.5: uuid5 over `org_id|case_id`.

    The normalisation rules (§1.5.2) are part of the formula: the org id is
    lowercased and stripped (UUIDs arrive in either case), the case id is ONLY
    stripped -- case ids are case-sensitive, `CASE-441` != `case-441`.
    """
    org = str(org_id or "").strip().lower()
    case = str(source_case_id or "").strip()
    if not org or not case:
        raise ValueError("org_id and source_case_id are both required for a report_id")
    return str(uuid.uuid5(UZCORE_NS, f"{org}|{case}"))


def alert_uid(org_id: str, source_type: str, source_event_id: str,
              source_instance: str = "") -> str:
    """The national id for one detection, carried in OCSF `metadata.uid`.

    `finding_info.uid` keeps the source tool's own detection id, because that is
    what OCSF means by that field; this is the national identifier beside it.
    """
    return str(uuid.uuid5(NSOC_NS, canonical_string(
        "alert", org_id, source_type, source_event_id, source_instance)))


def normalize_host(value: Any, placeholders: Iterable[str] = ()) -> Optional[str]:
    """THE join key: lowercase short hostname. 'DC-01.example.org' -> 'dc-01'.

    Kept byte-identical to `adapters/lib.normalize_host`, which has carried this
    logic since before the standard existed; `tests/test_identity.py` asserts the
    two agree over a corpus so the copy cannot drift while both exist.

    `.strip()` is load-bearing, not cosmetic: two Wazuh call sites once omitted
    it, and a hostname with stray whitespace produced a different key there than
    everywhere else -- a silent, per-host correlation failure with no error.
    """
    if not isinstance(value, str):
        return None
    value = value.strip()
    # UzCORE §2.4.7: an IP address is never written as a hostname. Without
    # this, "192.0.2.3" became "10" and every host on that network joined
    # to one fake asset.
    if _is_ip(value):
        return None
    host = value.split(".")[0].lower()
    if not host or host in tuple(placeholders):
        return None
    return host


def _is_ip(value: str) -> bool:
    """IPv4/IPv6, also bracketed (`[fe80::1]`) or with a zone (`fe80::1%eth0`)."""
    candidate = value.strip("[]").split("%")[0]
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def normalize_mac(value: Any) -> Optional[str]:
    """Lowercase colon-separated MAC, so 00-1B-44-11-3A-B7 and 001b:4411:3ab7
    are one key. Returns None unless it really is 12 hex digits."""
    if not isinstance(value, str):
        return None
    hexes = "".join(c for c in value.lower() if c in "0123456789abcdef")
    if len(hexes) != 12:
        return None
    return ":".join(hexes[i:i + 2] for i in range(0, 12, 2))


_normalize_mac = normalize_mac         # the old private name


def asset_uid(hostname: Any = None, mac: Any = None, source_type: str = "",
              source_id: Any = None, placeholders: Iterable[str] = ()) -> Optional[str]:
    """`asset_inventory.assets[].asset_uid`, and the value an incident puts in
    `technical.affected_asset_uids`. A hostname, not a hash -- see the module
    docstring for why this one is deliberately not a uuid.

    The fallback chain is ordered by how likely two independent tools are to
    agree on the value:

      1. normalized hostname   -- both tools see the same name
      2. normalized MAC        -- both see the same NIC, prefixed `mac:`
      3. `<source_type>:<id>`  -- a last resort that CANNOT join across tools,
         and is namespaced so it at least never collides with another tool's ids

    Returns None when nothing identifies the asset, which the caller must treat
    as "do not emit", never as an empty-string uid shared by every such device.
    """
    host = normalize_host(hostname, placeholders)
    if host:
        return host
    addr = normalize_mac(mac)
    if addr:
        return f"mac:{addr}"
    ident = str(source_id).strip() if source_id is not None else ""
    if ident and source_type:
        return f"{pct(source_type)}:{pct(ident)}"
    return None


# --- delivery key ------------------------------------------------------------

def js_numbers(obj: Any) -> Any:
    """Recursively coerce integral floats to int so serialization matches
    JavaScript JSON.stringify (JS emits 7, not 7.0). Leaves everything else
    untouched. The platform re-serializes our body JS-style to verify the HMAC
    signature, so this is a wire-compatibility requirement, not a preference.

    Lives here rather than in `transport` because the delivery key and the HMAC
    `dataToSign` string must agree on number formatting; two copies of this
    function is exactly the drift this module exists to prevent.
    """
    if isinstance(obj, float):
        return int(obj) if obj.is_integer() else obj
    if isinstance(obj, dict):
        return {k: js_numbers(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [js_numbers(v) for v in obj]
    return obj


def canonical_json(obj: Any) -> str:
    """Deterministic JSON for hashing: **sorted keys**, compact separators, raw
    UTF-8, integral floats without a trailing .0.

    Sorted keys is the one difference from `transport._json_compact`, which
    preserves insertion order because the HMAC signature must cover the bytes
    actually sent. Insertion order is a property of whoever built the dict, so it
    is exactly the wrong thing for an id two implementations must agree on.
    """
    return json.dumps(js_numbers(obj), separators=(",", ":"),
                      ensure_ascii=False, sort_keys=True)


def delivery_key(body: Any) -> str:
    """The `Idempotency-Key` header: sha256 over the canonical body.

    Reproducible by anyone holding the same body, which the old key was not --
    it hashed `adapter.name` and the multi-org `key_prefix`, both private to this
    package. Any content change yields a new key and the body is re-delivered;
    the platform recognises it as the same entity by `report_id` and records an
    update.

    A connector may still keep a cheaper local test for "has this changed?" --
    the outbox does, using the source's `updated_at` and a state fingerprint --
    but that is an optimisation that never leaves the process.
    """
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


# --- legacy, for the migration table only ------------------------------------
#
# The pre-standard derivations, kept so `old -> new` can be computed for the
# ~19,700 findings already delivered. These namespaces are the historical ones
# and MUST NOT be updated to the platform's current domain: they are uuid5
# inputs, and re-keying them would defeat the very mapping they exist to build.
# `tests/test_identity.py` asserts they still equal what the adapters compute.

_LEGACY_COPILOT_NS = uuid.UUID("e012994d-ede5-56bf-b56b-eb98eb949ad1")
#   == uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.uz/ns/copilot/incident_report")
_LEGACY_FILE_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.uz/ns/file/incident_report")


def legacy_report_id(source_type: str, source_event_id: str, *,
                     org_id: str = "", customer_code: str = "") -> str:
    """What `report_id` was before `nsoc-1`, per source. Migration input only.

    Three shapes, because three adapters each chose their own:
      soar     the case uuid, passed through untouched
      copilot  uuid5(copilot_ns, "copilot:{customer_code}:{case_id}")
      file     uuid5(file_ns,    "file:{org_id}:{source_id}")
    """
    if source_type == "soar":
        return str(source_event_id)
    if source_type == "copilot":
        return str(uuid.uuid5(_LEGACY_COPILOT_NS, f"copilot:{customer_code}:{source_event_id}"))
    if source_type == "file":
        return str(uuid.uuid5(_LEGACY_FILE_NS, f"file:{org_id}:{source_event_id}"))
    raise ValueError(f"no legacy report_id derivation for {source_type!r}")
