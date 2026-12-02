# `nsoc-1` — identity standard for national cyber reporting

**Status:** draft, pending agreement with the platform team
**Applies to:** `incident_report`, `alert`, `asset_inventory`
**Reference implementation:** [`connector/identity.py`](../connector/identity.py)
**Conformance vectors:** [`identity-vectors.json`](identity-vectors.json)

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in RFC 2119.

---

## 1. The problem

Every finding delivered to the national platform needs an identifier. That
identifier has one job:

> The same real-world event MUST yield the same identifier, whoever computed it.

If two systems reporting the same incident produce different ids, the platform
holds two incidents. If an update to an incident produces a different id from the
original, the update becomes a second incident and the first is frozen forever.
Neither failure raises an error anywhere — the data validates, is accepted, and
is quietly wrong.

Before this standard, identity was whatever each integration happened to do. In
the reference connector alone there were three different derivations for
`report_id` and two different id-spaces for `asset_uid`, none of them written
down. An organisation integrating without that connector had nothing to
implement against.

## 2. Two identifiers, and why they are not the same one

This is the distinction most integrations get wrong, so it comes first.

| | **Entity id** | **Delivery key** |
|---|---|---|
| Answers | *Which thing is this?* | *Have I already received this version of it?* |
| Fields | `report_id`, `metadata.uid`, `asset_uid` | `Idempotency-Key` HTTP header |
| Changes when | never, for the life of the thing | any time the content changes |
| Purpose | correlation, updates, joins | de-duplication of retries |

An incident that is opened, escalated and closed is **one** entity id and
**three** delivery keys. Collapsing them into one identifier breaks in one of two
directions, both silent:

- one id that changes on update → every edit becomes a new incident;
- one id that never changes → an update is indistinguishable from a replay and is
  discarded.

## 3. The canonical string

All entity ids derive from one string.

```
canonical = "nsoc-1" ":" telemetry ":" org_id ":" source_type ":" source_instance ":" source_event_id
```

Each of the five variable fields MUST be, in order:

1. encoded as **UTF-8**;
2. normalized to **Unicode NFC**;
3. **trimmed** of leading and trailing whitespace;
4. **percent-encoded** so that only the RFC 3986 *unreserved* set —
   `A-Z a-z 0-9 - . _ ~` — remains literal. Every other byte, including `:`,
   becomes `%XX` with **uppercase** hex digits.

Then the six parts are joined with `:`.

> **Step 4 is not cosmetic.** Without it the join is ambiguous:
> `source_instance="a:b"`, `source_event_id="c"` and `source_instance="a"`,
> `source_event_id="b:c"` produce byte-identical strings. Any source id
> containing a colon would compute a different event's identifier.
>
> **Implementer's note.** JavaScript's `encodeURIComponent` does **not** encode
> `!`, `'`, `(`, `)` or `*`. An implementation that relies on it without
> correction is **not conformant**. Python's `urllib.parse.quote(s, safe="")` is
> correct as-is. Vectors covering exactly these characters are in
> `identity-vectors.json`.

### 3.1 Field definitions

**`telemetry`** — one of `incident_report`, `alert`, `asset_inventory`. An
incident and an alert that share a source id are different events and MUST NOT
share an identifier.

**`org_id`** — the national organisation identifier of the **subject** org: the
one whose estate the finding is about. Where a sectoral SOC reports on behalf of
its members, this is the member, never the sender. Keying on the sender would
give one incident two identities depending on who relayed it.

**`source_type`** — identifies the **product** that issued `source_event_id`.

> **Why the product and not the category.** A category vocabulary (`siem`,
> `soar`, `edr`) is the obvious design and it is broken. An organisation running
> two SIEMs would label both `siem`; with `source_instance` empty on each, event
> `42` from either computes the *same* identifier. Two unrelated detections, one
> identity, no error. What defines an id-space is the product that issued the id.

Registered products use their registered slug and MUST NOT use any other
spelling:

| slug | product |
|---|---|
| `wazuh` | Wazuh Indexer |
| `updive-soar` | Updive SOAR (case management) |
| `updive-siem` | Updive SIEM |
| `socfortress-copilot` | SOCFortress CoPilot |
| `file` | offline / file-drop reporting |

A product that is not registered MUST use a **reverse-DNS identifier under a
domain the vendor controls** — `com.example.product`, lowercase, at least one
dot. No organisation is ever blocked waiting for a registry entry. If a product
is later registered, ids derived before that point keep their old
`source_type`; see §7.

**`source_instance`** — empty for the ordinary case of one deployment per
product. When one organisation runs **two or more deployments of the same
product**, each MUST carry a distinct, stable, operator-declared label. This is
the one field whose value is a local naming decision; it MUST NOT change once
chosen, because changing it re-identifies every event from that deployment.

**`source_event_id`** — the source product's own immutable identifier for the
record. It is trimmed but otherwise used **verbatim**, and in particular is
**not** lowercased: source ids are frequently case-sensitive, and folding case
would merge distinct records. If a source has no stable id for a record, it has
no identity under this standard — see §6.

## 4. Deriving each identifier

### 4.1 Namespace

```
NSOC_NS = uuid5(NAMESPACE_URL, "https://nsoc.csec.uz/ns/nsoc-1")
        = ab04a112-291a-5161-b72c-2be7366bfc47
```

where `NAMESPACE_URL` is the RFC 4122 URL namespace
`6ba7b811-9dad-11d1-80b4-00c04fd430c8`. Implementations SHOULD compute this
rather than hard-code it, and MUST arrive at the value above.

This constant is frozen for the life of the scheme. A change of platform domain
does **not** change it; that would re-identify every finding ever delivered. A
new namespace means a new scheme (`nsoc-2`).

### 4.2 `incident_report.report_id`

```
report_id = uuid5(NSOC_NS, canonical(telemetry="incident_report", …))
```

Stable for the life of the case and reused by every update to it, which is what
the schema means by *"reused for every update."*

### 4.3 `alert` — OCSF Detection Finding

Two fields, deliberately:

- `finding_info.uid` MUST remain the **source product's own detection id**. That
  is what OCSF means by the field, and tooling that reads OCSF expects it.
- `metadata.uid` carries the national identifier:

```
metadata.uid = uuid5(NSOC_NS, canonical(telemetry="alert", …))
```

### 4.4 `asset_inventory.assets[].asset_uid`

**`asset_uid` is not a uuid, and that is intentional.**

An asset is a *thing in the world* with a natural key that two different tools
can independently arrive at. An incident is a *record*, and only its source has a
name for it. `asset_uid` is also the join key from
`incident_report.technical.affected_asset_uids`; hashing it would destroy a join
that operators read directly.

The value MUST be the first of these that yields a result:

1. **normalized hostname** — trim, take the label before the first `.`,
   lowercase. `DC-01.example.org` and `dc-01` both give `dc-01`.
   An IP address (v4 or v6) is **not** a hostname and yields nothing here
   (UzCORE guide §2.4.7) — `192.0.2.3` must not become `10`.
2. **normalized MAC** — lowercase, colon-separated, prefixed `mac:`.
   `00-1B-44-11-3A-B7` gives `mac:00:1b:44:11:3a:b7`.
3. **`<source_type>:<source id>`**, both percent-encoded — a last resort that
   **cannot** join across tools, namespaced so it at least never collides.

If none yields a value, the asset has no identity and MUST NOT be emitted. It
MUST NOT be given an empty or placeholder uid, which would merge every
unidentifiable device into one fictional asset.

Sources that emit sentinel strings for "no asset" (for example the literal
`no asset found`) MUST treat them as absent at step 1.

### 4.5 The delivery key

```
Idempotency-Key = lowercase_hex( sha256( canonical_json(body) ) )
```

`canonical_json` is JSON with:

- object keys sorted by Unicode code point;
- no insignificant whitespace (`,` and `:` separators);
- non-ASCII emitted as raw UTF-8, not `\uXXXX`;
- integral numbers emitted without a fractional part (`7`, never `7.0`).

Sorting is what makes this reproducible: insertion order is a property of
whichever program built the object, not of the content.

Senders MAY additionally keep a cheaper local test for "has this changed since I
last sent it" — the reference connector uses the source's `updated_at` plus a
state fingerprint — but such a test is a local optimisation and MUST NOT appear
on the wire.

## 5. Worked example

An Updive SOAR case at organisation `ORG-001`, single deployment:

```
telemetry        incident_report
org_id           ORG-001
source_type      updive-soar
source_instance  (empty)
source_event_id  0f8b7d4e-1c2a-4f5b-9a3d-7e6c5b4a3d2f

canonical  nsoc-1:incident_report:ORG-001:updive-soar::0f8b7d4e-1c2a-4f5b-9a3d-7e6c5b4a3d2f
report_id  uuid5(ab04a112-291a-5161-b72c-2be7366bfc47, canonical)
```

`identity-vectors.json` carries this and 30-odd others, including the encoder
edge cases, Unicode normalization, and the pair proving `wazuh` event `42` and
`updive-siem` event `42` at one organisation do not collide. **An implementation
is conformant if and only if it reproduces every expected value in that file.**

## 6. Records with no stable source id

Some sources emit records with no durable identifier. Under this standard such a
record **has no identity** and an implementation MUST NOT invent one. In
particular it MUST NOT use:

- a random uuid — a re-collection produces a different id and the platform sees
  a duplicate;
- the time of reporting — the same failure, once per run;
- a hash of the whole record — any cosmetic change to the source record, an
  added whitespace or a reordered field, produces a new identity.

The correct responses are, in order of preference: obtain a stable id from the
source; derive one from immutable source fields the product itself treats as a
key; or do not report the record.

## 7. Versioning

The literal `nsoc-1` prefix inside the canonical string is the scheme version. It
exists so that a future change to the derivation cannot silently produce
colliding ids: `nsoc-2` would hash different strings under a different namespace.

Within `nsoc-1` the derivation is **frozen**. Additions that do not alter any
existing computed value — registering a new `source_type` slug, documenting a new
telemetry — are permitted. Anything that changes an id already produced requires
a new scheme version.

## 8. Migration from the pre-standard derivations

Organisations already reporting have identifiers derived by the ad-hoc schemes
this standard replaces. Adopting `nsoc-1` changes them, so it is a coordinated
cutover, not a connector upgrade:

1. The sender produces an `old_report_id → new_report_id` mapping covering every
   entity it has previously delivered.
2. The platform loads that mapping.
3. Only then does the sender begin emitting `nsoc-1` identifiers.

Reversing steps 2 and 3 makes every existing incident re-appear as new and
detaches it from its history.

The mapping MUST also cover identifiers that *refer* to entities, or the graph
breaks while each node stays individually valid:

- `incident_report.related_report_id`
- `alert.finding_info.related_events[].uid`

The reference connector generates this mapping with `connector id-migration`,
which reads copies of its own databases and delivers nothing.

## 9. Open items for the platform team

This standard describes both ends of an interface, and only one end is in this
repository. Before it is published as normative:

- **Agreement on the scheme itself**, in particular §4.4 — that `asset_uid` is a
  hostname rather than a uuid — since the platform's correlation views depend on
  it.
- **An owner and a process for the `source_type` registry.** A controlled
  vocabulary without a maintainer becomes a stale list, and the reverse-DNS
  escape hatch then becomes the norm.
- **Confirmation of the migration sequence in §8**, including who verifies the
  mapping is complete before the cutover.
