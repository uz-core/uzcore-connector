# Adding a source tool

The one authoritative guide. Three earlier answers to this question existed in
`README.md`, `CLAUDE.md` and a changelog bullet, and they disagreed; this
replaces all three.

## Which of the three ways you want

| | Declarative spec | Python plugin | Built-in |
|---|---|---|---|
| What it is | a JSON document | a `.py` file on the host | code in this repo |
| Who installs it | anyone, through the admin UI | a sysadmin, into `plugins_dir` | us, in a release |
| Can it be pasted? | **yes** — a spec never becomes code | **no**, and the UI offers no way to | n/a |
| Reaches | ~53% of a real adapter's fields | everything | everything |
| Start here unless | you need something in the list below | | you are us |

**Start with a spec.** Measured against the hand-written SOAR alert adapter,
`examples/specs/soar-alerts.spec.json` reproduces about half its leaf fields.
What a spec deliberately cannot express, and what therefore needs a plugin:

- **timestamp repairs** — the SOAR's `first_seen_at` carries local time under a
  false `Z`, and correcting it is a validate → re-parse → re-validate loop, not
  a mapping
- **cross-record aggregation** — min/max/count over child records
- **size-budgeted raw curation** — dropping whole branches to fit a byte budget
- **anything needing a second request per record**

A plugin is ordinary Python in the connector process — the process holding the
national platform's HMAC key, every source credential and the outbox. Installing
one is equivalent to granting shell access as the connector user. That is why it
is a file a sysadmin puts on the host and never a paste box.

## A declarative spec

Paste it at **Settings → Custom adapters**, press **Check**, then **Preview one
record**, then save. Preview runs the mapping against a real record and
validates the result against the national schema *before* anything is stored —
a spec that validates can still map the wrong field, and without a preview the
first evidence of that is wrong data on the platform.

```json
{
  "spec_version": 1,
  "key": "acme",
  "label": "ACME SIEM",
  "telemetry": {"key": "alerts", "label": "Detections", "finding_type": "alert"},
  "fetch": {
    "path": "/api/alerts", "id_path": "id", "items_path": "data",
    "time_path": "detected_at",
    "auth": {"style": "bearer"},
    "pagination": {"style": "page", "param": "page", "size_param": "per_page"},
    "since": {"style": "server_param", "param": "after"}
  },
  "map": {
    "time_ms":     {"path": "detected_at", "transforms": ["epoch_ms"]},
    "severity_id": {"path": "severity",
                    "enum": {"critical": 5, "high": 4, "medium": 3, "low": 2},
                    "enum_default": 0},
    "title":       {"path": "rule_name", "max_len": 200},
    "device":      {"fields": {"hostname": {"path": "host",
                                            "transforms": ["normalize_host"]}}}
  }
}
```

An alert spec must produce the two fields UzCORE requires beyond the basics:
`title` (the rule's NAME, not the event text) and `device.hostname` (the join
key to the asset inventory). A record without a host fails edge validation and
is counted as rejected -- never sent with an invented one. Anything the UzCORE
alert profile has no slot for (`desc`, `labels`, `src_url`, `raw_data`...) is
ignored by the builder.

Three things worth understanding before you write one:

**`since.style` is a correctness property, not a preference.** `server_param`
when the API filters; `client_filter` when it does not; `client_early_stop` only
if results really are newest-first; `ignored` when the source mutates records
without moving any timestamp — there, any filter drops exactly the edits you are
trying to report.

**`transforms` is an allow-list.** Every name is looked up in a table
`connector/adapters/declarative.py` owns. This is the whole reason a spec is
safe to paste: it cannot import, open a file, or call anything not on that list.

**The change fingerprint is derived, not declared.** For a `full_scan` source,
re-delivery is decided by hashing exactly the source paths your mapping reads.
Too narrow and edits are silently dropped; too wide and every cycle re-sends
everything. **Check** shows you the derived read set.

## A Python plugin

Copy `examples/plugins/acme_siem.py`. It is a working file with the reasoning in
its docstring. The shape:

```python
from connector import (Finding, FindingType, RawEvent, adapterlib, catalog,
                       ocsf, plugin_adapter, stable_idempotency_key)

class AcmeAlertAdapter:
    name = "acme-alerts"                 # first component of every key -- NEVER change it
    finding_type = FindingType.ALERT

    @classmethod
    def from_config(cls, cfg): ...       # read cfg.acme_* and build a client
    def collect(self, since): ...        # yield RawEvent(source_id=..., data=...)
    def to_finding(self, raw): ...       # map to a national body
    def probe(self): ...                 # ONE bounded request

TOOL = catalog.Tool(key="acme", label="ACME SIEM", description="...",
                    provenance=catalog.PLUGIN,
                    fields=[...], telemetries={"alerts": catalog.Telemetry(...)})
```

**Import from `connector` and nothing deeper.** That top-level surface is the
adapter API and is stable. `connector.adapters.wazuh.alerts` is an internal path
that will move.

Then check it before enabling:

```bash
python -m connector.cli check-adapter \
    --plugin  plugins/acme_siem.py \
    --samples examples/acme-alerts.sample.json \
    --set acme_url=https://acme.example
```

## A built-in (contributing one to this repo)

Add a directory and a catalog entry. Nothing else — no `Config` field, no CLI
flag, no test list.

1. `connector/adapters/acme/` with `client.py` and one module per telemetry.
   Two adapters may share `client.py`, `common.py`, `lib.py` and `ocsf.py`, and
   nothing else: an adapter importing another adapter couples two
   organisations' mappings together (invariant #2).
2. A `Tool` in `connector/core/catalog.py`. Its `Field`s define the settings —
   they become `Config` attributes automatically, they render in the UI, and a
   `PASSWORD` field is masked in logs automatically. Mark a setting
   `hidden=True` if `Config` needs it but no operator should edit it.
3. `examples/acme-alerts.sample.json`, a few real source records.
4. A `SAMPLES` entry in `tests/test_conformance.py` — this is the only test file
   you touch, and it is one line.

The tests find the rest: `test_catalog` discovers your adapter class and fails
if it is not in the catalog, `test_conformance` runs it against the same bar
third parties get, and `test_layering` fails if you import across a boundary.

## The rules that will bite you

- **`adapter.name` is permanent.** It is the first component of every
  idempotency key. Changing it re-sends every finding the adapter has ever
  delivered, and the platform's dedup — keyed on the same value — cannot catch
  it. `tests/test_golden_identity.py` pins the current keys.
- **Keys must be deterministic from source identity alone.** No `reported_at`,
  no UUIDs, no timestamp of *this* run. Re-collecting must produce the same key.
- **Never reimplement the join key.** `adapterlib.normalize_host` is what makes
  `incident_report.technical.affected_asset_uids` line up with
  `asset_inventory.assets[].asset_uid`. A missing `.lower()` breaks national
  correlation with no error anywhere.
- **`probe()` must make a bounded number of requests.** Every client here
  paginates to exhaustion, so `list()` or `len()` over one turns Test Connection
  into a full extract. The Wazuh probe once made one HTTP request per alert in
  the index.
- **Adapters stay thin.** No platform auth, no retry, no outbox, no tenant
  logic. `tenant_id` never appears in a payload — the platform derives it from
  the credential, and that is the isolation guarantee.
- **Your adapter must not know about organizations.** One process can serve
  several, and the same tool can be configured once per org — but each instance
  hands your `from_config(cfg)` a `Config` describing exactly one source and one
  org, so there is nothing to do. Do not read a connector row, do not look for
  an instance id, and above all do not put one in your idempotency key: the core
  folds the instance's `key_prefix` in for you, after `to_finding` returns. An
  adapter that does it itself will double-prefix and re-send its history the
  first time a deployment goes multi-org. See `connector/core/instances.py`.
