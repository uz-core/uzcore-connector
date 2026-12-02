# Architecture

## What this is

The reference **reporting connector** an organisation runs to push standardised
*findings* to the national cybersecurity platform. Outbound-only, push-based.
The platform runs no scanning: every finding, including asset inventory, is
org-reported through ingestion.

It exists because of one boundary:

- the **core** owns validation, auth, submission, retry, idempotency and
  durable buffering — built once, identical in every organisation
- **adapters** own the only per-org part: read a source tool, fill in a finding
  body

## Layout

```
connector/
  __init__.py     THE ADAPTER API. The only surface with a stability promise.
  config.py       Config: defaults < CONNECTOR_* env < store. No config file.
  models.py       Finding, FindingType, RawEvent, stable_idempotency_key
  schema.py       edge validation against schemas/ (items AND assembled requests)
  schemas/        the national contract -- the official UzCORE 1.2.0 files,
                  vendored byte-identical from the published
                  contract (rakhmatillo.github.io/uzcore-docs), and nothing
                  else; a row body is checked by $ref into their items (M21)
  cli.py          run / serve / ui / status / prune / check-adapter /
                  preflight / version
  service.py      `connector serve`: the loop on a thread beside the HTTP server
  webui.py + ui/  the local admin UI (loopback + token)

  core/           built once, identical everywhere
    runtime.py      collect -> validate -> enqueue -> drain
    scheduler.py    what to collect, when, in what order
    catalog.py      the one registry of tools and telemetries
    instances.py    one configured connector = one source + one org; owns the
                    key_prefix rule that keeps two of them apart
    outbox.py       write-through SQLite queue; dedups; survives restarts
    transport.py    HMAC signing + per-finding-type routing; backoff; batching
    store.py        connector configuration written by the admin UI
    logbuffer.py    bounded in-memory log tail for the UI

  adapters/       the only per-org part
    __init__.py     the SourceAdapter protocol + the file fallback adapter
    lib.py          helpers adapters MUST share: the join key, timestamps, IPs
    ocsf.py         OCSF 1.9.0 Detection Finding builder
    declarative.py  adapters supplied as DATA (safe to paste)
    plugins.py      adapters supplied as PYTHON (a sysadmin installs the file)
    conformance.py  the bar an adapter clears before being enabled
    fortinet.py     helpers FortiSIEM AND FortiSOAR share (the incident ->
                    OCSF mapper, host_key, the MITRE/severity readers). The one
                    module two TOOLS share; it is top-level for that reason (M24)
    wazuh/ soar/ siem/ copilot/ thehive/ fortisiem/ fortisoar/
                             one directory per source tool
                             each may hold client.py / common.py -- the only
                             seam two adapters of one tool may share. soar/common.py
                             holds the OCSF mapper both soar adapters use, so an
                             embedded incident_report.alerts[] detection and the
                             standalone alert finding cannot drift apart;
                             copilot/common.py does the same, and also holds
                             _report_id so a detection's link names the uuid its
                             incident is filed under. soar/common.py and
                             fortisoar/common.py each hold alert_uid: a SOAR alert
                             forwarded by its vendor's SIEM is reported under the
                             SIEM's id (M22, M24).
```

Three rules hold this together, and `tests/test_layering.py` enforces all three:

1. **Nothing in `core/` imports from `adapters/`.** Core is shipped identically
   everywhere; the moment it names a source tool, that stops being true. The
   catalog resolves adapters by dotted string for exactly this reason.
2. **`catalog.py` imports nothing from the package.** It is what every layer
   reads — the UI renders from it, the runner iterates it, `Config` derives its
   fields from it. An import here makes `config → catalog → adapters → config`.
3. **No adapter imports another adapter.** Sharing goes through `client.py`,
   `common.py`, `lib.py` or `ocsf.py` -- and, between two tools of one vendor,
   a top-level module such as `fortinet.py`, never one tool's folder.

## Several organizations in one process

A **connector instance** is one source tool, its credentials, and one
organization on the national platform. The same tool may be configured more than
once, and each instance delivers under its own `org_id` / `hmac_key`.

The store used to forbid this, and the reason it gave was correct:
`adapter.name` is a class attribute serving as both the watermark key and the
first component of every idempotency key, so two instances of one tool would
share a read position and dedup each other's findings. `key_prefix` is what
separates them, and it is assigned once, at creation:

```
instance_id == tool_type   ->  key_prefix = ''       every name UNCHANGED
anything else              ->  key_prefix = '<id>/'
```

An upgraded deployment's connectors become the tools' own instances, so nothing
moves and `connector preflight` still reports `enqueued=0`. Everything that
follows from this lives in `core/`, because invariant #2 says an adapter owns no
tenant logic -- and in fact no adapter changed at all: each is handed a `Config`
describing exactly one source and one org, and `from_config(cfg)` reads the same
flat `<tool>_*` attributes it always did.

Three details are load-bearing:

* the **base-cadence gate** is keyed on the instance id, not the prefix. Every
  tool's own instance has an empty prefix, so prefixing alone would leave Wazuh
  and CoPilot sharing one `fast-sources:lastrun`;
* one **Submitter per instance** -- its own credential, session and circuit
  breaker, so one org's stale key cannot stop delivery for the rest. A wire
  batch is signed once, so it only ever holds one instance's rows;
* the outbox keeps ONE global `UNIQUE(idempotency_key)`. The runtime folds the
  prefix into the key before enqueue, so two orgs differ on the wire too --
  which is the stronger guarantee, and it meant no rebuild of a live table.

## The pipeline

```
adapter.collect()  ->  adapter.to_finding()  ->  SchemaValidator  ->  outbox
                                                                        |
                            platform  <-  HMAC + batching  <-  Submitter
```

Everything after `to_finding` is identical for every source. An adapter that
emits an unknown finding type, or a body the national schema rejects, is stopped
locally with a clear message rather than by the platform hours later.

## Invariants

1. **`tenant_id` is never in a payload or a schema.** The platform derives it
   from the authenticated credential. That is the isolation guarantee.
2. **Adapters stay thin** — `collect()` and `to_finding()`. No auth, no HTTP to
   the platform, no retry, no tenant logic, no outbox.
3. **Validate at the edge, always.** Nothing is enqueued unvalidated.
4. **The schema is a frozen contract.** Within a `schema_version`, changes are
   additive only. Orgs integrate against it and the ingestion API binds to the
   same files.
5. **Idempotency keys are deterministic** from source identity alone — never
   `reported_at`, a UUID, or this run's clock.
6. **`409` means already-delivered.** At-least-once plus server dedup gives
   effectively-once. Do not "fix" the submitter treating 409 as success.
7. **Never drop findings silently.** Transient failures retry from the durable
   outbox; permanent rejects are marked failed and surfaced.
8. **Push-only.** The platform never reaches in. The admin UI is the one
   listening socket and binds loopback by default; `CONNECTOR_UI_HOST` moves it,
   and every non-loopback bind is logged as a warning.
9. **Minimal dependencies** — `jsonschema` and `requests`. Orgs install this on
   their own machines.
10. **Secrets never logged, never committed.** `Config.__repr__` masks every
    field the catalog marks `PASSWORD`, derived rather than listed, so a new
    tool's credential is masked automatically.

## Configuration

Two groups, and nothing else is settable from the UI:

- **National Platform** — `BASE_URL`, `ORG_ID`, `HMAC_KEY`. The three endpoint
  paths are constants in `transport.py`: they are part of the national contract,
  not a per-deployment choice. The org pair here is the DEFAULT; a connector may
  carry its own.
- **Per connector** — `org_id`, `hmac_key`, and optional interval overrides.
  `base_url` is not among them: there is one national platform.
- **General** — `poll_interval_seconds`, `asset_poll_interval_seconds`,
  `outbox_prune_interval_seconds`, `outbox_retention_days`, `plugins_dir`.

The listen address is the one deliberate exception: `CONNECTOR_UI_HOST` and
`CONNECTOR_UI_PORT` are **environment-only**, resolved by `webui.resolve_bind`,
and are not `Config` fields, store settings or UI controls. It is the socket the
UI is reached through, so a typo entered there locks the operator out of the only
place to correct it; nothing re-binds a live socket, so a stored value would be
the one setting needing a restart; and exposing stored credentials past loopback
belongs in a root-owned file in `/etc` rather than behind a web form.
`tests/test_bind.py` asserts the omission so it cannot be helpfully added.

Per-tool settings are **derived from the catalog**, not declared in `Config`.
A tool's `Field` list is the single description of its settings: it defines the
`Config` attribute, the UI form, the store column, and whether the value is
masked in logs.

Assets keep their own interval deliberately: a snapshot is one CVE request per
agent against CoPilot and a seven-index scan against Wazuh, while its
idempotency key is per `(org, day)` — so a faster cadence cannot make the data
fresher, it only re-does the source-side work.

## Running it

`connector serve` is the deployment: one process, the collection loop on a
background thread, the admin UI on the main thread, one SIGTERM stopping both.
Configure everything at `http://127.0.0.1:8770/` and the loop picks changes up
on its next cycle. Nothing needs a restart. The packaged unit's `ExecStart`
carries no flags at all — not which connectors run, and not where the UI listens.

Three rules hold the concurrency together: **every outbox write happens on the
loop thread** (`claim_due` does not actually claim, so two drainers would
double-POST); **reads go through the shared `SqliteOutbox`**, which is
`check_same_thread=False` behind a lock with a busy timeout; and **`/healthz`
touches no database**, so a VACUUM cannot make the service look dead.
