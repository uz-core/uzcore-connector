# Contributing

## Conventions

- Python ≥ 3.11. Standard library first. Type hints on public functions.
- Small, single-responsibility modules. The core/adapter boundary in
  [docs/architecture.md](docs/architecture.md) overrides any convenience.
- Errors: raise typed at the edge, log with context, surface permanent failures
  to operators.
- Logging via `logging.getLogger(__name__)` — the name must stay under
  `connector.*` or it vanishes from the admin UI's log tail. Structured, no
  secrets, no raw payload bodies at INFO.
- No network calls in unit tests.
- Comments explain *why*, especially where the obvious thing is wrong. Most of
  the comments in this repo record a specific bug; do not delete one without
  understanding which.

## Definition of done

- `python -m pytest tests/ -q` green.
- New or changed behaviour has a test. If you fixed a bug, the test must fail
  without the fix — a guard that cannot fire is not a guard.
- No new dependency without a justification in the PR. Orgs install this on
  their own machines; current deps are `jsonschema` and `requests`.
- Schema changes are additive within a `schema_version`, or go through a version
  bump and the versioning policy. The ingestion API binds to the same files.
- No secrets in code, logs, or committed config.

## Things that fail silently here

This connector's characteristic failure is not a crash. It is a connector that
keeps running, keeps logging, and reports nothing — or the wrong thing. Before
you change any of the following, read why it is the way it is:

- **`adapter.name`** is the first component of every idempotency key. Changing
  one re-sends that adapter's entire history, and the platform's dedup is keyed
  on the same value so it cannot catch the duplicates.
  `tests/test_golden_identity.py` pins both the names and, for the sample
  records in `examples/`, the keys they produce. If that test fails after a
  change you did not intend to be an identity change, stop.
- **Watermark and cadence key names** are rows in a deployed database. Rename
  one and the old row is simply never read again: a lost `:lastrun` makes
  `resolve_since` start at *now*, so new findings stop being reported.
  `tests/test_live_shapes.py` pins them.
- **`tool_type`, `telemetry` and `Field.key`** are also rows in a deployed
  database, and three separate log-and-continue paths mean a rename leaves the
  connector with zero sources enabled, three warnings, and a healthy-looking
  service.
- **Anything reading `Config.__dataclass_fields__`** — the unknown-key warning,
  the store filter, the credential mask, and `Config(**kwargs)`. Per-tool
  settings are derived from the catalog; keep them real dataclass fields.
- **`probe()` must make a bounded number of requests.** Clients paginate to
  exhaustion, so `list()` or `len()` over one turns Test Connection into a full
  extract.

## Running the checks

```bash
python -m pytest tests/ -q
```

No test touches the network or a real source, so the suite is safe to run
anywhere.
