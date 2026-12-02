# Scripts

## Has the national contract moved?

`uzcore_schema_check.py` fetches the schemas published at
https://rakhmatillo.github.io/uzcore-docs/ (default: the release the tests pin)
and compares them byte for byte with `connector/schemas/uzcore.*`. Read-only;
exit 1 on any difference. `--version 1.0.2` checks a newer release before
adopting it.

## Before you deploy: prove the keys did not move

This is no longer a script. It moved into the CLI as `connector preflight`,
because only `connector*` is packaged — as a file under `scripts/` it did not
exist on the machines it needed to run on.

```bash
python -m connector.cli preflight
```

It copies your real outbox and config databases, collects one cycle against the
copies, and requires **`enqueued=0`**. Nothing is delivered. If a key changed,
the platform cannot dedup the re-sends — its dedup is on the same key — and it
ingests the history again. This is the one question the unit suite cannot
answer, because every test builds its own outbox.
