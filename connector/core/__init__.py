"""The SDK core: built once, identical in every organisation that runs this.

Validation, delivery, retry, idempotency, durable buffering, scheduling and the
tool registry. Nothing here knows about any particular source tool -- that is
`connector.adapters`, and the boundary is the whole design (see invariant #2 in
CLAUDE.md).

`tests/test_layering.py` enforces the one rule that keeps it true: no module in
here may import from `connector.adapters`. The catalog reaches adapters by
dotted string precisely so that stays possible.
"""
