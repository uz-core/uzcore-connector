"""The bar an adapter must clear before it is worth enabling.

Given an adapter and a few sample source records, this asserts the properties
the whole pipeline quietly depends on. Each check exists because getting it
wrong fails SILENTLY -- the connector keeps running, the platform keeps
answering 200, and the data is wrong or missing for weeks.

The built-in adapters are run against this same harness in
`tests/test_conformance.py`. That is the point: the bar asked of a third party
is demonstrably the bar we hold ourselves to, not a stricter one invented for
outsiders.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from ..models import RawEvent
from ..schema import SchemaValidator

_HEX = re.compile(r"^[0-9a-f]{16,}$")

# Values that must never be recoverable from an idempotency key. The key is
# stored forever -- retention blanks payloads but keeps keys, which is what
# makes dedup survive pruning -- so anything readable in a key outlives every
# retention policy the operator sets.
_PII_HINTS = ("username", "user", "email", "hostname", "host", "ip", "mac",
              "path", "command", "cmd", "process", "url")


@dataclass
class Report:
    passed: List[str] = field(default_factory=list)
    failed: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failed

    def __str__(self) -> str:
        lines = [f"  PASS  {n}" for n in self.passed]
        lines += [f"  SKIP  {n}" for n in self.skipped]
        lines += [f"  FAIL  {n}" for n in self.failed]
        head = "conformance: %d passed, %d failed, %d skipped" % (
            len(self.passed), len(self.failed), len(self.skipped))
        return "\n".join([head, *lines])


def _mutate(record: Any) -> Optional[Any]:
    """Change one scalar, so 'a material change' can be tested generically."""
    import copy

    if not isinstance(record, dict):
        return None
    for key, value in record.items():
        if isinstance(value, str) and value and key.lower() not in ("id", "uid"):
            out = copy.deepcopy(record)
            out[key] = value + "-changed"
            return out
    return None


def check_adapter(adapter: Any, samples: Sequence[Dict[str, Any]], *,
                  schemas_dir: Optional[str] = None,
                  id_key: str = "id",
                  mutable: bool = False) -> Report:
    """Run every check against one adapter. Never raises: returns a Report."""
    r = Report()
    validator = SchemaValidator(schemas_dir)

    def check(name, fn):
        try:
            result = fn()
        except Exception as exc:
            r.failed.append(f"{name}: {type(exc).__name__}: {exc}")
            return None
        if result is None:
            r.skipped.append(name)
        elif result is True:
            r.passed.append(name)
        else:
            r.failed.append(f"{name}: {result}")
        return result

    def raws():
        return [RawEvent(source_id=str(s.get(id_key, i)), data=s)
                for i, s in enumerate(samples)]

    # 1. The trust boundary. Whatever an adapter emits must pass the national
    #    schemas locally, before anything is enqueued (invariant #3).
    def schema_valid():
        for raw in raws():
            validator.validate_payload(adapter.to_finding(raw).to_payload())
        return True
    check("produces schema-valid payloads", schema_valid)

    # 2. Invariant #1. The platform derives the tenant from the credential; an
    #    adapter that puts one in the body breaks the isolation guarantee.
    def no_tenant():
        for raw in raws():
            if "tenant_id" in json.dumps(adapter.to_finding(raw).to_payload()):
                return "the payload contains tenant_id"
        return True
    check("no tenant_id in the payload", no_tenant)

    # 3. Invariant #5. Re-collecting the same source event must produce the same
    #    key, or every cycle re-sends everything forever.
    def stable_key():
        import copy

        for raw in raws():
            a = adapter.to_finding(raw).idempotency_key
            b = adapter.to_finding(RawEvent(source_id=raw.source_id,
                                            data=copy.deepcopy(raw.data))).idempotency_key
            if a != b:
                return f"key moved on re-collection of {raw.source_id!r}"
        return True
    check("idempotency key is stable across re-collection", stable_key)

    # 4. And it must not depend on THIS run: a key built from a timestamp of now
    #    looks stable within one cycle and re-sends on the next.
    def key_not_volatile():
        keys = {adapter.to_finding(raw).idempotency_key for raw in raws()}
        if len(keys) != len({raw.source_id for raw in raws()}):
            return "two different source records share one key"
        return True
    check("distinct records get distinct keys", key_not_volatile)

    # 5. For a MUTABLE source only: an edit must re-deliver, or the lifecycle
    #    updates the telemetry exists to report are dropped (invariant #7).
    def key_moves_on_change():
        if not mutable:
            return None
        for raw in raws():
            edited = _mutate(raw.data)
            if edited is None:
                continue
            before = adapter.to_finding(raw).idempotency_key
            after = adapter.to_finding(RawEvent(source_id=raw.source_id,
                                                data=edited)).idempotency_key
            if before == after:
                return ("a changed record produced the same key, so the edit "
                        "would never be delivered")
            return True
        return None
    check("a mutable record re-keys when it changes", key_moves_on_change)

    # 6. Keys outlive payloads, so they must be opaque.
    def key_has_no_pii():
        for raw in raws():
            key = adapter.to_finding(raw).idempotency_key
            if not _HEX.match(str(key)):
                return (f"key {key!r} is not an opaque digest; keys are kept "
                        f"forever, long after retention blanks the payload")
            flat = json.dumps(raw.data, default=str).lower()
            for hint in _PII_HINTS:
                for word in re.findall(rf'"{hint}"\s*:\s*"([^"]{{4,}})"', flat):
                    if word.lower() in str(key).lower():
                        return f"key contains the source value {word!r}"
        return True
    check("idempotency key is opaque", key_has_no_pii)

    # 7. Invariant #2. An adapter reads a source and maps records; auth, retry,
    #    the outbox and tenant logic are the core's, built once.
    def stays_thin():
        import ast
        import inspect
        import textwrap

        try:
            src = textwrap.dedent(inspect.getsource(type(adapter)))
            tree = ast.parse(src)
        except (OSError, TypeError, SyntaxError):
            return None
        # Read the CODE, not the prose. A grep over source text flags any
        # adapter whose docstring explains that it does not touch the outbox --
        # punishing exactly the authors who read the invariants.
        banned = {"outbox": "adapters never touch the outbox",
                  "hmac": "platform auth belongs to the transport",
                  "tenant_id": "the platform derives the tenant from the credential"}
        used = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                used.add(node.id.lower())
            elif isinstance(node, ast.Attribute):
                used.add(node.attr.lower())
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                mod = getattr(node, "module", "") or ""
                used.update(mod.lower().split("."))
                for alias in node.names:
                    used.update(alias.name.lower().split("."))
        for name, why in banned.items():
            if name in used:
                return f"the adapter uses {name!r}: {why}"
        return True
    check("adapter stays thin", stays_thin)

    # 8. The rule that made the last Test-connection bug fixable.
    def probe_is_bounded():
        probe = getattr(adapter, "probe", None)
        if probe is None:
            return None
        import signal

        def timeout(_s, _f):
            raise TimeoutError("probe did not return within 5s; it is probably "
                               "consuming a generator that paginates to exhaustion")
        old = signal.signal(signal.SIGALRM, timeout)
        signal.alarm(5)
        try:
            probe()
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
        return True
    check("probe returns promptly", probe_is_bounded)

    return r
