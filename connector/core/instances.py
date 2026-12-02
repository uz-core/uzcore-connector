"""One configured connector: a source, an org, and the namespace between them.

This module is the whole of the multi-org model. It exists so that the rest of
the connector can keep being written as if there were one of everything:

* an **adapter** never learns that instances exist. It is handed a `Config`
  that describes exactly one source and one org, and `from_config(cfg)` reads
  the same flat ``<tool>_*`` attributes it always did. That is invariant #2 --
  no tenant logic in an adapter -- held on to while the deployment model
  changed underneath it.
* the **runtime** asks an instance to scope a name, and gets back either the
  name unchanged (the tool's own instance) or a namespaced one.

The scoping rule is the safety argument for the whole change, so it lives in
one function and is tested directly:

    instance_id == tool_type  ->  key_prefix = ''     names are UNCHANGED
    anything else             ->  key_prefix = '<id>/'

`key_prefix` is assigned once, when the connector row is created, and
`ConfigStore.upsert` will not update it. An existing deployment's rows migrate
to the empty prefix, which is why `connector preflight` still reports
``enqueued=0`` after the upgrade: not one watermark, cadence stamp or
idempotency key moves.

Layering: imports `config`, `catalog` and `store` and nothing else. It must
never import an adapter -- `catalog` resolves those from dotted strings.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..config import Config
from . import catalog

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Instance:
    """One connector the operator has configured."""

    instance_id: str
    tool_type: str
    key_prefix: str
    label: str
    cfg: Config
    # Telemetry keys enabled on this instance, in catalog order.
    telemetries: Tuple[str, ...] = ()

    @property
    def tool(self) -> Optional[catalog.Tool]:
        return catalog.tool(self.tool_type)

    def scope(self, name: str) -> str:
        """Namespace a watermark, a cadence stamp or an idempotency key.

        The tool's own instance returns `name` untouched -- that identity is
        what an upgraded deployment's history is already stored under.
        """
        return f"{self.key_prefix}{name}"

    @property
    def fast_gate_key(self) -> str:
        """This instance's base-cadence gate.

        Keyed on the instance id rather than the key_prefix, because EVERY
        tool's own instance has an empty prefix -- so prefixing alone would
        leave Wazuh and CoPilot sharing one gate, the first to stamp it
        skipping the other for a whole interval. It is a cadence stamp, not a
        read position: an upgrade that orphans the old shared
        `fast-sources:lastrun` costs one immediate extra collect, which the
        outbox dedups, and nothing more.
        """
        return f"{self.instance_id}:{catalog.FAST_LASTRUN_KEY}"

    def lastrun_key(self, telemetry_key: str) -> str:
        """This instance's cadence gate for one telemetry.

        Scoped even when the catalog telemetry shares the base-cadence gate, so
        two instances cannot stamp each other's gate and starve one another --
        one would collect every cycle and the other never.
        """
        base = catalog.lastrun_key(self.tool_type, telemetry_key)
        if base == catalog.FAST_LASTRUN_KEY:
            return self.fast_gate_key
        return self.scope(base)

    def describe(self) -> str:
        """For logs and CLI output: unambiguous, never a credential."""
        return (self.label if self.instance_id == self.tool_type
                else f"{self.label} [{self.instance_id}]")


def from_store(cfg: Config, store) -> List[Instance]:
    """Every ENABLED connector instance, each with its own resolved Config.

    Order is stable (tool, then instance id) so a cycle collects in the same
    order every time and logs are diffable.
    """
    enabled_by_instance: Dict[str, List[str]] = {}
    for row in store.enabled_telemetries():
        enabled_by_instance.setdefault(row.instance_id, []).append(row.telemetry)

    out: List[Instance] = []
    for row in store.list_connectors():
        if not row.enabled:
            continue
        tool = catalog.tool(row.tool_type)
        if tool is None:
            log.warning("connector %r names unknown tool %r; ignoring",
                        row.instance_id, row.tool_type)
            continue
        enabled = [k for k in tool.telemetries if k in
                   set(enabled_by_instance.get(row.instance_id, ()))]
        out.append(Instance(
            instance_id=row.instance_id, tool_type=row.tool_type,
            key_prefix=row.key_prefix, label=row.name or tool.label,
            cfg=cfg.for_instance(row), telemetries=tuple(enabled),
        ))
    return out


def implicit(cfg: Config, tool_key: str,
             telemetries: Tuple[str, ...] = ()) -> Instance:
    """The instance a store-less run implies.

    `connector run --soar` with no config DB, and every test that builds a
    Config by hand, still has to produce ONE instance -- the tool's own, with
    the empty prefix. Keeping that path inside this module is what stops the
    unscoped and scoped code paths drifting apart.
    """
    tool = catalog.tool(tool_key)
    return Instance(
        instance_id=tool_key, tool_type=tool_key, key_prefix="",
        label=tool.label if tool else tool_key, cfg=cfg,
        telemetries=telemetries,
    )
