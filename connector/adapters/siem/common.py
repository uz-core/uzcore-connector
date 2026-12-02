"""Helpers both Updive SIEM telemetries share.

The alert and the asset inventory MUST agree on how an agent is named, or the
alert's `device.hostname` and the inventory's `asset_uid` stop joining -- so
that one rule lives here, not in either adapter.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from .. import lib as adapterlib


def host_key(agent: Optional[Dict[str, Any]]) -> Optional[str]:
    """The SIEM agent's join key -- shared with `siem/assets.py` so the alert's
    `device.hostname` and the inventory's `asset_uid` are the same string.

    `metadata.name` is the operator's own label for the machine; the agent uuid
    is the fallback so a device is never anonymous.
    """
    if not isinstance(agent, dict):
        return None
    meta = agent.get("metadata") if isinstance(agent.get("metadata"), dict) else {}
    return (adapterlib.normalize_host(meta.get("name"))
            or adapterlib.normalize_host(str(agent.get("agent_id") or agent.get("id") or "")))
