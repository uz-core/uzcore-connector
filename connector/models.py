"""Core data models for the national cyber connector.

The Finding is the only thing the SDK ever sends. Adapters build the `body`;
the SDK wraps it in this envelope, validates it, and pushes it.
"""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

SCHEMA_VERSION = "0.1.0"


class FindingType(str, Enum):
    ASSET_INVENTORY = "asset_inventory"
    INCIDENT_REPORT = "incident_report"    # case telemetry: UzCORE incidents[] (SOAR / case tools)
    ALERT = "alert"                        # one tool detection: UzCORE alerts[] (OCSF 2004)


class Tier(str, Enum):
    REALTIME = "realtime"
    BATCH = "batch"


# Which tier each finding type defaults to.
DEFAULT_TIER = {
    FindingType.ASSET_INVENTORY: Tier.BATCH,
    FindingType.INCIDENT_REPORT: Tier.REALTIME,
    FindingType.ALERT: Tier.REALTIME,
}


# Delivery order, most urgent first. The outbox drains in these groups rather
# than in insertion order, and the reason is a measured failure, not a
# preference: with 255,191 alerts queued ahead of them, seven incident_reports
# sat undelivered behind roughly 408,000 alert rows. At 50 rows a cycle they
# would not have been reached for days.
#
# `tier` cannot express this. It already exists on every row, but `alert` and
# `incident_report` are BOTH `realtime`, so it does not separate them -- the
# split we need is by finding type.
#
# Incidents first because they are what a national SOC acts on within minutes.
# Assets next: a daily snapshot is not urgent, but it is one row a day and must
# never be stuck behind a six-figure alert backlog. Alerts last because they are
# the high-volume stream and the only one that can produce a backlog this size.
#
# Anything NOT listed here is delivered in the final catch-all group, never
# dropped -- see `SqliteOutbox.claim_due`. A new finding type that nobody
# remembered to add here must still be delivered (invariant #7).
DELIVERY_PRIORITY: tuple = (
    (FindingType.INCIDENT_REPORT.value,),
    (FindingType.ASSET_INVENTORY.value,),
)


#: Rank used when a finding type is not listed above. Sorts last, so an
#: unlisted type is delayed behind the prioritised ones -- never dropped.
UNPRIORITISED = 9


def delivery_priority(finding_type: str) -> int:
    """The rank stored on an outbox row. One place derives it, one place reads it."""
    for rank, group in enumerate(DELIVERY_PRIORITY):
        if finding_type in group:
            return rank
    return UNPRIORITISED


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_idempotency_key(*parts: str) -> str:
    """Deterministic dedup key from source identity.

    Re-collecting the same source event yields the same key, so the server
    dedups it. Never include volatile fields (e.g. reported_at) here.
    """
    raw = "|".join(p.strip() for p in parts if p is not None)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class RawEvent:
    """Whatever an adapter reads from a source tool, before mapping."""
    source_id: str
    data: Dict[str, Any]


@dataclass
class Finding:
    finding_type: FindingType
    body: Dict[str, Any]
    idempotency_key: str
    observed_at: str
    connector_name: str
    connector_version: str
    tier: Optional[Tier] = None
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    reported_at: str = field(default_factory=_now_iso)

    def resolved_tier(self) -> Tier:
        return self.tier or DEFAULT_TIER[self.finding_type]

    def to_payload(self) -> Dict[str, Any]:
        """Serialize to the wire envelope. tenant_id is deliberately omitted."""
        return {
            "schema_version": SCHEMA_VERSION,
            "finding_type": self.finding_type.value,
            "finding_id": self.finding_id,
            "idempotency_key": self.idempotency_key,
            "tier": self.resolved_tier().value,
            "observed_at": self.observed_at,
            "reported_at": self.reported_at,
            "connector": {"name": self.connector_name, "version": self.connector_version},
            "body": self.body,
        }
