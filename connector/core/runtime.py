"""The engine: collect -> validate -> enqueue -> drain.

`Config` and its helpers moved to `connector/config.py`; they are re-exported
here because six adapters, five scripts and every demo import them from this
module, and because `Runtime` is meaningless without one.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:            # a type annotation only -- see tests/test_layering.py
    from ..adapters import SourceAdapter

from ..config import (  # noqa: F401  -- re-exported, see the docstring
    Config, _PACKAGED_SCHEMAS, _PKG, _REPO, _SECRET_FIELDS, as_bool,
)
from ..models import stable_idempotency_key
from ..core.outbox import SqliteOutbox
from ..schema import SchemaValidator, ValidationError
from ..core.transport import HmacAuth, SubmitConfig, Submitter

log = logging.getLogger(__name__)




def _max_observed_at(current: Optional[str], candidate: Optional[str]) -> Optional[str]:
    """Track the running max observed_at for a collect cycle. Compares as real
    instants (datetime.fromisoformat), never lexicographically -- ISO offsets
    are not guaranteed to always be +00:00."""
    if not candidate:
        return current
    if current is None:
        return candidate
    try:
        return candidate if datetime.fromisoformat(candidate) > datetime.fromisoformat(current) else current
    except ValueError:
        log.warning("could not parse observed_at=%r as ISO-8601; watermark unaffected", candidate)
        return current


class Runtime:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.validator = SchemaValidator(cfg.schemas_dir)
        self.outbox = SqliteOutbox(cfg.outbox_path)
        # Once per outbox file: drop undelivered rows queued in the pre-UzCORE
        # shape, which could only ever 422 (docs/decisions.md M17).
        self.outbox.migrate_contract(self.validator.validate_body)
        # HMAC to the platform is the only delivery path. A Runtime can still be
        # built without credentials (the admin UI needs one to show status before
        # anything is configured); `Config.validate()` is what refuses to collect.
        self.submitter = self._build_submitter(cfg)
        # instance_id -> Submitter, when the deployment is multi-org. Empty means
        # "one credential for everything", which is `self.submitter`.
        self.submitters: dict = {}

    def _build_submitter(self, cfg: Config,
                         instance_id: Optional[str] = None) -> Submitter:
        hmac = (HmacAuth(cfg.org_id, cfg.hmac_key)
                if cfg.base_url and cfg.org_id and cfg.hmac_key else None)
        return Submitter(
            SubmitConfig(base_url=cfg.base_url, batch_size=cfg.batch_size,
                         max_attempts=cfg.max_attempts,
                         alert_batch_size=int(cfg.alert_batch_size),
                         alert_batch_max_bytes=int(cfg.alert_batch_max_bytes),
                         # The envelope's org_id: whose data this is.
                         data_org_id=cfg.subject_org_id or cfg.org_id),
            self.outbox, hmac=hmac, instance_id=instance_id,
            validator=self.validator,
        )

    def set_instances(self, instances) -> None:
        """Give every connector instance its own signing credential.

        One Submitter each, so an org gets its own HMAC key, its own HTTP
        session and -- the part that matters operationally -- its own circuit
        breaker. Org B's platform credential going stale must not stop Org A
        being delivered.

        Called on every config reload, because the credentials are captured at
        Submitter construction; see `service._rebuild_runtime`.
        """
        self.submitters = {
            inst.instance_id: self._build_submitter(inst.cfg, inst.instance_id)
            for inst in instances
        }
        if not self.submitters:
            return
        # Rows written before the connector was multi-org carry no instance.
        # Attribute what we can, and SAY SO about the rest rather than leaving
        # them pending forever with nobody claiming them (invariant #7).
        stranded = self.outbox.attribute_orphans(list(self.submitters))
        if stranded:
            log.error(
                "%d pending outbox row(s) belong to no configured connector "
                "(adapters: %s) and will not be delivered. Configure the "
                "connector that produced them, or redrive them once it exists.",
                stranded, ", ".join(self.outbox.orphan_adapters()) or "unknown")

    def ingest(self, adapter: "SourceAdapter", since: Optional[str] = None,
               instance=None) -> dict:
        """Collect from an adapter, validate at the edge, enqueue.

        `instance` is the connector this adapter was built for. It supplies the
        key namespace: an instance whose `key_prefix` is empty -- the tool's own,
        and every pre-multi-org deployment -- leaves every idempotency key
        exactly as the adapter computed it.
        """
        enqueued, rejected, duplicate = 0, 0, 0
        max_observed_at: Optional[str] = None
        for raw in adapter.collect(since):
            try:
                finding = adapter.to_finding(raw)
            except Exception as exc:            # noqa: BLE001
                # Deliberately broad. A mapping bug must cost ONE record, not the
                # whole source: with user-supplied adapters a TypeError or
                # AttributeError is as likely as the KeyError/ValueError this
                # used to catch, and letting those escape aborts the cycle.
                rejected += 1
                log.error("mapping failed for source_id=%s: %s", raw.source_id, exc)
                continue
            # Advance past this record's timestamp regardless of what happens next --
            # a permanently schema-invalid record must not be re-fetched and re-logged
            # every cycle forever. (A to_finding() failure above has no timestamp to
            # advance past; that record will keep recurring on later cycles.)
            max_observed_at = _max_observed_at(max_observed_at, finding.observed_at)
            try:
                payload = finding.to_payload()
                self.validator.validate_payload(payload)   # fail fast, locally
            except ValidationError as ve:
                rejected += 1
                log.error("local validation failed for source_id=%s: %s", raw.source_id, ve)
                continue
            if instance is not None and instance.key_prefix:
                # Fold the instance into the key, in CORE, so no adapter has to
                # know that other orgs exist (invariant #2) and no adapter can
                # forget to. Deterministic, and derived only from source
                # identity plus a fixed prefix, so invariant #5 still holds.
                payload["idempotency_key"] = stable_idempotency_key(
                    instance.key_prefix, payload["idempotency_key"])
            if self.outbox.enqueue(payload, adapter=getattr(adapter, "name", ""),
                                   instance_id=(instance.instance_id
                                                if instance is not None else "")):
                enqueued += 1
            else:
                duplicate += 1
        return {"enqueued": enqueued, "rejected": rejected, "duplicate": duplicate,
                "max_observed_at": max_observed_at}

    def resolve_since(self, adapter_name: str, cli_since: Optional[str]) -> str:
        """Loop-mode starting point, in precedence order:
        1. persisted watermark from a previous cycle/run (resume correctly)
        2. --since (only relevant before any watermark exists: first-ever backfill point)
        3. now, UTC ISO-8601 (tail-only default -- avoids an accidental full-history
           backfill as the default behavior of a mode that never exits)
        """
        watermark = self.outbox.get_watermark(adapter_name)
        if watermark:
            return watermark
        if cli_since:
            return cli_since
        # Cold start. Persist the start point under its OWN key so the next
        # cycle resumes from it instead of picking a new "now" -- otherwise
        # whatever happens between two cycles is skipped until one event lands
        # inside a single cycle's window (FortiSIEM 2026-11-24: 0 alerts for
        # hours). Not the watermark itself, so a later --since still wins.
        cold_key = f"{adapter_name}:coldstart"
        started = self.outbox.get_watermark(cold_key)
        if started:
            return started
        now = datetime.now(timezone.utc).isoformat()
        self.outbox.set_watermark(cold_key, now)
        log.warning("%s has no watermark yet: starting at now (%s), so this run "
                    "collects only events created from here on. Pass --since "
                    "<ISO timestamp> once to backfill; the watermark carries it "
                    "afterwards.", adapter_name, now)
        return now

    def advance_watermark(self, adapter_name: str, max_observed_at: Optional[str]) -> None:
        if max_observed_at:
            self.outbox.set_watermark(adapter_name, max_observed_at)

    def flush(self, max_passes: int = 20, sleep: float = 0.2) -> dict:
        """Drain the outbox until nothing is due (or passes exhausted).

        With instances configured this drains each one under its own credential.
        A submitter whose breaker is open is skipped for its cooldown without
        holding up the others -- that is the point of one breaker per org.
        """
        totals = {"sent": 0, "retried": 0, "failed": 0}
        submitters = list(self.submitters.values()) or [self.submitter]
        for _ in range(max_passes):
            moved = 0
            for submitter in submitters:
                r = submitter.run_once()
                for k in totals:
                    totals[k] += r.get(k, 0)
                moved += r.get("sent", 0) + r.get("retried", 0)
            if moved == 0:
                break
            time.sleep(sleep)
        return totals

    def cap_outbox(self) -> int:
        """Hold the outbox at `outbox_max_rows_per_type` delivered rows per
        connector per finding type.

        The types come from the catalog, which is what keeps this honest: only
        a type whose every producer advances a read position may have its keys
        deleted. For a `full_scan` case list or a daily snapshot the key is the
        only thing stopping a re-send on the next cycle, so those are never
        passed in. See `catalog.cappable_finding_types`.
        """
        from . import catalog

        return self.outbox.cap_sent_rows(catalog.cappable_finding_types(),
                                         int(self.cfg.outbox_max_rows_per_type))

    def prune(self) -> dict:
        """Reclaim space: cap the delivered rows, blank any payload an older
        version left behind, fold the WAL in, and rewrite the file.

        Rows for the re-scanned types survive, so their idempotency keys go on
        dedupping -- which is what lets the lifecycle adapters re-collect the
        same case list every few minutes without re-sending it.
        """
        retention = max(0.0, float(self.cfg.outbox_retention_days) * 86400.0)
        self.outbox.checkpoint()                  # fold the WAL in first, so the
        before = self.outbox.size_bytes()         # baseline is not WAL noise
        pruned = self.outbox.prune_payloads(retention)
        capped = self.cap_outbox()
        # Either kind of work leaves free pages behind. Testing only `pruned`
        # would mean the file stopped being rewritten the moment payloads began
        # being dropped at delivery -- it would never shrink again.
        if (pruned or capped) and as_bool(self.cfg.outbox_vacuum):
            self.outbox.vacuum()                  # checkpoints on the way out
        else:
            self.outbox.checkpoint()
        after = self.outbox.size_bytes()
        return {"pruned": pruned, "capped": capped,
                "reclaimed_bytes": max(0, before - after), "db_bytes": after}

    def status(self) -> dict:
        st = self.outbox.stats()
        st.update(self.outbox.retention_stats())
        st["by_type"] = self.outbox.breakdown()
        return st

    def close(self) -> None:
        self.outbox.close()
