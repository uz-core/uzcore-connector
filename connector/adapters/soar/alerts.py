"""SOAR adapter: read *detections* from the organization's SOAR and map each to
one `alert` finding (OCSF 1.9.0 Detection Finding, class_uid 2004).

This is the layer beneath `soar_adapter`: that one reports cases the analyst
opened, this one reports the raw detections the tooling raised. An alert is an
immutable detection -- lifecycle belongs to `incident_report` -- so the source id
alone is a complete identity and `activity_id` is always Create.

Per-org code only. The body is built exclusively through `connector/ocsf.py`;
nothing OCSF-shaped is hand-rolled here.

THREE THINGS MEASURED AGAINST THE LIVE ENDPOINT (2026-08-19, 1,200 alerts), each
of which changes the mapping:

  1. `first_seen_at` CARRIES LOCAL TIME UNDER A FALSE `Z` FOR SOME SOURCES.
     Across 806 `updive-siem` alerts, `first_seen_at - created_at` was +4.94h to
     +5.00h -- a detection cannot happen five hours after the SOAR ingested it.
     Across 392 `UpdiveEDR` alerts the delta was +-0.00h and `raw_payload.time`
     matched `first_seen_at` to the millisecond. Reading the SIEM ones as UTC
     would put every SIEM detection five hours into the future. See
     `_detection_time_ms`, which corrects it without hardcoding source names.
  2. The alert list carries a REAL severity (critical/high/medium/low), unlike
     CoPilot's, so `severity_id` is honestly populated rather than 0/Unknown.
  3. `case_id` is set on ~17% of alerts and every observed value resolves to a
     real case, so it is emitted as `finding_info.related_events[]`. That uid is
     the same value `soar_adapter` sends as `incident_report.report_id`, which
     is what lets the platform join a detection to the incident it belongs to.

The SOAR nests the originating event under `raw_payload` in the same two shapes
the case path deals with: an OCSF-ish EDR shape (`finding_info`, `resources[]`,
`time`) and a SIEM shape (`host`, `agent`, `detection_rule`, `matched_documents`).
Every extractor below handles both.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, Optional

from ...adapters import ocsf
from ...adapters import lib as adapterlib
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...config import Config, as_bool
from ...adapters.soar.client import ALERTS_PATH, SoarClient, soar_base_url

# The mapping half lives in `common.py` so `cases.py` can embed detections in an
# incident through the SAME mapper -- see that module's docstring for why the
# layering forbids importing it from here.
from ...adapters.soar.common import (_microsecond_before, _severity_id,
                                     alert_to_ocsf)

log = logging.getLogger(__name__)

class SoarAlertAdapter:
    name = "soar-alerts"
    finding_type = FindingType.ALERT

    def __init__(self, client: Any, *, source_system: str = "UpdiveSOAR",
                 tz_offset_hours: int = 0,
                 max_per_cycle: int = 0, min_severity_id: int = 0,
                 backfill_floor: Optional[str] = None,
                 backfill_batch: int = 1000, backfill_done: bool = False, backfill_max_age_days: int = 0,
                 connector_name: str = "soar-alerts",
                 connector_version: str = "0.1.0"):
        self.client = client
        self.source_system = source_system
        self.tz_offset_hours = int(tz_offset_hours)
        self.max_per_cycle = int(max_per_cycle)
        self.min_severity_id = int(min_severity_id)
        # Backfill state. The adapter never touches the outbox (invariant #2):
        # the caller reads these back after collect() and persists them, exactly
        # as cli.py already does for the :lastrun cadence stamps.
        self.backfill_floor = backfill_floor      # oldest created_at reached so far
        self.backfill_batch = int(backfill_batch)
        self.backfill_next_floor: Optional[str] = None
        # OUTPUT ONLY, and deliberately NOT persisted: "nothing older right now".
        # An earlier version latched this into the watermark table, and one
        # spurious empty pass then stopped the walk permanently -- the connector
        # re-read the newest page forever and silently never reported the other
        # 19,584 alerts (invariant #7). Completion is now re-derived every cycle
        # from one cheap request, so it cannot get stuck in the wrong state.
        self.backfill_done = bool(backfill_done)
        # 0 = walk to the source's own floor. The 30-day POLICY lives in the
        # catalog/Config, not here: this constructor provides the mechanism,
        # and a caller that wants a cap says so.
        self.backfill_max_age_days = int(backfill_max_age_days)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "SoarAlertAdapter":
        client = SoarClient(
            base_url=soar_alerts_url(cfg),
            api_key=cfg.soar_key,
            page_size=int(cfg.soar_page_size),
            max_pages=int(cfg.soar_max_pages or 200),
            verify=False if as_bool(cfg.soar_insecure) else True,
            timeout=float(cfg.soar_timeout),
        )
        return cls(
            client,
            source_system=cfg.soar_source_system,
            tz_offset_hours=int(cfg.soar_tz_offset_hours),
            backfill_batch=int(cfg.soar_alert_backfill_batch),
            backfill_max_age_days=int(cfg.soar_alert_backfill_max_age_days),
            **adapterlib.alert_tuning(cfg),
        )

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Every alert, eventually, with no --since from the operator.

        Two phases per cycle, both bounded server-side -- this endpoint honours
        `created_after` AND `created_before`, unlike the case endpoint which has
        no date filter at all:

          1. CATCH UP -- everything newer than the watermark. Normally a handful.
             On a cold start there is no watermark, so this returns the newest
             alerts and stops at `max_per_cycle`.
          2. BACKFILL -- walk older than `backfill_floor`, `backfill_batch` at a
             time, until a pass comes back empty. This is what removes the need
             for --since: a fresh install catches up on new alerts immediately
             and fills in the ~20k of history a chunk per cycle, instead of
             either missing it entirely or doing one enormous first run.

        The caller persists `backfill_next_floor` / `backfill_done` between
        cycles (the adapter never touches the outbox -- invariant #2).
        Re-collecting an alert is harmless: the key is the source id, so the
        outbox dedups it.
        """
        self.backfill_next_floor = None
        kept = 0
        oldest: Optional[str] = None
        truncated = False

        def usable(alert: Dict[str, Any]) -> bool:
            if self.min_severity_id and _severity_id(alert) < self.min_severity_id:
                return False
            if not alert.get("id"):
                log.warning("skipping SOAR alert with no id (fingerprint=%s)",
                            alert.get("fingerprint"))
                return False
            return True

        # --- phase 1: catch up ------------------------------------------------
        for alert in self.client.iter_alerts(created_after=since):
            if not usable(alert):
                continue
            kept += 1
            created = alert.get("created_at")
            if created and (oldest is None or created < oldest):
                oldest = created
            yield RawEvent(source_id=str(alert["id"]), data=alert)
            if self.max_per_cycle and kept >= self.max_per_cycle:
                truncated = True
                log.info("soar-alerts: hit alert_max_per_cycle=%d; the next cycle "
                         "resumes from the watermark", self.max_per_cycle)
                break

        # A cold start has no floor yet, and phase 1 just read the newest page --
        # so it doubles as the first step of the walk backwards.
        if self.backfill_floor is None and oldest:
            self.backfill_next_floor = oldest

        # --- phase 2: backfill ------------------------------------------------
        # Re-checked from the source every cycle, never read from stored state.
        self.backfill_done = False
        if truncated or not self.backfill_batch:
            return
        floor = self.backfill_floor or oldest

        # Stop the walk once it has gone as far back as policy allows. Without a
        # cap the backfill never ends -- it enqueues soar history at
        # `backfill_batch` a cycle forever, which is half of what filled the
        # outbox with a quarter of a million undelivered alerts.
        if adapterlib.backfill_exhausted(floor, self.backfill_max_age_days,
                                         self.tz_offset_hours):
            self.backfill_done = True
            log.info("soar-alerts: backfill floor %s is older than the %d-day limit; "
                     "history walk complete", floor, self.backfill_max_age_days)
            return
        if floor is None:
            return                  # nothing collected ever; nothing to walk back from

        seen = 0
        oldest_seen: Optional[str] = None
        for alert in self.client.iter_alerts(created_before=floor):
            if not usable(alert):
                continue
            seen += 1
            yield RawEvent(source_id=str(alert["id"]), data=alert)
            created = alert.get("created_at")
            if created:
                # DESC order, so the last one assigned is the oldest reached.
                oldest_seen = created
                self.backfill_next_floor = created
            if seen >= self.backfill_batch and created != floor:
                # Stop at the batch size -- but never mid-tie. Leaving half a
                # shared timestamp unread would strand the rest of it: the floor
                # can only step past a tie once the whole tie has been drained.
                break

        if seen == 0:
            # Nothing older exists *right now*. Not latched: the next cycle asks
            # again, so a transient empty answer costs one wasted request instead
            # of permanently abandoning the history.
            self.backfill_done = True
            log.info("soar-alerts: nothing older than %s; backfill idle", floor)
            return

        if oldest_seen == floor:
            # Every row read shares the floor, and the loop above guarantees the
            # tie was drained rather than cut short, so stepping past it is safe.
            # `created_before` is INCLUSIVE, so a floor sitting on a timestamp
            # tie returns the same rows forever. Live, the oldest 111 alerts all
            # share one created_at. Nudge past the tie by a microsecond -- the
            # finest resolution the source reports -- so the walk can reach what
            # is genuinely older instead of spinning.
            self.backfill_next_floor = _microsecond_before(floor) or floor
            log.info("soar-alerts: %d alert(s) share %s; stepping the floor back "
                     "one microsecond to get past the tie", seen, floor)
        else:
            log.info("soar-alerts: backfilled %d older alert(s); floor now %s",
                     seen, self.backfill_next_floor)

    def to_finding(self, raw: RawEvent) -> Finding:
        alert = raw.data
        body = alert_to_ocsf(alert, source_system=self.source_system,
                             tz_offset_hours=self.tz_offset_hours)
        # The watermark tracks created_at, the SOAR's own UTC ingest time -- NOT
        # the detection time, which for some sources is local wall-clock and
        # would walk the watermark five hours forward and skip real alerts.
        observed_at = alert.get("created_at")

        # An alert is immutable, so the source id alone is a complete identity --
        # no timestamp, no content hash (invariant #5).
        key = stable_idempotency_key(self.name, str(alert["id"]))
        return Finding(
            finding_type=FindingType.ALERT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        """First page of the alert list, then stop."""
        next(iter(self.client.iter_items()), None)
        return "reachable; alert list readable"


def soar_alerts_url(cfg: Config) -> str:
    """The alert endpoint: the configured root plus a constant path.

    This used to be derived from the case URL by swapping its trailing path
    segment, with an override field for a deployment laid out differently. Both
    are gone: the layout is the product's, not the deployment's, and the swap
    had already produced one silent failure -- a case URL configured as
    `/cases/detailed` left no trailing `/cases` to replace, so this adapter
    paged the CASE endpoint expecting alerts and collected nothing.
    """
    base = soar_base_url(cfg)
    return base + ALERTS_PATH if base else ""
