"""Adapters: the ONLY per-org part.

An adapter's whole job is: read a source tool -> fill in `body`. The SDK does
everything else (envelope, validation, tenant_id, auth, retry, buffering).
Publish `SourceAdapter` to org developers; ship pre-built adapters for common
tools; keep the `file` adapter as the no-developer fallback.
"""
from __future__ import annotations

import csv
import json
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, Protocol, runtime_checkable

from .. import identity
from ..adapters import lib as adapterlib
from ..adapters import ocsf
from ..models import Finding, FindingType, RawEvent, stable_idempotency_key

# Fixed namespace: every incident this adapter has ever reported is identified by
# what it produces. Never regenerate it.
# The domain here is historical and MUST NOT be updated to the platform's
# current one: this string is the uuid5 namespace, so changing it re-keys
# every report_id already delivered. The schema $ids moved; this did not.
_FILE_REPORT_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.uz/ns/file/incident_report")


@runtime_checkable
class SourceAdapter(Protocol):
    name: str
    finding_type: FindingType

    def collect(self, since: str | None) -> Iterable[RawEvent]:
        """Pull mode: yield raw events from the source (API/export/file)."""
        ...

    def to_finding(self, raw: RawEvent) -> Finding:
        """Map one raw event into a national Finding."""
        ...

    def probe(self) -> str:
        """OPTIONAL. One cheap authenticated read, for "Test connection".

        Return a short human-readable line on success; raise on failure -- the
        admin UI turns the exception into the operator-facing message.

        THE ONE HARD RULE: make a BOUNDED number of requests. Every source client
        here returns a generator that paginates until the source is exhausted, so
        consuming one (`list()`, `len()`, `sum(1 for _ in ...)`) turns a test
        button into a full extract. The Wazuh probe once did exactly that: one
        HTTP request per alert in the index, without end. Take the first item and
        stop.
        """
        ...


class FileIncidentReportAdapter:
    """No-developer fallback: read incidents from a JSON array or CSV file.

    The onboarding path for an org whose tool has no adapter yet, and the one
    adapter that needs no network at all. It maps a small, obvious source shape
    onto a UzCORE `incidents[]` element so a new org can prove the whole
    pipeline -- validate, enqueue, sign, deliver -- before writing any code.

    Emits `incident_report`, not the retired `incident` shape: delivery is
    HMAC-to-the-platform only, and the platform has exactly three routes.

    JSON: a list of objects. CSV: columns of the same names. Required per record:
    `id`, `title`, `severity`, `detected_at`. Everything else is optional.
    """
    name = "file-incident"
    finding_type = FindingType.INCIDENT_REPORT

    # ENISA RSIT categories (UzCORE Appendix A) -- a closed enum, and
    # event_type must belong to the chosen category.
    _RSIT = tuple(adapterlib.RSIT_TYPES)
    # Common source words that are not RSIT categories but map cleanly onto one.
    _RSIT_ALIAS = {"phishing": "fraud", "ransomware": "malicious_code",
                   "malware": "malicious_code", "ddos": "availability",
                   "dos": "availability", "scan": "information_gathering",
                   "recon": "information_gathering", "breach": "intrusions",
                   "compromise": "intrusions", "intrusion": "intrusions",
                   "intrusion_attempt": "intrusion_attempts",
                   "bruteforce": "intrusion_attempts",
                   "brute_force": "intrusion_attempts", "exploit": "intrusion_attempts",
                   "data_leak": "information_content_security",
                   "vulnerability": "vulnerable"}

    def __init__(self, path: str, org_id: str = "",
                 source_system: str = "FileAdapter", tlp: str = "AMBER",
                 tz_offset_hours: int = 0,
                 connector_name: str = "file-incident",
                 connector_version: str = "0.1.0"):
        if not org_id:
            raise ValueError("org_id is required for incident_report "
                             "(set the Organization ID in the admin UI -- on the General page, "
                             "or on this connector)")
        self.path = Path(path)
        self.org_id = org_id
        self.source_system = source_system
        self.tlp = tlp
        self.tz_offset_hours = int(tz_offset_hours)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg, path: str) -> "FileIncidentReportAdapter":
        return cls(path, org_id=cfg.subject_org_id or cfg.org_id, tz_offset_hours=0)

    def _rsit(self, category) -> str:
        word = str(category or "").strip().lower().replace("-", "_").replace(" ", "_")
        if word in self._RSIT:
            return word
        return self._RSIT_ALIAS.get(word, "other")

    def collect(self, since: str | None = None) -> Iterable[RawEvent]:
        if self.path.suffix.lower() == ".csv":
            with open(self.path, newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    yield RawEvent(source_id=row.get("id", ""), data=dict(row))
        else:
            with open(self.path, encoding="utf-8") as fh:
                for item in json.load(fh):
                    yield RawEvent(source_id=str(item.get("id", "")), data=item)

    def to_finding(self, raw: RawEvent) -> Finding:
        d = raw.data
        detected_at = d["detected_at"]
        detected_ms = ocsf.epoch_ms(detected_at, self.tz_offset_hours)
        if detected_ms is None:
            raise ValueError(f"record {raw.source_id!r} has an unparseable detected_at")
        opened_ms = ocsf.epoch_ms(d.get("opened_at"), self.tz_offset_hours) or detected_ms
        updated_ms = ocsf.epoch_ms(d.get("updated_at"), self.tz_offset_hours) or opened_ms

        title = str(d.get("title") or "").strip()
        if not title:
            raise ValueError(f"record {raw.source_id!r} has no title")
        status_id = adapterlib.incident_status_id(d.get("status"),
                                                  default=adapterlib.STATUS_NEW)
        opened_ms, updated_ms = max(opened_ms, detected_ms), max(updated_ms, opened_ms)
        lifecycle: Dict[str, Any] = {
            "status_id": status_id,
            "detected_at": adapterlib.iso_z(detected_ms),
            "opened_at": adapterlib.iso_z(opened_ms),
            "updated_at": adapterlib.iso_z(updated_ms),
        }
        if status_id == adapterlib.STATUS_CLOSED:
            # Only when closed: the live backend 422s a null closed_at.
            lifecycle["closed_at"] = adapterlib.iso_z(updated_ms)
        category = self._rsit(d.get("category"))
        classification: Dict[str, Any] = {
            "event_category": category,
            "title": adapterlib.incident_title(title, raw.source_id),
            "description": str(d.get("summary") or d.get("description") or title)[:2000],
            "severity_id": adapterlib.severity_id(d.get("severity")),
        }
        # event_type is optional and must belong to the category: kept only
        # when it does -- a wrong pairing is a 422, an absent one is not.
        event_type = str(d.get("event_type") or "").strip().lower()
        if event_type in adapterlib.RSIT_TYPES[category]:
            classification["event_type"] = event_type

        indicators = []
        if d.get("indicators"):
            raw_ind = d["indicators"]
            items = raw_ind if isinstance(raw_ind, list) else json.loads(raw_ind)
            # Projected onto {type, value} and normalised: extra columns (the
            # retired shapes carried `role`/`tlp`) would fail at the edge for a
            # reason the operator cannot act on.
            indicators = adapterlib.dedupe_indicators(
                [adapterlib.indicator(i.get("type"), i.get("value"))
                 for i in items if isinstance(i, dict)])[:200]
        source_case_id = str(raw.source_id or title)
        body: Dict[str, Any] = {
            # A source id is not a uuid; UzCORE derives one from (org, case id).
            # Same id in, same report_id out -- an update to the record is an
            # update to the same incident (invariant #5).
            "report_id": identity.uzcore_report_id(self.org_id, source_case_id),
            "source_case_id": source_case_id,
            "tlp": self.tlp,
            "lifecycle": lifecycle,
            "classification": classification,
            "technical": {
                "affected_asset_uids": [adapterlib.normalize_host(u) or str(u)
                                        for u in _as_list(d.get("affected_asset_uids") or [])][:1000],
                "indicators": indicators,
            },
        }
        mitre = adapterlib.mitre_attacks(
            [(t, None) for t in _as_list(d.get("mitre_techniques") or [])])
        if mitre:
            body["technical"]["mitre_attacks"] = mitre
        if self.source_system:
            body["source_system"] = self.source_system

        # The record's own updated_at is in the key, so an edited record is
        # re-delivered while an unchanged one dedups. Both parts are source
        # fields, so the key stays deterministic.
        key = stable_idempotency_key(self.name, raw.source_id or title,
                                     str(d.get("updated_at") or detected_at), "uzcore-1")
        return Finding(
            finding_type=FindingType.INCIDENT_REPORT,
            body=body,
            idempotency_key=key,
            observed_at=str(d.get("updated_at") or detected_at),
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )


def _as_list(v) -> list:
    if isinstance(v, list):
        return v
    return [s.strip() for s in str(v).split(",") if s.strip()]
