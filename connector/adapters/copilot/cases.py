"""SOCFortress CoPilot cases -> UzCORE `incident_report` (`incidents[]` elements).

The asset telemetry moved to `assets.py`; the shared JWT client is in
`client.py` and the one shared timestamp helper in `common.py`.

CoPilot's `CaseOut` has no `updated_at`, so this adapter ignores `since`
entirely and full-scans every cycle: a status-only flip moves no timestamp
anywhere, and any since filter would silently drop exactly the transitions the
lifecycle model exists to report (invariant #7). `_case_state_fingerprint` is
what detects those, and it is folded into the idempotency key.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ...adapters import lib as adapterlib
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...config import Config, as_bool
from .client import CopilotClient
from ... import identity

# Shared core helper, re-exported under the module-private name the rest of this
# file and scripts/copilot_discover.py already use. Config never type-coerces
# environment values, so every bool field must go through it -- see runtime.as_bool.
_as_bool = as_bool

log = logging.getLogger(__name__)

# Shared with every other adapter -- see connector/adapterlib.py.
# Aliased rather than inlined so the call sites below read the same,
# but there is now exactly ONE implementation in the tree.
_normalize_host = adapterlib.normalize_host
_elapsed_sec = adapterlib.elapsed_sec
_summarize = adapterlib.summarize_assets
_cve_status = adapterlib.cve_status
_agent_status = adapterlib.agent_status
_ip_scope = adapterlib.ip_scope
_ip_type = adapterlib.ip_version
# The one aware-datetime parser. `_epoch_ms` below stays a local wrapper rather
# than becoming ocsf.epoch_ms: that variant also passes integers through as
# epoch-ms, and CoPilot only ever serializes ISO strings, so keeping the
# stricter behaviour avoids widening what this source is allowed to emit.
_parse_dt = adapterlib.parse_dt


_SHA256_RE = adapterlib.SHA256_RE

# Upper bound for a plausible asset observation; see _iso_offsetaware.
_MAX_PLAUSIBLE_YEAR = 2100

# CoPilot's case_status is a free-text column; this is the observed/plausible
# vocabulary mapped onto UzCORE `lifecycle.status_id` (Appendix B.5). Unknown
# values fall back to In Progress rather than being dropped (never lose a case
# over a label; UzCORE has no Unknown). Confirm the real vocabulary with
# scripts/copilot_discover.py.
_S = adapterlib
_STATUS_ID = {
    "new": _S.STATUS_NEW, "open": _S.STATUS_NEW, "opened": _S.STATUS_NEW,
    "in_progress": _S.STATUS_IN_PROGRESS, "inprogress": _S.STATUS_IN_PROGRESS,
    "in_review": _S.STATUS_IN_PROGRESS, "pending": _S.STATUS_IN_PROGRESS,
    "assigned": _S.STATUS_IN_PROGRESS,
    # NIST response phases are In Progress plus a containment_status.
    "contained": _S.STATUS_IN_PROGRESS, "eradicated": _S.STATUS_IN_PROGRESS,
    "remediated": _S.STATUS_IN_PROGRESS,
    "on_hold": _S.STATUS_ON_HOLD,
    "resolved": _S.STATUS_RESOLVED,
    "closed": _S.STATUS_CLOSED, "close": _S.STATUS_CLOSED, "done": _S.STATUS_CLOSED,
    "completed": _S.STATUS_CLOSED, "false_positive": _S.STATUS_CLOSED,
    "duplicate": _S.STATUS_CLOSED, "benign": _S.STATUS_CLOSED,
}
_CONTAINMENT = {"contained": "contained", "eradicated": "eradicated",
                "remediated": "eradicated"}

# Folded into every case key: the move to the UzCORE 1.0 shape re-delivers
# every case ONCE (docs/decisions.md M17).
_KEY_EPOCH = "uzcore-1"

# Only ever set on an explicit source statement -- never guessed. A wrong
# disposition tells the platform an incident was noise when it was not.
_DISPOSITION = {
    "false_positive": "false_positive",
    "fp": "false_positive",
    "duplicate": "duplicate",
    "dup": "duplicate",
    "benign": "benign",
    "true_positive": "true_positive",
    "tp": "true_positive",
}

# Disposition word -> UzCORE verdict via `adapterlib.verdict_id`.
# Analyst tags are the only place a CoPilot deployment can express severity.
# Accepted as a bare tag ("critical") or prefixed ("severity:critical", "sev:high").
_SEVERITY_TAGS = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "med": "medium",
    "low": "low",
    "informational": "informational",
    "info": "informational",
}
_PRIORITY_TAGS = {"p1": "P1", "p2": "P2", "p3": "P3", "p4": "P4"}
_PRIORITY_TO_SEVERITY = {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}
_SEV_ORDER = ["informational", "low", "medium", "high", "critical"]
_SEVERITY_PREFIXES = ("severity:", "sev:")
_PRIORITY_PREFIXES = ("priority:", "prio:")

# ENISA RSIT classification, onto the UzCORE 1.0 enums (Appendix A; every row
# is checked against the schema's category -> type rule by
# tests/test_uzcore_contract.py). CoPilot carries no MITRE fields, so unlike the SOAR
# adapter there is no id-based path -- this is keyword-only, applied to the alert
# tags first (curated, low noise) and then to the free text.
# First match wins; ORDER MATTERS -- longer phrases precede their generic
# substrings. Deliberately no bare "c2" needle: a two-character substring matches
# inside hashes, filenames and rule ids.
_RSIT_BY_KEYWORD: Tuple[Tuple[str, str, str], ...] = (
    ("ransom", "malicious_code", "infected_system"),
    ("phish", "fraud", "phishing"),
    ("spam", "abusive_content", "spam"),
    ("webshell", "intrusions", "application_compromise"),
    ("web shell", "intrusions", "application_compromise"),
    ("sql injection", "intrusion_attempts", "exploit"),
    ("command and control", "malicious_code", "c2_server"),
    ("beacon", "malicious_code", "c2_server"),
    ("rootkit", "malicious_code", "infected_system"),
    ("trojan", "malicious_code", "infected_system"),
    ("worm", "malicious_code", "infected_system"),
    ("malware", "malicious_code", "malware_distribution"),
    ("virus", "malicious_code", "malware_distribution"),
    ("mimikatz", "intrusions", "privileged_account_compromise"),
    ("exfil", "information_content_security", "unauthorised_information_access"),
    ("data leak", "information_content_security", "data_leak"),
    ("ddos", "availability", "ddos"),
    ("denial of service", "availability", "dos"),
    ("password spray", "intrusion_attempts", "brute_force"),
    ("brute", "intrusion_attempts", "brute_force"),
    ("failed login", "intrusion_attempts", "brute_force"),
    ("authentication failure", "intrusion_attempts", "brute_force"),
    ("lateral movement", "intrusions", "unprivileged_account_compromise"),
    ("privilege", "intrusions", "privileged_account_compromise"),
    ("exploit", "intrusion_attempts", "exploit"),
    ("cve-", "intrusion_attempts", "exploit"),
    ("vulnerab", "vulnerable", "vulnerable_system"),
    ("sniffing", "information_gathering", "sniffing"),
    ("scan", "information_gathering", "scanner"),
)


# Fixed, never regenerate: every existing incident's identity on the platform
# derives from this. Written as a uuid5 over a constant URL so any reader can
# re-derive and verify it rather than trusting a magic hex literal.
# The domain here is historical and MUST NOT be updated to the platform's
# current one: this string is the uuid5 namespace, so changing it re-keys
# every report_id already delivered. The schema $ids moved; this did not.
#   == uuid.uuid5(uuid.NAMESPACE_URL, "https://nsoc.uz/ns/copilot/incident_report")

_MISSING_CUSTOMER_CODE = (
    "copilot_customer_code is required: the connector reports for ONE org under "
    "one credential, and CoPilot is multi-customer. Set COPILOT_CUSTOMER_CODE in "
    ".env (the code must be the CoPilot customer that corresponds to ORG_ID)."
)


# ---------------------------------------------------------------------------
# Pure mapping helpers (no I/O) -- exercised by tests.
# ---------------------------------------------------------------------------



def _epoch_ms(value: Any, tz_offset_hours: int = 0) -> Optional[int]:
    """Epoch milliseconds -- the platform's wire type for every lifecycle field."""
    dt = _parse_dt(value, tz_offset_hours)
    return None if dt is None else int(dt.timestamp() * 1000)


def _norm_status(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().lower().replace("-", "_").replace(" ", "_")


def _alerts(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [a for a in (case.get("alerts") or []) if isinstance(a, dict)]


def _tags(alerts: Sequence[Dict[str, Any]]) -> Set[str]:
    """Every tag on every linked alert, lowercased and stripped."""
    out: Set[str] = set()
    for alert in alerts:
        for tag in alert.get("tags") or []:
            value = tag.get("tag") if isinstance(tag, dict) else tag
            if isinstance(value, str) and value.strip():
                out.add(value.strip().lower())
    return out


def _status_id(case: Dict[str, Any], alerts: Sequence[Dict[str, Any]]) -> int:
    """CoPilot's case_status -> UzCORE `lifecycle.status_id` (1-5).

    `case_status` is Optional in CoPilot, so a null falls back to the linked
    alerts' own statuses rather than losing the lifecycle signal to a null column.
    """
    label = _norm_status(case.get("case_status"))
    mapped = _STATUS_ID.get(label)
    if mapped:
        return mapped
    if label:
        return adapterlib.incident_status_id(label)   # unknown label: never dropped
    if not alerts:
        return adapterlib.STATUS_NEW
    statuses = {_norm_status(a.get("status")) for a in alerts}
    if statuses and statuses <= {"closed"}:
        return adapterlib.STATUS_CLOSED
    if "in_progress" in statuses:
        return adapterlib.STATUS_IN_PROGRESS
    return adapterlib.STATUS_NEW


def _disposition(case: Dict[str, Any], tagset: Set[str]) -> Optional[str]:
    """Only ever from an explicit source statement -- the case status first, then
    the alert tags. Never inferred from severity or from a closed case."""
    found = _DISPOSITION.get(_norm_status(case.get("case_status")))
    if found:
        return found
    for tag in sorted(tagset):
        found = _DISPOSITION.get(_norm_status(tag))
        if found:
            return found
    return None


def _escalated(case: Dict[str, Any], alerts: Sequence[Dict[str, Any]]) -> bool:
    return bool(case.get("escalated")) or any(a.get("escalated") for a in alerts)


def _strip_prefix(tag: str, prefixes: Sequence[str]) -> str:
    for prefix in prefixes:
        if tag.startswith(prefix):
            return tag[len(prefix):].strip()
    return tag


def _priority(tagset: Set[str]) -> Optional[str]:
    """P1..P4 only from an explicit pN tag. Never back-derived from severity --
    that would fabricate a second dimension out of one."""
    found = [_PRIORITY_TAGS[v] for v in
             (_strip_prefix(t, _PRIORITY_PREFIXES) for t in sorted(tagset))
             if v in _PRIORITY_TAGS]
    return min(found) if found else None      # P1 outranks P4


def _severity(case: Dict[str, Any], alerts: Sequence[Dict[str, Any]]) -> str:
    """CoPilot has no severity field, so this is derived. First match wins:

      1. an analyst tag ("critical", "severity:high", "sev:low") -- the max
         across every tag on every linked alert;
      2. an explicit pN priority tag;
      3. `escalated` on the case or any alert -- a deliberate human judgement;
      4. "unknown" -> severity_id 0.

    NEVER "critical", and never "high" without an explicit signal. A fabricated
    high severity inflates national severity distributions and can trigger
    advisories; UzCORE's Unknown (0) is the honest no-signal answer (§3.4.3)
    -- it used to be "medium", when the contract had no Unknown to say.

    Whether this deployment actually tags severity is an empirical question --
    run scripts/copilot_discover.py and extend _SEVERITY_TAGS with the real
    vocabulary if the fallback rate is high.
    """
    tagset = _tags(alerts)
    found = [_SEVERITY_TAGS[v] for v in
             (_strip_prefix(t, _SEVERITY_PREFIXES) for t in tagset)
             if v in _SEVERITY_TAGS]
    if found:
        return max(found, key=_SEV_ORDER.index)
    priority = _priority(tagset)
    if priority:
        return _PRIORITY_TO_SEVERITY[priority]
    if _escalated(case, alerts):
        return "high"
    return "unknown"


def _rsit(tagset: Set[str], text: str) -> Tuple[str, str]:
    """ENISA RSIT (event_category, event_type) -- both required by the platform.

    Two passes over one table: curated alert tags first, then the free text of
    the case and its alerts. Not a certified classifier; expect tuning as volume
    grows."""
    for needle, category, event_type in _RSIT_BY_KEYWORD:
        if any(needle in tag for tag in tagset):
            return category, event_type
    lowered = (text or "").lower()[:8000]
    for needle, category, event_type in _RSIT_BY_KEYWORD:
        if needle in lowered:
            return category, event_type
    return "other", "other"


def _asset_uids(alerts: Sequence[Dict[str, Any]]) -> List[str]:
    """Normalized short hostnames of the devices the case touched -- the join key
    to the asset_inventory telemetry (see _normalize_host)."""
    uids: List[str] = []
    for alert in alerts:
        for asset in alert.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            host = _normalize_host(asset.get("asset_name"))
            if host and host not in uids:
                uids.append(host)
    return uids


_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}


def _indicators(alerts: Sequence[Dict[str, Any]]) -> List[Dict[str, str]]:
    """CoPilot IoCs as UzCORE indicators, normalised by the shared
    `lib.indicator` (which drops internal addresses).

    CoPilot's AlertIocValue enum is {IP, DOMAIN, HASH, URL}. HASH is untyped;
    UzCORE's indicator enum now has md5/sha1/sha256, so a hex digest is typed by
    its length and anything else is dropped rather than mislabelled.
    """
    found = []
    for alert in alerts:
        for ioc in alert.get("iocs") or []:
            if not isinstance(ioc, dict):
                continue
            value = ioc.get("value")
            if not isinstance(value, str) or not value.strip():
                continue
            value = value.strip()
            kind = str(ioc.get("type") or "").strip().upper()
            if kind == "IP":
                found.append(adapterlib.indicator("ip", value))
            elif kind == "DOMAIN":
                found.append(adapterlib.indicator("domain", value))
            elif kind == "URL" and value.lower().startswith(("http://", "https://")):
                found.append(adapterlib.indicator("url", value))
            elif kind == "HASH" and all(c in "0123456789abcdefABCDEF" for c in value):
                found.append(adapterlib.indicator(_HASH_KIND.get(len(value)), value))
    return adapterlib.dedupe_indicators(found)[:200]


def _case_text(case: Dict[str, Any], alerts: Sequence[Dict[str, Any]]) -> str:
    parts = [str(case.get("case_name") or ""), str(case.get("case_description") or "")]
    for alert in alerts:
        parts.append(str(alert.get("alert_name") or ""))
        parts.append(str(alert.get("alert_description") or ""))
    return " ".join(parts)


def _case_activity_iso(case: Dict[str, Any], alerts: Sequence[Dict[str, Any]],
                       tz_offset_hours: int = 0) -> str:
    """The latest instant CoPilot can evidence for this case.

    CoPilot has no `updated_at`, so this stands in for it: the max over the case
    creation time, every comment's created_at, and every linked alert's creation
    and close times."""
    candidates: List[Any] = [case.get("case_creation_time")]
    candidates += [c.get("created_at") for c in (case.get("comments") or [])
                   if isinstance(c, dict)]
    for alert in alerts:
        candidates += [alert.get("alert_creation_time"), alert.get("time_closed")]
        candidates += [c.get("created_at") for c in (alert.get("comments") or [])
                       if isinstance(c, dict)]
    parsed = [dt for dt in (_parse_dt(v, tz_offset_hours) for v in candidates) if dt]
    if not parsed:
        raise ValueError(f"case {case.get('id')} has no parseable timestamp")
    return max(parsed).isoformat()


def _detected_at_ms(case: Dict[str, Any], alerts: Sequence[Dict[str, Any]],
                    tz_offset_hours: int, opened_ms: int) -> int:
    """When the *tooling* first saw it, not when the analyst grouped the case --
    this is the x-axis of every national trend chart and the basis of every
    detection-lag metric. Earliest linked alert wins; falls back to the case open
    time when there are no alerts."""
    stamps = [ms for ms in (_epoch_ms(a.get("alert_creation_time"), tz_offset_hours)
                            for a in alerts) if ms is not None]
    return min(stamps) if stamps else opened_ms


def _alert_uids(case: Dict[str, Any]) -> List[str]:
    """`incidents[].alerts`: the case's alert ids, which are exactly the alert
    telemetry's `finding_info.uid`. CoPilot eager-loads them with the case, so
    this costs no request. Sorted: CoPilot guarantees no ordering."""
    return sorted({str(a["id"]) for a in _alerts(case) if a.get("id")})[:500]


def _activity(case: Dict[str, Any], closed_ms: Optional[int],
              tz_offset_hours: int) -> List[Dict[str, Any]]:
    """What CoPilot's case record proves happened, oldest first: it opened,
    each comment was written (the FACT and time only -- never the text, §2.4.9),
    and it closed. CoPilot keeps no status history, so no status_changed."""
    out: List[Dict[str, Any]] = []
    opened = _epoch_ms(case.get("case_creation_time"), tz_offset_hours)
    if opened is not None:
        out.append((opened, 0, {"time": adapterlib.iso_z(opened), "type": "case_opened"}))
    for comment in case.get("comments") or []:
        if isinstance(comment, dict):
            ms = _epoch_ms(comment.get("created_at"), tz_offset_hours)
            if ms is not None:
                out.append((ms, 1, {"time": adapterlib.iso_z(ms), "type": "comment_added"}))
    if closed_ms is not None:
        out.append((closed_ms, 2, {"time": adapterlib.iso_z(closed_ms), "type": "case_closed"}))
    out.sort(key=lambda e: (e[0], e[1]))
    return [e[2] for e in out]


def _case_state_fingerprint(case: Dict[str, Any],
                            alerts: Sequence[Dict[str, Any]]) -> str:
    """A stable hash of the *mutable* case state, standing in for the `updated_at`
    that CoPilot does not have.

    THE GOVERNING RULE: every field that can change the emitted body must be in
    here, and nothing else may be. A body-changing field left out produces a
    silently undelivered correction (invariant #7); a non-body field left in
    produces spurious re-delivery on every collect.

    Included, and why:
      case_status  -- the primary transition; drives status_id, verdict, closed_at
      escalated    -- drives severity
      assigned     -- unassigned->assigned is a real triage transition. A BOOLEAN
                      only: the key travels on the wire, and a sha256 over a short
                      personal name is a rainbow-table target. Re-assignment
                      between two analysts is deliberately not a material update.
      comments     -- their timestamps become activity[] entries; the content
                      is PII and never reaches the body
      name/desc    -- become classification.title/description; a corrected title
                      must be delivered
      alerts       -- (id, status, closed?) is the case's substance
      tags         -- drive severity, priority and the RSIT classification
      iocs/assets  -- become technical.indicators / affected_asset_uids

    Excluded, and why:
      assigned_to string, comment authors and text -- PII (never hashed)
      notification_invoked_number -- increments on every notification retry;
                      including it would re-deliver a case every time a webhook fires
      creation timestamps -- immutable, already carried in lifecycle
      anything volatile (now(), run counters, page numbers) -- invariant #5

    Sorting is load-bearing, not cosmetic: CoPilot loads the nested collections
    with selectinload and guarantees no ordering, so an order-sensitive
    fingerprint would flip on every collect and re-deliver every case forever.
    """
    state = {
        "status": _norm_status(case.get("case_status")),
        "escalated": bool(case.get("escalated")),
        "assigned": bool(case.get("assigned_to")),
        "comments": sorted(str(c.get("created_at")) for c in (case.get("comments") or [])
                           if isinstance(c, dict)),
        "name": str(case.get("case_name") or "").strip(),
        "desc": str(case.get("case_description") or "").strip(),
        "alerts": sorted((str(a.get("id")), _norm_status(a.get("status")).upper(),
                          bool(a.get("time_closed"))) for a in alerts),
        "tags": sorted(_tags(alerts)),
        "iocs": sorted({i.get("value") for a in alerts for i in (a.get("iocs") or [])
                        if isinstance(i, dict) and i.get("value")}),
        "assets": sorted(set(_asset_uids(alerts))),
    }
    raw = json.dumps(state, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def case_to_body(case: Dict[str, Any], *, org_id: str, source_system: str, tlp: str,
                 tz_offset_hours: int = 0) -> Dict[str, Any]:
    """Map one CoPilot case to one UzCORE `incidents[]` element.

    `org_id` is the data owner (a uuid). It is not in the element -- the
    request envelope carries it -- but it is an input to `report_id`. CoPilot's
    `customer_code` never leaves this module: one connector instance is one
    customer and one org, so the case id is unique within the report_id's org.

    Raises KeyError/ValueError on unmappable input; the runtime catches both and
    counts the record as rejected rather than shipping a malformed report.
    """
    alerts = _alerts(case)
    case_id = str(case["id"])

    opened_ms = _epoch_ms(case.get("case_creation_time"), tz_offset_hours)
    if opened_ms is None:
        raise ValueError(f"case {case_id} has an unparseable case_creation_time")
    updated_ms = max(_epoch_ms(_case_activity_iso(case, alerts, tz_offset_hours),
                               tz_offset_hours), opened_ms)
    detected_ms = min(_detected_at_ms(case, alerts, tz_offset_hours, opened_ms), opened_ms)

    title = str(case.get("case_name") or "").strip()
    if not title:
        raise ValueError(f"case {case_id} has no case_name to use as a title")
    description = str(case.get("case_description") or "").strip() or title

    tagset = _tags(alerts)
    event_category, event_type = _rsit(tagset, _case_text(case, alerts))

    status_id = _status_id(case, alerts)
    closed_ms = None
    if status_id == adapterlib.STATUS_CLOSED:
        closed_stamps = [ms for ms in (_epoch_ms(a.get("time_closed"), tz_offset_hours)
                                       for a in alerts) if ms is not None]
        closed_ms = max(max(closed_stamps) if closed_stamps else updated_ms, opened_ms)
    lifecycle: Dict[str, Any] = {
        "status_id": status_id,
        "detected_at": adapterlib.iso_z(detected_ms),
        "opened_at": adapterlib.iso_z(opened_ms),
        "updated_at": adapterlib.iso_z(updated_ms),
    }
    # closed_at only when closed. UzCORE's schema allows null, but the live
    # backend's IncidentCreateInput types it string-only and 422s a null --
    # omitting it is valid under both ("omitted on an update = stored value kept").
    if closed_ms is not None:
        lifecycle["closed_at"] = adapterlib.iso_z(closed_ms)
    if closed_ms is not None:
        resolve = _elapsed_sec(detected_ms, closed_ms)
        if resolve is not None:
            lifecycle["time_to_resolve_sec"] = resolve
    # No time_to_acknowledge_sec: CoPilot records no analyst action, and
    # detection -> case open is an estimate the guide (§2.4) says not to send.
    verdict = adapterlib.verdict_id(_disposition(case, tagset))
    if verdict is not None:
        lifecycle["verdict_id"] = verdict

    body: Dict[str, Any] = {
        "report_id": identity.uzcore_report_id(org_id, case_id),
        "source_case_id": case_id,
        "tlp": tlp,
        "lifecycle": lifecycle,
        "classification": {
            "event_category": event_category,
            "event_type": event_type,
            "title": adapterlib.incident_title(title, case_id),
            # §2.4: no IPs, e-mails or affected hosts in the description.
            "description": (adapterlib.scrub_free_text(description, _asset_uids(alerts))
                            or title)[:2000],
            "severity_id": adapterlib.severity_id(_severity(case, alerts)),
        },
        "technical": {
            # No mitre_attacks: CoPilot carries no MITRE fields at all.
            "affected_asset_uids": _asset_uids(alerts)[:1000],
            "indicators": _indicators(alerts),
        },
    }
    if source_system:
        body["source_system"] = source_system[:120]
    alert_ids = _alert_uids(case)
    if alert_ids:
        body["alerts"] = alert_ids
    containment = _CONTAINMENT.get(_norm_status(case.get("case_status")))
    if containment:
        body["response"] = {"containment_status": containment}
    activity = _activity(case, closed_ms, tz_offset_hours)
    if activity:
        body["activity"] = activity
    return body


class CopilotIncidentAdapter:
    name = "copilot"
    finding_type = FindingType.INCIDENT_REPORT

    def __init__(self, client: CopilotClient, org_id: str, customer_code: str,
                 source_system: str = "", tlp: str = "AMBER",
                 tz_offset_hours: int = 0,
                 connector_name: str = "copilot", connector_version: str = "0.1.0"):
        if not org_id:
            raise ValueError("org_id is required for incident_report "
                             "(set the Organization ID in the admin UI -- on the General page, "
                             "or on this connector)")
        if not customer_code or not str(customer_code).strip():
            raise ValueError(_MISSING_CUSTOMER_CODE)
        self.client = client
        self.org_id = org_id
        self.customer_code = str(customer_code).strip().lower()
        self.source_system = source_system
        self.tlp = tlp
        self.tz_offset_hours = int(tz_offset_hours)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "CopilotIncidentAdapter":
        client = CopilotClient(
            base_url=cfg.copilot_url,
            username=cfg.copilot_username,
            password=cfg.copilot_password,
            customer_code=cfg.copilot_customer_code,
            page_size=int(cfg.copilot_page_size),
            max_pages=int(cfg.copilot_max_pages),
            verify=False if _as_bool(cfg.copilot_insecure) else (cfg.copilot_ca_bundle or True),
            timeout=float(cfg.copilot_timeout),
            case_detail=_as_bool(cfg.copilot_case_detail),
        )
        return cls(
            client,
            org_id=cfg.subject_org_id or cfg.org_id,
            customer_code=cfg.copilot_customer_code,
            source_system=cfg.copilot_source_system,
            tlp=cfg.copilot_tlp,
            tz_offset_hours=int(cfg.copilot_tz_offset_hours),
        )

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Yield every case, every cycle. `since` is deliberately IGNORED.

        CoPilot cases carry no updated_at, and a status-only transition (analyst
        flips OPEN -> CLOSED with no comment and no alert change) moves NO
        timestamp anywhere. Any `since` filter would therefore silently discard
        exactly the transitions the lifecycle model exists to report --
        invariant #7. The state fingerprint in the idempotency key plus the
        outbox's local dedup suppress the unchanged cases instead, at a cost of
        one page-walk and N cheap hashes per cycle.
        """
        seen = kept = 0
        for case in self.client.iter_cases():
            seen += 1
            if not case.get("id"):
                log.warning("skipping CoPilot case with no id (case_name=%s)",
                            case.get("case_name"))
                continue
            kept += 1
            yield RawEvent(source_id=str(case["id"]), data=case)
        log.debug("copilot collect: scanned=%d yielded=%d (full scan, no watermark)",
                  seen, kept)

    def to_finding(self, raw: RawEvent) -> Finding:
        case = raw.data
        body = case_to_body(
            case,
            org_id=self.org_id,
            source_system=self.source_system,
            tlp=self.tlp,
            tz_offset_hours=self.tz_offset_hours,
        )
        alerts = _alerts(case)
        observed_at = _case_activity_iso(case, alerts, self.tz_offset_hours)

        # The fingerprint stands in for the updated_at CoPilot does not have: an
        # unchanged case re-collects to the same key (dedup), a materially updated
        # one gets a new key and is actually delivered. Every component is a
        # source field -> deterministic (invariant #5).
        key = stable_idempotency_key(
            self.name, self.customer_code, str(case["id"]),
            _case_state_fingerprint(case, alerts), _KEY_EPOCH)
        return Finding(
            finding_type=FindingType.INCIDENT_REPORT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        """Authentication IS the probe: CoPilot's password login is the thing
        most likely to be misconfigured, and it costs one request."""
        self.client._login()
        return "authenticated; token acquired"
