"""SOAR adapter: read cases from the organization's SOAR / case-management
system, map each to one UzCORE `incidents[]` element (UzCORE 1.0, guide §2).

Per-org code only. The HTTP here talks to the *source tool* (the SOAR's own REST
API), never to the platform -- the SDK core owns auth/retry/outbox/delivery.

The platform receives *cases*, not raw alerts: the SOAR has already triaged and
opened one. A case is re-sent on every material update under the same
`report_id` until it closes, which shapes two decisions below:

  * `report_id` is UzCORE's uuid5(org_id|case uuid) -- stable for the life of
    the case (guide §1.5).
  * the idempotency key folds in `updated_at` AND a hash of the mutable case
    state, so an unchanged case re-collects to the same key (dedup) while a
    genuine update produces a new key and actually gets delivered. All
    components are *source* fields, so the key stays deterministic
    (invariant #5).

Nothing tells us a case changed -- the SOAR has no update notification and no
webhook -- so the whole lifecycle model rests on re-collecting the list on a
timer and letting dedup suppress what did not move. `--loop` does that on
`poll_interval_seconds`, re-reading every case each time so an edit cannot be
missed.

Design split so the valuable, source-independent mapping is unit-testable
without a network:

  * `collect()`     -- the network part. Pages the SOAR case list and yields one
    RawEvent per case, filtered against the `since` watermark.
  * `to_finding()`  -- pure mapping. case dict -> incident_report body. No I/O.

The SOAR nests the originating alert under `payload.alert_raw_payload` in two
different shapes depending on which tool raised it (an OCSF-ish EDR shape and a
SIEM shape); every extractor below handles both and tolerates the field being
absent entirely (`payload: null` happens on manually-opened cases).

ENDPOINT (2026-08-21): this reads `/api/organization/cases/detailed`, which
returns the same cases with the case's whole `alerts` list attached, plus tasks,
events, and merge links. The path is a constant (`client.CASES_PATH`); `soar_url`
is the SOAR's root and `soar_cases_url` joins the two.

Two things that changed with it:

  * Every extractor now reads EVERY alert on the case (`_raw_payloads`), not
    just the single one stamped into `payload`. Measured on the live
    deployment: one case went from 0 to 4 MITRE techniques, three more gained
    the assets and indicators they had all along.
  * The embedded alerts are NOT copied into the incident. They are already
    reported as OCSF `alert` findings -- verified: 213 of 215 embedded ids
    matched the standalone endpoint and `case_id` agreed every time -- and each
    already carries `finding_info.related_events[{uid: <this report_id>}]`. The
    incident carries the aggregate (techniques, assets, indicators); the
    detections carry the detail and the link back.

ENDPOINT v2 (2026-09-14): the SOAR changed underneath this adapter. Its SIEM
raw alerts no longer carry MITRE at all, and the embedded `alerts` list is cut
at 50 (`alerts_truncated`). In exchange every case now carries the SOAR's own
aggregates -- `mitre_techniques[]`, `assets[]` links, `relations[]`, the
`events[]` trail and `comments[]` -- which are read as case-level fallbacks
and unions here. People appear in six places in that payload; none of them
leaves the organisation (see `_people_terms`).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple


from ...adapters import lib as adapterlib
from ...adapters import ocsf
from ...models import Finding, FindingType, RawEvent, stable_idempotency_key
from ...config import Config, as_bool
# The REST client lives in its own module so the case and alert adapters can
# share it without importing each other (invariant #2). Re-exported here
# because scripts/soar_discover.py and the case tests import it from this
# module by name.
from ...adapters.soar.client import CASES_PATH, SoarClient, soar_base_url
# ONE OCSF mapper for both paths. `incident_report.alerts[]` embeds detections
# using the `alert` body schema itself, so the embedded bodies have to stay the
# same shape as the standalone findings -- which is only guaranteed if there is
# a single implementation. It lives in `common` because the layering test
# forbids one adapter importing another (invariant #2).
from ...adapters.soar.common import alert_uid, website_host, website_resource
from ... import identity

log = logging.getLogger(__name__)

# Shared with every other adapter -- see connector/adapterlib.py.
# Aliased rather than inlined so the call sites below read the same,
# but there is now exactly ONE implementation in the tree.
_normalize_host = adapterlib.normalize_host
_elapsed_sec = adapterlib.elapsed_sec
_ip_type = adapterlib.ip_version
# All source timestamps go through the ONE parser. Verified equivalent to the
# copy this replaces on every string and numeric shape these adapters see; it
# additionally accepts a datetime, which the copy silently returned None for.
_epoch_ms = ocsf.epoch_ms
_iso = adapterlib.iso_z


_MITRE_RE = adapterlib.MITRE_RE

# SOAR case status -> UzCORE `lifecycle.status_id` (Appendix B.5). `contained`
# and `eradicated` are NIST response phases, not workflow states: they are
# In Progress here and travel as `response.containment_status` below.
_STATUS_ID = {
    "new": adapterlib.STATUS_NEW,
    "open": adapterlib.STATUS_NEW,
    "in_progress": adapterlib.STATUS_IN_PROGRESS,
    "contained": adapterlib.STATUS_IN_PROGRESS,
    "eradicated": adapterlib.STATUS_IN_PROGRESS,
    "on_hold": adapterlib.STATUS_ON_HOLD,
    "resolved": adapterlib.STATUS_RESOLVED,
    "closed": adapterlib.STATUS_CLOSED,
}
_CONTAINMENT = {"contained": "contained", "eradicated": "eradicated"}

# ENISA RSIT classification comes from the SHARED tables in `adapters/lib.py`.
_rsit = adapterlib.rsit

# Folded into every case key, so the move to the UzCORE 1.0 shape (new
# report_id, new body) re-delivers every case ONCE -- decided 2026-10-08, see
# docs/decisions.md M17. Never change it casually: changing it re-sends all.
_KEY_EPOCH = "uzcore-1"


# ---------------------------------------------------------------------------
# Pure mapping helpers (no I/O) -- exercised by tests.
# ---------------------------------------------------------------------------


def _status_id(status: Optional[str]) -> int:
    """Unknown statuses take the shared B.5 alias table, and failing that In
    Progress: never lose a case over a label, and UzCORE has no Unknown."""
    key = (status or "").strip().lower()
    return _STATUS_ID.get(key) or adapterlib.incident_status_id(key)


def _severity_id(case: Dict[str, Any]) -> int:
    payload = case.get("payload") if isinstance(case.get("payload"), dict) else {}
    return adapterlib.severity_id(case.get("severity") or payload.get("alert_severity"))


def _raw_payload(case: Dict[str, Any]) -> Dict[str, Any]:
    """`payload` is null on manually-opened cases and may lack the raw alert."""
    payload = case.get("payload") or {}
    if not isinstance(payload, dict):
        return {}
    raw = payload.get("alert_raw_payload") or {}
    return raw if isinstance(raw, dict) else {}


def _raw_payloads(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every raw alert this case carries, oldest source first.

    `/api/organization/cases/detailed` embeds the case's whole `alerts` list;
    the older endpoint carried a SINGLE alert under `payload`. Both are read and
    unioned rather than the list replacing the scalar, because they disagree in
    practice: on the live deployment CASE-0009 was merged away, so its alerts
    moved to the parent while its own `payload` still holds the original -- read
    only the list and that case loses the three MITRE techniques it reports
    today.

    Everything derived from a raw alert -- techniques, tactics, asset uids,
    indicators, the detection timestamp -- reads through this, so the case body
    now reflects ALL of its detections instead of whichever one happened to be
    stamped into `payload`.
    """
    payloads: List[Dict[str, Any]] = []
    single = _raw_payload(case)
    if single:
        payloads.append(single)
    for alert in case.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        raw = alert.get("raw_payload")
        if isinstance(raw, dict) and raw:
            payloads.append(raw)
    return payloads


def _alert_records(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every alert this case carries, in the SOURCE alert shape, oldest first.

    Same union rule as `_raw_payloads`, and for the same measured reason: the
    embedded `alerts` list and the single alert under `payload` disagree. On the
    live deployment CASE-0009 was merged away, so its alerts moved to the parent
    while its own `payload` still holds the original -- read only the list and
    that case embeds nothing while still reporting the techniques it derived
    from that very alert. An incident asserting evidence it does not carry is
    the failure this whole field exists to prevent.

    Two normalisations happen here, both load-bearing:

      * the `payload` scalar is rebuilt into the standalone alert shape, since
        the SOAR flattens it with an `alert_` prefix
      * `case_id` is injected on every record, because `_related_events` reads
        it. Without it an embedded detection would lose the very link that ties
        it back to the incident carrying it.

    What this does NOT promise is that an embedded body equals the standalone
    `alert` finding for the same detection. Measured on the live sample: they
    agree field-for-field when fed the same record, but `/cases/detailed`
    OMITS `tags`, `ioc_hit_count`, `observable_count`, `workspace_*` and
    `updated_at`, so the embedded copy honestly carries less -- no
    `finding_info.types`, no observable/ioc counts in `evidences`. Inventing
    them would mean a second network call per case from inside an adapter that
    is not allowed to make one (invariant #2). What IS guaranteed is that both
    paths run through ONE mapper, so the shapes can never drift apart.

    Ordering is by `created_at` (real UTC -- unlike `first_seen_at`, which
    carries local time under a false `Z` on SIEM-shape alerts) with the id as
    tiebreak, so the array is deterministic no matter what order the server
    returned.
    """
    case_id = str(case.get("id") or "")
    records: Dict[str, Dict[str, Any]] = {}

    for alert in case.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        aid = str(alert.get("id") or "").strip()
        if aid:
            records[aid] = dict(alert)

    payload = case.get("payload") or {}
    if isinstance(payload, dict):
        pid = str(payload.get("alert_id") or "").strip()
        # Only when the list does not already carry it: the list entry is the
        # richer record (triage_status, seen_count, its own timestamps).
        if pid and pid not in records:
            raw = payload.get("alert_raw_payload")
            records[pid] = {
                "id": pid,
                "title": payload.get("alert_title"),
                "severity": payload.get("alert_severity"),
                "score": payload.get("alert_score"),
                "source": payload.get("alert_source"),
                "fingerprint": payload.get("alert_fingerprint"),
                "raw_payload": raw if isinstance(raw, dict) else {},
                # It carries no timestamp of its own. The case opening time is
                # the honest upper bound for a detection that opened the case.
                "created_at": case.get("created_at"),
            }

    for rec in records.values():
        if case_id:
            rec["case_id"] = case_id

    return sorted(records.values(),
                  key=lambda r: (str(r.get("created_at") or ""), str(r.get("id") or "")))


def _alert_uids(case: Dict[str, Any]) -> List[str]:
    """`incidents[].alerts`: the `finding_info.uid` of every detection on the
    case -- exactly what `soar/common.alert_to_ocsf` puts there (`alert_uid`:
    the SIEM's id for a SIEM-forwarded alert, else the SOAR's), so the incident
    joins to the alert telemetry. Capped at the contract's 500; the list the
    endpoint returns is already cut at 50."""
    return [uid for uid in (alert_uid(r) for r in _alert_records(case)) if uid][:500]


def _attack_pairs(case: Dict[str, Any]) -> List[Tuple[Optional[str], Optional[str]]]:
    """(technique, tactic) pairs from every raw alert, then the case's own
    tagged techniques (which carry no tactic -- the ATT&CK table supplies it,
    narrowed by the tactics the alerts name). Fed to `lib.mitre_attacks`."""
    pairs: List[Tuple[Optional[str], Optional[str]]] = []
    for raw in _raw_payloads(case):
        for attack in (raw.get("finding_info") or {}).get("attacks") or []:
            if isinstance(attack, dict):
                pairs.append(((attack.get("sub_technique") or {}).get("uid")
                              or (attack.get("technique") or {}).get("uid"),
                              (attack.get("tactic") or {}).get("uid")))
        for entry in (raw.get("detection_rule") or {}).get("mitre") or []:
            if isinstance(entry, dict):
                pairs.append((entry.get("subtechnique_id") or entry.get("technique_id"),
                              entry.get("tactic_id")))
        if raw.get("technique_id"):
            pairs.append((raw.get("technique_id"), None))
    pairs += [(t, None) for t in _case_mitre(case)]
    return pairs


def _merge_attacks(case: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """(techniques, tactics) across every alert on the case, plus the techniques
    an analyst tagged on the case itself, de-duplicated.

    The case-level list is not garnish. Since the SIEM stopped putting
    `detection_rule.mitre` into its raw payload (measured 2026-09-14: 0 of 845
    raw alerts carry a technique id), it is the ONLY MITRE source this endpoint
    still has. It carries no tactic of its own; see `_attack_pairs`.
    """
    techniques: List[str] = []
    tactics: List[str] = []
    for raw in _raw_payloads(case):
        t, a = _attacks(raw)
        techniques += [x for x in t if x not in techniques]
        tactics += [x for x in a if x not in tactics]
    techniques += [x for x in _case_mitre(case) if x not in techniques]
    return techniques[:50], tactics


def _case_mitre(case: Dict[str, Any]) -> List[str]:
    """Technique ids tagged on the case (`mitre_techniques[]`), sorted so the
    order never depends on the server's."""
    out: List[str] = []
    for entry in case.get("mitre_techniques") or []:
        tid = entry.get("technique_id") if isinstance(entry, dict) else None
        tid = tid.strip() if isinstance(tid, str) else ""
        if _MITRE_RE.match(tid) and tid not in out:
            out.append(tid)
    return sorted(out)


# Asset-link roles, most indicative first. Orders the case-level indicators so
# the 200-item cap drops the passively observed ones before the attacker's.
_ROLE_ORDER = ("source", "destination", "staged", "observed", "affected")


def _case_asset_links(case: Dict[str, Any], types: Iterable[str],
                      roles: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    """The case's own asset links (`assets[]`) of the given types, ordered by
    role and then identifier so the output is independent of server order.

    These are the SOAR's aggregate over EVERY alert on the case -- unlike the
    embedded `alerts` list, which the endpoint cuts at 50 (`alerts_truncated`:
    13 of 28 live cases, one of them 59,580 alerts deep). So they are what keeps
    assets and indicators complete on exactly the biggest cases.
    """
    wanted = set(types)
    allowed = set(roles) if roles is not None else None
    links: List[Dict[str, Any]] = []
    for link in case.get("assets") or []:
        if not isinstance(link, dict) or link.get("type") not in wanted:
            continue
        if allowed is not None and link.get("role") not in allowed:
            continue
        ident = link.get("identifier")
        if isinstance(ident, str) and ident.strip():
            links.append(link)
    rank = {role: i for i, role in enumerate(_ROLE_ORDER)}
    return sorted(links, key=lambda l: (rank.get(l.get("role"), len(rank)),
                                        l["identifier"].strip()))


def _merge_asset_uids(case: Dict[str, Any]) -> List[str]:
    """Hosts from every alert, then the hosts the case itself marks `affected`.
    Only `affected`: an `observed` host appeared in the evidence without
    necessarily being hit, and this field is the blast radius."""
    uids: List[str] = []
    for raw in _raw_payloads(case):
        uids += [u for u in _asset_uids(raw) if u not in uids]
    for link in _case_asset_links(case, ("host",), roles=("affected",)):
        host = _normalize_host(link["identifier"])
        if host and host not in uids:
            uids.append(host)
    return uids[:1000]


# initial.surname -- the shape of this deployment's account names.
_USERNAME_SHAPE = re.compile(r"[^.\s@]\.[^.\s@]+")

# A `domain` link has to LOOK like a domain before it may become an indicator,
# because the SOAR's typing is not that. Of the 14 distinct live domain values
# that were not usernames, 12 were ECS field paths (`host.name`,
# `event.action`, `user.id`), an index name or a process name -- field NAMES
# lifted out of the alert. `indicators[].value` is the platform's cross-org
# campaign key, so `event.action` reported by every org would read as a
# coordinated attack. Two rules, both needed: the top label must be a real
# top-level domain (any two-letter ccTLD, or a gTLD below), and the first label
# must not be an ECS/OCSF field namespace (`host.ip` ends in a valid two
# letters). The gTLD list is deliberately wide on the ones abuse favours; a
# real domain under a gTLD missing here is dropped, which loses one indicator
# rather than sending a wrong one.
_GTLDS = frozenset({
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name", "pro",
    "mobi", "asia", "tel", "travel", "jobs", "aero", "coop", "museum", "cat",
    "app", "dev", "page", "cloud", "online", "site", "website", "space", "store",
    "shop", "tech", "top", "xyz", "club", "live", "life", "world", "today",
    "news", "email", "link", "click", "work", "icu", "buzz", "fun", "vip",
    "one", "digital", "network", "support", "services", "solutions", "group",
    "company", "center", "host", "download", "zip", "mov", "bank", "finance",
})
_FIELD_NAMESPACES = frozenset({
    "agent", "client", "cloud", "container", "data", "destination", "device",
    "dns", "event", "file", "group", "host", "http", "log", "network",
    "observer", "organization", "process", "registry", "related", "rule",
    "server", "service", "source", "threat", "tls", "url", "user", "winlog",
    "src_endpoint", "dst_endpoint", "actor", "metadata", "finding_info",
})
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _looks_like_domain(value: str) -> bool:
    labels = value.lower().rstrip(".").split(".")
    if len(labels) < 2 or not all(_DNS_LABEL.fullmatch(label) for label in labels):
        return False
    tld = labels[-1]
    if not (tld in _GTLDS or (len(tld) == 2 and tld.isalpha())):
        return False
    return labels[0] not in _FIELD_NAMESPACES


def _asset_link_indicator(link: Dict[str, Any],
                          people: Iterable[str] = ()) -> Optional[Dict[str, str]]:
    """One case asset link as an indicator, or None.

    Every IP, domain and url link is offered; `lib.indicator` then drops the
    internal addresses UzCORE forbids (that reverses the 2026-09-14 decision to
    send them -- the contract now says otherwise). Email is the exception: an
    address the case marks affected or observed is a staff mailbox, which is
    personal data, so only a `source` address (a sender) is an indicator.
    `user` and `service_account` links never reach here at all.

    Nor does a username wearing a `domain` type. The SOAR files every dotted
    account name (`a.surname`) as a domain link as well as a user one -- 59 of
    117 live domain links are exactly a user link of the same case. So a value
    naming a person the case knows is dropped, and so is a domain of the
    initial.surname shape, which catches the ones known only from another case.
    """
    value = link["identifier"].strip()
    kind = link.get("type")
    if value.lower() in people or (kind == "domain" and _USERNAME_SHAPE.fullmatch(value)):
        return None
    if kind == "ip_address":
        ind_type = _ip_type(value)
    elif kind == "domain":
        ind_type = "domain" if _looks_like_domain(value) else None
    elif kind == "url":
        ind_type = "url"
    elif kind == "email" and link.get("role") == "source":
        ind_type = "email"
    else:
        ind_type = None
    if not ind_type or len(value) > 2048:
        return None
    return {"type": ind_type, "value": value}


def _merge_indicators(case: Dict[str, Any]) -> List[Dict[str, str]]:
    """Every indicator, normalised by the shared `lib.indicator` -- which also
    DROPS RFC 1918 / non-routable addresses (guide §2.4.7: an internal IP two
    organisations share would read as a cross-org campaign)."""
    found: List[Optional[Dict[str, str]]] = []
    for raw in _raw_payloads(case):
        found += [adapterlib.indicator(i["type"], i["value"]) for i in _indicators(raw)]
    # The case's OWN people, never the scan-wide directory: indicators must not
    # change with what else this scan happened to contain.
    people = {t.lower() for t in _own_people_terms(case)}
    for link in _case_asset_links(case, ("ip_address", "domain", "url", "email")):
        ind = _asset_link_indicator(link, people)
        if ind:
            found.append(adapterlib.indicator(ind["type"], ind["value"]))
    return adapterlib.dedupe_indicators(found)[:200]


def _attacks(raw: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """Extract (techniques, tactics) from either raw-alert shape.

    EDR shape:  finding_info.attacks[].{technique.uid, tactic.uid}
    SIEM shape: detection_rule.mitre[].{technique_id, subtechnique_id, tactic_id}
    Both:       a top-level `technique_id`.
    Order-preserving and de-duplicated; techniques are pattern-filtered so a
    malformed id can never fail schema validation downstream.
    """
    techniques: List[str] = []
    tactics: List[str] = []

    def add_technique(value: Any) -> None:
        if isinstance(value, str) and _MITRE_RE.match(value) and value not in techniques:
            techniques.append(value)

    def add_tactic(value: Any) -> None:
        if isinstance(value, str) and value.startswith("TA") and value not in tactics:
            tactics.append(value)

    for attack in (raw.get("finding_info") or {}).get("attacks") or []:
        if not isinstance(attack, dict):
            continue
        add_technique((attack.get("technique") or {}).get("uid"))
        add_tactic((attack.get("tactic") or {}).get("uid"))

    for entry in (raw.get("detection_rule") or {}).get("mitre") or []:
        if not isinstance(entry, dict):
            continue
        add_technique(entry.get("technique_id"))
        add_technique(entry.get("subtechnique_id"))
        add_tactic(entry.get("tactic_id"))

    add_technique(raw.get("technique_id"))
    return techniques, tactics


def _asset_uids(raw: Dict[str, Any]) -> List[str]:
    """Hostnames of the devices the case touched -- the join key to the
    asset inventory (`assets[].asset_uid`) and the alerts' `device.hostname`."""
    if website_resource(raw) is not None:     # WAF: only the site, full FQDN
        site = website_host(raw)
        return [site] if site else []
    uids: List[str] = []

    def add(value: Any) -> None:
        host = _normalize_host(value)
        if host and host not in uids:
            uids.append(host)

    for resource in raw.get("resources") or []:            # EDR shape
        if isinstance(resource, dict):
            add(resource.get("hostname"))

    host = raw.get("host") or {}                            # SIEM shape
    if isinstance(host, dict):
        add(host.get("name"))
    agent = raw.get("agent") or {}
    if isinstance(agent, dict):
        add(agent.get("name"))
    return uids


def _indicators(raw: Dict[str, Any]) -> List[Dict[str, str]]:
    """IOCs as {type, value}. `role` is deliberately never guessed -- the
    platform uses it to prioritise advisories, and a wrong role is worse than
    an absent one."""
    indicators: List[Dict[str, str]] = []
    seen: set = set()

    def add(value: Any) -> None:
        if not isinstance(value, str) or not value.strip():
            return
        value = value.strip()
        ind_type = _ip_type(value)
        if not ind_type or value in seen:
            return
        seen.add(value)
        indicators.append({"type": ind_type, "value": value})

    # `resources[].ip` (EDR) and `host.ip` (SIEM) are the VICTIM's addresses,
    # deliberately not read: guide Appendix C.1, "Entity != IOC. Exclude the
    # victim host." A public-facing victim's IP would otherwise go out as a
    # cross-organisation campaign indicator.
    source = raw.get("source") or {}                        # SIEM shape
    if isinstance(source, dict):
        add(source.get("ip"))
    return indicators[:200]


def _detected_at_ms(case: Dict[str, Any], raw: Dict[str, Any], tz_offset_hours: int,
                    opened_ms: Optional[int]) -> int:
    """When the *tooling* first saw it, not when the analyst opened the case --
    this is the x-axis of every national trend chart and the basis of every
    detection-lag metric. Falls back to the case open time when the raw alert
    carries no timestamp."""
    for candidate in (raw.get("time"), raw.get("detected_at")):
        ms = _epoch_ms(candidate, tz_offset_hours)
        if ms is not None:
            return ms
    if opened_ms is not None:
        return opened_ms
    raise ValueError("case has no usable detected_at/created_at timestamp")



def _case_state_fingerprint(case: Dict[str, Any]) -> str:
    """A stable hash of the *mutable* case state, backing up `updated_at`.

    The SOAR does bump `updated_at`, so unlike CoPilot this is not the primary
    change signal -- it is the safety net. If the SOAR ever mutates a case
    without moving its timestamp (a workspace rename, a severity corrected
    in-place, a bulk status flip), the watermark would filter that case out and
    the correction would be silently undelivered -- invariant #7.

    THE GOVERNING RULE, same as `copilot_adapter._case_state_fingerprint`: every
    field that can change the emitted body must be in here, and nothing else may
    be. A body-changing field left out produces a silently undelivered
    correction; a non-body field left in re-delivers every case every cycle.

    Every input below is read through the SAME extractor `case_to_body` uses,
    so the two can never drift apart. Excluded, and why:
      assignee       -- PII. Banned from the body and must not be hashed either:
                        the key travels on the wire and a sha256 over a real
                        person's name is a rainbow-table target.
      created_at     -- immutable, and already carried in lifecycle.opened_at
      updated_at     -- already its own component of the idempotency key
      case_viewed    -- not an activity type; filtered out of the trail
      anything volatile (now(), page cursors, run counters) -- invariant #5

    Sorting is load-bearing, not cosmetic: the raw-alert collections arrive in
    whatever order the source tool serialized them, and an order-sensitive
    fingerprint would flip on every collect and re-deliver every case forever.
    Timestamps are read at offset 0: the hash only needs to be deterministic.
    """
    raw = _raw_payload(case)
    payload = case.get("payload") or {}
    if not isinstance(payload, dict):
        payload = {}
    techniques, tactics = _merge_attacks(case)
    # The same title/description `case_to_body` classifies on.
    title = str(case.get("summary") or payload.get("alert_title") or "").strip()
    rsit_desc = (case.get("description")
                 or (raw.get("finding_info") or {}).get("desc") or title)

    state = {
        "status": _status_id(case.get("status")),
        "containment": _CONTAINMENT.get(str(case.get("status") or "").strip().lower()),
        "severity": _severity_id(case),
        "title": title,
        "desc": str(case.get("description")
                    or (raw.get("finding_info") or {}).get("desc") or "").strip(),
        "mitre": sorted([str(t), str(a)] for t, a in _attack_pairs(case)),
        "assets": sorted(set(_merge_asset_uids(case))),
        "indicators": sorted(i["value"] for i in _merge_indicators(case)),
        "detected": str(raw.get("time") or raw.get("detected_at") or ""),
        "verdict": _verdict_id(case),
        "related": str(case.get("merged_into_case_id") or ""),
        "actions": sorted(_actions_taken(case)),
        "rsit": list(_rsit(techniques, tactics,
                           _classification_text(case, title, rsit_desc))),
        "closed_at": _closed_at_ms(case, 0),
        "first_action": _first_action_ms(case, 0),
        "activity": [[a["time"], a["type"], str(a.get("to_status_id", a.get("to_severity_id", "")))]
                     for a in _activity(case, 0)],
        "alerts": sorted(_alert_uids(case)),
        # The SCRUBBED close reason: when the case learns a new person whose
        # name sits in it, what is sent changes and must be re-sent.
        "closing_note": hashlib.sha256((_closing_note(case) or "").encode("utf-8")).hexdigest()[:16],
    }
    blob = json.dumps(state, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


# Task states that mean the work is finished. `response.actions_taken` says
# taken; a `todo` reported there would tell the national reader that a
# containment step happened when nobody has started it.
_TASK_DONE = {"done", "completed", "complete", "closed", "resolved", "finished"}


def _verdict_id(case: Dict[str, Any]) -> Optional[int]:
    """The analyst's verdict as UzCORE `lifecycle.verdict_id` (Appendix B.6).

    The SOAR's v2 verdict set coincides with the contract's almost word for
    word, so every value now has a home -- `test` is Test (6), no longer folded
    into benign, and `security_risk` is Security Risk (8). A case merged into
    another is a Duplicate (10) by definition, whatever its verdict says; the
    SOAR records that as a merge. `other` has no UzCORE value and is omitted.
    """
    if case.get("merged_into_case_id"):
        return 10
    return adapterlib.verdict_id(case.get("verdict"))


def _actions_taken(case: Dict[str, Any]) -> List[str]:
    """Titles of tasks the analysts have actually completed.

    Assignees are deliberately dropped: `task.assignee` carries a real person's
    name and email. The titles themselves are scrubbed of the case's people,
    e-mail addresses, IP addresses and affected hosts -- guide §2.4.8 forbids
    all four in `actions_taken`.
    """
    out: List[str] = []
    for task in case.get("tasks") or []:
        if not isinstance(task, dict):
            continue
        if str(task.get("status") or "").strip().lower() not in _TASK_DONE:
            continue
        title = _scrub(str(task.get("title") or "").strip(), case)[:300]
        if title and title not in out:
            out.append(title)
    return out[:100]


def _classification_text(case: Dict[str, Any], title: str, description: Any) -> str:
    """What the RSIT keyword fallback reads: the case's own words first, then
    the correlation chain's title and the titles of the detections beneath it.

    "Chain: Windows Password Spray -- Stage 2" often names the attack better
    than an analyst's summary does, and with MITRE gone from the raw alerts,
    words are what is left to classify on.
    """
    parts: List[Any] = [title, description]
    payload = case.get("payload")
    if isinstance(payload, dict):
        parts.append(payload.get("alert_group_title"))
    parts += [r.get("title") for r in _alert_records(case)]
    seen: List[str] = []
    for part in parts:
        if isinstance(part, str) and part.strip() and part.strip() not in seen:
            seen.append(part.strip())
    return " ".join(seen)


# --- the case's activity trail (`events[]`) ---------------------------------

# What counts as an analyst ACTING on a case, for time-to-acknowledge. Opening
# it does not (`case_created` is often a workflow), looking at it does not
# (`case_viewed`), and neither do the tasks and assignment a playbook stamps
# onto a new case -- measured 2026-09-14: on the live cases the first
# `task_created`/`assignee_changed` lands within a minute of creation.
_ANALYST_EVENTS = frozenset({"status_changed", "comment_created", "case_closed",
                             "severity_changed", "priority_changed"})


def _events(case: Dict[str, Any], tz_offset_hours: int) -> List[Tuple[int, str]]:
    """(epoch ms, event type), oldest first. An event with no parseable time
    is left out of the timing -- it cannot be placed on the timeline."""
    out: List[Tuple[int, str, str]] = []
    for event in case.get("events") or []:
        if not isinstance(event, dict):
            continue
        ms = _epoch_ms(event.get("created_at"), tz_offset_hours)
        if ms is not None:
            out.append((ms, str(event.get("type") or ""), str(event.get("id") or "")))
    out.sort()
    return [(ms, kind) for ms, kind, _ in out]


def _has_trail(case: Dict[str, Any]) -> bool:
    """True when the case carries its activity trail (`/cases/detailed`)."""
    return isinstance(case.get("events"), list) and bool(case.get("events"))


def _closed_at_ms(case: Dict[str, Any], tz_offset_hours: int) -> Optional[int]:
    """When the case was LAST closed, from its `case_closed` event.

    `updated_at` is what closed_at used to be, and on 4 of 23 live closed cases
    it is 1-41 minutes after the close -- an edit made after closing moves it.
    A case reopened and closed again reports the final close. None when the
    trail holds no close, and the caller keeps the `updated_at` answer.
    """
    stamps = [ms for ms, kind in _events(case, tz_offset_hours) if kind == "case_closed"]
    return stamps[-1] if stamps else None


def _first_action_ms(case: Dict[str, Any], tz_offset_hours: int) -> Optional[int]:
    for ms, kind in _events(case, tz_offset_hours):
        if kind in _ANALYST_EVENTS:
            return ms
    return None


def _acknowledge_sec(case: Dict[str, Any], detected_ms: int, opened_ms: int,
                     tz_offset_hours: int) -> Optional[int]:
    """Detection -> first analyst action: the reference's definition of MTTA.

    Only an analyst event counts, and a case nobody has acted on -- or one read
    without its activity trail -- has NO acknowledge time: guide §2.4 says to
    leave `time_to_*` empty rather than estimate, and detection -> case open
    is an estimate.
    """
    if not _has_trail(case):
        return None
    first = _first_action_ms(case, tz_offset_hours)
    return _elapsed_sec(detected_ms, first) if first is not None else None


# --- analyst notes (`comments[]`, `close_reason`) ---------------------------

_PERSON = "[person]"
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
# Shorter terms are initials and fragments; scrubbing them would shred the
# text while protecting nobody.
_MIN_TERM = 3


def _own_people_terms(case: Dict[str, Any]) -> List[str]:
    """Every name, email and username the case itself knows belongs to a person.

    Read from everywhere `/cases/detailed` puts people: the assignee, watchers,
    comment and event authors, task assignees, and the `user` /
    `service_account` asset links. Longest first, so a full name is replaced
    whole before its first name could split it.
    """
    people: List[Dict[str, Any]] = []
    if isinstance(case.get("assignee"), dict):
        people.append(case["assignee"])
    for listing, key in (("watchers", "user"), ("comments", "user"),
                         ("events", "user"), ("tasks", "assignee")):
        for item in case.get(listing) or []:
            if isinstance(item, dict) and isinstance(item.get(key), dict):
                people.append(item[key])

    terms: set = set()

    def add(value: Any) -> None:
        if isinstance(value, str) and len(value.strip()) >= _MIN_TERM:
            terms.add(value.strip())

    for person in people:
        first, last = person.get("first_name"), person.get("last_name")
        add(first)
        add(last)
        if isinstance(first, str) and isinstance(last, str):
            add(f"{first.strip()} {last.strip()}")
        email = person.get("email")
        add(email)
        if isinstance(email, str) and "@" in email:
            add(email.split("@", 1)[0])
    for link in _case_asset_links(case, ("user", "service_account")):
        ident = link["identifier"].strip()
        add(ident)
        add(ident.split("\\")[-1])          # DOMAIN\user
        add(ident.split("@", 1)[0])         # user@realm
    return sorted(terms, key=lambda t: (-len(t), t.lower()))


# Where `collect` attaches the people seen across the whole scan, while notes
# are on. A connector-private key on the source record, never read as source.
_DIRECTORY_KEY = "_connector_people_directory"


def _people_terms(case: Dict[str, Any]) -> List[str]:
    """The case's own people plus the scan-wide directory `collect` attached,
    longest first."""
    terms = set(_own_people_terms(case))
    for term in case.get(_DIRECTORY_KEY) or []:
        if isinstance(term, str) and len(term.strip()) >= _MIN_TERM:
            terms.add(term.strip())
    return sorted(terms, key=lambda t: (-len(t), t.lower()))


def _scrub_people(text: str, terms: List[str]) -> str:
    """Replace every email address, and every person the case knows, with a
    placeholder. Word-PREFIX match: 'Ibrohim' also takes 'Ibrohimga' and
    'Ibrohimning' (Uzbek suffixes).

    The limit, stated so nobody mistakes this for anonymisation: it only knows
    the people the case knows. A colleague named in prose who is not a SOAR user
    passes straight through -- which is why notes are off by default and
    enabling them is an operator's decision.
    """
    out = _EMAIL_RE.sub("[email]", text)
    if terms:
        pattern = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(t) for t in terms)
                             + r")\w*", re.IGNORECASE)
        out = pattern.sub(_PERSON, out)
    return out


_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _scrub(text: str, case: Dict[str, Any]) -> str:
    """`_scrub_people`, plus what guide §2.4.8 also bans from free text that
    leaves an AMBER incident: IP addresses and the affected hosts' names."""
    out = _scrub_people(text, _people_terms(case))
    out = _IPV4_RE.sub("[ip]", out)
    hosts = [h for h in _merge_asset_uids(case) if len(h) >= _MIN_TERM]
    if hosts:
        pattern = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(h) for h in
                                                     sorted(hosts, key=len, reverse=True))
                             + r")[\w.-]*", re.IGNORECASE)
        out = pattern.sub("[host]", out)
    return out


def _closing_note(case: Dict[str, Any]) -> Optional[str]:
    """`response.closing_note`: the close reason of a closed case, scrubbed.
    Comment TEXT is never sent (guide §2.4.9) -- only that a comment happened,
    as an `activity[]` entry."""
    if _status_id(case.get("status")) != adapterlib.STATUS_CLOSED:
        return None
    reason = case.get("close_reason")
    if not isinstance(reason, str) or not reason.strip():
        return None
    return _scrub(reason.strip(), case)[:2000].strip() or None


# SOAR event type -> UzCORE `activity[].type` (Appendix B.8). `case_viewed`,
# `assignee_changed`, `priority_changed`, `case_linked` and `case_updated` are
# not milestones in the contract's sense and are left out: a view is not an
# action, and an assignment names a person.
_ACTIVITY_TYPE = {
    "case_created": "case_opened",
    "case_closed": "case_closed",
    "case_reopened": "case_reopened",
    "status_changed": "status_changed",
    "comment_created": "comment_added",
    "task_created": "task_created",
    "task_completed": "task_completed",
    "severity_changed": "severity_changed",
    "evidence_added": "artifact_added",
    "artifact_added": "artifact_added",
}


def _activity(case: Dict[str, Any], tz_offset_hours: int) -> List[Dict[str, Any]]:
    """`incidents[].activity`: the case's FULL trail, oldest first (§2.4.9 --
    every update re-sends the whole history, not the new entries).

    `status_changed` / `severity_changed` must name the new value; the SOAR
    puts it in `data.new`. One whose new value cannot be mapped is reported as
    `other` rather than dropped or sent without the required field.
    """
    out: List[Tuple[int, str, Dict[str, Any]]] = []
    for event in case.get("events") or []:
        if not isinstance(event, dict):
            continue
        kind = _ACTIVITY_TYPE.get(str(event.get("type") or ""))
        ms = _epoch_ms(event.get("created_at"), tz_offset_hours)
        if not kind or ms is None:
            continue
        entry: Dict[str, Any] = {"time": _iso(ms), "type": kind}
        new = (event.get("data") or {}).get("new") if isinstance(event.get("data"), dict) else None
        if kind == "status_changed":
            if isinstance(new, str) and new.strip():
                entry["to_status_id"] = _status_id(new)
            else:
                entry["type"] = "other"
        elif kind == "severity_changed":
            sev = adapterlib.severity_id(new) if isinstance(new, str) else 0
            if sev:
                entry["to_severity_id"] = sev
            else:
                entry["type"] = "other"
        out.append((ms, str(event.get("id") or ""), entry))
    out.sort(key=lambda e: (e[0], e[1]))
    return [e[2] for e in out]


def case_to_body(case: Dict[str, Any], *, org_id: str, source_system: str,
                 tlp: str, tz_offset_hours: int = 0) -> Dict[str, Any]:
    """Map one SOAR case to one UzCORE `incidents[]` element.

    `org_id` is the data owner. It is NOT in the element (the request envelope
    carries it) -- it is an input to `report_id` (guide §1.5).

    Raises KeyError/ValueError on unmappable input; the runtime catches both and
    counts the record as rejected rather than shipping a malformed report.
    """
    case_id = str(case["id"])
    raw = _raw_payload(case)
    payload = case.get("payload") or {}
    if not isinstance(payload, dict):
        payload = {}

    opened_ms = _epoch_ms(case["created_at"], tz_offset_hours)
    updated_ms = _epoch_ms(case.get("updated_at"), tz_offset_hours) or opened_ms
    if opened_ms is None or updated_ms is None:
        raise ValueError(f"case {case_id} has an unparseable created_at/updated_at")
    detected_ms = min(_detected_at_ms(case, raw, tz_offset_hours, opened_ms), opened_ms)
    # The SOAR does not move `updated_at` on a comment or a task event, yet
    # either one adds an `activity[]` entry and so re-sends the case. Reporting
    # the old `updated_at` with it would date this version BEFORE its own
    # trail, and a platform upserting on `report_id` reads that as stale (guide
    # §2.4.5: it "changes with every update"). `_activity` already leaves views
    # out, so looking at a case never moves it. Not part of the key: the key
    # reads the raw `updated_at` and the fingerprint, so nothing re-sends.
    activity = _activity(case, tz_offset_hours)
    activity_ms = [_epoch_ms(a["time"], 0) for a in activity]
    updated_ms = max([updated_ms, opened_ms, *(ms for ms in activity_ms if ms is not None)])

    title = (case.get("summary") or payload.get("alert_title") or "").strip()
    if not title:
        raise ValueError(f"case {case_id} has no summary/alert_title to use as a title")
    description = (case.get("description")
                   or (raw.get("finding_info") or {}).get("desc")
                   or title)

    techniques, tactics = _merge_attacks(case)
    event_category, event_type = _rsit(techniques, tactics,
                                       _classification_text(case, title, description))

    status_id = _status_id(case.get("status"))
    closed_ms = None
    if status_id == adapterlib.STATUS_CLOSED:
        closed_ms = max(_closed_at_ms(case, tz_offset_hours) or updated_ms, opened_ms)
    lifecycle: Dict[str, Any] = {
        "status_id": status_id,
        "detected_at": _iso(detected_ms),
        "opened_at": _iso(opened_ms),
        "updated_at": _iso(updated_ms),
    }
    # closed_at only when closed. UzCORE's schema allows null, but the live
    # backend's IncidentCreateInput types it string-only and 422s a null --
    # omitting it is valid under both ("omitted on an update = stored value kept").
    if closed_ms is not None:
        lifecycle["closed_at"] = _iso(closed_ms)
    acknowledge = _acknowledge_sec(case, detected_ms, opened_ms, tz_offset_hours)
    if acknowledge is not None:
        lifecycle["time_to_acknowledge_sec"] = acknowledge
    if closed_ms is not None:
        resolve = _elapsed_sec(detected_ms, closed_ms)
        if resolve is not None:
            lifecycle["time_to_resolve_sec"] = resolve
    verdict = _verdict_id(case)
    if verdict is not None:
        lifecycle["verdict_id"] = verdict

    body: Dict[str, Any] = {
        # The SOAR case uuid: stable for the case's life, and the value a
        # merged case's `merged_into_case_id` names -- which is what lets the
        # parent's report_id be derived below without a second lookup.
        "report_id": identity.uzcore_report_id(org_id, case_id),
        "source_case_id": case_id,
        "tlp": tlp,
        "lifecycle": lifecycle,
        "classification": {
            "event_category": event_category,
            "event_type": event_type,
            "title": adapterlib.incident_title(title, case.get("short_id") or case_id),
            # §2.4: no IPs, people or affected hosts in the description.
            "description": (_scrub(str(description), case).strip() or title)[:2000],
            "severity_id": _severity_id(case),
        },
        "technical": {
            "mitre_attacks": adapterlib.mitre_attacks(_attack_pairs(case)),
            "affected_asset_uids": _merge_asset_uids(case),
            "indicators": _merge_indicators(case),
        },
    }
    if not body["technical"]["mitre_attacks"]:
        del body["technical"]["mitre_attacks"]
    if source_system:
        body["source_system"] = source_system[:120]
    # `relations[relation_type=duplicate_of]` is deliberately NOT read here.
    # `/cases/detailed` lists a link on BOTH cases (verified for `related`), and
    # its schema types the label as the raw enum, which has no inverse
    # `duplicated_by` -- so the original may well carry `duplicate_of` too.
    # Reading it would risk filing the original as the duplicate.
    merged_into = case.get("merged_into_case_id")
    if merged_into and str(merged_into) != case_id:
        # A merged case is a Duplicate (verdict 10) of its parent; this names
        # WHICH one, so the platform can drop it from national counts while
        # keeping the link (§2.4.4). Never the case's own id -- that is a 422.
        body["related_report_ids"] = [identity.uzcore_report_id(org_id, str(merged_into))]

    alerts = _alert_uids(case)
    if alerts:
        body["alerts"] = alerts

    response: Dict[str, Any] = {}
    actions = _actions_taken(case)
    if actions:
        response["actions_taken"] = actions
    containment = _CONTAINMENT.get(str(case.get("status") or "").strip().lower())
    if containment:
        response["containment_status"] = containment
    note = _closing_note(case)
    if note:
        response["closing_note"] = note
    if response:
        body["response"] = response

    if activity:
        body["activity"] = activity
    # No `time_to_contain_sec`: this SOAR's workflow has no containment
    # timestamp, and the guide says leave it null rather than estimate.
    return body


def soar_cases_url(cfg: Config) -> str:
    """The case endpoint: the configured root plus a constant path.

    `/detailed` returns the same cases with the case's whole `alerts` list
    attached, plus tasks, events and merge links. It is the same cursor
    envelope and the same 12 cases -- about 16x the bytes, because it embeds
    every alert's raw payload, of which ~59% is `matched_documents` that
    nothing here reads.
    """
    base = soar_base_url(cfg)
    return base + CASES_PATH if base else ""


class SoarIncidentAdapter:
    name = "soar"
    finding_type = FindingType.INCIDENT_REPORT

    def __init__(self, client: SoarClient, org_id: str,
                 source_system: str = "", tlp: str = "AMBER",
                 tz_offset_hours: int = 0,
                 connector_name: str = "soar", connector_version: str = "0.1.0"):
        if not org_id:
            raise ValueError("org_id is required for incident_report "
                             "(set the Organization ID in the admin UI -- on the General page, "
                             "or on this connector)")
        self.client = client
        self.org_id = org_id
        self.source_system = source_system
        self.tlp = tlp
        self.tz_offset_hours = int(tz_offset_hours)
        self.connector_name = connector_name
        self.connector_version = connector_version

    @classmethod
    def from_config(cls, cfg: Config) -> "SoarIncidentAdapter":
        client = SoarClient(
            base_url=soar_cases_url(cfg),
            api_key=cfg.soar_key,
            page_size=int(cfg.soar_page_size),
            max_pages=int(cfg.soar_max_pages or 200),
            verify=False if as_bool(cfg.soar_insecure) else True,
            timeout=float(cfg.soar_timeout),
        )
        return cls(
            client,
            org_id=cfg.subject_org_id or cfg.org_id,
            source_system=cfg.soar_source_system,
            tlp=cfg.soar_tlp,
            tz_offset_hours=int(cfg.soar_tz_offset_hours),
        )

    def collect(self, since: Optional[str] = None) -> Iterable[RawEvent]:
        """Yield cases updated at or after `since`; `since=None` scans everything.

        Filtering is client-side and scans every page: the API orders by
        created_at DESC with no date filter, so a case opened months ago but
        updated this morning would be missed by any early-stop. Cases are small
        and few; correctness wins.
        """
        since_ms = _epoch_ms(since, self.tz_offset_hours) if since else None
        seen = kept = 0
        cases: Iterable[Dict[str, Any]] = self.client.iter_cases()
        # Free text that leaves (task titles, the close reason) is scrubbed
        # against every person seen ANYWHERE in this scan, not only on its own
        # case: measured 2026-09-14, all five names the per-case scrub missed
        # belonged to people known only from another case. The org directory
        # would be better still, but /organization/members answers 403 to the
        # service account. Buffering the scan is the price; cases are few.
        cases = list(cases)
        directory = sorted({t for c in cases if isinstance(c, dict)
                            for t in _own_people_terms(c)})
        for case in cases:
            seen += 1
            if since_ms is not None:
                # `last_activity_at` as well: a comment does NOT move
                # `updated_at` (measured: 4 live comments land after it), and
                # a comment adds an `activity[]` entry. A view moves it
                # too, which costs one dedup hit and can never lose a case.
                stamps = [_epoch_ms(case.get(k), self.tz_offset_hours)
                          for k in ("updated_at", "created_at", "last_activity_at")]
                stamps = [s for s in stamps if s is not None]
                updated_ms = max(stamps) if stamps else None
                # Strictly-less, not <=: the watermark is set to the highest
                # updated_at we saw, so a second case updated in that same
                # millisecond would be dropped forever. Re-yielding the boundary
                # costs one dedup hit per cycle and can never lose a case.
                if updated_ms is not None and updated_ms < since_ms:
                    continue
            case_id = case.get("id")
            if not case_id:
                log.warning("skipping SOAR case with no id (short_id=%s)", case.get("short_id"))
                continue
            kept += 1
            if directory:
                case = {**case, _DIRECTORY_KEY: directory}
            yield RawEvent(source_id=str(case_id), data=case)
        log.debug("soar collect: scanned=%d yielded=%d since=%s", seen, kept, since)

    def to_finding(self, raw: RawEvent) -> Finding:
        case = raw.data
        body = case_to_body(
            case,
            org_id=self.org_id,
            source_system=self.source_system,
            tlp=self.tlp,
            tz_offset_hours=self.tz_offset_hours,
        )
        # observed_at drives the watermark, so it tracks the *update* time --
        # otherwise a re-opened old case would never advance past its creation.
        observed_at = case.get("updated_at") or case["created_at"]

        # updated_at in the key: an unchanged case re-collects to the same key
        # (local outbox dedups), a materially updated one gets a new key and is
        # actually delivered. The state fingerprint is the backstop for the case
        # the SOAR mutates WITHOUT moving updated_at -- see
        # `_case_state_fingerprint`. Every part is a source field, so the key
        # stays deterministic (invariant #5).
        key = stable_idempotency_key(
            self.name, str(case["id"]), str(observed_at),
            _case_state_fingerprint(case), _KEY_EPOCH)
        return Finding(
            finding_type=FindingType.INCIDENT_REPORT,
            body=body,
            idempotency_key=key,
            observed_at=observed_at,
            connector_name=self.connector_name,
            connector_version=self.connector_version,
        )

    def probe(self) -> str:
        """First page of the case list, then stop."""
        next(iter(self.client.iter_items()), None)
        return "reachable; case list readable"
