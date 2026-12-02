"""Shared helpers every adapter is expected to use.

Core, not an adapter. Invariant #2 forbids adapters importing each OTHER, which
is why these helpers were copied between them -- four copies of the join key,
five of the IP classifier, seven timestamp parsers. That was survivable while we
wrote all the adapters ourselves. It stops being survivable the moment users
write them: the first person who reimplements the join key without `.lower()`
breaks national incident-to-asset correlation, and nothing anywhere raises.

So the rule is now explicit:

    An adapter MUST NOT reimplement the join key, IP classification, timestamp
    normalization, the OCSF body builder (`ocsf.detection_finding`) or
    redaction (`ocsf.redact`). Import them from here.

Anything genuinely source-specific -- a vocabulary table, a field precedence
chain, a timestamp repair -- still belongs in the adapter. This module is for
the things that must produce the SAME answer everywhere or the national data set
quietly stops joining up.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Sequence, Tuple

from ..config import as_bool

# MITRE technique ids: T1234 or T1234.001.
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


# THE JOIN KEY lives in `connector/identity.py`, because it is part of the
# national identity standard and not merely an adapter convenience: UzCORE's
# `assets[].asset_uid`, alert `device.hostname` and incident
# `technical.affected_asset_uids` must be the same string (guide §6, the join
# test) or the platform's correlation views cannot join them. Re-exported here
# so the rule adapters are told -- "import it from lib" -- keeps working.
from ..identity import normalize_host       # noqa: E402  (re-export)


def ip_scope(value: str) -> str:
    """Internet-routable -> "public", everything else -> "internal".

    'dmz' is a third valid value in the schema and is never inferred: it needs
    CMDB knowledge no source here has, and guessing it would misreport exposure.
    """
    try:
        return "public" if ipaddress.ip_address(value).is_global else "internal"
    except ValueError:
        return "internal"


def ip_version(value: str) -> Optional[str]:
    """"ipv4" / "ipv6" for the incident_report indicator vocabulary, or None."""
    try:
        return f"ipv{ipaddress.ip_address(value).version}"
    except ValueError:
        return None


def ip_observable_type(value: str, fallback: Optional[int] = None) -> Optional[int]:
    """OCSF observable type for an address-ish string.

    `fallback` is what a non-address becomes. The two callers legitimately
    differ: a field that is "an IP or a hostname" falls back to OBS_HOSTNAME, a
    field that is only ever an IP returns None so the observable is dropped
    rather than mislabelled.
    """
    from ..adapters import ocsf

    try:
        ipaddress.ip_address(value)
        return ocsf.OBS_IP
    except ValueError:
        return fallback


def elapsed_sec(start_ms: Optional[int], end_ms: Optional[int]) -> Optional[int]:
    """Whole seconds between two epoch-millisecond timestamps.

    None rather than a negative number when the pair is unusable: a negative
    time-to-resolve is worse than an absent one in a national metric.
    """
    if start_ms is None or end_ms is None or end_ms < start_ms:
        return None
    return int((end_ms - start_ms) / 1000)


def iso_z(value: Any) -> Optional[str]:
    """UTC `YYYY-MM-DDTHH:MM:SS[.fff]Z` -- the ONLY timestamp form UzCORE accepts
    for incidents and assets (every date-time there carries a `...Z$` pattern,
    so `+00:00` and naive values are 422s, not warnings).

    Takes epoch milliseconds or an aware datetime. None for anything unusable,
    so the caller omits the field rather than sending something approximate.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(value / 1000, tz=timezone.utc)
    elif isinstance(value, datetime):
        if value.tzinfo is None:
            return None
        dt = value.astimezone(timezone.utc)
    else:
        return None
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def now_z() -> str:
    """The current moment, in the form `iso_z` produces."""
    return iso_z(datetime.now(timezone.utc).replace(microsecond=0))


# --- UzCORE enum mappings (guide Appendix B) ---------------------------------
#
# Standards tables, not tool tables: they translate a source's words into the
# contract's integers, and must give the same answer for every adapter.

# Appendix B.1 -- one scale for alerts AND incidents.
_SEVERITY_ID = {
    "unknown": 0, "info": 1, "informational": 1, "information": 1,
    "low": 2, "medium": 3, "moderate": 3, "high": 4,
    "critical": 5, "fatal": 5,           # OCSF Fatal (6) does not exist in UzCORE
}


def severity_id(text: Any) -> int:
    """Source severity word -> `severity_id` {0,1,2,3,4,5}.

    0 (Unknown) is the honest answer when the source gave nothing usable --
    the guide forbids inventing one (§3.4.3).
    """
    if text is None:
        return 0
    return _SEVERITY_ID.get(str(text).strip().lower(), 0)


# Appendix B.5 -- the incident lifecycle, 1..5 only. 0 and 99 are deliberately
# absent from the schema: a case is always in one of these five states.
_STATUS_ALIASES = {
    1: ("new", "draft", "open", "opened", "created", "pending", "to do", "todo",
        "unassigned", "yangi"),
    2: ("in progress", "in process", "inprogress", "in-progress", "in_progress",
        "active", "investigating", "analysis", "triage", "assigned", "working",
        "contain", "contained", "eradicate", "eradicated", "recover", "recovered",
        "escalated", "jarayonda"),
    3: ("on hold", "onhold", "on-hold", "on_hold", "hold", "awaiting",
        "awaiting caller", "awaiting vendor", "awaiting info", "waiting",
        "suspended", "paused", "deferred", "kutilmoqda"),
    4: ("resolved", "done", "remediated", "mitigated", "review",
        "pending closure", "hal qilindi"),
    5: ("closed", "completed", "complete", "archive", "archived", "cancelled",
        "canceled", "duplicated", "duplicate", "rejected", "false_positive",
        "false positive", "yopildi"),
}
_STATUS_ID = {alias: sid for sid, aliases in _STATUS_ALIASES.items() for alias in aliases}

# Incident status ids, named, for adapters that map from their own vocabulary.
STATUS_NEW, STATUS_IN_PROGRESS, STATUS_ON_HOLD, STATUS_RESOLVED, STATUS_CLOSED = 1, 2, 3, 4, 5


def incident_status_id(text: Any, default: int = STATUS_IN_PROGRESS) -> int:
    """Source case status -> `lifecycle.status_id` (Appendix B.5).

    An unrecognised status takes `default` -- "In Progress" unless the caller
    knows better -- because the schema has no Unknown to fall back on and a
    case nobody can classify is, operationally, being worked.
    """
    if text is None:
        return default
    key = str(text).strip().lower().replace("_", " ")
    return _STATUS_ID.get(key, _STATUS_ID.get(key.replace(" ", "_"), default))


# Appendix B.6. Keyed on the connector's internal disposition words.
_VERDICT_ID = {
    "unknown": 0, "undetermined": 0, "indeterminate": 0,
    "false_positive": 1, "true_positive": 2, "disregard": 3, "suspicious": 4,
    "benign": 5, "benign_positive": 5, "test": 6, "insufficient_data": 7,
    "security_risk": 8, "managed_externally": 9, "duplicate": 10, "duplicated": 10,
}


def verdict_id(disposition: Any) -> Optional[int]:
    """Investigation verdict -> `lifecycle.verdict_id`, or None (omit)."""
    if disposition is None:
        return None
    return _VERDICT_ID.get(str(disposition).strip().lower().replace(" ", "_"))


# Appendix B.4 -- asset os.type_id. Ordered: the first family whose needle
# appears in the OS name wins, so "android" is tested before "linux".
_OS_FAMILIES = (
    (("windows mobile", "windows phone"), 101),
    (("windows",), 100),
    (("android",), 201),
    (("ipados",), 302),
    (("ios", "iphone"), 301),
    (("macos", "mac os", "os x", "darwin"), 300),
    (("solaris", "sunos"), 400),
    (("aix",), 401),
    (("hp-ux", "hpux"), 402),
    (("linux", "ubuntu", "debian", "centos", "red hat", "rhel", "fedora", "suse",
      "alpine", "rocky", "alma", "amazon linux", "oracle linux", "arch", "kali",
      "mint", "astra"), 200),
    (("freebsd", "openbsd", "netbsd", "cisco", "ios-xe", "junos", "fortios",
      "pan-os", "esxi", "vmware"), 99),
)


def os_type_id(os_name: Any) -> Optional[int]:
    """OS name/family -> UzCORE `os.type_id`, or None when there is no name.

    Linux is 200, never 201 (Android) -- the guide's most-cited mistake.
    """
    if not os_name:
        return None
    lowered = f" {str(os_name).lower()} "
    for needles, type_id in _OS_FAMILIES:
        for needle in needles:
            # "ios" must not match inside "bios"/"kios": word-ish boundary.
            if needle == "ios":
                if re.search(r"(?<![a-z])ios(?![a-z-])", lowered):
                    return type_id
            elif needle in lowered:
                return type_id
    return 0


def normalize_mac(value: Any) -> Optional[str]:
    """Lowercase colon MAC (`00:1a:2b:3c:4d:5e`), the form both the alert
    `device.mac` and asset `mac_addresses[]` patterns require, or None.
    All-zero MACs are placeholders, not addresses."""
    from ..identity import normalize_mac as _norm
    mac = _norm(value)
    return None if mac in (None, "00:00:00:00:00:00") else mac


_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def cve_id(value: Any) -> Optional[str]:
    """Uppercased CVE id, or None unless it is really `CVE-YYYY-NNNN+`."""
    if not isinstance(value, str):
        return None
    cve = value.strip().upper()
    return cve if _CVE_RE.match(cve) else None


# --- incident indicators (guide §2.4.7) --------------------------------------

INDICATOR_TYPES = frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256",
                             "email", "file_name", "user_agent", "registry_key"})
_INDICATOR_ALIASES = {"email_address": "email", "mail": "email", "filename": "file_name",
                      "fqdn": "domain", "hostname": "domain", "uri": "url",
                      "user-agent": "user_agent", "registry": "registry_key"}


_DEFANG = (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("(dot)", "."),
           ("[:]", ":"), ("[@]", "@"), ("[at]", "@"), ("hxxp", "http"))


def _refang(value: str) -> str:
    """Undo the common defanging forms. Case-insensitive, because analysts
    write `[DOT]` and `HXXPS` too."""
    for fanged, plain in _DEFANG:
        if fanged in value.lower():
            value = re.sub(re.escape(fanged), plain, value, flags=re.IGNORECASE)
    return value


def indicator(kind: Any, value: Any) -> Optional[Dict[str, str]]:
    """One `technical.indicators[]` entry, normalised -- or None to drop it.

    The guide's rules: refanged, domains and hashes lowercase, and RFC 1918 /
    non-routable addresses NEVER sent -- an internal IP shared by two
    organisations would read as a cross-org campaign that does not exist.
    `ipv4`/`ipv6` is decided from the value, whatever the source called it.
    """
    if value is None:
        return None
    text = _refang(str(value).strip())
    if not text:
        return None
    k = str(kind or "").strip().lower()
    k = _INDICATOR_ALIASES.get(k, k)
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        addr = None
    if addr is not None or k in ("ip", "ipv4", "ipv6"):
        if addr is None or not addr.is_global:
            return None
        return {"type": f"ipv{addr.version}", "value": text}
    if k not in INDICATOR_TYPES:
        return None
    if k in ("domain", "md5", "sha1", "sha256", "email"):
        text = text.lower()
    return {"type": k, "value": text[:2048]}


def dedupe_indicators(items: Sequence[Optional[Dict[str, str]]]) -> list:
    """Drop Nones and repeats, keeping first-seen order."""
    seen, out = set(), []
    for item in items:
        if not item:
            continue
        key = (item["type"], item["value"])
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def asset_inventory_body(org_id: str, assets: Sequence[Dict[str, Any]], *,
                         collected_at: str, source_system: str = "") -> Dict[str, Any]:
    """The whole UzCORE `asset_inventory` request for one snapshot (guide §4).

    One place builds the envelope so no asset adapter can drift from it: `tlp`
    is ALWAYS "RED" (anything else is refused), `org_id` is the data owner,
    and `summary` is derived from the very array it summarizes.
    """
    body: Dict[str, Any] = {
        "telemetry_type": "asset_inventory",
        "schema_version": "1.0",
        "org_id": org_id,
        "tlp": "RED",
        "source_system": str(source_system)[:120] if source_system else None,
        "collected_at": collected_at,
        "summary": summarize_assets(assets),
        "assets": list(assets),
    }
    return {k: v for k, v in body.items() if v is not None}


def hardware_asset(asset_uid: str, asset_type: str, technical: Dict[str, Any],
                   **core: Any) -> Dict[str, Any]:
    """One `assets[]` record of class `hardware`: the common core plus the
    `technical` object, None-valued keys dropped. `technical.exposure` is
    required by the contract, so it defaults to `internal` -- the honest answer
    for an agent-managed estate; `internet_facing` is only ever derived from a
    public address, never guessed."""
    tech = {k: v for k, v in technical.items() if v not in (None, [], {})}
    tech.setdefault("exposure", "internal")
    if isinstance(tech.get("os"), dict):
        tech["os"] = {k: v for k, v in tech["os"].items() if v not in (None, "")}
        if not tech["os"]:
            del tech["os"]
    asset: Dict[str, Any] = {"asset_uid": str(asset_uid)[:200], "asset_class": "hardware",
                             "asset_type": asset_type}
    asset.update({k: v for k, v in core.items() if v not in (None, [], {})})
    asset["technical"] = tech
    return asset


def ip_address(value: Any) -> Optional[Dict[str, str]]:
    """One `technical.ip_addresses[]` entry, or None for a non-address."""
    if not value:
        return None
    text = str(value).strip()
    version = ip_version(text)
    if version is None:
        return None
    return {"value": text, "type": version, "scope": ip_scope(text)}


_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def scrub_free_text(text: Any, hosts: Sequence[str] = ()) -> Optional[str]:
    """Free text bound for an AMBER incident (`actions_taken`, `closing_note`)
    with what guide §2.4.8 bans taken out: e-mail addresses, IP addresses and
    the affected hosts' names. People's NAMES need a source-specific directory
    and are the adapter's job (see `soar/cases._scrub_people`)."""
    if not isinstance(text, str) or not text.strip():
        return None
    out = _EMAIL_RE.sub("[email]", text.strip())
    out = _IPV4_RE.sub("[ip]", out)
    names = sorted({h for h in hosts if isinstance(h, str) and len(h) >= 3}, key=len, reverse=True)
    if names:
        out = re.sub(r"(?<!\w)(?:" + "|".join(re.escape(h) for h in names) + r")[\w.-]*",
                     "[host]", out, flags=re.IGNORECASE)
    return out.strip() or None


def incident_title(title: Any, case_ref: Any = "") -> str:
    """`classification.title`: 3-120 characters (the schema's bounds). A source
    title too short to be one is prefixed with the case reference rather than
    the incident being rejected over its label."""
    text = str(title or "").strip()
    if len(text) < 3:
        text = f"Case {case_ref} {text}".strip()
    return text[:120]


def summarize_assets(assets: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    """`asset_inventory.summary`, derived from the emitted assets rather than the
    source so the summary can never disagree with the array it summarizes."""
    return {
        "total_assets": len(assets),
        "servers": sum(1 for a in assets if a.get("asset_type") == "server"),
        "endpoints": sum(1 for a in assets if a.get("asset_type") == "endpoint"),
        "internet_facing": sum(1 for a in assets
                               if (a.get("technical") or {}).get("exposure") == "internet_facing"),
        "end_of_life": sum(1 for a in assets if a.get("lifecycle_status") == "end_of_life"),
    }


# Wazuh's vulnerability detector phrases patch state several ways; both asset
# adapters read the SAME strings and used to disagree about them. The Wazuh copy
# understood "less than" (its detector writes "Package less than 1.2.3") but not
# "active"; the CoPilot copy understood "active" but, being exact-match, not
# "less than". Each silently omitted the field for the other's vocabulary. This
# is the union.
_CVE_STATUS = {
    "active": "unpatched", "vulnerable": "unpatched", "unpatched": "unpatched",
    "solved": "patched", "fixed": "patched", "patched": "patched",
    "mitigated": "mitigated", "accepted_risk": "accepted_risk",
}


def cve_status(condition: Optional[str]) -> Optional[str]:
    """Source patch state -> the `known_cves[].status` enum, or None.

    None means "omit the field". An unknown patch state must never be asserted
    as `unpatched`: that would invent a vulnerability in national statistics.
    """
    if not condition:
        return None
    c = str(condition).strip().lower()
    direct = _CVE_STATUS.get(c)
    if direct:
        return direct
    # "unpatched" contains "patched", so it has to be tested first.
    if "unpatched" in c or "vulnerable" in c or "less than" in c:
        return "unpatched"
    if "solved" in c or "fixed" in c or "patched" in c:
        return "patched"
    if "mitigated" in c:
        return "mitigated"
    return None


def agent_status(connection: Optional[str]) -> Optional[str]:
    """Source agent connection state -> the `agent_health` enum."""
    if not connection:
        return None
    c = str(connection).strip().lower()
    if c in ("active", "connected"):
        return "healthy"
    if c in ("pending", "never_connected"):
        return "degraded"
    return "offline"                          # disconnected


def parse_dt(value: Any, tz_offset_hours: int = 0) -> Optional["datetime"]:
    """Parse a source timestamp into an *offset-aware* datetime.

    Sources serialize naive datetimes ("2026-08-11T10:22:33") with no offset at
    all. Those are local time, so `tz_offset_hours` is attached rather than
    silently assuming UTC -- which would misplace every such record by hours on
    the national timeline.

    Aware is not optional, for two independent reasons:
      * `runtime._max_observed_at` compares with `datetime.fromisoformat`, and
        mixing naive with aware raises TypeError;
      * the platform enforces `format: date-time` while the local validator does
        NOT (jsonschema has no date-time checker without rfc3339-validator), so a
        naive value passes here and then 422s as a permanent outbox failure.

    `ocsf.epoch_ms` is the epoch-milliseconds variant of the same rule, and also
    passes integers through untouched.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone(timedelta(hours=tz_offset_hours)))
    return dt


def alert_tuning(cfg: Any) -> Dict[str, Any]:
    """The `alert_*` knobs every OCSF alert adapter reads, in one place.

    These are deployment-wide policy, not per-source mapping. Hand-written
    copies are chances to drift, and one of them -- `alert_min_severity_id` --
    decides which detections are DROPPED before they ever reach the outbox.

    (`alert_include_raw` and its byte budget / redaction list are gone: the
    UzCORE alert schema has no `raw_data`, and `full_log` must never be sent.)
    """
    return {
        "max_per_cycle": int(cfg.alert_max_per_cycle),
        "min_severity_id": int(cfg.alert_min_severity_id),
    }


# --- ENISA RSIT classification ------------------------------------------------
#
# STANDARDS mappings, not tool mappings: MITRE attack ids are the same whichever
# product reports them, and RSIT is the platform's taxonomy. The values are the
# UzCORE 1.0 enums (guide Appendix A), and every (category, type) pair must
# satisfy the schema's category -> event_type rule -- `tests/test_uzcore_contract`
# checks each row against the official schema file, so a typo here is a test
# failure instead of a 422 on every matching case.

# The full category -> event_type catalogue (guide Appendix A). The schema
# enforces exactly this pairing; `tests/test_uzcore_contract.py` asserts the
# two agree, so this copy cannot drift from the contract.
RSIT_TYPES: Dict[str, Tuple[str, ...]] = {
    "abusive_content": ("spam", "harmful_speech", "violence"),
    "malicious_code": ("infected_system", "c2_server", "malware_distribution",
                       "malware_configuration"),
    "information_gathering": ("scanner", "sniffing", "social_engineering"),
    "intrusion_attempts": ("exploit", "brute_force", "ids_alert"),
    "intrusions": ("privileged_account_compromise", "unprivileged_account_compromise",
                   "application_compromise", "system_compromise", "burglary"),
    "availability": ("dos", "ddos", "misconfiguration", "sabotage", "outage"),
    "information_content_security": ("unauthorised_information_access",
                                     "unauthorised_information_modification",
                                     "data_leak", "data_loss"),
    "fraud": ("unauthorised_use_of_resources", "copyright", "masquerade", "phishing"),
    "vulnerable": ("weak_crypto", "ddos_amplifier", "potentially_unwanted_accessible",
                   "information_disclosure", "vulnerable_system"),
    "other": ("other", "undetermined"),
}

# (matcher attack ids, event_category, event_type). First match wins; order matters.
# Technique rows that the guide's Appendix A.1 classifies precisely sit above the
# broad ones. TA0001 (Initial Access) is deliberately NOT a phishing matcher: it
# is the tactic of T1190 as well, and A.1 files "web server compromised via a
# CVE" (TA0001 -> T1190) as intrusions/application_compromise.
RSIT_BY_ATTACK: Tuple[Tuple[Tuple[str, ...], str, str], ...] = (
    (("T1486", "T1485", "T1490"), "malicious_code", "infected_system"),
    (("T1190",), "intrusions", "application_compromise"),
    (("T1566",), "fraud", "phishing"),
    (("T1203", "T1211", "T1212", "T1068"), "intrusion_attempts", "exploit"),
    (("TA0008", "T1021", "T1210"), "intrusions", "unprivileged_account_compromise"),
    (("TA0004", "T1078", "T1548"), "intrusions", "privileged_account_compromise"),
    (("TA0006", "T1110"), "intrusion_attempts", "brute_force"),
    (("TA0043", "TA0007", "T1046", "T1595"), "information_gathering", "scanner"),
    (("TA0010", "T1041", "T1048"), "information_content_security",
     "unauthorised_information_access"),
    (("TA0011", "T1071"), "intrusions", "application_compromise"),
    (("TA0002", "TA0005", "TA0003"), "malicious_code", "infected_system"),
)

# (substring, event_category, event_type). Matched against a lowercased title.
RSIT_BY_KEYWORD: Tuple[Tuple[str, str, str], ...] = (
    ("ransom", "malicious_code", "infected_system"),
    ("phish", "fraud", "phishing"),
    ("malware", "malicious_code", "malware_distribution"),
    ("virus", "malicious_code", "malware_distribution"),
    ("worm", "malicious_code", "infected_system"),
    ("trojan", "malicious_code", "infected_system"),
    ("exfil", "information_content_security", "unauthorised_information_access"),
    ("data leak", "information_content_security", "data_leak"),
    ("denial of service", "availability", "dos"),
    ("ddos", "availability", "ddos"),
    ("brute", "intrusion_attempts", "brute_force"),
    ("failed login", "intrusion_attempts", "brute_force"),
    ("scan", "information_gathering", "scanner"),
    ("lateral movement", "intrusions", "unprivileged_account_compromise"),
    ("privilege", "intrusions", "privileged_account_compromise"),
    ("exploit", "intrusion_attempts", "exploit"),
    ("vulnerab", "vulnerable", "vulnerable_system"),
)


def rsit(techniques: Sequence[str], tactics: Sequence[str],
         title: str = "") -> Tuple[str, str]:
    """ENISA RSIT (event_category, event_type) for a set of MITRE ids.

    Attack ids first because they are precise; the title only as a fallback,
    because a title is prose and matches by accident. `other/other` is the
    honest answer when nothing matches -- inventing a category is worse than
    admitting we could not classify it.
    """
    ids = {str(t).upper() for t in (*techniques, *tactics) if t}
    for matchers, category, event_type in RSIT_BY_ATTACK:
        if ids.intersection(matchers):
            return category, event_type
        # A sub-technique (T1566.001) must match its parent (T1566).
        if any(i.split(".")[0] in matchers for i in ids):
            return category, event_type
    lowered = (title or "").lower()
    for needle, category, event_type in RSIT_BY_KEYWORD:
        if needle in lowered:
            return category, event_type
    return "other", "other"


# --- MITRE ATT&CK ---------------------------------------------------------------

TACTIC_RE = re.compile(r"^TA\d{4}$")

# UzCORE Appendix B.9, in matrix order. Names are matched case-insensitively so
# a source that reports "Credential Access" (Wazuh does) still yields an id.
TACTICS: Tuple[Tuple[str, str], ...] = (
    ("TA0043", "Reconnaissance"), ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"), ("TA0002", "Execution"),
    ("TA0003", "Persistence"), ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"), ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"), ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"), ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"), ("TA0040", "Impact"),
)
_TACTIC_ORDER = {tid: i for i, (tid, _) in enumerate(TACTICS)}
_TACTIC_BY_NAME = {name.lower(): tid for tid, name in TACTICS}
_TACTIC_BY_NAME.update({name.lower().replace(" ", "-"): tid for tid, name in TACTICS})
_TACTIC_BY_NAME.update({name.lower().replace(" ", "_"): tid for tid, name in TACTICS})

_ATTACK_TABLE: Optional[Dict[str, list]] = None


def _attack_table() -> Dict[str, list]:
    """technique -> tactic ids, from the packaged ATT&CK snapshot
    (`attack_tactics.json`, generated by `scripts/gen_attack_tactics.py`).
    Loaded lazily, once, and never from the network."""
    global _ATTACK_TABLE
    if _ATTACK_TABLE is None:
        import json
        from pathlib import Path
        path = Path(__file__).resolve().parent / "attack_tactics.json"
        with open(path, "r", encoding="utf-8") as fh:
            _ATTACK_TABLE = json.load(fh)["techniques"]
    return _ATTACK_TABLE


def tactic_id(value: Any) -> Optional[str]:
    """A tactic id from an id ("TA0006") or a name ("Credential Access")."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if TACTIC_RE.match(v.upper()):
        return v.upper()
    return _TACTIC_BY_NAME.get(v.lower())


def technique_tactics(technique: str) -> list:
    """The ATT&CK tactics a technique (or its parent) belongs to, matrix order."""
    table = _attack_table()
    t = str(technique).strip().upper()
    return list(table.get(t) or table.get(t.split(".")[0]) or [])


def mitre_attacks(pairs: Sequence[Tuple[Optional[str], Optional[str]]]) -> list:
    """`technical.mitre_attacks[]` -- the nested tactic -> techniques ->
    sub_techniques form UzCORE requires for an incident (guide §2.4.7).

    `pairs` are (technique, tactic) as the source knows them; either may be
    None. The contract's rules, all enforced here:

      * every technique sits under a TACTIC. The source's own tactic wins; with
        none, the ATT&CK table supplies it -- narrowed to the tactics this
        source mentions anywhere, when that intersection is non-empty, because
        `T1078` belongs to four tactics and the case usually says which.
      * a sub-technique never appears without its parent: `T1110.001` is
        placed under `T1110`.
      * no tactic, technique or sub-technique appears twice.
      * a tactic with no technique is not sent (`techniques` has minItems 1).
    """
    hints = {tactic_id(ta) for _, ta in pairs if ta} - {None}
    tree: Dict[str, Dict[str, set]] = {}
    for tech, tac in pairs:
        t = str(tech or "").strip().upper()
        if not MITRE_RE.match(t):
            continue
        parent = t.split(".")[0]
        tactics = [tactic_id(tac)] if tactic_id(tac) else []
        if not tactics:
            known = technique_tactics(t)
            narrowed = [x for x in known if x in hints]
            tactics = narrowed or known
        for ta in tactics:
            subs = tree.setdefault(ta, {}).setdefault(parent, set())
            if t != parent:
                subs.add(t)
    out = []
    for ta in sorted(tree, key=lambda x: _TACTIC_ORDER.get(x, 99)):
        techniques = []
        for parent in sorted(tree[ta]):
            entry: Dict[str, Any] = {"uid": parent}
            if tree[ta][parent]:
                # The schema's maxItems; one more would 422 the whole batch.
                entry["sub_techniques"] = [{"uid": s} for s in sorted(tree[ta][parent])][:50]
            techniques.append(entry)
        out.append({"tactic": {"uid": ta}, "techniques": techniques[:50]})
    return out[:20]


def backfill_exhausted(floor: Any, max_age_days: int,
                       tz_offset_hours: int = 0) -> bool:
    """True once a backwards walk has reached as far back as policy allows.

    A backfill with no floor walks until the source runs out. That is correct
    for a one-off catch-up and wrong as a steady state: two sources walking
    months of history at 1,000 records a cycle enqueued faster than delivery
    could drain, and the outbox grew to 250,491 pending alerts in nineteen
    hours. Capping the age turns the walk into something that finishes.

    Shared rather than copied into each alert adapter: both compare a floor
    against a cutoff, and the only difference is whose timestamps are naive
    local -- which `parse_dt` already resolves.
    """
    if not max_age_days or int(max_age_days) <= 0:
        return False
    moment = parse_dt(floor, tz_offset_hours)
    if moment is None:
        return False
    return moment <= datetime.now(timezone.utc) - timedelta(days=int(max_age_days))
