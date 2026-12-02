"""What each source tool needs, and what it can produce.

One declarative registry, used by three things that must never disagree:

  * the admin UI renders its forms and telemetry checkboxes from it,
  * the runner iterates it to decide what to collect,
  * `Config.overlay_store` uses it to map stored rows onto the flat `<tool>_*`
    config fields the adapters already read.

Adapters are referenced by dotted string, not imported, so this module has no
imports from the rest of the package. That keeps it cycle-free (`runtime`
imports this; the adapters import `runtime`) and makes the whole catalog
JSON-serialisable for the browser without a custom encoder.

Adding a tool means adding an entry here and nothing else -- no new CLI flag, no
new `if` branch in the loop, no UI change. That claim used to be aspirational:
the runner hardcoded sixteen named-class call sites and never called
`Telemetry.load()`. It is true as of the catalog-driven runner, and
`tests/test_catalog.py` asserts it stays true.
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Field kinds the UI knows how to render.
TEXT, PASSWORD, NUMBER, BOOL, SELECT = "text", "password", "number", "bool", "select"


@dataclass
class Field:
    """One configurable value.

    `config_field` is the flat `Config` attribute this maps onto. `invert` exists
    for exactly one shape: the UI asks "verify TLS?" (positive, safe-by-default)
    while `Config` stores `*_insecure` (negative). Encoding the inversion here
    rather than in a branch keeps the mapping data-driven and stops anyone
    re-deriving the polarity by hand and getting it backwards.
    """
    key: str
    label: str
    config_field: str
    kind: str = TEXT
    required: bool = False
    default: Any = ""
    help: str = ""
    choices: Optional[List[str]] = None
    invert: bool = False
    # True for the columns that live on `connectors` itself rather than in
    # `options_json`.
    column: bool = False
    # Declared, but not rendered in the admin UI. For settings a tool genuinely
    # has and `Config` must therefore know about -- pagination guards and the
    # like -- that an operator has no reason to touch. Declaring them here
    # rather than hand-writing them into `Config` is what keeps the catalog the
    # single description of a tool's settings.
    hidden: bool = False

    def to_json(self) -> Dict[str, Any]:
        d = {"key": self.key, "label": self.label, "kind": self.kind,
             "required": self.required, "default": self.default,
             "help": self.help, "column": self.column}
        if self.choices:
            d["choices"] = self.choices
        return d


@dataclass
class Telemetry:
    """One thing a tool can be asked to produce."""
    key: str
    label: str
    adapter: str            # "module:ClassName", resolved lazily
    finding_type: str
    # Which of the two cadence knobs governs this telemetry:
    # `poll_interval_seconds` for event streams, `asset_poll_interval_seconds`
    # for the expensive daily estate snapshots.
    cadence_field: str
    # The argparse flag this telemetry corresponds to. Kept as a legacy alias so
    # existing systemd units and CI invocations keep working; the store is the
    # real enable mechanism.
    cli_flag: str = ""

    # HOW this telemetry is collected. These three fields exist because the
    # runner's per-source blocks differed in ways that were NOT arbitrary, and
    # collapsing them into one driver means stating the differences as data:
    #
    #   incremental  read since the watermark      (append-only sources)
    #   full_scan    re-read everything, no since  (mutable records; a `since`
    #                filter would silently drop exactly the edits we exist to
    #                report -- invariant #7)
    #   snapshot     point-in-time state, no since (asset inventories)
    #   backfill     incremental + walk history backwards
    mode: str = "incremental"

    # Cadence stamp. Empty means "share the base-cadence gate with the other
    # event sources", which is what keeps them firing together.
    lastrun_key: str = ""

    # Whether a successful collect advances this adapter's read position.
    # False for snapshots (no position to advance) and for sources whose records
    # carry no reliable timestamp to advance ON.
    advance_watermark: bool = True

    help: str = ""

    def load(self):
        module_name, _, class_name = self.adapter.partition(":")
        return getattr(importlib.import_module(module_name), class_name)

    def to_json(self) -> Dict[str, Any]:
        return {"key": self.key, "label": self.label,
                "finding_type": self.finding_type, "help": self.help}


# Where a tool's definition came from. Shown in the UI, and load-bearing in
# `register()`: only BUILT_IN entries ship with this package and have been
# reviewed.
BUILT_IN, DECLARATIVE, PLUGIN = "built-in", "declarative", "plugin"


@dataclass
class Tool:
    key: str
    label: str
    description: str
    # Set by `register()` for anything the operator added; entries written in
    # this file are built-in by definition.
    provenance: str = BUILT_IN
    # Which telemetry's adapter backs "Test connection". A tool's adapters all
    # share one client, so this just picks the cheapest probe. Empty = the first
    # declared telemetry.
    probe_telemetry: str = ""

    fields: List[Field] = field(default_factory=list)
    telemetries: Dict[str, Telemetry] = field(default_factory=dict)

    def to_json(self) -> Dict[str, Any]:
        return {"key": self.key, "label": self.label,
                "description": self.description,
                "provenance": self.provenance,
                "fields": [f.to_json() for f in self.fields if not f.hidden],
                "telemetries": [t.to_json() for t in self.telemetries.values()]}


# Fields every tool shares, differing only in which Config attribute they land
# on. Built by a helper so the three tools cannot drift apart on the basics.
def _common(url_field: str, verify_field: str, ca_field: str,
            url_help: str) -> List[Field]:
    return [
        Field("url", "URL", url_field, TEXT, required=True, help=url_help, column=True),
        Field("verify_tls", "Verify TLS certificate", verify_field, BOOL, default=True,
              invert=True, column=True,
              help="Turning this off disables certificate verification entirely: "
                   "anyone on the path can impersonate the tool and capture the "
                   "credential below. Lab use only."),
        Field("ca_bundle", "CA bundle path", ca_field, TEXT, column=True,
              help="PEM file for a private CA. Preferred over disabling verification."),
    ]


TOOLS: Dict[str, Tool] = {
    "wazuh": Tool(
        key="wazuh", label="Wazuh Indexer",
        description="Reads detections and device state from the Wazuh Indexer's "
                    "OpenSearch API.",
        fields=[
            *_common("wazuh_url", "wazuh_insecure", "wazuh_ca_bundle",
                     "Indexer API root, e.g. https://wazuh.example:9200"),
            Field("username", "Username", "wazuh_username", TEXT, required=True, column=True),
            Field("password", "Password", "wazuh_password", PASSWORD, required=True,
                  column=True),
            Field("index", "Alert index pattern", "wazuh_index", TEXT,
                  default="wazuh-alerts-*"),
            Field("inventory_index", "Inventory index pattern", "wazuh_inventory_index",
                  TEXT, default="wazuh-states-inventory-*"),
            Field("vuln_index", "Vulnerability index pattern", "wazuh_vuln_index", TEXT,
                  default="wazuh-states-vulnerabilities-*"),
            Field("tz_offset_hours", "Timezone offset (hours)", "wazuh_tz_offset_hours",
                  NUMBER, default=5,
                  help="How to read naive source timestamps. Asia/Tashkent is +5."),
        ],
        telemetries={
            "alerts": Telemetry("alerts", "Detections (OCSF alerts)",
                                "connector.adapters.wazuh.alerts:WazuhAlertAdapter",
                                "alert", "poll_interval_seconds", cli_flag="wazuh_alerts",
                                mode="incremental",
                                help="Each Wazuh rule match as an OCSF Detection Finding."),
            "assets": Telemetry("assets", "Asset inventory",
                                "connector.adapters.wazuh.assets:WazuhAssetInventoryAdapter",
                                "asset_inventory", "asset_poll_interval_seconds",
                                cli_flag="wazuh_assets", mode="snapshot",
                                lastrun_key="wazuh-assets:lastrun",
                                advance_watermark=False,
                                help="Daily snapshot of devices, software and CVEs."),
        },
    ),

    "soar": Tool(
        key="soar", label="Updive SOAR (case management)",
        description="Reads triaged cases and the detections beneath them.",
        fields=[
            *_common("soar_url", "soar_insecure", "",
                     "Base URL only, e.g. http://updive.example:56080 -- the API "
                     "paths are fixed by the product and built in."),
            Field("api_key", "API token", "soar_key", PASSWORD, required=True, column=True,
                  help="Bearer token. Authenticates to Updive SOAR, never to the platform."),
            Field("source_system", "Source system name", "soar_source_system", TEXT,
                  default="UpdiveSOAR", help="Reported to the platform as source_system."),
            Field("tlp", "TLP", "soar_tlp", SELECT, default="AMBER",
                  choices=["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]),
            Field("tz_offset_hours", "Timezone offset (hours)", "soar_tz_offset_hours",
                  NUMBER, default=5),
            Field("page_size", "Page size", "soar_page_size", NUMBER, default=100),
            Field("max_pages", "Max pages per poll", "soar_max_pages", NUMBER,
                  default=200, hidden=True,
                  help="Pagination guard; the case API has no date filter."),
            Field("timeout", "Request timeout (s)", "soar_timeout", NUMBER, default=30.0),
            Field("alert_backfill_max_age_days", "Backfill lookback (days)",
                  "soar_alert_backfill_max_age_days", NUMBER, default=30,
                  help="How far back the history walk goes before it stops. 0 "
                       "means walk to the beginning of what the source holds -- "
                       "which never finishes, and is half of what once grew the "
                       "outbox to 250,491 undelivered alerts."),
            Field("alert_backfill_batch", "Alert backfill batch",
                  "soar_alert_backfill_batch", NUMBER, default=1000,
                  help="Older alerts pulled per cycle until the history is exhausted."),
        ],
        telemetries={
            "cases": Telemetry("cases", "Incident reports (cases)",
                               "connector.adapters.soar.cases:SoarIncidentAdapter",
                               "incident_report", "poll_interval_seconds", cli_flag="soar_cases",
                               mode="full_scan", lastrun_key="soar:lastrun",
                               help="Re-read in full every cycle so case updates are "
                                    "reported; dedup drops the unchanged ones."),
            "alerts": Telemetry("alerts", "Detections (OCSF alerts)",
                                "connector.adapters.soar.alerts:SoarAlertAdapter",
                                "alert", "poll_interval_seconds", cli_flag="soar_alerts",
                                mode="backfill", lastrun_key="soar-alerts:lastrun",
                                help="Incremental, and walks history backwards until "
                                     "the backlog is exhausted."),
        },
    ),

    "thehive": Tool(
        key="thehive", label="TheHive",
        description="Reads triaged cases and the detections beneath them from "
                    "TheHive 5's query API.",
        fields=[
            *_common("thehive_url", "thehive_insecure", "thehive_ca_bundle",
                     "TheHive's ROOT URL, e.g. http://thehive.example:9000 -- the "
                     "/api/v1 paths are fixed by the product and built in. An "
                     "instance behind a reverse proxy may carry a path prefix; "
                     "include it here."),
            Field("api_key", "API key", "thehive_key", PASSWORD, required=True,
                  column=True,
                  help="Bearer token from a TheHive user's profile. Authenticates "
                       "to TheHive, never to the platform."),
            Field("organisation", "Organisation", "thehive_organisation", TEXT,
                  column=True,
                  help="TheHive organisation to read. One connector reports for "
                       "ONE organisation; leaving this empty reads whatever the "
                       "key's default organisation is, which on a multi-org "
                       "TheHive would attribute another org's cases to this "
                       "credential."),
            Field("source_system", "Source system name", "thehive_source_system",
                  TEXT, default="TheHive",
                  help="Reported to the platform as source_system."),
            Field("tlp", "Default TLP", "thehive_tlp", SELECT, default="AMBER",
                  choices=["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"],
                  help="Used only when a case carries no TLP of its own; "
                       "TheHive's own tlpLabel wins when present."),
            Field("case_include_observables", "Attach observables to incidents",
                  "thehive_case_include_observables", BOOL, default=True,
                  help="Fills technical.indicators and affected_asset_uids from "
                       "the case's observables. Costs ONE extra request per case "
                       "per cycle (~30 ms measured): TheHive has no bulk way to "
                       "fetch them. Turn off on a very large case estate."),
            Field("case_max_observables", "Max observables per case",
                  "thehive_case_max_observables", NUMBER, default=500, hidden=True),
            Field("case_include_alerts", "Link incidents to their alerts",
                  "thehive_case_include_alerts", BOOL, default=True,
                  help="List the ids of the case's own alerts in the incident's "
                       "alerts[] -- the UzCORE link from an incident to the "
                       "alert telemetry. Costs a second request per case per "
                       "cycle: TheHive has no bulk way to fetch them."),
            Field("page_size", "Page size", "thehive_page_size", NUMBER, default=100,
                  hidden=True,
                  help="TheHive caps a page at 100; larger values are clamped."),
            Field("max_pages", "Max pages per poll", "thehive_max_pages", NUMBER,
                  default=200, hidden=True,
                  help="Pagination guard. Exhausting it warns rather than "
                       "truncating silently."),
            Field("timeout", "Request timeout (s)", "thehive_timeout", NUMBER,
                  default=30.0),
        ],
        telemetries={
            "cases": Telemetry("cases", "Incident reports (cases)",
                               "connector.adapters.thehive.cases:TheHiveIncidentAdapter",
                               "incident_report", "poll_interval_seconds",
                               cli_flag="thehive_cases",
                               mode="full_scan", lastrun_key="thehive:lastrun",
                               help="Re-read in full every cycle so case updates are "
                                    "reported; dedup drops the unchanged ones. NOT "
                                    "incremental: TheHive omits _updatedAt on a case "
                                    "that has never been edited, so a date filter "
                                    "would drop those cases permanently."),
            "alerts": Telemetry("alerts", "Detections (OCSF alerts)",
                                "connector.adapters.thehive.alerts:TheHiveAlertAdapter",
                                "alert", "poll_interval_seconds",
                                cli_flag="thehive_alerts",
                                mode="incremental", lastrun_key="thehive-alerts:lastrun",
                                help="Incremental on the alert date; the server-side "
                                     "filter was verified to discriminate."),
        },
    ),

    "siem": Tool(
        key="siem", label="Updive SIEM",
        description="Reads detections and the agents they came from.",
        fields=[
            *_common("siem_url", "siem_insecure", "",
                     "API base URL, e.g. http://updive.example:8008 -- the "
                     "product's own /v1 paths are built in. This is NOT the web "
                     "UI address: the UI answers every path with its own page, "
                     "so a connector pointed at it reads HTML and reports nothing."),
            Field("username", "Username", "siem_username", TEXT, required=True,
                  column=True, help="Authenticates to the SIEM, never to the platform."),
            Field("password", "Password", "siem_password", PASSWORD, required=True,
                  column=True),
            Field("source_system", "Source system name", "siem_source_system", TEXT,
                  default="UpdiveSIEM", help="Reported to the platform as source_system."),
            Field("tz_offset_hours", "Timezone offset (hours)", "siem_tz_offset_hours",
                  NUMBER, default=5,
                  help="The SIEM reports detection times as local wall clock with no "
                       "offset. This is what converts them to UTC; a wrong value "
                       "shifts every finding by that many hours."),
            Field("page_size", "Page size", "siem_page_size", NUMBER, default=100,
                  help="Capped at 100 by the SIEM itself; a larger value is clamped."),
            Field("max_pages", "Max pages per poll", "siem_max_pages", NUMBER,
                  default=200, hidden=True),
            Field("timeout", "Request timeout (s)", "siem_timeout", NUMBER, default=30.0),
            Field("alert_backfill_max_age_days", "Backfill lookback (days)",
                  "siem_alert_backfill_max_age_days", NUMBER, default=30,
                  help="How far back the history walk goes before it stops. 0 "
                       "means walk to the beginning of what the source holds -- "
                       "which never finishes, and is half of what once grew the "
                       "outbox to 250,491 undelivered alerts."),
            Field("alert_backfill_batch", "Alert backfill batch",
                  "siem_alert_backfill_batch", NUMBER, default=1000,
                  help="Older alerts read per cycle while walking back through "
                       "history. 0 disables the walk and collects only new alerts."),
        ],
        telemetries={
            "alerts": Telemetry("alerts", "Detections (OCSF alerts)",
                                "connector.adapters.siem.alerts:SiemAlertAdapter",
                                "alert", "poll_interval_seconds",
                                cli_flag="siem_alerts", mode="backfill",
                                lastrun_key="siem-alerts:lastrun",
                                help="Incremental, and walks history backwards until "
                                     "the backlog is exhausted."),
            "assets": Telemetry("assets", "Asset inventory",
                                "connector.adapters.siem.assets:SiemAssetAdapter",
                                "asset_inventory", "asset_poll_interval_seconds",
                                cli_flag="siem_assets", mode="snapshot",
                                lastrun_key="siem-assets:lastrun",
                                advance_watermark=False,
                                help="Daily snapshot of the agents the SIEM collects from."),
        },
    ),

    "fortisiem": Tool(
        key="fortisiem", label="FortiSIEM",
        description="Reads cases, incidents (rule triggers) and the CMDB device "
                    "inventory from FortiSIEM.",
        probe_telemetry="alerts",
        fields=[
            *_common("fortisiem_url", "fortisiem_insecure", "fortisiem_ca_bundle",
                     "Appliance root, e.g. https://fortisiem.example -- the "
                     "/phoenix/rest paths are fixed by the product and built in."),
            Field("organization", "Organization", "fortisiem_organization", TEXT,
                  default="super", column=True,
                  help="The login is <organization>/<user>. An enterprise install "
                       "has one organization, 'super'. On a service-provider "
                       "install this scopes the credential to ONE customer -- "
                       "logging in as super there would report every customer's "
                       "data under this org's key."),
            Field("username", "Username", "fortisiem_username", TEXT, required=True,
                  column=True, help="Authenticates to FortiSIEM, never to the platform."),
            Field("password", "Password", "fortisiem_password", PASSWORD, required=True,
                  column=True),
            Field("source_system", "Source system name", "fortisiem_source_system",
                  TEXT, default="FortiSIEM",
                  help="Reported to the platform as source_system."),
            Field("tlp", "TLP", "fortisiem_tlp", SELECT, default="AMBER",
                  choices=["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"],
                  help="TLP for incident reports. FortiSIEM cases carry none."),
            Field("case_include_incidents", "Link incidents to their alerts",
                  "fortisiem_case_include_incidents", BOOL, default=True,
                  help="Read each case's incidents: they fill alerts[], affected "
                       "hosts, MITRE and the verdict. One request per case per cycle."),
            Field("device_detail", "Read device detail", "fortisiem_device_detail",
                  BOOL, default=True,
                  help="Fetch each CMDB device's detail for its interfaces and MACs. "
                       "One request per device per daily snapshot."),
            Field("page_size", "Page size", "fortisiem_page_size", NUMBER, default=100,
                  hidden=True),
            Field("max_pages", "Max pages per poll", "fortisiem_max_pages", NUMBER,
                  default=200, hidden=True,
                  help="Pagination guard. Exhausting it warns; the rest is read "
                       "on the next cycle from the watermark."),
            Field("max_devices", "Max devices with detail", "fortisiem_max_devices",
                  NUMBER, default=0, hidden=True, help="0 = no cap."),
            Field("timeout", "Request timeout (s)", "fortisiem_timeout", NUMBER,
                  default=30.0),
        ],
        telemetries={
            "cases": Telemetry("cases", "Incident reports (cases)",
                               "connector.adapters.fortisiem.cases:FortiSiemIncidentAdapter",
                               "incident_report", "poll_interval_seconds",
                               cli_flag="fortisiem_cases", mode="full_scan",
                               lastrun_key="fortisiem:lastrun",
                               help="Re-read in full every cycle so state changes are "
                                    "reported; dedup drops the unchanged ones. The "
                                    "case list carries no update time to filter on."),
            "alerts": Telemetry("alerts", "Detections (OCSF alerts)",
                                "connector.adapters.fortisiem.alerts:FortiSiemAlertAdapter",
                                "alert", "poll_interval_seconds",
                                cli_flag="fortisiem_alerts", mode="incremental",
                                lastrun_key="fortisiem-alerts:lastrun",
                                help="Each FortiSIEM incident (a rule trigger) as an "
                                     "OCSF Detection Finding, incremental on first-seen."),
            "assets": Telemetry("assets", "Asset inventory",
                                "connector.adapters.fortisiem.assets:FortiSiemAssetAdapter",
                                "asset_inventory", "asset_poll_interval_seconds",
                                cli_flag="fortisiem_assets", mode="snapshot",
                                lastrun_key="fortisiem-assets:lastrun",
                                advance_watermark=False,
                                help="Daily snapshot of the CMDB devices."),
        },
    ),

    "fortisoar": Tool(
        key = "fortisoar", label = "FortiSOAR",
        description = "Reads incidents and the alerts beneath them from FortiSOAR's REST API.",
        probe_telemetry = "alerts",
        fields = [
            *_common("fortisoar_url", "fortisoar_insecure", "fortisoar_ca_bundle",
                     "Appliance root, e.g. https://fortisoar.example -- the  /api/3 "
                     "paths are fixed by the product and built in."),
            Field(  
                    "api_key", "API key", "fortisoar_api_key", PASSWORD, required=True,
                    column=True,
                    help = "Sent as 'Authorization: API-KEY <key>'. read-only role is "
                    "enough. Authenticates to FortiSOAR, never to the platform."),
            Field(
                    "source_system", "Source system name", "fortisoar_source_system",
                    TEXT, default = "FortiSOAR",
                    help = "Reported to the platform as source_system."

            ),
            Field("tlp", "TLP", "fortisoar_tlp", SELECT, default="AMBER",
                  choices=["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]),
            Field("page_size", "Page size", "fortisoar_page_size", NUMBER, default=100,
                  hidden=True),
            Field("max_pages", "Max pages per poll", "fortisoar_max_pages", NUMBER,
                  default=200, hidden=True),
            Field("timeout", "Request timeout (s)", "fortisoar_timeout", NUMBER,
                  default=30.0),
        ],
        telemetries={
            "cases": Telemetry("cases", "Incident reports (incidents)",
                               "connector.adapters.fortisoar.cases:FortiSoarIncidentAdapter",
                               "incident_report", "poll_interval_seconds",
                               cli_flag="fortisoar_cases", mode="full_scan",
                               lastrun_key="fortisoar:lastrun",
                               help="Re-read in full every cycle so analyst edits are "
                                    "reported; dedup drops the unchanged ones."),
            "alerts": Telemetry("alerts", "Detections (OCSF alerts)",
                                "connector.adapters.fortisoar.alerts:FortiSoarAlertAdapter",
                                "alert", "poll_interval_seconds",
                                cli_flag="fortisoar_alerts", mode="incremental",
                                lastrun_key="fortisoar-alerts:lastrun",
                                help="Incremental on createDate. A FortiSIEM-forwarded "
                                     "alert is reported under the FortiSIEM incidentId."),
        },
    ),

    "copilot": Tool(
        key="copilot", label="SOCFortress CoPilot",
        description="Reads cases, agent inventory and detections from CoPilot.",
        fields=[
            *_common("copilot_url", "copilot_insecure", "copilot_ca_bundle",
                     "API base, e.g. https://copilot.example:8447 (/api is appended)"),
            Field("username", "Service account", "copilot_username", TEXT, required=True,
                  column=True),
            Field("password", "Password", "copilot_password", PASSWORD, required=True,
                  column=True),
            Field("customer_code", "Customer code", "copilot_customer_code", TEXT,
                  required=True,
                  help="REQUIRED. The one CoPilot customer this credential reports for. "
                       "There is deliberately no 'all customers' mode -- a permissive "
                       "default would ship another org's data under this org's key."),
            Field("source_system", "Source system name", "copilot_source_system", TEXT,
                  default="SOCFortress CoPilot"),
            Field("tlp", "TLP", "copilot_tlp", SELECT, default="AMBER",
                  choices=["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]),
            Field("tz_offset_hours", "Timezone offset (hours)", "copilot_tz_offset_hours",
                  NUMBER, default=5),
            Field("page_size", "Page size", "copilot_page_size", NUMBER, default=100),
            Field("max_pages", "Max pages per poll", "copilot_max_pages", NUMBER,
                  default=200, hidden=True, help="Pagination guard."),
            Field("vuln_max_agents", "Max agents for the CVE fan-out",
                  "copilot_vuln_max_agents", NUMBER, default=0, hidden=True,
                  help="0 = no cap."),
            Field("timeout", "Request timeout (s)", "copilot_timeout", NUMBER, default=30.0),
            Field("case_detail", "Fetch case detail", "copilot_case_detail", BOOL,
                  default=False,
                  help="Fetch /case/{id} when the list view returns no alerts."),
            Field("claim_unassigned_agents", "Claim unassigned agents",
                  "copilot_claim_unassigned_agents", BOOL, default=False,
                  help="Treat agents with no customer_code as belonging to this "
                       "customer. Agents only, never cases. A workaround for a CoPilot "
                       "data gap -- turn it off once agents carry their customer code."),
            Field("vuln_severity", "CVE severity filter", "copilot_vuln_severity", SELECT,
                  default="All", choices=["All", "Low", "Medium", "High", "Critical"]),
            Field("max_cves_per_asset", "Max CVEs per asset",
                  "copilot_max_cves_per_asset", NUMBER, default=100,
                  help="Highest-CVSS kept per asset. The platform rejects an oversized "
                       "snapshot and CVEs dominate the payload."),
            Field("vuln_workers", "CVE fetch concurrency", "copilot_vuln_workers", NUMBER,
                  default=4),
        ],
        telemetries={
            "cases": Telemetry("cases", "Incident reports (cases)",
                               "connector.adapters.copilot.cases:CopilotIncidentAdapter",
                               "incident_report", "poll_interval_seconds", cli_flag="copilot",
                               mode="full_scan", advance_watermark=False,
                               help="Cases as incident_report. Re-read in full every cycle: "
                                    "CoPilot cases carry no updated_at, so a since filter "
                                    "would drop exactly the transitions we report."),
            "assets": Telemetry("assets", "Asset inventory",
                                "connector.adapters.copilot.assets:CopilotAssetInventoryAdapter",
                                "asset_inventory", "asset_poll_interval_seconds",
                                cli_flag="copilot_assets", mode="snapshot",
                                lastrun_key="copilot-assets:lastrun",
                                advance_watermark=False,
                                help="Daily snapshot of agents and their CVEs."),
            "alerts": Telemetry("alerts", "Detections (OCSF alerts)",
                                "connector.adapters.copilot.alerts:CopilotAlertAdapter",
                                "alert", "poll_interval_seconds", cli_flag="copilot_alerts",
                                mode="incremental",
                                help="Each CoPilot detection as an OCSF Detection Finding "
                                     "(incremental; watermarked; batched on the wire)."),
        },
    ),
}


def normalize_url(tool_key: str, url: str) -> str:
    """Tidy a URL an operator saved: whitespace and a trailing slash.

    This used to append a tool's API path when only a host was given, for the
    SOAR alone -- the one tool whose URL field meant an endpoint rather than a
    root. It now means a root, like Wazuh's and CoPilot's, and the SOAR's paths
    are constants in `adapters/soar/client.py`, so there is nothing to append.
    """
    return (url or "").strip().rstrip("/")


# The gate every base-cadence source shares. They have always fired together;
# an empty `lastrun_key` means "use this one".
FAST_LASTRUN_KEY = "fast-sources:lastrun"


# Modes whose adapter advances a read position, so the SOURCE will not offer the
# same record again. Everything else re-reads the same objects every cycle.
WATERMARK_DRIVEN_MODES = frozenset({"incremental", "backfill"})


def cappable_finding_types() -> set:
    """Finding types whose delivered rows may be deleted to bound the outbox.

    A type qualifies only if EVERY telemetry that emits it is watermark-driven.
    One `full_scan` or `snapshot` producer disqualifies it, because those
    re-read the same objects on every cycle and the local idempotency key is
    then the only thing stopping a re-send: an unchanged case re-collects to the
    same key forever, and an asset snapshot's key is per (org, day). Dropping
    such a key costs a 42 KB re-POST every minute -- which the platform dedups
    (invariant #6), so it is wasted traffic rather than corruption, but wasted
    all the same.

    Derived rather than listed so that adding a `full_scan` telemetry emitting
    an already-capped type takes that type out of the set by itself, instead of
    depending on someone remembering to edit a constant.

    A type with NO producer here -- the CLI-only `file` adapter's `incident` --
    is deliberately absent: an unknown collection mode must fail safe.
    """
    modes: dict = {}
    for tool in TOOLS.values():
        for tel in tool.telemetries.values():
            modes.setdefault(tel.finding_type, set()).add(tel.mode)
    return {ft for ft, ms in modes.items() if ms <= WATERMARK_DRIVEN_MODES}


def telemetries() -> List[tuple]:
    """Every (tool, telemetry) pair in the catalog, in a stable order."""
    return [(t, tel) for t in TOOLS.values() for tel in t.telemetries.values()]


def lastrun_key(tool_key: str, telemetry_key: str) -> str:
    """The cadence stamp for one telemetry.

    Derived, never hand-maintained: this used to be a literal dict in
    service.py duplicating constants in cli.py, and an unknown pair fell through
    to clearing EVERY watermark -- so a new tool's "collect now" would force-run
    every other source instead.
    """
    tel = telemetry(tool_key, telemetry_key)
    if tel is None:
        raise KeyError(f"unknown telemetry {tool_key}/{telemetry_key}")
    return tel.lastrun_key or FAST_LASTRUN_KEY


def tool(key: str) -> Optional[Tool]:
    return TOOLS.get(key)


def telemetry(tool_key: str, telemetry_key: str) -> Optional[Telemetry]:
    t = TOOLS.get(tool_key)
    return t.telemetries.get(telemetry_key) if t else None


def rescan_adapter_names() -> set:
    """Outbox `adapter` names of the built-in `full_scan` telemetries.

    Those re-read every record on every cycle, so a failed row of theirs need
    not be re-sent -- the next scan re-queues the record's current state -- and
    must not be: it is an old version that would overwrite a newer one on the
    platform (`SqliteOutbox.redrive`). Built-ins only: a plugin or pasted spec
    declares no mode here, so its rows keep the plain re-drive, which never
    loses one. An adapter that does not import is skipped, not fatal.
    """
    names = set()
    for tool in TOOLS.values():
        for tel in tool.telemetries.values():
            if tel.mode != "full_scan":
                continue
            try:
                name = getattr(tel.load(), "name", "")
            except Exception:                       # noqa: BLE001
                continue
            if name:
                names.add(name)
    return names


def check_adapters_resolve() -> List[str]:
    """Import every declared adapter, and report the ones that do not load.

    Called at startup. Without it a bad `Telemetry.adapter` string is invisible
    until the source is collected -- and there `_source()` catches the
    ImportError, logs one line among many, and the cycle carries on. The
    connector then runs indefinitely, reporting nothing from that source, and
    looks entirely healthy while doing it (invariant #7).

    Dotted strings are also the one thing a rename cannot break loudly: they are
    text, so no import error appears until the string is actually resolved.
    """
    broken = []
    for tool in TOOLS.values():
        for tel in tool.telemetries.values():
            try:
                tel.load()
            except Exception as exc:            # noqa: BLE001 -- reported, not raised
                broken.append(f"{tool.key}/{tel.key} -> {tel.adapter!r}: "
                              f"{type(exc).__name__}: {exc}")
    return broken


def to_json() -> List[Dict[str, Any]]:
    """The whole catalog, as the admin UI consumes it."""
    return [t.to_json() for t in TOOLS.values()]


# --- registration ----------------------------------------------------------
# Operator-supplied tools (a declarative spec, or a plugin the sysadmin
# installed) join the catalog through here, which is what lets everything
# downstream -- the runner, the UI, the store overlay -- treat them exactly like
# the three written above.

_BUILT_IN_KEYS = frozenset(TOOLS)


def register(t: Tool) -> None:
    """Add an operator-supplied tool to the catalog.

    Refuses to shadow a built-in. That is not tidiness: config fields are mapped
    onto flat `Config` attributes BY NAME, so a spec calling itself "wazuh"
    would inherit the stored Wazuh URL, username and password, and could point
    them at a host of its choosing. A supplied definition must bring its own
    key or be rejected.
    """
    if not t.key or not t.key.replace("-", "").replace("_", "").isalnum():
        raise ValueError(f"tool key must be alphanumeric/-/_: {t.key!r}")
    if t.key in _BUILT_IN_KEYS:
        raise ValueError(
            f"{t.key!r} is a built-in tool and cannot be redefined -- a supplied "
            f"tool that took this key would inherit the built-in's stored "
            f"credentials. Choose another key.")
    if t.provenance == BUILT_IN:
        raise ValueError("a registered tool must declare its provenance "
                         f"({DECLARATIVE} or {PLUGIN})")
    # The runner gates each telemetry on an argparse flag, and the store enables
    # one by setting that flag. A supplied telemetry has no flag of its own, so
    # it would appear in the UI, be ticked, and never collect. Synthesise one so
    # supplied and built-in tools go through the identical path.
    for tel in t.telemetries.values():
        if not tel.cli_flag:
            tel.cli_flag = f"{t.key}_{tel.key}".replace("-", "_")
    TOOLS[t.key] = t


def unregister(key: str) -> None:
    """Remove an operator-supplied tool. Built-ins are not removable."""
    if key in _BUILT_IN_KEYS:
        raise ValueError(f"{key!r} is built-in")
    TOOLS.pop(key, None)


def is_built_in(key: str) -> bool:
    return key in _BUILT_IN_KEYS
