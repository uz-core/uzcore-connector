"""Configuration: where every setting comes from, and in what order.

Split out of `runtime.py`. Six adapters and all five scripts import only this
half, and importing it from `runtime` meant an adapter -- the lowest layer, and
the one thing each organisation writes for itself -- depended on the
orchestration engine that drives it. Nothing here knows about collecting,
validating or submitting.

Precedence, lowest to highest: dataclass defaults <
CONNECTOR_* env < un-prefixed env aliases < the config store. The store wins
because it is what an operator edits in the admin UI, and a file they cannot
see from there must not silently override it.
"""
from __future__ import annotations

import copy
import json
import logging
import os
from dataclasses import dataclass, field as dc_field, make_dataclass
import re
from pathlib import Path
from typing import Optional

from .core import catalog

log = logging.getLogger(__name__)

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                      r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# `CONNECTOR_*` names that are deliberately NOT Config fields, so the
# unknown-setting warning does not cry wolf about them. All three are admin-UI
# BOOTSTRAP, read by webui.resolve_token / resolve_bind: who may open the socket
# and where it listens. They are not configuration -- putting the listen address
# in the store would mean editing, through the UI, the socket the UI is reached
# through, and exposing stored credentials past loopback belongs in a root-owned
# file in /etc rather than behind a web form.
_ENV_NOT_CONFIG = frozenset({"CONNECTOR_UI_TOKEN",
                             "CONNECTOR_UI_HOST",
                             "CONNECTOR_UI_PORT"})
# there. It also breaks the moment a module changes directory.
_PKG = Path(__file__).resolve().parent
_PACKAGED_SCHEMAS = _PKG / "schemas"
# Still used for .env discovery, where "the checkout root" is the right idea.
_REPO = _PKG.parent


# Fields whose values must never be rendered, logged or echoed. Kept beside the
# dataclass rather than inside it so `__repr__` cannot be defeated by a subclass
# forgetting to redeclare it.
# Platform-level secrets. These have no catalog `Field` -- they are not a
# source tool's settings -- so they are named here.
_CORE_SECRET_FIELDS = frozenset({"client_secret", "hmac_key"})


def secret_fields() -> frozenset:
    """Every config key whose value must never be rendered or logged.

    Derived, and derived LIVE rather than at import: a source tool's credential
    is whichever `Field` the catalog marks `PASSWORD`, and a supplied tool (a
    plugin or a pasted spec) registers after this module is imported. A
    hand-written list would mask today's five and silently miss the sixth.
    """
    out = set(_CORE_SECRET_FIELDS)
    for tool in catalog.TOOLS.values():
        for f in tool.fields:
            if f.kind == catalog.PASSWORD and f.config_field:
                out.add(f.config_field)
    return frozenset(out)


# Back-compat name for the built-in set; prefer `secret_fields()`, which also
# covers tools registered at runtime.
_SECRET_FIELDS = secret_fields()


def as_bool(value: object) -> bool:
    """Coerce a Config value that may have arrived from the environment.

    `Config.load` copies env vars in verbatim and never type-coerces them, so a
    bool field set via `CONNECTOR_WAZUH_INSECURE=false` reaches the adapter as
    the *string* "false" -- which is truthy. Every `*_insecure` flag is read as
    `verify=False if flag else ...`, so the naive check fails OPEN and silently
    disables TLS verification. Always route bool config through this.

    Lives in the core (not an adapter) so all adapters can share it: importing
    from `.runtime` is importing core, which invariant #2 allows -- what it
    forbids is adapters importing each other.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


@dataclass
class _CoreConfig:
    """Settings that are not about any one source tool.

    Per-tool settings are appended below from the catalog -- see
    `_tool_config_fields`. The public name is `Config`; this base exists only so
    those derived fields can be added by inheritance while these stay
    hand-written.
    """
    schemas_dir: str = str(_PACKAGED_SCHEMAS)
    outbox_path: str = "connector-outbox.db"
    # Connector configuration written by the admin UI. Deliberately a separate
    # file from the outbox: outbox_path is itself configuration, and the outbox
    # takes exclusive locks for its daily VACUUM. See connector/store.py.
    config_db_path: str = "connector-config.db"
    # How many outbox rows one drain pass claims. 50 made the delivery ceiling
    # `batch_size x flush(max_passes=20)` = 1,000 rows per 60s cycle, while two
    # backfilling sources enqueued up to 1,000 EACH in the same cycle -- a 2:1
    # structural imbalance that grew the outbox to 250,491 pending alerts (1.0
    # GiB) in 19 hours. Wire requests are unchanged: an alert POST is bounded by
    # `alert_batch_max_bytes`, so this only means more requests per cycle.
    batch_size: int = 500
    # Outbox retention. `sent` rows are load-bearing -- enqueue() dedups against
    # them regardless of status -- so pruning blanks the payload and KEEPS the
    # row (and its unique key). See SqliteOutbox.prune_payloads.
    outbox_retention_days: int = 30

    # Directory of operator-written Python adapters, loaded at startup. Empty
    # disables plugin loading entirely, which is the right default: a plugin
    # runs with the connector's full privileges.
    plugins_dir: str = ""
    # Delivered rows kept per connector per finding type. The queue is meant to
    # be transient -- fetch, send, delete -- but a delivered row's idempotency
    # key is what stops a re-collected finding being sent twice, so a bounded
    # ledger is kept. Only watermark-driven types are capped; see
    # catalog.cappable_finding_types.
    outbox_max_rows_per_type: int = 1000
    # Collection backpressure: stop reading a telemetry once this many of its
    # findings are queued undelivered. The outbox is a delivery buffer, not a
    # second copy of the source -- a SIEM holds millions of alerts and already
    # stores them durably. Nothing is lost by pausing: the watermark does not
    # advance, so the next cycle resumes exactly where this one stopped.
    outbox_max_pending_per_type: int = 10000
    outbox_prune_interval_seconds: int = 86400
    outbox_vacuum: bool = True       # reclaim the blanked bytes from the file
    max_attempts: int = 8
    poll_interval_seconds: int = 60
    # asset_inventory (wazuh-assets adapter)
    # The DATA OWNER (UzCORE request `org_id`, guide §1.3): whose findings these
    # are. Defaults to org_id; differs only when a sectoral SOC / MSSP signs as
    # itself and reports on behalf of a member. There is no `sender_id` any
    # more -- the sender is the signing `x-org-id`, never a body field.
    subject_org_id: str = ""
    # ONE interval for both asset snapshots (Wazuh and CoPilot). Separate from
    # poll_interval_seconds because a snapshot is expensive -- one CVE request per
    # agent against CoPilot, a seven-index scan against Wazuh -- while its
    # idempotency key is per (org, day), so extra runs cost source load and
    # produce nothing.
    asset_poll_interval_seconds: int = 86400
    # incident_report (soar adapter). `soar_url` is the SOAR's ROOT; its two
    # endpoint paths are constants in adapters/soar/client.py.
    # CoPilot (SOCFortress) -- emits BOTH incident_report (--copilot) and
    # asset_inventory (--copilot-assets). See connector/copilot_adapter.py.
    # Opt-in: treat agents whose customer_code is NULL as belonging to
    # copilot_customer_code. AGENTS ONLY -- never cases. See CopilotClient._keep_agent.
    # Highest-CVSS CVEs kept per asset. The platform 413s an oversized snapshot,
    # and known_cves dominates the payload. 0 = keep all (schema max 5000).
    # real platform (HMAC path) -- typically supplied via .env
    base_url: str = ""               # platform root, e.g. https://platform.example
    org_id: str = ""                 # ORG_ID (uuid); sent as x-org-id + used for subject_org_id
    hmac_key: str = ""               # HMAC shared secret -- never log this
    # Alerts per wire POST; one outbox row each. 50 not 100: a live Wazuh alert
    # averages ~1.2 KiB, so 100 would be ~120 KiB -- over the ~100 KiB at which
    # bulk-assets returns 413. Raise it once the alert endpoint's real limit is known.
    alert_batch_size: int = 50
    alert_max_per_cycle: int = 5000     # backfill guard per collect cycle; 0 = unlimited
    alert_min_severity_id: int = 0      # OCSF severity_id floor; 0 = send everything
    # Wire budget per batch POST, so the batcher packs fewer alerts per request
    # rather than blowing past the platform's size limit and 413ing. The count
    # ceiling is also clamped to the contract's 500 alerts per request.
    alert_batch_max_bytes: int = 81920
    # Deep-link back to an alert in its source tool, e.g.
    #   https://wazuh.example/app/threat-hunting#/alerts/{id}
    # No default: a tool's UI route is deployment-specific and a guessed one ships
    # a link that 404s for the analyst. Empty -> no finding_info.src_url at all.
    # Alerts older than the watermark are walked backwards this many per cycle
    # until the history is exhausted, so a fresh install needs no --since and no
    # single enormous first run. 0 disables backfill (tail-only).

    def __repr__(self) -> str:
        """Never render a credential.

        The default dataclass repr contains hmac_key, client_secret, soar_key,
        copilot_password and wazuh_password. Nothing logs the Config today, but
        one `log.debug("cfg=%s", cfg)`, one `repr()` in an exception, or any
        traceback that renders locals would dump every secret this process
        holds -- and an admin UI makes that far more likely.
        """
        parts = []
        secrets = secret_fields()
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if name in secrets and value:
                value = "<redacted>"
            parts.append(f"{name}={value!r}")
        return f"Config({', '.join(parts)})"

    def validate(self) -> None:
        """Check that delivery is configured, AFTER every layer is applied.

        Deliberately not in `load()`: configuration can arrive from the store, so
        the check has to run last or a fresh install could never start long
        enough to be configured through the UI.
        """
        missing = [name for name in ("base_url", "org_id", "hmac_key")
                   if not getattr(self, name)]
        if missing:
            raise ValueError(
                "the national platform is not configured: missing "
                + ", ".join(missing)
                + " -- set them in the admin UI (General page), or per connector")
        # UzCORE requires the request `org_id` to be a UUID; anything else is a
        # 422 on EVERY request, which would surface only as a growing pile of
        # failed rows. Refuse to start instead, with the reason.
        owner = self.subject_org_id or self.org_id
        if not _UUID_RE.match(str(owner).strip()):
            raise ValueError(
                f"the data-owner organization id {owner!r} is not a UUID; UzCORE "
                "rejects every request whose org_id is not one. Set the "
                "Organization ID (or Subject organization ID) to the UUID the "
                "national platform issued.")

    def overlay_store(self, store) -> "Config":
        """Apply connector rows from the config store on top of this Config.

        The highest-precedence layer: defaults < CONNECTOR_* env <
        un-prefixed aliases < store. The store is what an operator edits in the
        UI, so it has to win over a file they cannot see from there.

        This mutates the flat `<tool>_*` fields the adapters already read, which
        is the whole point -- every `from_config` keeps working untouched, and
        the typed columns remove the `as_bool` fail-open hazard for the
        `*_insecure` flags at the source.
        """
        from .core import catalog

        # Platform settings first, so a per-connector field can still override
        # something general if it ever needs to.
        for key, value in store.settings().items():
            if value == "" or key not in self.__dataclass_fields__:
                continue
            setattr(self, key, value)

        for row in store.list_connectors():
            self.apply_connector_row(row)
        return self

    def apply_connector_row(self, row) -> "Config":
        """Fold ONE stored connector's settings onto this Config, in place.

        Split out of `overlay_store` so a single row can be applied on its own:
        that is what `for_instance` needs, and it is the only difference between
        the single-org path (every row onto one Config, last write wins) and the
        multi-org one (one row onto one Config each).
        """
        from .core import catalog

        tool = catalog.tool(row.tool_type)
        if tool is None:
            log.warning("config store holds unknown tool_type %r; ignoring",
                        row.tool_type)
            return self
        for field_def in tool.fields:
            if not field_def.config_field:
                continue
            if field_def.column:
                value = getattr(row, field_def.key, None)
            else:
                value = row.options.get(field_def.key)
            if value is None or value == "":
                continue
            if field_def.invert:
                value = not as_bool(value)
            setattr(self, field_def.config_field, value)
        return self

    def for_instance(self, row) -> "Config":
        """A Config that describes exactly one connector instance.

        A shallow copy, because every adapter's `from_config(cfg)` reads flat
        `<tool>_*` attributes off one object -- giving each instance its own
        copy is what lets two Updive SOARs coexist without either of them, or
        any adapter, learning that the other exists (invariant #2).

        Empty per-row values inherit the global setting rather than clearing it,
        so a deployment that was single-org before the instance model existed
        keeps delivering with the credential it already had.
        """
        # Every Config field is a scalar (the catalog derives them from
        # `type(default)`), so a shallow copy really is a full copy here.
        cfg = copy.copy(self)
        cfg.apply_connector_row(row)

        if getattr(row, "org_id", ""):
            cfg.org_id = row.org_id
        if getattr(row, "hmac_key", ""):
            cfg.hmac_key = row.hmac_key
        # subject_org_id is the request envelope's org_id. It has to track the
        # instance's org, or Org B's findings would be reported as Org A's.
        if not getattr(row, "org_id", "") and self.subject_org_id:
            cfg.subject_org_id = self.subject_org_id
        else:
            cfg.subject_org_id = cfg.org_id

        for name in ("poll_interval_seconds", "asset_poll_interval_seconds"):
            raw = getattr(row, name, "")
            if str(raw or "").strip():
                try:
                    setattr(cfg, name, int(float(raw)))
                except (TypeError, ValueError):
                    log.warning("connector %r has an unusable %s (%r); "
                                "using the global value", row.instance_id, name, raw)
        return cfg

    @classmethod
    def load(cls, path: Optional[str] = None) -> "Config":
        """Defaults, then `CONNECTOR_<FIELD>` environment overrides.

        There is no config file and no `.env`. The admin UI's store is the only
        place configuration lives, and it is applied on top of this by
        `overlay_store`. What remains here is bootstrap that CANNOT live in the
        store, because it says where the store is: `CONNECTOR_CONFIG_DB_PATH`,
        `CONNECTOR_OUTBOX_PATH`, `CONNECTOR_SCHEMAS_DIR`,
        `CONNECTOR_PLUGINS_DIR`. Everything else is an escape hatch for
        automation.

        Dropping the file layers also removed a real hazard rather than guarding
        it: `_load_dotenv` read the repo's `.env` into the process environment,
        so a test that flushed once signed findings with the LIVE platform key
        and posted them to production. See tests/conftest.py.

        `path` is accepted and ignored, so a caller that still passes one gets a
        deprecation warning instead of a TypeError.
        """
        if path:
            log.warning("config file %r ignored: configuration lives in the admin "
                        "UI's store, with CONNECTOR_* environment variables for "
                        "bootstrap. Nothing reads a config file any more.", path)
        raw = {}
        # An EMPTY environment variable means "not set", not "clear this".
        # Otherwise `CONNECTOR_BASE_URL=` on a command line silently erases a
        # value, which is the exact way a test harness blanking credentials
        # would wipe a deployment's configuration.
        for f in cls.__dataclass_fields__:
            env = os.environ.get("CONNECTOR_" + f.upper())
            if env:
                raw[f] = env
        cls._warn_unknown_env()
        return cls(**raw)

    @classmethod
    def _warn_unknown_env(cls) -> None:
        """Say something about a `CONNECTOR_*` name nothing reads.

        The file loader used to warn about unknown keys, and that warning was
        the only thing standing between a typo'd setting and an operator
        wondering why an interval they configured has no effect. Losing the file
        must not lose the warning.
        """
        known = {"CONNECTOR_" + f.upper() for f in cls.__dataclass_fields__}
        for name in sorted(os.environ):
            if (name.startswith("CONNECTOR_") and name not in known
                    and name not in _ENV_NOT_CONFIG):
                log.warning("ignoring unknown setting %r -- nothing reads it. "
                            "Connector settings live in the admin UI; see "
                            "connector.core.store.RETIRED_SETTING_KEYS for names "
                            "that were removed.", name)


def _tool_config_fields():
    """Per-tool settings, taken from the catalog rather than written out here.

    Two-thirds of this dataclass used to be `wazuh_* / soar_* / copilot_*`
    declarations that restated what the catalog already says -- so every new
    source tool meant editing core, and the two lists could disagree. The
    catalog `Field` is now the single description of a setting: its name, its
    default, whether it is a secret, and whether the UI renders it.

    These become REAL dataclass fields, not entries in a side dict. Four
    behaviours read `__dataclass_fields__` as the definitive list of config
    keys -- the unknown-key warning in `load`, the store-settings filter in
    `overlay_store`, credential masking in `__repr__`, and `Config(**kwargs)`
    itself -- and a dict would quietly bypass all four. The one that matters
    most is the third: a per-tool password outside `__dataclass_fields__` is a
    password that `repr(cfg)` prints in full.
    """
    out, seen = [], set()
    for tool in catalog.TOOLS.values():
        for f in tool.fields:
            if not f.config_field or f.config_field in seen:
                continue
            seen.add(f.config_field)
            default = f.default
            if f.invert:
                # The UI asks "verify TLS?"; Config stores `*_insecure`.
                default = not as_bool(default)
            out.append((f.config_field, type(default), dc_field(default=default)))
    return out


# Per-tool fields are appended by inheritance so the core settings above stay
# hand-written and commented. `repr=False` keeps _CoreConfig.__repr__, which is
# the credential mask -- a generated one would print every secret.
Config = make_dataclass("Config", _tool_config_fields(),
                        bases=(_CoreConfig,), repr=False)
Config.__module__ = __name__
Config.__qualname__ = "Config"
Config.__doc__ = _CoreConfig.__doc__
