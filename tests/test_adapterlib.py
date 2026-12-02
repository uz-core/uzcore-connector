"""The shared adapter library, and the guarantee that it stays singular.

These helpers were copied between adapters because invariant #2 forbids adapters
importing each other. That was survivable while we wrote every adapter; it stops
being survivable when users do. The first person who reimplements the join key
without `.lower()` breaks national incident-to-asset correlation, and nothing
raises -- the data validates, ships, and quietly fails to join.

So the duplication itself is what these tests forbid.
"""
from __future__ import annotations

import pathlib
import re

import pytest

from connector.adapters import lib as adapterlib
from connector.adapters import ocsf

CONNECTOR = pathlib.Path(__file__).resolve().parent.parent / "connector"


def _sources():
    """Every module in the package, not just the top level.

    This used to glob `connector/*.py` and exempt a file called `adapterlib.py`.
    That file was renamed to `adapters/lib.py` in the restructure, so the
    exemption stopped matching anything and -- worse -- the scan never reached
    `adapters/` at all. A guard that cannot see the directory it is guarding is
    not a guard.
    """
    return {str(p.relative_to(CONNECTOR)): p.read_text() for p in CONNECTOR.rglob("*.py")}


# The canonical home of the join key. It sits in `identity` rather than
# `adapters/lib` because it is part of the national identity standard
# (`nsoc-1`): `asset_uid` is an id, not just an adapter convenience. `lib`
# re-exports it, so adapters still import it from where they always did.
JOIN_KEY_HOME = "identity.py"


# ---------------------------------------------------------------- singularity
def test_only_one_implementation_of_the_join_key():
    """`normalize_host` decides whether an incident and an asset describe the
    same machine. There must be exactly one, and it must be the one the
    standard publishes."""
    found = [f"{name}:{n}" for name, src in _sources().items()
             for n, line in enumerate(src.splitlines(), 1)
             if 'split(".")[0].lower()' in line and not line.strip().startswith("#")]
    assert len(found) == 1 and found[0].startswith(JOIN_KEY_HOME + ":"), (
        f"the join key must be implemented exactly once, in {JOIN_KEY_HOME}; found: {found}")


def test_the_join_key_is_the_one_the_standard_publishes():
    """`lib.normalize_host` must BE `identity.normalize_host`, not a copy that
    happens to agree today."""
    from connector import identity

    assert adapterlib.normalize_host is identity.normalize_host


def test_the_join_key_strips_whitespace():
    """Two Wazuh call sites omitted `.strip()`, so a hostname with stray
    whitespace produced a different key there than everywhere else."""
    assert adapterlib.normalize_host("  DC-01.example.org  ") == "dc-01"
    assert adapterlib.normalize_host("dc-01") == adapterlib.normalize_host(" DC-01 ")


def test_the_join_key_rejects_non_strings_and_empties():
    for value in (None, 123, "", "   ", ".", b"host"):
        assert adapterlib.normalize_host(value) is None


def test_the_join_key_drops_source_placeholders():
    """CoPilot emits the literal 'no asset found'. Without this every
    unattributed finding would share one fictional device."""
    assert adapterlib.normalize_host("no asset found", ("no asset found",)) is None
    assert adapterlib.normalize_host("realhost", ("no asset found",)) == "realhost"


def test_only_one_aware_datetime_parser_among_the_adapters():
    """Adapters must not re-derive timestamp normalization. Network clients keep
    their own narrow helpers (a query-param normalizer, a field reader) -- those
    are different jobs, not copies."""
    # Post-restructure paths. These were flat module names ("soar_client.py")
    # that stopped matching anything when the tree moved, which is why this
    # guard passed while six modules parsed timestamps unseen.
    allowed = {"adapters/lib.py", "adapters/ocsf.py", "core/runtime.py",
               "adapters/soar/client.py", "adapters/soar/common.py",
               "adapters/copilot/client.py"}
    offenders = [name for name, src in _sources().items()
                 if "datetime.fromisoformat" in src and name not in allowed]
    assert offenders == [], f"adapters parsing timestamps themselves: {offenders}"


def test_adapters_do_not_redefine_the_shared_helpers():
    """A `def` of a shared name inside an adapter is drift waiting to happen."""
    shared = ("_elapsed_sec", "_summarize", "_ip_scope",
              "_ip_type", "_cve_status", "_agent_status")
    offenders = [f"{name}:{fn}" for name, src in _sources().items()
                 if name != "adapters/lib.py"
                 for fn in shared if re.search(rf"^def {fn}\(", src, re.M)]
    assert offenders == [], f"redefined instead of imported: {offenders}"


# ------------------------------------------------------------------ behaviour
def test_parse_dt_attaches_the_offset_to_naive_timestamps():
    """Sources serialize naive local time. Treating it as UTC misplaces every
    record by hours on the national timeline."""
    naive = adapterlib.parse_dt("2026-08-11T10:22:33", 5)
    assert naive.utcoffset().total_seconds() == 5 * 3600
    aware = adapterlib.parse_dt("2026-08-11T10:22:33Z", 5)
    assert aware.utcoffset().total_seconds() == 0, "an explicit offset wins"


def test_parse_dt_always_returns_aware():
    """Naive values pass the local validator and then 422 at the platform, which
    enforces format: date-time. Nothing local catches that, so this does."""
    for value in ("2026-08-11T10:22:33", "2026-08-11T10:22:33Z",
                  "2026-08-11T15:22:33+05:00"):
        assert adapterlib.parse_dt(value).tzinfo is not None


def test_parse_dt_and_ocsf_epoch_ms_agree():
    """Two views of one rule; they must not drift."""
    for value in ("2026-07-30T06:42:12.440454Z", "2026-07-30 11:39:17",
                  "2026-07-30T16:39:17+05:00"):
        for tz in (0, 5):
            dt = adapterlib.parse_dt(value, tz)
            assert int(dt.timestamp() * 1000) == ocsf.epoch_ms(value, tz)


@pytest.mark.parametrize("condition,expected", [
    ("active", "unpatched"),                     # CoPilot's vocabulary
    ("Package less than 1.2.3", "unpatched"),    # Wazuh's detector phrasing
    ("vulnerable", "unpatched"),
    ("Package unpatched", "unpatched"),          # 'unpatched' contains 'patched'
    ("solved", "patched"), ("fixed", "patched"),
    ("mitigated", "mitigated"), ("accepted_risk", "accepted_risk"),
    ("who knows", None), ("", None), (None, None),
])
def test_cve_status_understands_both_vocabularies(condition, expected):
    """The two copies each understood only half of the SAME Wazuh data and
    silently omitted the field for the other half."""
    assert adapterlib.cve_status(condition) == expected


def test_unknown_patch_state_is_never_asserted_as_unpatched():
    """Inventing a vulnerability is worse than omitting the field."""
    assert adapterlib.cve_status("something we have never seen") is None


@pytest.mark.parametrize("value,expected", [
    ("active", "healthy"), ("  connected  ", "healthy"),
    ("pending", "degraded"), ("never_connected", "degraded"),
    ("disconnected", "offline"), (None, None), ("", None),
])
def test_agent_status(value, expected):
    assert adapterlib.agent_status(value) == expected


def test_ip_helpers():
    assert adapterlib.ip_scope("8.8.8.8") == "public"
    assert adapterlib.ip_scope("192.0.2.1") == "internal"
    assert adapterlib.ip_scope("not-an-ip") == "internal"
    assert adapterlib.ip_version("1.2.3.4") == "ipv4"
    assert adapterlib.ip_version("::1") == "ipv6"
    assert adapterlib.ip_version("host.example") is None


def test_ip_observable_type_fallback_is_per_caller():
    """A field that is 'IP or hostname' falls back to hostname; a field that is
    only ever an IP drops rather than mislabels."""
    assert adapterlib.ip_observable_type("1.2.3.4") == ocsf.OBS_IP
    assert adapterlib.ip_observable_type("host", ocsf.OBS_HOSTNAME) == ocsf.OBS_HOSTNAME
    assert adapterlib.ip_observable_type("host") is None


def test_elapsed_sec_never_returns_a_negative():
    """A negative time-to-resolve is worse than an absent one."""
    assert adapterlib.elapsed_sec(1000, 4000) == 3
    assert adapterlib.elapsed_sec(4000, 1000) is None
    assert adapterlib.elapsed_sec(None, 1) is None


def test_summarize_counts_the_emitted_assets():
    assets = [{"asset_class": "hardware", "asset_type": "server",
               "lifecycle_status": "end_of_life",
               "technical": {"exposure": "internet_facing"}},
              {"asset_class": "hardware", "asset_type": "endpoint",
               "technical": {"exposure": "internal"}}]
    assert adapterlib.summarize_assets(assets) == {
        "total_assets": 2, "servers": 1, "endpoints": 1,
        "internet_facing": 1, "end_of_life": 1}
