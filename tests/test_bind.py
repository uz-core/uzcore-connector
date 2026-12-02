"""Where the admin UI listens.

The packaged systemd unit carries NO flags -- its ExecStart is bare `serve` --
so `CONNECTOR_UI_HOST` / `CONNECTOR_UI_PORT` in the EnvironmentFile are the only
thing deciding the bind address on a deployed host. That makes two things
load-bearing and previously untested: the resolution order, and the unit staying
flagless. An explicit `--host` in ExecStart would silently override the env file
and the operator would have no supported way to move the port.

The bind address is deliberately env-only -- not a Config field, not in the
store, not in the UI -- so `_warn_unknown_env` must also stay quiet about it.
"""
from __future__ import annotations

import errno
import logging
import re
import socket
from pathlib import Path

import pytest

from connector.config import Config
from connector.webui import (DEFAULT_UI_HOST, DEFAULT_UI_PORT, _warn_if_public,
                             bind_error, resolve_bind)

REPO = Path(__file__).resolve().parent.parent
UNIT = REPO / "deploy" / "national-cyber-connector.service"
ENV_EXAMPLE = REPO / "deploy" / "connector.env.example"


# --------------------------------------------------------------- resolution
def test_default_is_loopback_8770():
    assert resolve_bind() == ("127.0.0.1", 8770)
    assert (DEFAULT_UI_HOST, DEFAULT_UI_PORT) == ("127.0.0.1", 8770)


def test_env_moves_host_and_port_independently(monkeypatch):
    monkeypatch.setenv("CONNECTOR_UI_PORT", "9110")
    assert resolve_bind() == ("127.0.0.1", 9110)

    monkeypatch.delenv("CONNECTOR_UI_PORT")
    monkeypatch.setenv("CONNECTOR_UI_HOST", "0.0.0.0")
    assert resolve_bind() == ("0.0.0.0", 8770)


def test_env_port_arrives_as_int(monkeypatch):
    """Coerced here, not trusted from the annotation: everything that reaches
    this via an environment variable is a string, and ThreadingHTTPServer needs
    an int."""
    monkeypatch.setenv("CONNECTOR_UI_PORT", "8081")
    host, port = resolve_bind()
    assert port == 8081 and isinstance(port, int)


def test_flag_beats_env(monkeypatch):
    monkeypatch.setenv("CONNECTOR_UI_HOST", "0.0.0.0")
    monkeypatch.setenv("CONNECTOR_UI_PORT", "9110")
    assert resolve_bind("127.0.0.1", 8899) == ("127.0.0.1", 8899)


def test_empty_env_falls_back_to_loopback(monkeypatch):
    """`CONNECTOR_UI_HOST=` must not bind every interface. Empty means unset
    everywhere else in the config layers; it has to mean that here too, where
    getting it wrong exposes stored credentials."""
    monkeypatch.setenv("CONNECTOR_UI_HOST", "")
    monkeypatch.setenv("CONNECTOR_UI_PORT", "  ")
    assert resolve_bind() == ("127.0.0.1", 8770)


# ------------------------------------------------------------------ refusal
# SystemExit, never ValueError: `Config.validate()` raising ValueError means
# "not configured yet" and idles the collector, so a mistyped port must not
# also silence collection.
@pytest.mark.parametrize("bad", ["abc", "8770x", "-1", "0", "70000", "8770.5"])
def test_unusable_port_exits_naming_the_variable(monkeypatch, bad):
    monkeypatch.setenv("CONNECTOR_UI_PORT", bad)
    with pytest.raises(SystemExit) as e:
        resolve_bind()
    assert "port" in str(e.value).lower()


def test_out_of_range_flag_port_also_refused():
    with pytest.raises(SystemExit):
        resolve_bind(port=0)
    with pytest.raises(SystemExit):
        resolve_bind(port=99999)


def test_unresolvable_host_exits_instead_of_gaierror(monkeypatch):
    """A wrong address must produce a sentence, not a socket.gaierror traceback:
    the unit is Restart=always, so a traceback repeats every RestartSec forever."""
    monkeypatch.setenv("CONNECTOR_UI_HOST", "no-such-host.invalid")
    with pytest.raises(SystemExit) as e:
        resolve_bind()
    assert "no-such-host.invalid" in str(e.value)


@pytest.mark.parametrize("host", ["fe80::1", "::1", "::"])
def test_ipv6_refused_ipv4_only(monkeypatch, host):
    """Including `::1`: the server is AF_INET, so an IPv6 loopback could never
    be bound. Refusing it in the resolver says so, instead of letting it through
    the warning as "safe" and failing at the bind."""
    monkeypatch.setenv("CONNECTOR_UI_HOST", host)
    with pytest.raises(SystemExit) as e:
        resolve_bind()
    assert "IPv4" in str(e.value)


def test_ipv4_loopback_never_resolved(monkeypatch):
    """No DNS for the default path: the common case must not depend on a
    resolver, or on /etc/hosts having an entry for localhost."""
    def boom(*a, **kw):
        raise AssertionError("getaddrinfo called for an IPv4 loopback host")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    for host in ("127.0.0.1", "localhost"):
        assert resolve_bind(host)[0] == host


# ------------------------------------------------------------------ warning
@pytest.mark.parametrize("host", ["0.0.0.0", "198.51.100.1", "198.51.100.15"])
def test_public_bind_warns(caplog, host):
    with caplog.at_level(logging.WARNING, logger="connector.webui"):
        _warn_if_public(host)
    assert len(caplog.records) == 1
    assert host in caplog.records[0].getMessage()
    assert "NOT LOOPBACK" in caplog.records[0].getMessage()


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_loopback_bind_is_silent(caplog, host):
    with caplog.at_level(logging.WARNING, logger="connector.webui"):
        _warn_if_public(host)
    assert caplog.records == []


@pytest.mark.parametrize("no,expected", [
    (errno.EADDRNOTAVAIL, "not configured on this host"),
    (errno.EADDRINUSE, "already listening"),
    (errno.EACCES, "CAP_NET_BIND_SERVICE"),
])
def test_bind_error_explains_the_common_failures(no, expected):
    msg = bind_error(OSError(no, "whatever"), "198.51.100.1", 80)
    assert expected in msg
    assert "198.51.100.1:80" in msg


# ---------------------------------------------------------------- packaging
def test_unit_execstart_carries_no_bind_flags():
    """The regression guard that matters. A `--host`/`--port` here overrides the
    EnvironmentFile, because an explicit flag beats the env layer by design --
    which would leave the .deb's operator with no supported way to move the
    socket, the exact problem the env vars exist to solve."""
    unit = UNIT.read_text()
    exec_start = re.search(r"^ExecStart=.*(?:\\\n.*)*$", unit, re.M)
    assert exec_start, "no ExecStart in the packaged unit"
    line = exec_start.group(0)
    assert "--host" not in line and "--port" not in line, line
    assert line.rstrip().endswith("connector.cli serve"), line


def test_env_example_documents_both_variables():
    text = ENV_EXAMPLE.read_text()
    for name in ("CONNECTOR_UI_HOST", "CONNECTOR_UI_PORT"):
        assert name in text
    # Commented out: the shipped file must keep the loopback default, since the
    # postinst copies it verbatim onto a fresh install.
    assert "\nCONNECTOR_UI_HOST=" not in text
    assert "\nCONNECTOR_UI_PORT=" not in text


def test_env_example_db_paths_are_inside_readwritepaths():
    """ProtectSystem=strict makes everything outside ReadWritePaths read-only,
    so a path in the shipped env file that the unit does not open for writing is
    a fresh install that cannot start."""
    unit = UNIT.read_text()
    rw = re.findall(r"^ReadWritePaths=(.+)$", unit, re.M)
    assert rw
    allowed = [d.strip() for line in rw for d in line.split()]
    for line in ENV_EXAMPLE.read_text().splitlines():
        if line.startswith(("CONNECTOR_CONFIG_DB_PATH=", "CONNECTOR_OUTBOX_PATH=")):
            path = line.split("=", 1)[1].strip()
            assert any(path.startswith(d.rstrip("/") + "/") for d in allowed), path


# ------------------------------------------------------------------- config
def test_bind_vars_are_not_flagged_as_unknown_settings(monkeypatch, caplog):
    """Env-only by design, so `_warn_unknown_env` must not tell the operator
    their honoured variable is being ignored."""
    monkeypatch.setenv("CONNECTOR_UI_HOST", "127.0.0.1")
    monkeypatch.setenv("CONNECTOR_UI_PORT", "8770")
    with caplog.at_level(logging.WARNING, logger="connector.config"):
        Config.load()
    assert not [r for r in caplog.records
                if "CONNECTOR_UI_HOST" in r.getMessage()
                or "CONNECTOR_UI_PORT" in r.getMessage()]


def test_bind_is_not_a_config_field_or_a_store_setting():
    """The deliberate omission, asserted so it cannot be 'helpfully' added: the
    listen address is not editable through the socket it serves."""
    from connector.core.store import SETTING_KEYS

    for name in ("ui_host", "ui_port"):
        assert name not in Config.__dataclass_fields__
        assert name not in SETTING_KEYS
