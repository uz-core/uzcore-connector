"""Per-tool settings are described once, in the catalog.

Two-thirds of `Config` used to be `wazuh_* / soar_* / copilot_*` declarations
restating what the catalog already said, so adding a source tool meant editing
core and the two lists could silently disagree.

Every test here guards a way the derivation could look fine and be wrong. They
matter more than usual because the failure mode is not an exception: it is a
setting that quietly reverts to its default, and a connector that keeps running
and reports the wrong thing.
"""
from __future__ import annotations

import json
import logging

import pytest

from connector.core import catalog
from connector.config import Config, secret_fields, _CORE_SECRET_FIELDS

TOOL_PREFIXES = ("wazuh_", "soar_", "copilot_")


def _catalog_config_fields():
    return {f.config_field for t in catalog.TOOLS.values() for f in t.fields
            if f.config_field}


# --- the bijection ----------------------------------------------------------

def test_every_catalog_field_is_a_real_config_attribute():
    """`overlay_store` does `setattr(cfg, field.config_field, value)`. A
    config_field naming nothing lands on an attribute no adapter reads, and the
    stored value is silently inert."""
    missing = sorted(f for f in _catalog_config_fields()
                     if f not in Config.__dataclass_fields__)
    assert not missing, f"catalog Fields with no Config attribute: {missing}"


def test_every_per_tool_config_field_comes_from_the_catalog():
    """The other direction, and the one that keeps this from rotting: a
    hand-written `foo_bar` on Config would be invisible to the UI and to the
    store, i.e. configurable only by editing a file on the host."""
    hand_written = sorted(n for n in Config.__dataclass_fields__
                          if n.startswith(TOOL_PREFIXES) and n not in _catalog_config_fields())
    assert not hand_written, (
        f"per-tool Config fields with no catalog Field: {hand_written}. Declare "
        f"them in the tool's catalog entry (hidden=True if the UI should not "
        f"render them).")


def test_derived_fields_are_real_dataclass_fields():
    """Not entries in a side dict. Four behaviours read __dataclass_fields__ as
    the definitive list of config keys -- the unknown-key warning, the store
    settings filter, credential masking, and Config(**kwargs)."""
    for name in ("wazuh_url", "soar_page_size", "copilot_customer_code"):
        assert name in Config.__dataclass_fields__
    assert Config(wazuh_url="x").wazuh_url == "x"       # constructor kwarg


def test_defaults_and_types_survive_derivation():
    f = Config.__dataclass_fields__
    assert f["wazuh_index"].default == "wazuh-alerts-*"
    assert f["soar_page_size"].default == 100
    assert isinstance(f["soar_timeout"].default, float), (
        "soar_timeout is a float; deriving an int here would change the "
        "declared type of a field every call site passes to float()")
    assert f["copilot_max_cves_per_asset"].default == 100


def test_verify_tls_is_inverted_into_the_insecure_flag():
    """The UI asks a positive, safe-by-default question; Config stores the
    negative. Deriving the default without flipping it would ship a connector
    that skips certificate verification out of the box."""
    for name in ("wazuh_insecure", "soar_insecure", "copilot_insecure"):
        assert Config.__dataclass_fields__[name].default is False
        assert getattr(Config(), name) is False


# --- the ways a setting could silently revert -------------------------------

LIVE_SHAPED_CONFIG = {
    "base_url": "https://platform.example", "org_id": "o", "hmac_key": "k",
    "wazuh_url": "https://wazuh:9200", "wazuh_username": "a", "wazuh_password": "b",
    "wazuh_index": "wazuh-alerts-*", "wazuh_inventory_index": "custom-inventory-*",
    "wazuh_vuln_index": "custom-vulns-*", "copilot_url": "https://cp:8447",
    "copilot_username": "u", "copilot_password": "p", "copilot_customer_code": "CC1",
    "copilot_insecure": True, "copilot_max_cves_per_asset": 100,
    "copilot_vuln_workers": 4, "soar_url": "http://soar/api/organization/cases",
}


def test_every_deployed_setting_still_reaches_its_field(monkeypatch, caplog):
    """`Config.load` reads `CONNECTOR_<FIELD>` for every declared field. If a
    per-tool key stopped being a field, it would be dropped in silence -- and
    because the config store repopulates url/username/password, only the quiet
    ones would go missing. `wazuh_inventory_index` reverting to its default is
    an EMPTY asset snapshot with no error anywhere.

    This used to load the same dict from a `config.json`. The file layer is
    gone; the property it guarded is not.
    """
    for key, value in LIVE_SHAPED_CONFIG.items():
        monkeypatch.setenv(f"CONNECTOR_{key.upper()}", str(value))
    with caplog.at_level(logging.WARNING, logger="connector.config"):
        cfg = Config.load()
    for key, value in LIVE_SHAPED_CONFIG.items():
        got = getattr(cfg, key)
        assert str(got) == str(value), f"{key} did not survive load()"
    assert "unknown setting" not in caplog.text


def test_a_config_file_is_ignored_and_says_so(tmp_path, caplog):
    """Passing a path is not an error -- it is a stale habit, and a deployment
    that still has a config.json must be told its contents are inert rather than
    discovering it through a source that quietly stopped collecting."""
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"base_url": "https://from-the-file.example"}))
    with caplog.at_level(logging.WARNING, logger="connector.config"):
        cfg = Config.load(str(path))
    assert cfg.base_url == ""
    assert "ignored" in caplog.text and "admin UI" in caplog.text


@pytest.mark.parametrize("field_name,value", [
    ("wazuh_inventory_index", "from-env-*"),
    ("soar_page_size", "250"),
    ("copilot_customer_code", "OTHER"),
])
def test_prefixed_env_reaches_a_derived_field(monkeypatch, field_name, value):
    monkeypatch.setenv(f"CONNECTOR_{field_name.upper()}", value)
    assert getattr(Config.load(None), field_name) == value


def test_an_unknown_setting_is_still_reported(monkeypatch, caplog):
    """The warning has to keep working, or a typo'd setting is silent -- which
    is an operator waiting for an interval they configured to take effect."""
    monkeypatch.setenv("CONNECTOR_WAZUH_NONSENSE", "1")
    with caplog.at_level(logging.WARNING, logger="connector.config"):
        Config.load()
    assert "CONNECTOR_WAZUH_NONSENSE" in caplog.text


def test_the_ui_token_is_not_reported_as_unknown(monkeypatch, caplog):
    """It is a real CONNECTOR_* variable that is deliberately not a Config
    field. Warning about it on every start would train operators to ignore the
    warning that matters."""
    monkeypatch.setenv("CONNECTOR_UI_TOKEN", "secret")
    with caplog.at_level(logging.WARNING, logger="connector.config"):
        Config.load()
    assert "CONNECTOR_UI_TOKEN" not in caplog.text


# --- credentials ------------------------------------------------------------

def test_repr_masks_every_password_the_catalog_declares():
    """Config holds this organisation's HMAC key and every source credential.
    One log.debug("cfg=%s", cfg), one repr() in a traceback, and they are all in
    the journal."""
    secrets = {n for n in Config.__dataclass_fields__ if n in secret_fields()}
    assert secrets, "no secret fields found -- the mask is not wired up"
    cfg = Config(**{name: f"LEAK-{name}" for name in secrets})
    rendered = repr(cfg)
    for name in secrets:
        assert f"LEAK-{name}" not in rendered, f"{name} rendered in the clear"


def test_secret_fields_is_derived_not_hand_maintained():
    """A new tool's password must be masked because the catalog says PASSWORD,
    not because someone remembered to add it to a list."""
    declared = {f.config_field for t in catalog.TOOLS.values() for f in t.fields
                if f.kind == catalog.PASSWORD and f.config_field}
    assert declared <= secret_fields()
    assert _CORE_SECRET_FIELDS <= secret_fields()


def test_a_tool_registered_at_runtime_gets_its_credential_masked():
    """Plugins and pasted specs register after this module is imported, so a
    set computed once at import would miss them."""
    from connector.adapters import declarative

    spec = {"spec_version": 1, "key": "maskme", "label": "Mask Me",
            "telemetry": {"key": "alerts", "label": "A", "finding_type": "alert"},
            "fetch": {"path": "/a", "id_path": "id", "auth": {"style": "bearer"}},
            "map": {"title": {"path": "n"}}}
    declarative.register_spec(spec)
    try:
        assert "maskme_secret" in secret_fields()
    finally:
        declarative.unregister_spec("maskme")
    assert "maskme_secret" not in secret_fields()


# --- the UI must not change --------------------------------------------------

def test_hidden_fields_are_not_offered_to_the_operator():
    """`hidden` exists for settings Config must know about but nobody should be
    editing in a browser -- pagination guards. They are still real config."""
    hidden = {f.config_field for t in catalog.TOOLS.values() for f in t.fields if f.hidden}
    assert "soar_max_pages" in hidden
    for name in hidden:
        assert name in Config.__dataclass_fields__
    rendered = {f["key"] for t in catalog.to_json() for f in t["fields"]}
    assert "max_pages" not in rendered
