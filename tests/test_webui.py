"""Admin UI: access control, validation and the security properties that make a
plaintext credential store defensible.

The API is bound to loopback and returns stored credentials by design (matching
SOCFortress CoPilot's connector model). That decision puts the whole weight on
the token check and the request limits, so those are what these tests guard.

No network: the server binds port 0 on 127.0.0.1 and is torn down per test.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from connector.core.runtime import Config
from connector.core.store import ConfigStore, ConnectorRow
from connector.webui import _Api, make_handler

TOKEN = "test-token-please-ignore"


@pytest.fixture()
def server(tmp_path):
    cfg = Config(base_url="http://127.0.0.1:1", org_id="org-test", hmac_key="test-key", outbox_path=str(tmp_path / "outbox.db"),
                 config_db_path=str(tmp_path / "config.db"))
    store = ConfigStore(cfg.config_db_path)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(_Api(cfg, store), TOKEN))
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield base, store
    srv.shutdown()
    srv.server_close()
    store.close()


def call(base, path, method="GET", body=None, token=TOKEN):
    req = urllib.request.Request(base + path, method=method)
    if token is not None:
        req.add_header("X-Connector-Token", token)
    data = None
    if body is not None:
        data = json.dumps(body).encode() if not isinstance(body, bytes) else body
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except ValueError:
            return e.code, {"raw": raw[:200].decode("utf-8", "replace")}


# ------------------------------------------------------------ access control
def test_the_api_requires_a_token(server):
    base, _ = server
    assert call(base, "/api/connectors", token=None)[0] == 401


def test_a_wrong_token_is_rejected(server):
    base, _ = server
    assert call(base, "/api/connectors", token="nope")[0] == 401


@pytest.mark.parametrize("method,path", [
    ("PUT", "/api/connectors/soar"),
    ("POST", "/api/connectors/soar/test"),
    ("POST", "/api/connectors/soar/enable"),
    ("DELETE", "/api/connectors/soar"),
])
def test_every_write_route_requires_a_token(server, method, path):
    """A missed check on one verb is the whole control gone."""
    base, _ = server
    code, _ = call(base, path, method=method, body={} if method != "DELETE" else None,
                   token=None)
    assert code == 401


def test_the_page_itself_needs_no_token(server):
    """It carries no data -- the browser supplies the token on the API calls."""
    base, _ = server
    req = urllib.request.Request(base + "/")
    with urllib.request.urlopen(req, timeout=10) as r:
        assert r.status == 200 and b"UzCORE Connector" in r.read()


def test_the_page_is_locked_down_by_csp(server):
    base, _ = server
    with urllib.request.urlopen(urllib.request.Request(base + "/"), timeout=10) as r:
        csp = r.headers.get("Content-Security-Policy", "")
    assert "default-src 'none'" in csp and "connect-src 'self'" in csp


def test_no_cors_headers_are_ever_sent(server):
    """Same-origin only: with no CORS, a hostile page cannot read this API even
    if the operator has it open in another tab."""
    base, _ = server
    req = urllib.request.Request(base + "/api/catalog")
    req.add_header("X-Connector-Token", TOKEN)
    with urllib.request.urlopen(req, timeout=10) as r:
        assert not any(h.lower().startswith("access-control-") for h in r.headers)


# ------------------------------------------------------------------ limits
def test_an_oversized_body_is_refused(server):
    """BaseHTTPRequestHandler imposes no limit; an unbounded Content-Length
    would be a trivial local DoS."""
    base, _ = server
    code, _ = call(base, "/api/connectors/soar", method="PUT", body=b"x" * (300 * 1024))
    assert code == 413


def test_invalid_json_is_a_400_not_a_traceback(server):
    base, _ = server
    assert call(base, "/api/connectors/soar", method="PUT", body=b"{oops")[0] == 400


# -------------------------------------------------------------- validation
def test_saving_without_a_required_field_is_refused(server):
    base, _ = server
    code, body = call(base, "/api/connectors/soar", method="PUT",
                      body={"url": "http://soar.example/api/cases"})
    assert code == 400 and body["fields"] == ["api_key"]


def test_unknown_tool_is_404(server):
    base, _ = server
    assert call(base, "/api/connectors/nosuchtool", method="PUT", body={})[0] == 404


def test_unknown_telemetry_is_refused(server):
    base, _ = server
    code, _ = call(base, "/api/connectors/soar", method="PUT", body={
        "url": "http://x/cases", "api_key": "k",
        "telemetries": {"teleportation": {"enabled": True}}})
    assert code == 400


# ------------------------------------------------------------- round trips
def _save_soar(base, **over):
    payload = {"url": "http://soar.example/api/cases", "api_key": "secret-token",
               "enabled": True, "options": {"tz_offset_hours": 7},
               "telemetries": {"cases": {"enabled": True}, "alerts": {"enabled": False}}}
    payload.update(over)
    return call(base, "/api/connectors/soar", method="PUT", body=payload)


def test_a_saved_connector_round_trips(server):
    base, _ = server
    assert _save_soar(base)[0] == 200
    code, body = call(base, "/api/connectors")
    assert code == 200
    row = body["connectors"][0]
    assert row["tool_type"] == "soar"
    assert row["options"]["tz_offset_hours"] == 7
    assert row["telemetries"]["cases"]["enabled"] is True
    assert row["telemetries"]["alerts"]["enabled"] is False


def test_the_api_returns_the_credential(server):
    """A deliberate decision, matching CoPilot. Asserted so that changing it is
    a conscious act with a failing test, not a silent drift either way."""
    base, _ = server
    _save_soar(base)
    _, body = call(base, "/api/connectors")
    assert body["connectors"][0]["api_key"] == "secret-token"


def test_enable_and_disable(server):
    base, store = server
    _save_soar(base)
    assert call(base, "/api/connectors/soar/enable", method="POST",
                body={"enabled": False})[0] == 200
    assert store.get("soar").enabled is False


def test_delete(server):
    base, store = server
    _save_soar(base)
    assert call(base, "/api/connectors/soar", method="DELETE")[0] == 200
    assert store.get("soar") is None
    assert call(base, "/api/connectors/soar", method="DELETE")[0] == 404


def test_a_failed_test_connection_reports_without_raising(server):
    """An unreachable tool is an operator-facing message, not a 500."""
    base, store = server
    call(base, "/api/connectors/soar", method="PUT",
         body={"url": "http://127.0.0.1:1/api/cases", "api_key": "k"})
    code, body = call(base, "/api/connectors/soar/test", method="POST")
    assert code == 200 and body["ok"] is False and body["error"]
    assert store.get("soar").verified is False


def test_catalog_drives_the_form(server):
    base, _ = server
    _, body = call(base, "/api/catalog")
    tools = {t["key"]: t for t in body["tools"]}
    assert set(tools) == {"wazuh", "soar", "copilot", "siem", "thehive",
                          "fortisiem", "fortisoar"}
    soar_fields = {f["key"]: f for f in tools["soar"]["fields"]}
    assert soar_fields["api_key"]["kind"] == "password"
    assert soar_fields["api_key"]["required"] is True
    assert {t["key"] for t in tools["copilot"]["telemetries"]} == {"cases", "assets", "alerts"}


def test_status_is_readable(server):
    base, _ = server
    code, body = call(base, "/api/status")
    assert code == 200 and "outbox" in body and "watermarks" in body


def test_status_carries_the_per_telemetry_breakdown(server):
    """The overview's statistics come from here. Without by_type the page can
    only show one aggregate number, which cannot answer "are my cases getting
    through" -- the question an operator actually has."""
    base, _ = server
    code, body = call(base, "/api/status")
    assert code == 200 and "by_type" in body
    for counts in body["by_type"].values():
        assert {"sent", "pending", "failed", "total", "delivered_24h",
                "delivered_7d", "sent_undated", "last_delivered_at",
                "last_collected_at", "oldest_pending_at"} <= set(counts)


# ------------------------------------------------------------ probe boundedness
# Every source client returns a generator that paginates until the source is
# exhausted. A probe that consumes one turns "Test connection" into a full
# extract: the Wazuh probe used `len(list(...))` with size=1, which issued one
# HTTP request per alert in the index and never returned.

class _EndlessPages:
    """Stands in for a client that paginates a large source.

    Large but FINITE on purpose: a truly endless generator would make the old
    `len(list(...))` implementation hang the test suite instead of failing it,
    and a regression test that hangs is worse than none.
    """

    LIMIT = 5000

    def __init__(self):
        self.requests = 0

    def _endless(self):
        for _ in range(self.LIMIT):
            self.requests += 1
            yield {"_id": f"hit-{self.requests}", "_source": {}}

    def search_alerts(self, since, size=500):
        return self._endless()

    def iter_items(self, **filters):
        return self._endless()

    def _scan(self, index):
        return self._endless()

    def _login(self):
        self.requests += 1


def _probe_with(monkeypatch, tool_key, fake):
    """Drive the real probe path for a tool, with its client swapped out."""
    from connector.core import catalog
    from connector import webui

    tool = catalog.tool(tool_key)
    tel = tool.telemetries[tool.probe_telemetry or next(iter(tool.telemetries))]
    cls = tel.load()
    # A real adapter instance with only its client swapped, so the REAL probe()
    # runs -- stubbing probe() itself would test nothing.
    inst = cls.__new__(cls)
    inst.client = fake
    monkeypatch.setattr(cls, "from_config", classmethod(lambda c, cfg: inst))
    return webui._probe(tool_key, Config(base_url="http://127.0.0.1:1",
                                         org_id="o", hmac_key="k"))


@pytest.mark.parametrize("tool_key", ["wazuh", "soar", "copilot"])
def test_every_probe_is_bounded(monkeypatch, server, tool_key):
    """The clients paginate to exhaustion, so a probe that consumes a generator
    becomes a full extract of the source. This is the property that broke once:
    `len(list(search_alerts(size=1)))` issued one request per alert, forever."""
    fake = _EndlessPages()
    detail = _probe_with(monkeypatch, tool_key, fake)
    assert isinstance(detail, str) and detail
    assert fake.requests <= 1, \
        f"{tool_key} probe pulled {fake.requests} items -- it must stop after the first"


def test_an_adapter_without_a_probe_says_so(monkeypatch, server):
    """A user-supplied adapter that defines no probe() must produce an
    actionable message, not an AttributeError."""
    from connector.core import catalog
    from connector import webui

    tool = catalog.tool("wazuh")
    cls = tool.telemetries[tool.probe_telemetry or "alerts"].load()
    inst = cls.__new__(cls)
    monkeypatch.setattr(cls, "from_config", classmethod(lambda c, cfg: inst))
    monkeypatch.delattr(cls, "probe")
    with pytest.raises(ValueError, match="no probe"):
        webui._probe("wazuh", Config(base_url="http://127.0.0.1:1",
                                     org_id="o", hmac_key="k"))


# ------------------------------------------------------------------ the shell
# The page is one file with no build step, so a missing element id is a runtime
# blank screen with nothing in the logs. These assert the contract between the
# markup and the script that drives it.

def _page(server):
    base, _ = server
    with urllib.request.urlopen(urllib.request.Request(base + "/"), timeout=10) as r:
        return r.read().decode()


def test_every_view_has_a_nav_entry_and_the_router_knows_it(server):
    """Three ways to name a view -- the section id, the nav link and the router's
    VIEWS list -- and a view missing from any one of them is either unreachable
    or a blank page."""
    import re

    html = _page(server)
    views = re.findall(r'id="view-(\w+)"', html)
    assert views == ["overview", "general", "connectors", "custom"]
    assert re.findall(r'data-view="(\w+)"', html) == views
    routed = re.search(r'const VIEWS = \[([^\]]+)\]', html).group(1)
    assert re.findall(r'"(\w+)"', routed) == views


def test_every_element_the_script_looks_up_exists(server):
    """`$("foo")` returning null is a silent blank panel. Catch it here rather
    than in a browser."""
    import re

    html = _page(server)
    looked_up = set(re.findall(r'\$\("([\w-]+)"\)', html))
    declared = set(re.findall(r'id="([\w-]+)"', html))
    assert looked_up <= declared, f"no element for: {sorted(looked_up - declared)}"


def test_the_settings_and_connector_panes_live_under_settings(server):
    """General holds the platform + cadence settings; Connectors holds the tool
    sections. Overview owns the operational panes."""
    import re

    html = _page(server)
    def body(view):
        m = re.search(rf'id="view-{view}".*?(?=<section |</main>)', html, re.S)
        return m.group(0)

    assert 'id="settings"' in body("general") and 'id="platpill"' in body("general")
    assert 'id="tools"' in body("connectors")
    for pane in ('id="status"', 'id="failed"', 'id="logs"'):
        assert pane in body("overview"), pane


def test_the_page_still_never_uses_innerhtml_for_data(server):
    """Connector names, URLs and last_error are attacker-influenceable; the page
    builds its DOM with textContent."""
    html = _page(server)
    for line in html.splitlines():
        if "innerHTML" in line:
            assert line.strip().startswith("//"), f"innerHTML in live code: {line.strip()}"


# --- custom adapters --------------------------------------------------------
# Mappings are data and may be pasted. Python plugins are files a sysadmin
# installs; the UI lists them and offers no way to create one, because a paste
# box for code would be remote code execution in the process holding the
# platform's HMAC key.

SPEC = {
    "spec_version": 1, "key": "acme", "label": "ACME SIEM",
    "telemetry": {"key": "alerts", "label": "Detections", "finding_type": "alert"},
    "fetch": {"path": "/api/alerts", "id_path": "id", "items_path": "data"},
    "map": {
        "time_ms": {"path": "detected_at", "transforms": ["epoch_ms"]},
        "severity_id": {"path": "severity", "enum": {"high": 4}, "enum_default": 0},
        "title": {"path": "rule_name", "max_len": 200},
        "device": {"fields": {"hostname": {"path": "host"}}},
    },
}

SAMPLE = {"id": "a1", "rule_name": "Suspicious login", "severity": "high",
          "detected_at": "2026-08-18T10:00:00Z", "host": "WEB014.corp"}


@pytest.fixture
def clean_specs():
    from connector.core import catalog
    from connector.adapters import plugins

    before = dict(catalog.TOOLS)
    plugins._SPEC_STATE.clear()
    yield
    catalog.TOOLS.clear()
    catalog.TOOLS.update(before)
    plugins._SPEC_STATE.clear()
    from connector.adapters import declarative

    declarative._SPECS.clear()


def test_a_valid_spec_reports_the_fields_it_reads(server, clean_specs):
    base, _store = server
    code, body = call(base, "/api/specs/validate", method="POST",
                      body={"spec": SPEC})
    assert code == 200 and body["ok"] is True
    assert body["key"] == "acme" and body["finding_type"] == "alert"
    assert set(body["read_paths"]) == {"detected_at", "severity", "rule_name", "host"}


def test_an_invalid_spec_is_refused_with_a_readable_reason(server, clean_specs):
    base, _store = server
    import copy

    bad = copy.deepcopy(SPEC)
    bad["map"]["title"]["transforms"] = ["os.system"]
    code, body = call(base, "/api/specs/validate", method="POST",
                      body={"spec": bad})
    assert code == 200 and body["ok"] is False
    assert "transforms" in body["error"]


def test_a_spec_taking_a_built_in_key_is_refused(server, clean_specs):
    base, _store = server
    import copy

    evil = copy.deepcopy(SPEC)
    evil["key"] = "wazuh"
    code, body = call(base, "/api/specs/validate", method="POST",
                      body={"spec": evil})
    assert body["ok"] is False and "built-in" in body["error"]


def test_preview_shows_the_body_a_real_record_becomes(server, clean_specs):
    """The single most useful safety feature here: a spec that validates can
    still map the wrong field, and without a preview the first evidence of that
    is wrong data on the national platform."""
    base, _store = server
    code, body = call(base, "/api/specs/preview", method="POST",
                      body={"spec": SPEC, "sample": SAMPLE})
    assert code == 200, body
    assert body["ok"] is True, body.get("error")
    finding = body["payload"]
    assert finding["finding_type"] == "alert"
    assert finding["body"]["finding_info"]["title"] == "Suspicious login"
    assert finding["body"]["severity_id"] == 4


def test_preview_refuses_to_show_a_body_the_platform_would_reject(server, clean_specs):
    """Showing an operator an invalid body and calling it a preview is worse
    than showing nothing."""
    base, _store = server
    import copy

    bad = copy.deepcopy(SPEC)
    bad["map"]["severity_id"] = {"const": "not-an-integer"}
    code, body = call(base, "/api/specs/preview", method="POST",
                      body={"spec": bad, "sample": SAMPLE})
    assert body["ok"] is False
    assert "severity" in body["error"].lower() or "int" in body["error"].lower()


def test_preview_says_so_when_the_record_has_no_id(server, clean_specs):
    base, _store = server
    code, body = call(base, "/api/specs/preview", method="POST",
                      body={"spec": SPEC, "sample": {"rule_name": "x"}})
    assert body["ok"] is False and "stable key" in body["error"]


def test_saving_a_spec_makes_it_a_tool_the_runner_can_see(server, clean_specs):
    base, _store = server
    from connector.core import catalog

    code, body = call(base, "/api/specs", method="POST",
                      body={"spec": SPEC, "enabled": True})
    assert code == 200 and body["enabled"] is True
    assert catalog.tool("acme") is not None
    assert ("acme", "alerts") in [(t.key, x.key) for t, x in catalog.telemetries()]

    code, listing = call(base, "/api/specs")
    assert [s["tool_key"] for s in listing["specs"]] == ["acme"]

    code, cat = call(base, "/api/catalog")
    acme = [t for t in cat["tools"] if t["key"] == "acme"][0]
    assert acme["provenance"] == "declarative"


def test_a_saved_spec_can_be_left_disabled(server, clean_specs):
    base, _store = server
    from connector.core import catalog

    call(base, "/api/specs", method="POST", body={"spec": SPEC, "enabled": False})
    assert catalog.tool("acme") is None          # stored, not loaded
    code, listing = call(base, "/api/specs")
    assert listing["specs"][0]["enabled"] is False


def test_deleting_a_spec_removes_it_everywhere(server, clean_specs):
    base, _store = server
    from connector.core import catalog

    call(base, "/api/specs", method="POST", body={"spec": SPEC, "enabled": True})
    code, _ = call(base, "/api/specs/acme", method="DELETE")
    assert code == 200
    assert catalog.tool("acme") is None
    code, listing = call(base, "/api/specs")
    assert listing["specs"] == []


def test_saving_a_spec_is_audited(server, clean_specs):
    base, _store = server
    call(base, "/api/specs", method="POST", body={"spec": SPEC, "enabled": True})
    code, body = call(base, "/api/audit")
    assert any(r["action"] == "save_spec" and r["target"] == "acme"
               for r in body["audit"])


def test_the_spec_endpoints_require_the_token(server, clean_specs):
    base, _store = server
    for path, method in (("/api/specs", "GET"), ("/api/specs", "POST"),
                         ("/api/specs/validate", "POST"), ("/api/specs/acme", "DELETE")):
        code, _ = call(base, path, method=method, body={"spec": SPEC}, token="wrong")
        assert code == 401, f"{method} {path} answered {code} without a valid token"


# ------------------------------------------------------- several connectors
def _save(base, instance_id, url, **extra):
    body = {"name": instance_id, "url": url, "api_key": "k", "enabled": True,
            "telemetries": {"cases": {"enabled": True}}}
    body.update(extra)
    return call(base, f"/api/connectors/{instance_id}", "PUT", body)


def test_a_tool_can_be_added_more_than_once(server):
    """The point of the whole change: two orgs, one process, one tool."""
    base, store = server
    status, first = call(base, "/api/connectors", "POST",
                         {"tool_type": "soar", "name": "Org A"})
    assert status == 201
    assert first["instance_id"] == "soar", \
        "the first connector of a tool takes the tool's own id, so an upgraded " \
        "and a fresh install derive the same names"
    assert first["key_prefix"] == ""

    status, second = call(base, "/api/connectors", "POST",
                          {"tool_type": "soar", "name": "Org B"})
    assert status == 201
    assert second["instance_id"] == "soar-2", \
        "the id is derived from the tool, not from the operator's label"
    assert second["key_prefix"] == "soar-2/"
    assert second["name"] == "Org B", "the label is theirs to choose"

    listed = {c["instance_id"] for c in call(base, "/api/connectors")[1]["connectors"]}
    assert listed == {"soar", "soar-2"}


def test_a_duplicate_connector_id_is_refused(server):
    """Reusing an id would hand the new connector the old one's key namespace,
    and with it the old one's watermarks."""
    base, _ = server
    call(base, "/api/connectors", "POST",
         {"tool_type": "soar", "instance_id": "org-b"})
    status, body = call(base, "/api/connectors", "POST",
                        {"tool_type": "soar", "instance_id": "org-b"})
    assert status == 409 and "already exists" in body["error"]


def test_two_connectors_of_one_tool_get_distinct_ids_without_being_named(server):
    base, _ = server
    ids = [call(base, "/api/connectors", "POST", {"tool_type": "soar"})[1]["instance_id"]
           for _ in range(3)]
    assert ids == ["soar", "soar-2", "soar-3"]


def test_each_connector_keeps_its_own_settings_and_telemetries(server):
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "A"})
    call(base, "/api/connectors", "POST",
         {"tool_type": "soar", "name": "B", "instance_id": "b"})
    _save(base, "soar", "http://a.example/api/organization/cases",
          org_id="org-a-uuid", hmac_key="key-a")
    _save(base, "b", "http://b.example/api/organization/cases",
          org_id="org-b-uuid", hmac_key="key-b",
          telemetries={"cases": {"enabled": False}, "alerts": {"enabled": True}})

    by_id = {c["instance_id"]: c
             for c in call(base, "/api/connectors")[1]["connectors"]}
    assert by_id["soar"]["url"] == "http://a.example/api/organization/cases"
    assert by_id["b"]["url"] == "http://b.example/api/organization/cases"
    assert by_id["soar"]["org_id"] == "org-a-uuid"
    assert by_id["b"]["org_id"] == "org-b-uuid"
    assert by_id["soar"]["telemetries"]["cases"]["enabled"] is True
    assert by_id["b"]["telemetries"]["cases"]["enabled"] is False
    assert by_id["b"]["telemetries"]["alerts"]["enabled"] is True


def test_deleting_one_connector_leaves_the_other(server):
    base, _ = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "A"})
    call(base, "/api/connectors", "POST",
         {"tool_type": "soar", "name": "B", "instance_id": "b"})
    assert call(base, "/api/connectors/b", "DELETE")[0] == 200
    listed = {c["instance_id"] for c in call(base, "/api/connectors")[1]["connectors"]}
    assert listed == {"soar"}


def test_a_connectors_platform_credential_is_audited_but_never_echoed(server):
    """`connectors` now holds an HMAC key, so it needs the same treatment the
    settings table gives one: record THAT it changed, never the value."""
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "A"})
    _save(base, "soar", "http://a.example/api/organization/cases",
          hmac_key="super-secret-value")
    log = store.audit_log()
    assert any(e["action"] == "connector:save" for e in log)
    assert "super-secret-value" not in json.dumps(log)


def test_an_unknown_tool_cannot_be_created(server):
    base, _ = server
    assert call(base, "/api/connectors", "POST", {"tool_type": "nope"})[0] == 404


def test_a_float_default_is_not_coerced_to_zero(server):
    """`int("30.0")` raises, and the coercion swallowed it into 0 -- so every
    newly added connector was seeded with timeout=0 and could never collect."""
    from connector.core import catalog
    from connector.webui import _coerce

    assert _coerce(catalog.NUMBER, 30.0) == 30
    assert _coerce(catalog.NUMBER, "30.0") == 30
    assert _coerce(catalog.NUMBER, 2.5) == 2.5
    assert _coerce(catalog.NUMBER, "nonsense") == 0

    base, _ = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "A"})
    saved = _save(base, "soar", "http://a.example/api/organization/cases")[1]
    assert saved["options"]["timeout"] == 30, "the catalog default must survive a save"
    assert saved["options"]["page_size"] == 100


def test_an_unnamed_connector_is_identified_by_its_id(server):
    """Three unnamed Updive SOARs must not all render as one label. The id is
    unique by construction, so it is what an unnamed connector is called."""
    base, _ = server
    made = [call(base, "/api/connectors", "POST", {"tool_type": "soar"})[1]
            for _ in range(3)]
    assert [c["instance_id"] for c in made] == ["soar", "soar-2", "soar-3"]
    assert [c["name"] for c in made] == ["", "", ""], \
        "an absent name must stay absent, not become the tool label three times"


def test_a_supplied_id_is_slugged_and_kept(server):
    """The admin UI never sends one -- ids are assigned. This is the API path,
    for a scripted deployment that wants ids it chose."""
    base, _ = server
    status, made = call(base, "/api/connectors", "POST",
                        {"tool_type": "soar", "instance_id": "Ministry of Health!",
                         "name": "MoH"})
    assert status == 201
    assert made["instance_id"] == "ministry-of-health", \
        "the id lands in watermark keys, so it is slugged"
    assert made["key_prefix"] == "ministry-of-health/"
    assert made["name"] == "MoH"


def test_an_id_that_slugs_to_nothing_is_refused(server):
    base, _ = server
    status, body = call(base, "/api/connectors", "POST",
                        {"tool_type": "soar", "instance_id": "!!!"})
    assert status == 400 and "letter or a digit" in body["error"]


def test_an_id_belonging_to_another_tool_is_refused(server):
    """It would read as that tool in `connector status` and in --instance while
    being something else -- and the id cannot be corrected afterwards."""
    base, _ = server
    status, body = call(base, "/api/connectors", "POST",
                        {"tool_type": "wazuh", "instance_id": "soar"})
    assert status == 400 and "another tool" in body["error"]
    # ...but a tool may of course take its OWN key.
    assert call(base, "/api/connectors", "POST",
                {"tool_type": "wazuh", "instance_id": "wazuh"})[0] == 201


def test_clearing_a_name_leaves_it_cleared(server):
    base, _ = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "Typo"})
    saved = _save(base, "soar", "http://a.example/api/organization/cases",
                  name="")[1]
    assert saved["name"] == ""
    assert saved["instance_id"] == "soar"


# --------------------------------------------------- test what is on screen
class _StubProbe:
    """Records the Config a probe was handed, so a test can assert WHICH
    settings were exercised without any network."""

    def __init__(self):
        self.seen = []

    def __call__(self, tool_type, cfg):
        self.seen.append(cfg)
        return "reachable"


@pytest.fixture()
def probe(monkeypatch):
    from connector import webui

    stub = _StubProbe()
    monkeypatch.setattr(webui, "_probe", stub)
    return stub


def test_test_connection_probes_the_form_not_the_saved_row(server, probe):
    """The reported bug: a connector created and filled in but not yet saved was
    tested with an EMPTY url, and the client's error sent the operator to
    `.env` for a value they had just typed into the field in front of them."""
    base, _ = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})

    status, body = call(base, "/api/connectors/soar/test", "POST", {
        "name": "ACME", "url": "http://typed.example", "api_key": "tok"})

    assert status == 200 and body["ok"] is True
    assert probe.seen[-1].soar_url == "http://typed.example"
    assert probe.seen[-1].soar_key == "tok"


def test_a_pre_save_test_leaves_the_stored_row_alone(server, probe):
    """The green tick must describe what the collector will run with, and
    unsaved form values are not that."""
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})

    body = call(base, "/api/connectors/soar/test", "POST",
                {"url": "http://typed.example", "api_key": "tok"})[1]

    assert body["saved"] is False, "the UI needs to know the badge was not moved"
    row = store.get("soar")
    assert row.verified is False and row.last_error is None
    assert row.url == "" and row.configured is False


def test_testing_without_a_url_is_a_field_error_not_a_client_crash(server, probe):
    base, _ = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})
    status, body = call(base, "/api/connectors/soar/test", "POST",
                        {"url": "", "api_key": "tok"})
    assert status == 400
    assert body["fields"] == ["url"]


def test_an_empty_body_still_tests_and_records_the_saved_row(server, probe):
    """The scripted contract, unchanged: no body means "test what is stored"."""
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})
    _save(base, "soar", "http://saved.example")

    body = call(base, "/api/connectors/soar/test", "POST", {})[1]

    assert body["ok"] is True and body["saved"] is True
    assert probe.seen[-1].soar_url == "http://saved.example"
    assert store.get("soar").verified is True


def test_save_and_test_assemble_the_connector_the_same_way(server, probe):
    """They share `_row_from_payload`. Written separately, they drifted -- which
    is how Test came to probe something the operator was not looking at."""
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})
    payload = {"name": "ACME", "url": "http://x.example/", "api_key": "tok",
               "options": {"tz_offset_hours": 3}}

    call(base, "/api/connectors/soar/test", "POST", payload)
    tested = probe.seen[-1]
    call(base, "/api/connectors/soar", "PUT", payload)
    saved = store.get("soar")

    assert tested.soar_url == saved.url
    assert tested.soar_tz_offset_hours == saved.options["tz_offset_hours"] == 3


def test_a_client_error_names_the_admin_ui_not_a_file(server):
    """These strings reach an operator as the red note under a connector card;
    configuration does not live in a file any more."""
    from connector.adapters.soar.client import SoarClient

    with pytest.raises(ValueError, match="admin UI"):
        SoarClient(base_url="", api_key="k")
    with pytest.raises(ValueError, match="admin UI"):
        SoarClient(base_url="http://x", api_key="")


def test_testing_the_saved_settings_marks_the_connector_verified(server, probe):
    """The reported regression: Test recorded only when NO body was sent, but
    the form always sends one -- so `set_verified` was never reached from a
    browser and the badge could not go green at all."""
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})
    payload = {"name": "ACME", "enabled": True, "url": "http://a.example",
               "api_key": "tok", "telemetries": {"cases": {"enabled": True}}}
    call(base, "/api/connectors/soar", "PUT", payload)

    body = call(base, "/api/connectors/soar/test", "POST", payload)[1]

    assert body["ok"] is True and body["saved"] is True
    assert store.get("soar").verified is True


def test_editing_a_connection_field_stops_the_test_from_recording(server, probe):
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})
    saved = {"name": "ACME", "url": "http://a.example", "api_key": "tok"}
    call(base, "/api/connectors/soar", "PUT", saved)
    call(base, "/api/connectors/soar/test", "POST", saved)
    assert store.get("soar").verified is True

    edited = dict(saved, url="http://b.example")
    body = call(base, "/api/connectors/soar/test", "POST", edited)[1]

    assert body["saved"] is False
    assert probe.seen[-1].soar_url == "http://b.example", "it must test the EDIT"
    assert store.get("soar").verified is True, "the badge still describes what is stored"


def test_a_platform_credential_edit_does_not_block_recording(server, probe):
    """`verified` means "this connector can reach its source tool". org_id and
    hmac_key never touch the source, so a pending edit to them must not
    invalidate a source test that genuinely passed."""
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})
    saved = {"name": "ACME", "url": "http://a.example", "api_key": "tok"}
    call(base, "/api/connectors/soar", "PUT", saved)

    body = call(base, "/api/connectors/soar/test", "POST",
                dict(saved, org_id="a-different-org", hmac_key="a-different-key"))[1]

    assert body["saved"] is True
    assert store.get("soar").verified is True


def test_a_failing_probe_on_the_saved_settings_still_records(server, monkeypatch):
    from connector import webui

    def boom(tool_type, cfg):
        raise ValueError("nope")

    monkeypatch.setattr(webui, "_probe", boom)
    base, store = server
    call(base, "/api/connectors", "POST", {"tool_type": "soar", "name": "ACME"})
    saved = {"name": "ACME", "url": "http://a.example", "api_key": "tok"}
    call(base, "/api/connectors/soar", "PUT", saved)

    body = call(base, "/api/connectors/soar/test", "POST", saved)[1]

    assert body["ok"] is False and body["saved"] is True
    row = store.get("soar")
    assert row.verified is False and "nope" in row.last_error
