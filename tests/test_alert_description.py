"""finding_info.desc: sent when the source has text, absent otherwise."""
import json
from pathlib import Path

import pytest

from connector.adapters import ocsf
from connector.schema import SchemaValidator

ROOT = Path(__file__).resolve().parent.parent
V = SchemaValidator()


def _alert(**kw):
    base = dict(time_ms=1_795_000_000_000, severity_id=3, product={"name": "T"},
                finding_uid="a-1", title="Rule X")
    base.update(kw)
    return ocsf.detection_finding(**base)


def _sample(name):
    raw = json.loads((ROOT / "examples" / name).read_text(encoding="utf-8"))
    return raw if isinstance(raw, list) else raw.get("items") or raw.get("alerts") or raw


# --- the builder rule ------------------------------------------------------

def test_description_is_sent_trimmed_and_validates():
    body = _alert(description="  GET /.env; blocked  ")
    assert body["finding_info"]["desc"] == "GET /.env; blocked"
    V.validate_body("alert", body)


@pytest.mark.parametrize("d", [None, "", "   ", "-", "N/A", "No description", 42, ["x"]])
def test_no_description_means_no_field_and_still_validates(d):
    body = _alert(description=d)
    assert "desc" not in body["finding_info"]
    V.validate_body("alert", body)


def test_description_equal_to_title_is_not_repeated():
    assert "desc" not in _alert(description="Rule X")["finding_info"]


def test_long_description_is_cut_to_the_platform_limit():
    body = _alert(description="x" * (ocsf.DESCRIPTION_MAX + 50))
    assert len(body["finding_info"]["desc"]) == ocsf.DESCRIPTION_MAX
    V.validate_body("alert", body)


# --- the edge validator ----------------------------------------------------

def test_edge_rejects_what_the_platform_would_422():
    for bad in ("", "x" * 8001):
        body = _alert()
        body["finding_info"]["desc"] = bad
        with pytest.raises(Exception):
            V.validate_body("alert", body)


# --- per adapter -----------------------------------------------------------

def test_siem_sends_its_description():
    from connector.adapters.siem.alerts import alert_to_ocsf
    for a in _sample("siem-alerts.sample.json"):
        body = alert_to_ocsf(a)
        assert body["finding_info"]["desc"] == a["description"].strip()
        V.validate_body("alert", body)


def test_soar_sends_its_description():
    from connector.adapters.soar.common import alert_to_ocsf
    for a in _sample("soar-alerts.sample.json"):
        assert alert_to_ocsf(a, tz_offset_hours=5)["finding_info"].get("desc")


def test_copilot_does_not_repeat_the_title():
    # In CoPilot, alert_description is usually alert_name again -- not sent twice.
    from connector.adapters.copilot.alerts import alert_to_ocsf
    for a in _sample("copilot-alerts.sample.json"):
        fi = alert_to_ocsf(a, tz_offset_hours=5)["finding_info"]
        if a["alert_description"].strip() == a["alert_name"].strip():
            assert "desc" not in fi
        else:
            assert fi["desc"] == a["alert_description"].strip()


def test_copilot_sends_a_description_that_differs_from_the_name():
    from connector.adapters.copilot.alerts import alert_to_ocsf
    a = dict(_sample("copilot-alerts.sample.json")[0],
             alert_description="Extra context from the rule.")
    fi = alert_to_ocsf(a, tz_offset_hours=5)["finding_info"]
    assert fi["desc"] == "Extra context from the rule."


def test_wazuh_never_repeats_the_title():
    from connector.adapters.wazuh.alerts import alert_to_ocsf
    hits = json.loads((ROOT / "examples" / "wazuh-alerts.sample.json").read_text())
    for h in hits:
        assert "desc" not in alert_to_ocsf(h, tz_offset_hours=5)["finding_info"]
