"""Shared REST client for FortiSIEM.

A *network* module, not an adapter, so both FortiSIEM adapters (`alerts`,
`assets`) can import it without importing each other -- invariant #2 forbids
adapter-to-adapter coupling, and a shared client is how two telemetries from one
source tool share their transport.

`fortisiem_url` is the appliance ROOT (`https://siem.example`). The `/phoenix`
paths below are the product's and are constants, the same rule as
`soar/client.py`'s `CASES_PATH`.

Probed against a live appliance on 2026-10-27, and load-bearing here:

  * Auth is HTTP Basic with the user written `<organization>/<user>`. An
    enterprise install has one organization, `super`, so the login is
    `super/admin`. On a service-provider install the prefix is what scopes the
    credential to ONE customer -- which is why it is a field, not a constant.
  * `POST /phoenix/rest/pub/incident` takes JSON
    `{filters, start, size, timeFrom, timeTo, orderBy, descending}` (epoch ms)
    and answers `{total, pages, data[], start, sizePerPage}`.
  * The CMDB answers in XML: `GET /phoenix/rest/cmdbDeviceInfo/devices` is the
    device list, `.../device?ip=<accessIp>` one device's detail.
  * An unknown path is an HTML "NOT FOUND" page with status 404, and a wrong
    request body is a bare `400 invalid parameter`. Neither may ever read as an
    empty source, so both raise with the URL.

CASES LIVE ON A DIFFERENT API. The documented `pub/case` refuses every body;
FortiSIEM 7.6's own Cases page reads `/phoenix/rest/h5/case/*` instead, found
by reading the web UI's bundle on 2026-10-27. That API ignores HTTP Basic (it
answers with the login page) and wants the web UI's session:

  1. `POST /phoenix/rest/h5/sec/login` with
     `{username, password, domain: <organization>, userDomain: "Empty"}` answers
     the JSON string `"success"` and sets a cookie `s`;
  2. every later call carries header `s: <hex of that cookie>` -- the UI's own
     `hexEncode` -- and without it answers HTTP 451.

The session expires, so a 451/401 triggers one re-login and a retry.
"""
from __future__ import annotations

import logging
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterator, List, Optional

import requests

log = logging.getLogger(__name__)

# FortiSIEM's API layout. Properties of the product, stated once.
INCIDENT_PATH = "/phoenix/rest/pub/incident"
DEVICES_PATH = "/phoenix/rest/cmdbDeviceInfo/devices"
DEVICE_PATH = "/phoenix/rest/cmdbDeviceInfo/device"
PROBE_PATH = "/phoenix/rest/config/Domain"
H5_LOGIN_PATH = "/phoenix/rest/h5/sec/login"
CASE_LIST_PATH = "/phoenix/rest/h5/case/lightValues"
CASE_INCIDENTS_PATH = "/phoenix/rest/h5/case/incidents/{case_id}"

# HTTP 451 is how the h5 API says "no session"; 401 is kept for safety.
_SESSION_LOST = (401, 451)

MAX_PAGE = 500

# What `fortisiem_url` might already contain when an operator pasted a URL out
# of a browser. Trimmed back to the root rather than concatenated into a 404.
_LEGACY_SUFFIXES = ("/phoenix/rest", "/phoenix")


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def fortisiem_base_url(cfg) -> str:
    """The appliance root, from a `fortisiem_url` that may name something deeper."""
    raw = (getattr(cfg, "fortisiem_url", "") or "").strip().rstrip("/")
    for suffix in _LEGACY_SUFFIXES:
        if raw.endswith(suffix):
            return raw[: -len(suffix)].rstrip("/")
    return raw


def fortisiem_verify(cfg) -> Any:
    """`requests` verify value: False, a CA bundle path, or True."""
    from ...config import as_bool

    if as_bool(getattr(cfg, "fortisiem_insecure", False)):
        return False
    return (getattr(cfg, "fortisiem_ca_bundle", "") or "").strip() or True


def client_from_config(cfg) -> "FortiSiemClient":
    return FortiSiemClient(
        base_url=fortisiem_base_url(cfg),
        username=cfg.fortisiem_username,
        password=cfg.fortisiem_password,
        organization=cfg.fortisiem_organization,
        page_size=int(cfg.fortisiem_page_size or 100),
        max_pages=int(cfg.fortisiem_max_pages or 200),
        verify=fortisiem_verify(cfg),
        timeout=float(cfg.fortisiem_timeout or 30),
    )


def _element_to_dict(el: ET.Element) -> Any:
    """XML -> plain dict/list/str, enough for the CMDB's shapes.

    Attributes are kept under their own names; repeated children become a list;
    a leaf becomes its text. Nothing here is FortiSIEM-specific, so the device
    mapping reads ordinary dicts and stays testable without XML.
    """
    children = list(el)
    if not children:
        text = (el.text or "").strip()
        if el.attrib:
            d: Dict[str, Any] = dict(el.attrib)
            if text:
                d["#text"] = text
            return d
        return text
    out: Dict[str, Any] = dict(el.attrib)
    for child in children:
        value = _element_to_dict(child)
        if child.tag in out:
            if not isinstance(out[child.tag], list):
                out[child.tag] = [out[child.tag]]
            out[child.tag].append(value)
        else:
            out[child.tag] = value
    return out


def parse_devices(xml_text: str) -> List[Dict[str, Any]]:
    """`<devices><device>...</device>...</devices>` -> list of dicts."""
    root = ET.fromstring(xml_text)
    nodes = [root] if root.tag == "device" else root.findall("device")
    return [d for d in (_element_to_dict(n) for n in nodes) if isinstance(d, dict)]


class FortiSiemClient:
    def __init__(self, base_url: str, username: str, password: str, *,
                 organization: str = "super", page_size: int = 100,
                 max_pages: int = 200, verify: Any = True, timeout: float = 30.0,
                 session: Any = None):
        if not base_url:
            raise ValueError("this connector has no URL -- set it in the admin UI "
                             "(Connectors -> URL), as the FortiSIEM appliance root")
        if not username or not password:
            raise ValueError("this connector has no username or password -- set "
                             "them in the admin UI (Connectors)")
        self.base_url = base_url.rstrip("/")
        self.organization = (organization or "super").strip()
        self.page_size = max(1, min(int(page_size), MAX_PAGE))
        self.max_pages = int(max_pages)
        self.timeout = float(timeout)
        self._session = session or requests.Session()
        self._session.verify = verify
        # A username already written `org/user` is taken as-is rather than
        # double-prefixed into `super/super/admin`.
        login = username if "/" in username else f"{self.organization}/{username}"
        self._session.auth = (login, password)
        # The h5 (web UI) API keeps its own cookie jar, so the session cookie
        # never rides along on the Basic-auth calls and vice versa.
        self._user = username.split("/", 1)[1] if "/" in username else username
        self._login_org = (username.split("/", 1)[0] if "/" in username
                           else self.organization)
        self._password = password
        self._h5 = requests.Session() if session is None else session
        self._h5.verify = verify
        self._h5_token: Optional[str] = None

    # ------------------------------------------------------------- transport
    def _check(self, resp, url: str) -> None:
        if resp.status_code == 401:
            raise ValueError("FortiSIEM rejected these credentials (401). The login "
                             "is <organization>/<user>; check both fields.")
        ctype = resp.headers.get("Content-Type", "")
        if resp.status_code == 404 or (resp.ok and "text/html" in ctype):
            raise ValueError(f"{url} answered {resp.status_code} {ctype or ''} -- is "
                             f"the URL the FortiSIEM appliance root?")
        if resp.status_code == 400:
            raise ValueError(f"{url} rejected the request (400): "
                             f"{resp.text[:120].strip()!r}")
        resp.raise_for_status()

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> str:
        url = f"{self.base_url}{path}"
        resp = self._session.get(url, params=params, timeout=self.timeout)
        self._check(resp, url)
        return resp.text

    def _post_json(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        resp = self._session.post(url, json=body, timeout=self.timeout,
                                  headers={"Accept": "application/json"})
        self._check(resp, url)
        try:
            data = resp.json()
        except ValueError:
            raise ValueError(f"{url} returned non-JSON: {resp.text[:120]!r}") from None
        if not isinstance(data, dict):
            raise ValueError(f"{url} returned {type(data).__name__}, expected an object")
        return data

    # ------------------------------------------------------- h5 (web UI) API
    def _h5_login(self) -> None:
        url = f"{self.base_url}{H5_LOGIN_PATH}"
        resp = self._h5.post(url, json={"username": self._user,
                                        "password": self._password,
                                        "domain": self._login_org,
                                        "userDomain": "Empty"},
                             headers={"Accept": "application/json, text/plain, */*"},
                             timeout=self.timeout)
        resp.raise_for_status()
        answer = resp.text.strip().strip('"')
        if answer != "success":
            raise ValueError(f"FortiSIEM web login refused: {answer[:120]!r} -- the "
                             f"case API needs a user that can log into the web UI")
        cookie = self._h5.cookies.get("s") or ""
        if not cookie:
            raise ValueError("FortiSIEM web login returned no session cookie")
        # The UI's `hexEncode`: each character's code as two upper-case hex digits.
        self._h5_token = "".join(f"{ord(ch):02X}" for ch in cookie)

    def _h5_call(self, method: str, path: str, body: Any = None) -> Any:
        url = f"{self.base_url}{path}"
        for attempt in (1, 2):
            if not self._h5_token:
                self._h5_login()
            resp = self._h5.request(
                method, url, json=body, timeout=self.timeout,
                params={"t": int(time.time() * 1000)},
                headers={"s": self._h5_token,
                         "Accept": "application/json, text/plain"})
            if resp.status_code in _SESSION_LOST and attempt == 1:
                self._h5_token = None          # expired: log in once more
                continue
            self._check(resp, url)
            try:
                return resp.json()
            except ValueError:
                raise ValueError(f"{url} returned non-JSON: {resp.text[:120]!r}") from None
        raise ValueError(f"{url}: FortiSIEM refused the web session twice")

    @staticmethod
    def rows_from_light_values(page: Dict[str, Any]) -> List[Dict[str, Any]]:
        """The UI's table format -> one dict per row, keyed by method name.

        `headerData.methodNames` names each column (`id`, `state`, `priority`...)
        and every `lightValueObjects[i].data` holds that row's values in the same
        order. Columns are zipped by NAME, never by position, so a release that
        adds or reorders a column cannot shift every value into the wrong field.
        """
        header = page.get("headerData") or {}
        names = header.get("methodNames") or []
        rows = []
        for obj in page.get("lightValueObjects") or []:
            values = obj.get("data") if isinstance(obj, dict) else obj
            if not isinstance(values, list):
                continue
            row = {n: v for n, v in zip(names, values) if n}
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if key != "data":
                        row.setdefault(f"_{key}", value)
            rows.append(row)
        return rows

    def iter_cases(self) -> Iterator[Dict[str, Any]]:
        """Every case, oldest first, with no time floor.

        `startTime: 0` is deliberate: the UI defaults to the last 30 days of
        CREATION time, which would drop an old case the moment someone closed
        it -- exactly the transition an incident report exists to carry.
        """
        start = 0
        now = int(time.time() * 1000)
        for _ in range(self.max_pages):
            body = {"startTime": 0, "endTime": now, "startDueTime": 0,
                    "endDueTime": 0, "timeWindow": 0, "start": start,
                    "sizePerPage": self.page_size, "isEscalated": False,
                    "isOverdue": False, "summary": "", "searchText": "",
                    "orderbys": [{"name": "creationTime", "ascending": True}]}
            page = self._h5_call("POST", CASE_LIST_PATH, body)
            rows = self.rows_from_light_values(page if isinstance(page, dict) else {})
            yield from rows
            start += len(rows)
            total = _int_or_none((page or {}).get("totalCount"))
            if not rows or len(rows) < self.page_size or (
                    total is not None and start >= total):
                return
        log.warning("fortisiem cases: stopped at max_pages=%d (%d read); raise "
                    "fortisiem_max_pages, cases beyond it are not reported",
                    self.max_pages, start)

    def case_incidents(self, case_id: Any) -> List[Dict[str, Any]]:
        """The incidents linked to one case (one request)."""
        data = self._h5_call("GET", CASE_INCIDENTS_PATH.format(case_id=case_id))
        if isinstance(data, dict):
            data = (data.get("data") or data.get("incidents")
                    or self.rows_from_light_values(data))
        return [d for d in (data or []) if isinstance(d, dict)]

    # ------------------------------------------------------------- incidents
    def iter_incidents(self, time_from_ms: Optional[int] = None,
                       time_to_ms: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        """Every incident in the window, oldest first.

        Ascending order is deliberate: paging by offset while new incidents
        arrive shifts a DESC listing under the reader and skips rows; appended
        rows at the end of an ASC listing are simply read on this or the next
        cycle.
        """
        time_to_ms = time_to_ms or int(time.time() * 1000)
        start = 0
        for _ in range(self.max_pages):
            body = {"filters": {}, "start": start, "size": self.page_size,
                    "timeFrom": max(1, int(time_from_ms or 0)), "timeTo": int(time_to_ms),
                    "orderBy": "incidentFirstSeen", "descending": False}
            page = self._post_json(INCIDENT_PATH, body)
            rows = [r for r in (page.get("data") or []) if isinstance(r, dict)]
            yield from rows
            start += len(rows)
            total = page.get("total")
            if not rows or len(rows) < self.page_size or (
                    isinstance(total, int) and start >= total):
                return
        log.warning("fortisiem incidents: stopped at max_pages=%d (%d read); the "
                    "rest is read on the next cycle from the watermark",
                    self.max_pages, start)

    # ------------------------------------------------------------------ CMDB
    def list_devices(self) -> List[Dict[str, Any]]:
        return parse_devices(self._get(DEVICES_PATH))

    def device_detail(self, ip: str) -> Optional[Dict[str, Any]]:
        devices = parse_devices(self._get(DEVICE_PATH, {"ip": ip}))
        return devices[0] if devices else None

    # ----------------------------------------------------------------- probe
    def probe(self) -> str:
        """ONE request, never a list walk."""
        root = ET.fromstring(self._get(PROBE_PATH))
        names = [n.text for n in root.iter("name") if n.text]
        return ("reachable; FortiSIEM organizations: " + ", ".join(names[:5])
                if names else "reachable")
