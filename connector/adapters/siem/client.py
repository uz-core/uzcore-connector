"""Shared REST client for the organization's Updive SIEM.

A *network* module, not an adapter, so both SIEM adapters (alerts, agents) can
import it without importing each other -- the same shape as `copilot/client.py`.
Invariant #2 forbids adapter-to-adapter coupling; a shared client module is how
two telemetries from one source tool share their transport.

The API is a token-bearer one: `POST /v1/auth/login` returns `data.token`, which
authorises every later request. The token is refreshed REACTIVELY on a 401
rather than on a client-side timer, because the API documents no expiry and a
timer would guess.

VERIFIED AGAINST THE LIVE DEPLOYMENT (2026-09-07), and load-bearing for how the
adapters collect:

  * `siem_url` is the API ROOT. The web UI is a separate service on its own port
    and answers 200 to EVERY path, including ones that do not exist -- so an
    operator who pastes the UI address gets a connector that appears to work and
    silently reads HTML. `_json` raises with the URL and the first bytes when a
    200 is not JSON, which is what turns that into a legible error.
  * `per_page` is capped at 100 by server-side validation; a larger value is
    rejected with `"The per page field must not be greater than 100."`
  * `detected_from` / `detected_to` filter server-side, and `sort=detected_at`
    honours both directions. That is what makes an incremental read and a
    backwards walk through history possible without client-side filtering.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterator, Optional

import requests

log = logging.getLogger(__name__)

# The product's API layout, not a per-deployment choice -- stated once, here.
API_PREFIX = "/v1"
LOGIN_PATH = "/auth/login"
ALERTS_PATH = "/alerts"
AGENTS_PATH = "/agents"
RULES_PATH = "/detection-rules"

# Server-side validation ceiling. Asking for more is an error, not a truncation.
MAX_PER_PAGE = 100


class SiemClient:
    """Thin REST client for the Updive SIEM read API."""

    def __init__(self, base_url: str, username: str, password: str, *,
                 page_size: int = MAX_PER_PAGE, max_pages: int = 200,
                 verify: bool | str = True, timeout: float = 30.0,
                 session: Any = None):
        if not base_url:
            raise ValueError("this connector has no URL -- set it in the admin UI "
                             "(Connectors -> URL), as the SIEM's API base address")
        if not username or not password:
            raise ValueError("this connector has no username or password -- set "
                             "them in the admin UI (Connectors)")
        self.base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        # Clamped rather than passed through: a page size above the server's
        # ceiling turns every request into a validation error, which reads like
        # an outage rather than a misconfiguration.
        self.page_size = max(1, min(int(page_size), MAX_PER_PAGE))
        self.max_pages = int(max_pages)
        self.timeout = float(timeout)
        self._session = session or requests.Session()
        self._session.verify = verify
        self._token: Optional[str] = None
        # rule id -> rule detail. MITRE associations live on the rule, not the
        # alert, and there are ~500 rules against ~1M alerts, so fetching per
        # alert would be one request per finding. Held for the process lifetime;
        # a detection rule changes far more slowly than an alert arrives.
        self._rules: Dict[int, Dict[str, Any]] = {}

    # ------------------------------------------------------------------ auth
    def _url(self, path: str) -> str:
        return f"{self.base_url}{API_PREFIX}{path}"

    def _json(self, resp, what: str) -> Dict[str, Any]:
        """Parse a response body, or say what came back instead.

        A 200 that is not JSON almost always means the URL points at the SIEM's
        web UI rather than its API: that UI is a single-page app and returns its
        index.html for every path, so a bare JSONDecodeError would be the only
        symptom of a wrong port.
        """
        try:
            return resp.json()
        except ValueError:
            preview = resp.text[:120].replace("\n", " ").strip()
            raise ValueError(
                f"{what} returned {resp.headers.get('Content-Type', 'no content-type')}, "
                f"not JSON -- is the URL the SIEM's API base rather than its web "
                f"UI? First bytes: {preview!r}") from None

    def _login(self) -> None:
        url = self._url(LOGIN_PATH)
        resp = self._session.post(
            url, json={"username": self._username, "password": self._password},
            headers={"Accept": "application/json"}, timeout=self.timeout)
        if resp.status_code == 401:
            raise ValueError("the SIEM rejected these credentials (401)")
        # The web UI's nginx answers a POST with 405 before `_json` ever sees
        # the HTML, so the wrong-port trap needs its own check here.
        ctype = resp.headers.get("Content-Type", "")
        if resp.status_code in (404, 405) or "text/html" in ctype:
            raise ValueError(
                f"{url} answered {resp.status_code} {ctype or 'no content-type'} "
                f"-- is the URL the SIEM's API base rather than its web UI? The "
                f"web UI calls its API on a different port.")
        resp.raise_for_status()
        body = self._json(resp, url)
        token = ((body.get("data") or {}).get("token") or "")
        if not token:
            raise ValueError(f"login succeeded but returned no token: "
                             f"{str(body.get('message'))[:120]}")
        self._token = token

    def _ensure_token(self) -> str:
        if not self._token:
            self._login()
        return self._token or ""

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None,
             _retry: bool = True) -> Dict[str, Any]:
        """GET with a one-shot re-login on 401.

        `_retry` is one-shot and never re-armed, so no retry loop is possible: a
        persistently-401ing credential raises on the second attempt rather than
        hammering the SIEM's auth endpoint.
        """
        url = self._url(path)
        resp = self._session.get(
            url, params=params, timeout=self.timeout,
            headers={"Authorization": f"Bearer {self._ensure_token()}",
                     "Accept": "application/json"})
        if resp.status_code == 401 and _retry:
            log.warning("SIEM returned 401; re-authenticating once")
            self._token = None
            return self._get(path, params, _retry=False)
        resp.raise_for_status()
        body = self._json(resp, url)
        if body.get("error"):
            raise ValueError(f"{url} returned an error: "
                             f"{str(body.get('message'))[:200]}")
        return body

    # ----------------------------------------------------------------- reads
    def _iter_pages(self, path: str, params: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """Yield items across pages, stopping at the server's last page."""
        page = 1
        while page <= self.max_pages:
            body = self._get(path, {**params, "page": page,
                                    "per_page": self.page_size})
            items = (body.get("data") or {}).get("items") or []
            for item in items:
                if isinstance(item, dict):
                    yield item
            meta = (body.get("paginator") or {}).get("meta") or {}
            last = meta.get("last_page")
            if not items or last is None or page >= int(last):
                return
            page += 1
        # Loud on purpose: silent truncation means findings the operator believes
        # were reported never existed.
        log.warning("STOPPED paging %s after max_pages=%d (%d items/page): the "
                    "SIEM has more data than this run collected. Raise "
                    "siem_max_pages.", path, self.max_pages, self.page_size)

    def iter_alerts(self, detected_from: Optional[str] = None,
                    detected_to: Optional[str] = None,
                    order: str = "desc") -> Iterator[Dict[str, Any]]:
        """Alerts ordered by `detected_at`, bounded server-side on either side.

        Both bounds are real filters, verified against the live deployment. They
        are what let the adapter catch up on new alerts and walk history
        backwards without ever reading the whole table.
        """
        params: Dict[str, Any] = {"sort": "detected_at", "order": order}
        if detected_from:
            params["detected_from"] = detected_from
        if detected_to:
            params["detected_to"] = detected_to
        return self._iter_pages(ALERTS_PATH, params)

    def iter_agents(self) -> Iterator[Dict[str, Any]]:
        """Every agent. Small (tens), so it is read in one unpaginated call."""
        body = self._get(AGENTS_PATH, {"pagination": "false"})
        for item in (body.get("data") or {}).get("items") or []:
            if isinstance(item, dict):
                yield item

    def rule(self, rule_id: Any) -> Dict[str, Any]:
        """One detection rule, memoised. Returns {} when it cannot be read.

        A rule lookup failing must cost that alert its MITRE mapping, never the
        collection cycle: the alert itself is still a valid finding without it.
        """
        try:
            key = int(rule_id)
        except (TypeError, ValueError):
            return {}
        if key in self._rules:
            return self._rules[key]
        try:
            body = self._get(f"{RULES_PATH}/{key}")
            rule = (body.get("data") or {}).get("rule") or {}
        except Exception as exc:                      # noqa: BLE001
            log.warning("could not read detection rule %s: %s", key, exc)
            rule = {}
        self._rules[key] = rule
        return rule

    def probe(self) -> str:
        """One bounded request, for Test Connection."""
        body = self._get(ALERTS_PATH, {"per_page": 1, "page": 1})
        total = ((body.get("paginator") or {}).get("meta") or {}).get("total")
        return (f"reachable; alert list readable"
                + (f" ({int(total):,} alerts)" if total is not None else ""))
