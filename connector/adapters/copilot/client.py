"""SOCFortress CoPilot REST client -- the shared source-side network layer.

A NETWORK module, not an adapter. It is imported by every CoPilot adapter
(`copilot_adapter.py` for cases + assets, `copilot_alert_adapter.py` for alerts),
which invariant #2 permits: what the invariant forbids is adapters importing each
OTHER, so that per-org mapping logic cannot become entangled. Sharing one client
is the opposite -- duplicating JWT login, token caching and the one-shot 401
relogin across three adapters would be subtle security code guaranteed to drift.

Extracted from copilot_adapter.py once that module passed ~1400 lines, exactly as
its docstring anticipated. `CopilotClient` is re-exported from copilot_adapter for
backwards compatibility.
"""
from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional

import requests
import warnings
from urllib3.exceptions import InsecureRequestWarning

log = logging.getLogger(__name__)


def _alert_created_ms(alert: Dict[str, Any]) -> Optional[int]:
    """`alert_creation_time` as epoch ms, for the watermark early stop. CoPilot
    sends it with a trailing Z ("2026-08-12T12:09:34.000Z")."""
    value = alert.get("alert_creation_time")
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return int(datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return None

_MISSING_CUSTOMER_CODE = (
    "copilot_customer_code is required: the connector reports for ONE org under "
    "one credential, and CoPilot is multi-customer. Set COPILOT_CUSTOMER_CODE in "
    ".env (the code must be the CoPilot customer that corresponds to ORG_ID)."
)


# ---------------------------------------------------------------------------
# Network layer: read CoPilot.
# ---------------------------------------------------------------------------

class CopilotClient:
    """Thin REST client for CoPilot's case list and agent inventory.

    Auth is JWT via the OAuth2 password flow: POST /api/auth/token with
    form-encoded credentials returns a bearer token. The token is cached and
    refreshed REACTIVELY on a 401 rather than on a client-side timer -- CoPilot's
    ACCESS_TOKEN_EXPIRE_MINUTES is server-side configurable and the response
    carries no `expires_in`, so any local clock would be a guess.

    TENANCY. CoPilot is multi-customer; this connector reports for ONE org under
    one credential. Every record is filtered against `customer_code` in three
    layers: a hard config failure when it is unset, the server-side
    `customer_codes` query param, and a client-side per-record re-check. The
    re-check is the correctness guarantee -- a build that ignores the query param
    must not be able to leak another customer's data under this org's credential.
    """

    def __init__(self, base_url: str, username: str, password: str, *,
                 customer_code: str, page_size: int = 100, max_pages: int = 200,
                 verify: bool | str = True, timeout: float = 30.0,
                 vuln_severity: str = "All", vuln_workers: int = 4,
                 vuln_max_agents: int = 0, case_detail: bool = False,
                 claim_unassigned_agents: bool = False, session: Any = None):
        if not base_url:
            raise ValueError("this connector has no URL -- set it in the admin UI "
                             "(Connectors -> URL)")
        if not username or not password:
            raise ValueError("this connector has no username or password -- set "
                             "them in the admin UI (Connectors)")
        if not customer_code or not str(customer_code).strip():
            raise ValueError(_MISSING_CUSTOMER_CODE)

        base = base_url.rstrip("/")
        self.base = base if base.endswith("/api") else base + "/api"
        self.customer_code = str(customer_code).strip().lower()
        self.page_size = int(page_size)
        self.max_pages = int(max_pages)
        self.timeout = float(timeout)
        self.vuln_severity = vuln_severity or "All"
        self.vuln_workers = int(vuln_workers)
        self.vuln_max_agents = int(vuln_max_agents)
        self.case_detail = bool(case_detail)
        self.claim_unassigned_agents = bool(claim_unassigned_agents)

        self._user = username
        self._pw = password                   # never logged
        self._token: Optional[str] = None
        self._lock = threading.Lock()

        if verify is False:
            # Never let a disabled TLS check be something you only discover by
            # reading config: once per client construction, at WARNING, naming
            # the host. Not per-request -- that would be hundreds of lines per
            # asset snapshot and would bury everything else.
            log.warning(
                "TLS verification is DISABLED for CoPilot at %s -- the connection is not "
                "authenticated and the service-account password is exposed to anyone on "
                "the path. Set copilot_ca_bundle once CoPilot presents a certificate whose "
                "SAN matches the address the connector uses.", self.base)
            # Targeted, not urllib3.disable_warnings(): a blanket disable would also
            # silence warnings for connections that MUST stay verified.
            warnings.simplefilter("ignore", InsecureRequestWarning)

        if session is not None:
            self._session = session
        else:
            self._session = requests.Session()
            self._session.verify = verify
            adapter = requests.adapters.HTTPAdapter(
                pool_maxsize=max(self.vuln_workers, 10))
            self._session.mount("https://", adapter)
            self._session.mount("http://", adapter)

    # -- auth ---------------------------------------------------------------

    def _login(self) -> None:
        resp = self._session.post(
            f"{self.base}/auth/token",
            data={"username": self._user, "password": self._pw},   # form-encoded
            timeout=self.timeout,
        )
        resp.raise_for_status()
        token = resp.json()
        if token.get("requires_2fa"):
            raise ValueError(
                "the CoPilot account has 2FA enabled; the connector needs a "
                "non-interactive service account (COPILOT_USERNAME)")
        access = token.get("access_token")
        if not access:
            raise ValueError("CoPilot /auth/token returned no access_token")
        self._token = access                  # never logged
        log.info("authenticated to CoPilot at %s", self.base)

    def _ensure_token(self) -> str:
        with self._lock:
            if self._token is None:
                self._login()
            return self._token or ""

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None,
             _retry: bool = True) -> Dict[str, Any]:
        """GET with a one-shot re-login on 401.

        `_retry` is one-shot and never re-armed, so no retry loop is possible: a
        persistently-401ing credential raises HTTPError on the second attempt,
        which propagates out of collect() and is logged by the caller rather than
        silently dropping findings (invariant #7).

        The Authorization header is passed per-request rather than stored on the
        session, so the CVE fan-out threads can never observe a half-swapped header.
        """
        token = self._ensure_token()
        resp = self._session.get(
            f"{self.base}{path}", params=params, timeout=self.timeout,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        if resp.status_code == 401 and _retry:
            with self._lock:
                if self._token == token:      # only the first thread to notice re-logs in
                    self._token = None
            log.warning("CoPilot returned 401; re-authenticating once")
            return self._get(path, params, _retry=False)
        resp.raise_for_status()
        return resp.json()

    # -- tenancy ------------------------------------------------------------

    def _keep(self, record: Dict[str, Any]) -> bool:
        """Strict, fail-closed match. Used for cases and their nested alerts, and
        NEVER relaxed: an incident is the record that gets attributed to an org on
        the national timeline, so an unattributed one must not be claimed."""
        return str(record.get("customer_code") or "").strip().lower() == self.customer_code

    def _keep_agent(self, agent: Dict[str, Any]) -> bool:
        """Same as `_keep`, plus one opt-in relaxation for agents ONLY.

        Some CoPilot deployments never assign a customer to synced Wazuh agents,
        leaving `customer_code` NULL on the whole estate -- which the strict filter
        drops, yielding an empty snapshot. `copilot_claim_unassigned_agents` lets
        those be claimed by the configured customer.

        The relaxation is deliberately narrow:
          * NULL is claimable; a FOREIGN code is still dropped, always. The flag
            means "unassigned means mine", never "accept everything".
          * agents only -- cases and alerts keep the strict `_keep`.

        It is still a weakening of the cross-tenant guard: if this CoPilot ever
        onboards a second customer, their unassigned agents would ship under this
        org's credential. Default off; the right fix is to assign the customer in
        CoPilot.
        """
        code = str(agent.get("customer_code") or "").strip().lower()
        if not code:
            return self.claim_unassigned_agents
        return code == self.customer_code

    # -- cases --------------------------------------------------------------

    def iter_alerts(self, since_ms: Optional[int] = None,
                    max_alerts: int = 0) -> Iterator[Dict[str, Any]]:
        """Yield alerts newest-first, stopping once they predate `since_ms`.

        The alerts route has no date filter (only page/page_size/order), so the
        watermark is applied client-side with an EARLY STOP -- valid here, and
        only here, because alerts are append-only and immutable: nothing older
        can change after we have seen it. The case adapters deliberately do the
        opposite and full-scan, because a case updated months later must still be
        picked up.

        `max_alerts` bounds a backfill so one cycle cannot pull a six-figure
        alert store into the outbox in a single pass.
        """
        dropped = yielded = 0
        try:
            for page in range(1, self.max_pages + 1):
                data = self._get("/incidents/db_operations/alerts", params={
                    "page": page,
                    "page_size": self.page_size,
                    "order": "desc",            # newest first, so the early stop is sound
                    "customer_codes": [self.customer_code],
                })
                alerts = [a for a in (data.get("alerts") or []) if isinstance(a, dict)]
                if not alerts:
                    return
                for alert in alerts:
                    # Strict tenancy: the claim_unassigned_agents relaxation is
                    # agents-only and must never reach detections.
                    if not self._keep(alert):
                        dropped += 1
                        continue
                    if since_ms is not None:
                        created = _alert_created_ms(alert)
                        if created is not None and created <= since_ms:
                            return              # newest-first: everything after is older
                    yielded += 1
                    yield alert
                    if max_alerts and yielded >= max_alerts:
                        log.info("copilot-alerts: stopping at max_per_cycle=%d; the next "
                                 "cycle resumes from the watermark", max_alerts)
                        return
                if len(alerts) < self.page_size:
                    return
            log.warning("stopped paging CoPilot alerts after max_pages=%d", self.max_pages)
        finally:
            if dropped:
                log.warning("tenancy filter dropped %d alert(s) not matching "
                            "customer_code=%s", dropped, self.customer_code)

    def iter_cases(self) -> Iterator[Dict[str, Any]]:
        """Yield every case for the configured customer, following the pager.

        Ordered ASC rather than the API default DESC: newly inserted cases then
        append to the end, so a full scan cannot skip a row when the table grows
        mid-walk.
        """
        dropped = dropped_alerts = seen = 0
        total: Optional[int] = None
        try:
            for page in range(1, self.max_pages + 1):
                data = self._get("/incidents/db_operations/cases", params={
                    "page": page,
                    "page_size": self.page_size,
                    "order": "asc",
                    "customer_codes": [self.customer_code],
                })
                cases = [c for c in (data.get("cases") or []) if isinstance(c, dict)]
                if total is None and isinstance(data.get("total"), int):
                    total = data["total"]
                seen += len(cases)
                for case in cases:
                    if not self._keep(case):
                        dropped += 1
                        continue
                    case = dict(case)
                    alerts = [a for a in (case.get("alerts") or []) if isinstance(a, dict)]
                    kept = [a for a in alerts if self._keep(a)]
                    dropped_alerts += len(alerts) - len(kept)
                    case["alerts"] = kept
                    if not kept and self.case_detail:
                        case = self._case_detail(case)
                    yield case
                if len(cases) < self.page_size:
                    return
                if total is not None and seen >= total:
                    return
            log.warning("stopped paging CoPilot cases after max_pages=%d", self.max_pages)
        finally:
            # One summary line, never per-record spam -- but it must fire on every
            # exit path, including an early return or an exception mid-walk.
            if dropped or dropped_alerts:
                log.warning("tenancy filter dropped %d case(s) and %d nested alert(s) "
                            "not matching customer_code=%s",
                            dropped, dropped_alerts, self.customer_code)

    def _case_detail(self, case: Dict[str, Any]) -> Dict[str, Any]:
        """Escape hatch: CoPilot's list view eager-loads alerts, so this is
        normally unnecessary. Enabled with copilot_case_detail."""
        try:
            data = self._get(f"/incidents/db_operations/case/{case['id']}")
        except (requests.RequestException, ValueError, KeyError) as exc:
            log.warning("CoPilot case detail failed for case %s: %s", case.get("id"), exc)
            return case
        detail = data.get("case") if isinstance(data.get("case"), dict) else data
        alerts = [a for a in (detail.get("alerts") or []) if isinstance(a, dict)]
        case["alerts"] = [a for a in alerts if self._keep(a)]
        return case

    # -- agents -------------------------------------------------------------

    def agents(self) -> List[Dict[str, Any]]:
        """Raw agent list. Filtering happens in `agent_bundles` via `_keep_agent`.

        The server-side `customer_codes` param is sent ONLY when we are not
        claiming unassigned agents. It filters on an exact match, so with NULL
        customer codes it returns nothing at all -- the escape hatch would be
        defeated before the client-side check ever ran. When the hatch is on we
        fetch unfiltered and let `_keep_agent` decide, which still drops every
        foreign customer_code.
        """
        params = (None if self.claim_unassigned_agents
                  else {"customer_codes": [self.customer_code]})
        data = self._get("/agents", params=params)
        return [a for a in (data.get("agents") or []) if isinstance(a, dict)]

    def agent_vulnerabilities(self, agent_id: Any) -> List[Dict[str, Any]]:
        data = self._get(f"/agents/{agent_id}/vulnerabilities/{self.vuln_severity}")
        return [v for v in (data.get("vulnerabilities") or []) if isinstance(v, dict)]

    @staticmethod
    def _agent_bundle(agent: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize a CoPilot Agents row into OUR intermediate keys, so the
        CoPilot-specific field names stay confined to this client."""
        return {
            "agent_id": agent.get("agent_id"),
            "hostname": agent.get("hostname"),
            "ip": agent.get("ip_address"),
            "os": agent.get("os"),
            "label": agent.get("label"),
            "critical_asset": agent.get("critical_asset"),
            "quarantined": agent.get("quarantined"),
            "wazuh_agent_status": agent.get("wazuh_agent_status"),
            "wazuh_last_seen": agent.get("wazuh_last_seen"),
            "wazuh_agent_version": agent.get("wazuh_agent_version"),
            "customer_code": agent.get("customer_code"),
            "vulns": [],
        }

    def agent_bundles(self) -> List[Dict[str, Any]]:
        """One normalized bundle per agent, enriched with that agent's CVEs.

        The CVE lookup is one call per agent (CoPilot exposes no bulk route), so
        it runs with bounded concurrency. A per-agent failure degrades ONE asset
        record and is reported once at the end -- it never fails the snapshot,
        mirroring how the Wazuh asset adapter tolerates a dead sub-index.
        """
        agents = self.agents()
        kept = [a for a in agents if self._keep_agent(a)]
        dropped = len(agents) - len(kept)
        if dropped:
            log.warning("dropped %d agent(s) not matching customer_code=%s",
                        dropped, self.customer_code)
        claimed = sum(1 for a in kept if not str(a.get("customer_code") or "").strip())
        if claimed:
            log.warning("claimed %d agent(s) with no customer_code as customer_code=%s "
                        "(copilot_claim_unassigned_agents is on). Assign the customer in "
                        "CoPilot and turn this back off -- it weakens the cross-tenant guard.",
                        claimed, self.customer_code)
        if not kept and agents:
            log.warning("all %d CoPilot agent(s) were filtered out; the snapshot will be "
                        "empty and the platform will reject it. Check customer_code=%s "
                        "against what /agents actually returns.", len(agents), self.customer_code)
        bundles = [self._agent_bundle(a) for a in kept]

        targets = bundles[:self.vuln_max_agents] if self.vuln_max_agents > 0 else bundles
        failures: List[Any] = []
        if self.vuln_workers <= 1:
            for bundle in targets:
                bundle["vulns"] = self._safe_vulns(bundle["agent_id"], failures)
        else:
            with ThreadPoolExecutor(max_workers=self.vuln_workers) as pool:
                futures = {pool.submit(self._safe_vulns, b["agent_id"], failures): b
                           for b in targets}
                for future in as_completed(futures):
                    futures[future]["vulns"] = future.result()
        if failures:
            log.warning("CVE lookup failed for %d/%d agent(s) (snapshot still emitted): %s",
                        len(failures), len(targets), failures[:10])
        return bundles

    def _safe_vulns(self, agent_id: Any, failures: List[Any]) -> List[Dict[str, Any]]:
        try:
            return self.agent_vulnerabilities(agent_id)
        except (requests.RequestException, ValueError, KeyError) as exc:
            failures.append(agent_id)          # list.append is atomic under the GIL
            log.debug("CVE lookup failed for agent %s: %s", agent_id, exc)
            return []


