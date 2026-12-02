"""Shared REST client for FortiSOAR 7.6 (measured against 7.6.1-5275, 2026-11-25).

  * Auth: `Authorization: API-KEY <key>`.
  * Lists: GET /api/3/<module>, JSON-LD -- records under `hydra:member`, the
    total under `hydra:totalItems`. Paged with `$limit` / `$page` (1-based).
  * `$relationships=true` returns picklists as objects carrying `itemValue`
    (the word) and linked records (an incident's alerts) as full objects.
  * `createDate` / `modifyDate` are epoch SECONDS (float).
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Any, Dict, Iterator, Optional

import requests

log =  logging.getLogger(__name__)


API_PATH = "/api/3"
_LEGACY_SUFFIXES = ("/api/3", "/api")


def fortisoar_base_url(cfg)-> str:
    raw = (getattr(cfg, "fortisoar_url", "") or "").strip().rstrip("/")
    for suffix in _LEGACY_SUFFIXES:
        if raw.endswith(suffix):
            return raw[:-len(suffix)].rstrip("/")
    return raw


def fortisoar_verify(cfg) -> Any:
    from ...config import as_bool

    if as_bool(getattr(cfg, "fortisoar_insecure", False)):
        return False
    return (getattr(cfg, "fortisoar_ca_bundle", "") or "").strip() or True


def client_from_config(cfg) -> "FortiSoarClient":
    return FortiSoarClient(
        base_url=fortisoar_base_url(cfg),
        api_key=cfg.fortisoar_api_key,
        page_size=int(cfg.fortisoar_page_size or 100),
        max_pages=int(cfg.fortisoar_max_pages or 200),
        verify=fortisoar_verify(cfg),
        timeout=float(cfg.fortisoar_timeout or 30),
    )


class FortiSoarClient:
    def __init__(self, base_url: str, api_key: str, *, page_size: int = 100,
                 max_pages: int = 200, verify: Any = True, timeout: float = 30.0):
        if not base_url:
            raise ValueError("fortisoar_url is required (set it in the admin UI)")
        if not api_key:
            raise ValueError("fortisoar_api_key is required (set it in the admin UI)")
        self.base_url = base_url.rstrip("/")
        self.page_size = max(1, int(page_size or 100))
        self.max_pages = int(max_pages or 200)
        self.verify = verify
        self.timeout = float(timeout)
        self._session = requests.Session()
        self._session.headers.update({"Authorization": f"API-KEY {api_key}",
                                      "Accept": "application/json"})

    def _get(self, module: str, params: Dict[str, Any]) -> Dict[str, Any]:
        resp = self._session.get(f"{self.base_url}{API_PATH}/{module}", params=params,
                                 verify=self.verify, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def _paged(self, module: str, params: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        read = 0
        for page in range(1, self.max_pages + 1):
            body = self._get(module, {**params, "$limit": self.page_size,
                                      "$page": page, "$relationships": "true"})
            batch = body.get("hydra:member") or []
            yield from batch
            read += len(batch)
            if len(batch) < self.page_size:
                return
        log.warning("fortisoar %s: stopped at max_pages=%d (%d records read); "
                    "the source is being truncated", module, self.max_pages, read)

    def iter_alerts(self, since_epoch: Optional[float] = None) -> Iterator[Dict[str, Any]]:
        """Alerts created at/after `since_epoch` (seconds), oldest first -- ascending,
        so a watermark advanced from the last record read stays monotonic."""
        params: Dict[str, Any] = {"$orderby": "createDate"}
        if since_epoch is not None:
            # Epoch numbers make the server fail (DriverException, 400); it
            # takes an ISO date and reads it as UTC (measured 2026-11-26:
            # 2000 -> 3, 2100 -> 0, between #1 and #2 -> [#2, #3]).
            params["createDate$gte"] = datetime.fromtimestamp(
                since_epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")    # VERIFY: step 7
        yield from self._paged("alerts", params)

    def iter_incidents(self) -> Iterator[Dict[str, Any]]:
        """Every incident (full_scan: they are edited for weeks)."""
        yield from self._paged("incidents", {"$orderby": "createDate"})

    def probe(self) -> str:
        body = self._get("alerts", {"$limit": 1})
        return f"reachable ({body.get('hydra:totalItems', 0)} alerts)"

