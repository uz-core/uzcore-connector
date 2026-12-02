"""Shared REST client for TheHive 5.

A *network* module, not an adapter, so both TheHive adapters (`cases`,
`alerts`) can import it without importing each other -- invariant #2 forbids
adapter-to-adapter coupling, and a shared client is how two telemetries from one
source tool share their transport.

`thehive_url` is TheHive's ROOT. Everything below hangs off it and is a constant,
because the layout is the product's and not a per-deployment choice -- the same
rule as `soar/client.py`'s `CASES_PATH`.

Everything reads through ONE endpoint. TheHive 5 exposes a query *pipeline*:

    POST /api/v1/query   {"query": [{"_name": "listCase"},
                                    {"_name": "filter", ...},
                                    {"_name": "sort", ...},
                                    {"_name": "page", "from": N, "to": M}]}

Measured against 5.7.6-1 (see `labs/thehive/README.md`), and load-bearing for how
each adapter collects:

  * The server-side `_gte _createdAt` filter genuinely DISCRIMINATES -- epoch 0
    returns every case, now+1y returns none. That was checked in both directions
    on purpose: a filter that is silently ignored also answers 200 with every
    record, so "no error" proves nothing.
  * `_updatedAt` is **absent** on a record that has never been edited, so
    `_gte _updatedAt` returned 10 of 12 cases. Filtering cases on it would drop
    the never-edited ones permanently -- which is why `cases` is `full_scan`.
  * A case's observables need a `getCase|observables` traversal, one request per
    case. A flat `listObservable` does NOT carry its parent, and
    `extraData: ["observables"]` is not supported. Measured cost: ~30 ms/case.
  * API v0 is deprecated since TheHive 5.4 and is not used.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterator, List, Optional

import requests

log = logging.getLogger(__name__)

# TheHive's API layout. Properties of the product, stated once.
QUERY_PATH = "/api/v1/query"
STATUS_PATH = "/api/status"          # unauthenticated; used by probe()

# The server caps a page; asking for more is not an error but is not honoured
# either, so the client clamps rather than letting a config value lie.
MAX_PAGE = 100

# What `thehive_url` might already contain if an operator pasted a URL out of a
# browser or a previous field meaning. Trimmed back to the root rather than
# concatenated into a 404 that would look like an empty source -- the same
# reasoning as `soar/client.soar_base_url`.
_LEGACY_SUFFIXES = (QUERY_PATH, "/api/v1", "/api")


def thehive_base_url(cfg) -> str:
    """TheHive's root, from a `thehive_url` that may name something deeper.

    Trims a KNOWN suffix rather than reducing to scheme+host, so an instance
    behind a path prefix keeps its prefix. That case is real: TheHive's own
    reference compose sets `play.http.context = "/thehive"`, which puts the API
    at `<root>/thehive/api/v1/...`.
    """
    raw = (getattr(cfg, "thehive_url", "") or "").strip().rstrip("/")
    for suffix in _LEGACY_SUFFIXES:
        if raw.endswith(suffix):
            return raw[: -len(suffix)].rstrip("/")
    return raw


class TheHiveClient:
    def __init__(self, base_url: str, api_key: str, *, organisation: str = "",
                 page_size: int = 100, max_pages: int = 200,
                 verify: Any = True, timeout: float = 30.0):
        if not base_url:
            raise ValueError("thehive_url is required (set it in the admin UI)")
        if not api_key:
            raise ValueError("thehive_key is required (set it in the admin UI)")
        self.base_url = base_url.rstrip("/")
        self.page_size = max(1, min(int(page_size or MAX_PAGE), MAX_PAGE))
        self.max_pages = int(max_pages or 200)
        self.verify = verify
        self.timeout = float(timeout)
        self._session = requests.Session()
        self._session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        if organisation:
            # Scopes every request to one organisation. A TheHive can hold
            # several; a connector instance reports for exactly one org, so
            # reading them all would attribute another organisation's cases to
            # this one's credential.
            self._session.headers["X-Organisation"] = organisation

    # --- transport -----------------------------------------------------------

    def query(self, operations: List[Dict[str, Any]], *, name: str = "connector") -> Any:
        resp = self._session.post(f"{self.base_url}{QUERY_PATH}?name={name}",
                                  json={"query": operations},
                                  verify=self.verify, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json() if resp.content else []

    def _paged(self, operations: List[Dict[str, Any]], *,
               name: str) -> Iterator[Dict[str, Any]]:
        """Walk a list pipeline page by page.

        Warns on exhausting `max_pages` rather than truncating silently: a
        source that quietly stops halfway is indistinguishable from a source
        with less data, and the only symptom is findings that never arrive.
        """
        start = 0
        for page in range(self.max_pages):
            ops = [*operations, {"_name": "page", "from": start,
                                 "to": start + self.page_size}]
            batch = self.query(ops, name=name)
            if not isinstance(batch, list) or not batch:
                return
            for item in batch:
                yield item
            if len(batch) < self.page_size:
                return
            start += self.page_size
        log.warning("thehive %s: stopped at max_pages=%d (%d records read); "
                    "raise max_pages or the source is being truncated",
                    name, self.max_pages, start)

    # --- reads ---------------------------------------------------------------

    def iter_cases(self) -> Iterator[Dict[str, Any]]:
        """Every case, newest first.

        No date filter, deliberately. Cases are mutable and `_updatedAt` does not
        exist on one that has never been edited, so any `since` filter drops
        exactly the records the lifecycle model exists to report -- invariant #7.
        Cases are few; correctness wins.
        """
        yield from self._paged(
            [{"_name": "listCase"},
             {"_name": "sort", "_fields": [{"_createdAt": "desc"}]}],
            name="listCase")

    def iter_alerts(self, since_ms: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        """Alerts at or after `since_ms`, oldest first.

        Alerts are append-only and the server-side filter was proven to
        discriminate, so unlike cases this one really is incremental. Sorted
        ASCENDING so a watermark advanced from the last record read is monotonic
        even if the page walk stops early.
        """
        ops: List[Dict[str, Any]] = [{"_name": "listAlert"}]
        if since_ms is not None:
            ops.append({"_name": "filter",
                        "_gte": {"_field": "date", "_value": int(since_ms)}})
        ops.append({"_name": "sort", "_fields": [{"date": "asc"}]})
        yield from self._paged(ops, name="listAlert")

    def case_observables(self, case_id: str, limit: int = 500) -> List[Dict[str, Any]]:
        """One case's observables. One request; see the module docstring for why
        this fan-out cannot be avoided."""
        return self.query([{"_name": "getCase", "idOrName": str(case_id)},
                           {"_name": "observables"},
                           {"_name": "page", "from": 0, "to": int(limit)}],
                          name="caseObservables") or []

    def alert_observables(self, alert_id: str, limit: int = 200) -> List[Dict[str, Any]]:
        """One alert's observables -- where TheHive keeps the affected host,
        which UzCORE requires as `device.hostname`. One request per alert, made
        only for alerts whose `observableCount` says there is something to read."""
        return self.query([{"_name": "getAlert", "idOrName": str(alert_id)},
                           {"_name": "observables"},
                           {"_name": "page", "from": 0, "to": int(limit)}],
                          name="alertObservables") or []

    def case_alerts(self, case_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        """The alerts imported into one case."""
        return self.query([{"_name": "getCase", "idOrName": str(case_id)},
                           {"_name": "alerts"},
                           {"_name": "page", "from": 0, "to": int(limit)}],
                          name="caseAlerts") or []

    def status(self) -> Dict[str, Any]:
        """ONE bounded request against the unauthenticated status endpoint."""
        resp = self._session.get(f"{self.base_url}{STATUS_PATH}",
                                 verify=self.verify, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()
