"""Shared REST client for the organization's SOAR.

A *network* module, not an adapter, so both SOAR adapters (`soar_adapter` for
cases, `soar_alert_adapter` for detections) can import it without importing each
other -- the same shape as `copilot_client.py`. Invariant #2 forbids adapter to
adapter coupling; a shared client module is how two telemetries from one source
tool share their transport.

`soar_url` is the SOAR's ROOT; the two endpoint paths below are constants. Both
answer the same envelope:

    GET <root><path>?limit=N[&cursor=...]  ->  {items: [...], next_cursor, has_more}

with one important asymmetry, verified against the live deployment on
2026-08-19 and load-bearing for how each adapter collects:

  * `/api/organization/cases`  accepts NO date filter. Unknown query params are
    silently ignored, so the case adapter must scan every page and filter
    client-side.
  * `/api/organization/alerts` DOES honour `created_after` server-side
    (19,685 alerts -> 1,351 for a July cutoff -> 0 for August). That is the only
    reason the alert path scales: there are ~20k alerts and 13 cases.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, Optional

import requests

log = logging.getLogger(__name__)


# The SOAR's API layout, which is a property of the product and not of any one
# deployment -- so it is stated once, here, rather than assembled from operator
# input in two adapters. `soar_url` is the ROOT; these are what hang off it.
CASES_PATH = "/api/organization/cases/detailed"
ALERTS_PATH = "/api/organization/alerts"

# What `soar_url` used to mean. `soar_base_url` trims any of these back off,
# longest first, so a value written when the field WAS the case endpoint keeps
# working -- see its docstring for why that cannot be a migration.
_LEGACY_SUFFIXES = (CASES_PATH, "/api/organization/cases", ALERTS_PATH)


def soar_base_url(cfg) -> str:
    """The SOAR root, from a `soar_url` that may still name an endpoint.

    This field used to BE the case endpoint. A stored connector row could be
    migrated. A value that predates the store -- or one an operator pastes
    straight out of a browser -- is trimmed back to its root rather than
    concatenated into a 404 that would look like an empty source.

    Trims a KNOWN suffix rather than reducing to scheme+host, so a SOAR behind a
    path prefix (`https://host/soar/api/organization/cases`) keeps its prefix.
    """
    raw = (getattr(cfg, "soar_url", "") or "").strip().rstrip("/")
    for suffix in _LEGACY_SUFFIXES:
        if raw.endswith(suffix):
            return raw[: -len(suffix)].rstrip("/")
    return raw


def iso_utc(value: Any) -> Optional[str]:
    """Normalize a watermark to strict ISO-8601 UTC for `created_after`.

    This is a guard, not a formality. `created_after=garbage` answers **HTTP 200
    with zero items** and `total_estimate: null` -- so a malformed watermark
    would report nothing at all, silently, forever (invariant #7). Returning
    None lets the caller refuse to send a filter it cannot trust rather than
    quietly collecting an empty result set.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            log.warning("unparseable SOAR watermark %r; collecting without a "
                        "created_after filter rather than risking an empty read", value)
            return None
    else:
        return None
    if dt.tzinfo is None:
        # Callers hand us a watermark taken from `created_at`, which the SOAR
        # reports in real UTC. A naive value here means someone passed --since
        # without an offset; UTC is the honest reading of the field it filters.
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class SoarClient:
    """Thin REST client for one SOAR list endpoint.

    The API pages with `?limit=N&cursor=<next_cursor>` and orders by created_at
    DESC. `base_url` is the full endpoint (the cases path or the alerts path),
    not a root.
    """

    def __init__(self, base_url: str, api_key: str, page_size: int = 100,
                 max_pages: int = 200, verify: bool | str = True, timeout: float = 30.0):
        if not base_url:
            raise ValueError("this connector has no URL -- set it in the admin UI "
                             "(Connectors -> URL), as the SOAR's base address")
        if not api_key:
            raise ValueError("this connector has no API token -- set it in the admin "
                             "UI (Connectors -> API token)")
        self.base_url = base_url.rstrip("/")
        self.page_size = int(page_size)
        self.max_pages = int(max_pages)
        self.timeout = timeout
        self._session = requests.Session()
        # Bearer token toward the *source tool*. Never logged.
        self._session.headers.update({"Authorization": f"Bearer {api_key}",
                                      "Accept": "application/json"})
        self._session.verify = verify

    def iter_items(self, **filters: Any) -> Iterator[Dict[str, Any]]:
        """Yield every item, following the cursor.

        `filters` are extra query params sent on every page (the alert path uses
        `created_after`). They are re-sent with each cursor page because the
        cursor encodes position, not the predicate.
        """
        extra = {k: v for k, v in filters.items() if v not in (None, "")}
        params: Dict[str, Any] = {"limit": self.page_size, **extra}
        read = 0
        for page in range(self.max_pages):
            try:
                resp = self._session.get(self.base_url, params=params, timeout=self.timeout)
            except (requests.Timeout, requests.ConnectionError) as exc:
                # The case scan is all-or-nothing, so one slow page costs every
                # case, every cycle -- and `/cases/detailed` pages are heavy
                # (each embeds up to 50 alerts' raw payloads). A bare ReadTimeout
                # names none of that; say where it stopped and what to change.
                # Same exception type, so callers catching RequestException
                # (scripts/soar_discover.py) still do.
                raise type(exc)(
                    f"{self.base_url} page {page + 1} failed after {read} item(s) "
                    f"({type(exc).__name__}, timeout={self.timeout}s, "
                    f"page size={self.page_size}): raise 'Request timeout' or lower "
                    f"'Page size' on this connector") from exc
            resp.raise_for_status()
            try:
                data = resp.json()
            except ValueError:
                # A 200 that is not JSON almost always means the URL points at
                # the SOAR's web UI rather than its API -- the root returns an
                # HTML page. The bare JSONDecodeError ("Expecting value: line 1
                # column 1") tells an operator nothing, so say what was asked
                # for and what came back.
                preview = resp.text[:120].replace("\n", " ").strip()
                raise ValueError(
                    f"{self.base_url} returned {resp.headers.get('Content-Type', 'no content-type')}, "
                    f"not JSON -- is this the API endpoint rather than the web UI? "
                    f"First bytes: {preview!r}") from None
            for item in data.get("items") or []:
                if isinstance(item, dict):
                    read += 1
                    yield item
            cursor = data.get("next_cursor")
            if not data.get("has_more") or not cursor:
                return
            params = {"limit": self.page_size, "cursor": cursor, **extra}
        # Loud on purpose: silent truncation here means findings the operator
        # believes were reported never existed. 200 pages x 100 is ~20k, and the
        # live alert store already holds 19,685 -- a backfill sits right on it.
        log.warning("STOPPED paging %s after max_pages=%d (%d items/page): the source "
                    "has more data than this run collected. Raise soar_max_pages.",
                    self.base_url, self.max_pages, self.page_size)

    def iter_cases(self) -> Iterator[Dict[str, Any]]:
        """Every case. Kept as a named alias: the case endpoint takes no filters,
        and `scripts/soar_discover.py` plus the case tests call this by name."""
        return self.iter_items()

    def iter_alerts(self, created_after: Optional[str] = None,
                    created_before: Optional[str] = None) -> Iterator[Dict[str, Any]]:
        """Alerts newest-first, optionally bounded server-side on either side.

        Both bounds are real filters (verified 2026-08-19: `created_after` cuts
        19,685 -> 1,351 for a July cutoff, `created_before` -> 19,163). Together
        they are what lets the adapter both catch up on new alerts and walk the
        history backwards without ever needing a --since from the operator.

        An unparseable bound yields no filter rather than an empty read -- see
        `iso_utc`.
        """
        return self.iter_items(created_after=iso_utc(created_after),
                               created_before=iso_utc(created_before))
