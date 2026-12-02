"""Compare the vendored UzCORE schemas with the ones the platform publishes.

The contract lives at https://rakhmatillo.github.io/uzcore-docs/ -- the guide
and three JSON Schemas per release. `tests/test_uzcore_contract.py` pins the
vendored copies to a release by SHA-256 (tests make no network calls); this is
the network half: it fetches a release and says whether anything moved.

    python scripts/uzcore_schema_check.py                 # the pinned release
    python scripts/uzcore_schema_check.py --version 1.0.2

Read-only. Exit 0 when every file matches, 1 otherwise. To adopt a new
release, copy the published files over `connector/schemas/uzcore.*` and
update `PUBLISHED_SHA256` / `SOURCE_URL` in the contract test together.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

SITE = "https://rakhmatillo.github.io/uzcore-docs/schemas"
PINNED = "1.2.0"
SCHEMAS = Path(__file__).resolve().parent.parent / "connector" / "schemas"
FILES = ("alert", "incident-report", "asset-inventory")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", default=PINNED, help=f"release to compare (default {PINNED})")
    args = ap.parse_args()

    ok = True
    for name in FILES:
        url = f"{SITE}/{args.version}/{name}.schema.json"
        with urllib.request.urlopen(url, timeout=30) as resp:
            published = resp.read()
        vendored = (SCHEMAS / f"uzcore.{name}.schema.json").read_bytes()
        same = published == vendored
        ok &= same
        print(f"{'OK  ' if same else 'DIFF'} {name}.schema.json  "
              f"published={hashlib.sha256(published).hexdigest()[:12]}  "
              f"vendored={hashlib.sha256(vendored).hexdigest()[:12]}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
