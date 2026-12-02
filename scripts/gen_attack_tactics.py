"""Regenerate `connector/adapters/attack_tactics.json` from MITRE ATT&CK.

UzCORE requires every technique in `incidents[].technical.mitre_attacks[]` to
sit under a tactic (guide §2.4.7), but most sources give technique ids only.
The tactic(s) a technique belongs to are a fact of the ATT&CK catalogue, so the
connector ships that catalogue as package data and never fetches it at runtime.

    python scripts/gen_attack_tactics.py [path-or-url-to-enterprise-attack.json]

Revoked and deprecated techniques are skipped. Output: technique id ->
tactic ids in ATT&CK kill-chain order, plus the pinned ATT&CK release it came from.
Run it again when ATT&CK publishes a release worth picking up; the diff is the
review.
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

# PINNED, not `master`. ATT&CK v18 renamed defense-evasion to "stealth" and
# added a 15th tactic (TA0112 Defense Impairment) that UzCORE's catalogue
# (Appendix B.9, 14 tactics) does not list. v17.1 is the last release whose
# tactic set matches the contract; move the pin only together with UzCORE.
RELEASE = "ATT&CK-v17.1"
SOURCE = ("https://raw.githubusercontent.com/mitre/cti/" + RELEASE.replace("&", "%26")
          + "/enterprise-attack/enterprise-attack.json")
OUT = Path(__file__).resolve().parent.parent / "connector" / "adapters" / "attack_tactics.json"

# Enterprise tactic shortnames -> ids, in matrix order (UzCORE Appendix B.9).
TACTICS = (
    ("reconnaissance", "TA0043"), ("resource-development", "TA0042"),
    ("initial-access", "TA0001"), ("execution", "TA0002"),
    ("persistence", "TA0003"), ("privilege-escalation", "TA0004"),
    ("defense-evasion", "TA0005"), ("credential-access", "TA0006"),
    ("discovery", "TA0007"), ("lateral-movement", "TA0008"),
    ("collection", "TA0009"), ("command-and-control", "TA0011"),
    ("exfiltration", "TA0010"), ("impact", "TA0040"),
)
_ORDER = {tid: i for i, (_, tid) in enumerate(TACTICS)}
_BY_SHORT = dict(TACTICS)


def _load(src: str) -> dict:
    if src.startswith("http"):
        with urllib.request.urlopen(src, timeout=120) as resp:   # noqa: S310 (fixed URL)
            return json.load(resp)
    with open(src, "r", encoding="utf-8") as fh:
        return json.load(fh)


def build(bundle: dict) -> dict:
    table: dict = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tid = next((r.get("external_id") for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not tid:
            continue
        tactics = {_BY_SHORT[p["phase_name"]] for p in obj.get("kill_chain_phases", [])
                   if p.get("kill_chain_name") == "mitre-attack"
                   and p.get("phase_name") in _BY_SHORT}
        if tactics:
            table[tid] = sorted(tactics, key=_ORDER.__getitem__)
    return {"attack_release": RELEASE,
            "techniques": dict(sorted(table.items()))}


def main(argv: list) -> int:
    doc = build(_load(argv[1] if len(argv) > 1 else SOURCE))
    OUT.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {len(doc['techniques'])} techniques ({doc['attack_release']}) to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
