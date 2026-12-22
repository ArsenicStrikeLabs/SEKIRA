#!/usr/bin/env python3
"""Build the bundled ATT&CK technique catalog from MITRE ATT&CK STIX data.

Usage:
    python build_attack_catalog.py /path/to/enterprise-attack.json \
        src/sekira_core/data/attack_techniques.json

Only the 14 canonical tactics fixed by docs/dev/architecture/kill-chain.md are kept.
The generated JSON is committed so runtime and migrations need no network
access.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

TACTIC_MAP: dict[str, tuple[str, str]] = {
    "reconnaissance": ("TA0043", "Reconnaissance"),
    "resource-development": ("TA0042", "Resource Development"),
    "initial-access": ("TA0001", "Initial Access"),
    "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"),
    "privilege-escalation": ("TA0004", "Privilege Escalation"),
    "defense-evasion": ("TA0005", "Defense Evasion"),
    "credential-access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"),
    "lateral-movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"),
    "command-and-control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"),
    "impact": ("TA0040", "Impact"),
}


def build(stix_path: Path) -> dict[str, object]:
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    rows: dict[tuple[str, str], dict[str, object]] = {}
    for obj in bundle["objects"]:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        refs = [
            ref
            for ref in obj.get("external_references", [])
            if ref.get("source_name") == "mitre-attack"
            and str(ref.get("external_id", "")).startswith("T")
        ]
        if not refs:
            continue
        ref = refs[0]
        technique = str(ref["external_id"])
        url = (
            ref.get("url") or f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"
        )
        parent = technique.split(".")[0] if "." in technique else None
        tactic_names = [
            entry["phase_name"]
            for entry in obj.get("kill_chain_phases", [])
            if entry.get("kill_chain_name") == "mitre-attack"
        ]
        for tactic_name in sorted(set(tactic_names)):
            if tactic_name not in TACTIC_MAP:
                continue
            tactic_id, _ = TACTIC_MAP[tactic_name]
            key = (tactic_id, technique)
            rows[key] = {
                "tactic": tactic_id,
                "technique": technique,
                "name": str(obj["name"]),
                "parent": parent,
                "url": str(url),
            }

    ordered = sorted(rows.values(), key=lambda row: (str(row["tactic"]), str(row["technique"])))
    return {
        "source": "https://github.com/mitre-attack/attack-stix-data",
        "source_file": "enterprise-attack/enterprise-attack-16.1.json",
        "attack_version": "16.1",
        "license": "MITRE ATT&CK is a trademark of The MITRE Corporation; see https://attack.mitre.org/resources/terms-of-use/",
        "tactics": [
            {"tactic": tactic_id, "name": name}
            for _, (tactic_id, name) in sorted(TACTIC_MAP.items(), key=lambda item: item[1][0])
        ],
        "techniques": ordered,
    }


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    output = build(Path(sys.argv[1]))
    destination = Path(sys.argv[2])
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(output['techniques'])} technique rows to {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
