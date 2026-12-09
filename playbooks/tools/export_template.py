#!/usr/bin/env python3
"""Turn a playbook you built in Sekoia into a template file for this repository.

1. Open the playbook in Sekoia. Its UUID is the last part of the address: .../playbooks/<uuid>
2. Run:
       SEKOIA_API_KEY=<key> python playbooks/tools/export_template.py <playbook_uuid> <file_name>.json

The API key needs the "View playbooks" permission. Outside FRA1, pass the API URL of your
region with --base-url:
    FRA1 https://api.sekoia.io          FRA2 https://api.fra2.sekoia.io/api
    MCO1 https://api.mco1.sekoia.io/api UAE1 https://api.uae1.sekoia.io/api
    USA1 https://api.usa1.sekoia.io     SGP1 https://api.sgp1.sekoia.io

The script reads the playbook with GET /v1/symphony/playbooks/{uuid}, keeps its nodes, and removes
the accounts of your community (module and trigger configurations), as the platform does when it
turns a playbook into a template. The file gets a new random UUID.
Only the standard library is used.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
# The attributes the platform removes when it turns a playbook into a template
CONFIGURATION_KEYS = (
    "module_configuration_uuid",
    "module_configuration_uuids",
    "trigger_configuration_uuid",
    "trigger_configuration_uuids",
)


def fetch_playbook(base_url: str, playbook_uuid: str, api_key: str) -> dict:
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/v1/symphony/playbooks/{playbook_uuid}",
        headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def to_template(playbook: dict) -> dict:
    nodes = (playbook.get("content") or {}).get("nodes") or {}
    for node in nodes.values():
        for key in CONFIGURATION_KEYS:
            node.pop(key, None)
    return {
        "uuid": str(uuid.uuid4()),
        "name": (playbook.get("name") or "").strip(),
        "description": (playbook.get("description") or "").strip(),
        "tags": [],
        "nodes": nodes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("playbook_uuid", help="UUID of the playbook, from its address in Sekoia")
    parser.add_argument("file_name", help="File to write under playbooks/templates/, e.g. enrich_alert_with_x.json")
    parser.add_argument("--base-url", default="https://api.sekoia.io", help="API URL of your region (default: FRA1)")
    args = parser.parse_args()

    api_key = os.environ.get("SEKOIA_API_KEY")
    if not api_key:
        print('Set SEKOIA_API_KEY to an API key with the "View playbooks" permission.')
        return 2
    name = Path(args.file_name).name
    if not name.endswith(".json") or name != name.lower() or " " in name:
        print("Use a lower case file name with underscores, ending in .json (e.g. enrich_alert_with_x.json).")
        return 2
    target = TEMPLATES_DIR / name
    if target.exists():
        print(f"{target} already exists. Edit it, or choose another name.")
        return 2

    try:
        playbook = fetch_playbook(args.base_url, args.playbook_uuid, api_key)
    except urllib.error.HTTPError as error:
        print(f"The API answered {error.code} for playbook {args.playbook_uuid}: {error.reason}")
        return 1
    except urllib.error.URLError as error:
        print(f"Cannot reach {args.base_url}: {error.reason}")
        return 1

    template = to_template(playbook)
    if not template["nodes"]:
        print("The playbook has no nodes: check the UUID.")
        return 1
    target.write_text(json.dumps(template, indent=4, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {target.relative_to(TEMPLATES_DIR.parents[1])}.")
    print("Next: write the description (what the playbook does and what it needs), add tags, then run")
    print("  python playbooks/tools/check_templates.py --automation-library <path>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
