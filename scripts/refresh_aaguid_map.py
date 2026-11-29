# Copyright (c) 2026, Frappe Passkeys Contributors
# License: MIT. See LICENSE

"""Refresh passkeys/public/aaguid-map.json from upstream's combined_aaguid.json (docs/aaguid-map.md).

Run from the repo root with any Python 3.10+; it needs only the standard library. An optional
upstream commit argument rebuilds that commit's snapshot instead of the newest one."""

import json
import re
import sys
import urllib.request
from pathlib import Path

UPSTREAM = "passkeydeveloper/passkey-authenticator-aaguids"
SNAPSHOT = Path("passkeys/public/aaguid-map.json")
MAX_NAME = 120


def display_name(raw: str) -> str:
	name = raw.strip()
	url = re.search(r"https?://", name)
	if url:
		name = name[: url.start()].rstrip(" .,;:-")
	if len(name) > MAX_NAME:
		name = name[: MAX_NAME - 1].rsplit(" ", 1)[0].rstrip(" .,;:-") + "…"
	return name


def get_json(url: str):
	with urllib.request.urlopen(url, timeout=60) as response:
		return json.load(response)


def main(ref: str | None = None) -> None:
	commits = f"https://api.github.com/repos/{UPSTREAM}/commits"
	ref = ref or get_json(f"{commits}?path=combined_aaguid.json&per_page=1")[0]["sha"]
	# Read the content at the resolved commit, so upstream_ref is the commit the names came from.
	commit = get_json(f"{commits}/{ref}")
	source = get_json(f"https://raw.githubusercontent.com/{UPSTREAM}/{commit['sha']}/combined_aaguid.json")
	names = {}
	for key, value in source.items():
		name = display_name(value.get("name") or "")
		if name:
			names[key.lower()] = name
	snapshot = {
		"_meta": {
			"source": f"https://github.com/{UPSTREAM} (combined_aaguid.json)",
			"license": "MIT (upstream repository license)",
			"upstream_ref": commit["sha"],
			"upstream_date": commit["commit"]["committer"]["date"][:10],
			"entries": len(names),
			"refresh": "see docs/aaguid-map.md",
		},
		**dict(sorted(names.items())),
	}
	SNAPSHOT.write_text(json.dumps(snapshot, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
	print(
		f"Wrote {len(names)} entries from upstream {commit['sha'][:7]} ({snapshot['_meta']['upstream_date']})."
	)


if __name__ == "__main__":
	main(*sys.argv[1:2])
