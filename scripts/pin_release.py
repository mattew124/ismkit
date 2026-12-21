"""Maintainer tool: record sha256 digests for an ISM OSCAL release in data/releases.json.

Usage: python scripts/pin_release.py v2026.12.18 [v2026.09.4 ...]
The release is fetched from the commit the upstream tag points at, so review the digests'
provenance (compare with the GitHub tag page) before committing.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from ismkit.catalog import store

MANIFEST = Path(__file__).resolve().parent.parent / "src" / "ismkit" / "data" / "releases.json"


def main(tags: list[str]) -> int:
    transport = store.UrllibTransport()
    data = json.loads(MANIFEST.read_text("utf-8")) if MANIFEST.exists() else {"releases": {}}
    for tag in tags:
        commit = store._commit_for_tag(transport, tag)
        files = {}
        for name in store.release_files():
            files[name] = hashlib.sha256(transport.get(f"{store.RAW}/{commit}/{name}")).hexdigest()
        data["releases"][tag] = {"commit": commit, "files": files}
        print(f"pinned {tag} @ {commit}")
    data["releases"] = dict(
        sorted(data["releases"].items(), key=lambda kv: store.version_key(kv[0]))
    )
    MANIFEST.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
