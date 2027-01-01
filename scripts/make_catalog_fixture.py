"""Maintainer tool: trim a real ISM OSCAL release into the small test fixture.

Usage: python scripts/make_catalog_fixture.py <release-dir> <out-dir>

Keeps the cryptography chapter plus every control the built-in rule pack and the key
management plan traceability table name, every control the config rule pack checks, and the
controls of a few document types, prunes empty groups, and rewrites the baseline profiles to
the surviving ids. The extract is (c) Commonwealth of Australia, licensed CC BY 4.0 (see NOTICE).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from ismkit.catalog.oscal import parse_catalog
from ismkit.controls import load_index
from ismkit.kmp.build import KMP_CONTROLS
from ismkit.model import Classification
from ismkit.rules.loader import load_builtin_pack

DOCUMENTS = ("incident-response", "ssp")


def prune(groups: list[dict[str, Any]], keep: set[str]) -> list[dict[str, Any]]:
    out = []
    for g in groups:
        g = dict(g)
        controls = [c for c in g.get("controls", []) if c.get("id") in keep]
        subs = prune(g.get("groups", []), keep)
        if controls or subs:
            g["controls"], g["groups"] = controls, subs
            if not controls:
                del g["controls"]
            if not subs:
                del g["groups"]
            out.append(g)
    return out


def main(src: Path, dst: Path) -> None:
    raw = json.loads((src / "ISM_catalog.json").read_text("utf-8"))
    cat = parse_catalog(raw)
    pack = load_builtin_pack()
    keep = {c.id for ch in pack.chapters for c in cat.chapter_controls(ch)}
    keep |= pack.control_ids | set(pack.extra_controls) | set(KMP_CONTROLS)
    keep |= load_builtin_pack("config").control_ids
    keep |= {i.id for i in load_index().controls.values() if i.document in DOCUMENTS}
    keep = {k for k in keep if k in cat.controls}
    cat_raw = raw["catalog"]
    cat_raw["groups"] = prune(cat_raw["groups"], keep)
    cat_raw.pop("back-matter", None)
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "ISM_catalog.json").write_text(json.dumps(raw, indent=1) + "\n", "utf-8")
    for cls in Classification:
        name = f"ISM_{cls.profile_name}-baseline_profile.json"
        prof = json.loads((src / name).read_text("utf-8"))
        for imp in prof["profile"]["imports"]:
            for inc in imp.get("include-controls", []):
                inc["with-ids"] = [i for i in inc["with-ids"] if i in keep]
        prof["profile"].pop("back-matter", None)
        (dst / name).write_text(json.dumps(prof, indent=1) + "\n", "utf-8")
    print(f"kept {len(keep)} controls")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
