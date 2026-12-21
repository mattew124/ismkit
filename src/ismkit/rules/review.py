"""Keep rule packs honest against the ISM release they are used with."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ismkit.catalog.oscal import Catalog
from ismkit.catalog.store import version_key
from ismkit.rules.loader import RulePack


def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def statement_digest(statement: str) -> str:
    return hashlib.sha256(_squash(statement).encode("utf-8")).hexdigest()[:16]


def make_pins(pack: RulePack, catalog: Catalog) -> dict[str, Any]:
    """Record which control wording each rule was reviewed against."""
    controls = {}
    for cid in sorted(pack.control_ids | set(pack.extra_controls)):
        c = catalog.controls.get(cid)
        if c:
            controls[cid] = {"revision": c.revision, "digest": statement_digest(c.statement)}
    return {"release": catalog.version, "controls": controls}


def check_pack(pack: RulePack, catalog: Catalog) -> list[str]:
    """Return human-readable problems; an empty list means the pack matches this release."""
    problems: list[str] = []
    if pack.reviewed_against and max(map(version_key, pack.reviewed_against)) < version_key(
        catalog.version
    ):
        problems.append(
            f"ISM release {catalog.version} is newer than the newest release this rule pack "
            f"was reviewed against ({max(pack.reviewed_against, key=version_key)}); review the "
            "cryptography controls before relying on the result."
        )
    for rule in pack.rules:
        control = catalog.controls.get(rule.control)
        if control is None:
            problems.append(f"rule {rule.id}: control {rule.control} no longer exists")
            continue
        if rule.excerpt and _squash(rule.excerpt) not in _squash(control.statement):
            problems.append(
                f"rule {rule.id}: excerpt no longer found in {rule.control} (wording changed)"
            )
    pins = pack.pins.get("controls", {})
    for cid, pin in sorted(pins.items()):
        control = catalog.controls.get(cid)
        if control is None:
            problems.append(f"{cid}: pinned control no longer exists")
        elif pin.get("digest") != statement_digest(control.statement):
            problems.append(
                f"{cid}: statement changed since review (revision {pin.get('revision')} "
                f"to {control.revision})"
            )
    for cid in sorted(pack.control_ids | set(pack.extra_controls)):
        if cid not in catalog.controls:
            problems.append(f"{cid}: referenced by the rule pack but absent from the catalog")
    return sorted(set(problems))


def dump_pins(pins: dict[str, Any]) -> str:
    return json.dumps(pins, indent=2, sort_keys=True) + "\n"
