"""Light-weight parser for the ISM's OSCAL catalog and baseline profiles.

Only the parts of OSCAL that ismkit needs are modelled (plain JSON, no OSCAL library):
controls, their statements, group paths, applicability and revision properties, and the
set of control ids each classification baseline profile includes.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ismkit.model import Classification

CATALOG_FILE = "ISM_catalog.json"


class CatalogError(Exception):
    """The catalog or profile could not be understood."""


@dataclass(frozen=True)
class Control:
    id: str
    statement: str
    group_path: tuple[str, ...]
    applicability: frozenset[str]
    revision: str = ""
    updated: str = ""

    @property
    def group(self) -> str:
        return " / ".join(self.group_path)

    @property
    def chapter(self) -> str:
        return self.group_path[0] if self.group_path else ""


@dataclass
class Catalog:
    version: str
    published: str
    oscal_version: str
    controls: dict[str, Control]
    baselines: dict[Classification, frozenset[str]] = field(default_factory=dict)

    def baseline(self, classification: Classification) -> frozenset[str]:
        """Control ids in the baseline for a classification.

        Uses the official baseline profile when it was loaded, otherwise the applicability
        properties carried by the catalog (the two agree in every release checked).
        """
        if classification in self.baselines:
            return self.baselines[classification]
        code = classification.value
        return frozenset(c.id for c in self.controls.values() if code in c.applicability)

    def chapter_controls(self, chapter: str) -> list[Control]:
        return [c for c in self.controls.values() if c.chapter == chapter]


def _prop(props: list[dict[str, Any]], name: str) -> list[str]:
    return [str(p["value"]) for p in props if p.get("name") == name and "value" in p]


def _walk(
    groups: list[dict[str, Any]], path: tuple[str, ...]
) -> Iterator[tuple[tuple[str, ...], dict[str, Any]]]:
    for group in groups:
        here = (*path, str(group.get("title", "")))
        for control in group.get("controls", []):
            yield here, control
        yield from _walk(group.get("groups", []), here)


def _statement(control: dict[str, Any]) -> str:
    parts = control.get("parts", [])
    chosen = [p for p in parts if p.get("name") == "statement"] or parts
    return "\n".join(str(p.get("prose", "")) for p in chosen).strip()


def parse_catalog(data: dict[str, Any]) -> Catalog:
    try:
        cat = data["catalog"]
        meta = cat["metadata"]
        groups = cat["groups"]
    except (KeyError, TypeError) as exc:
        raise CatalogError("not an OSCAL catalog (missing catalog/metadata/groups)") from exc
    controls: dict[str, Control] = {}
    for path, raw in _walk(groups, ()):
        cid = raw.get("id")
        if not isinstance(cid, str):
            continue
        props = raw.get("props", [])
        controls[cid] = Control(
            id=cid,
            statement=_statement(raw),
            group_path=path,
            applicability=frozenset(_prop(props, "applicability")),
            revision=(_prop(props, "revision") or [""])[0],
            updated=(_prop(props, "updated") or [""])[0],
        )
    if not controls:
        raise CatalogError("catalog contains no controls")
    return Catalog(
        version=str(meta.get("version", "")),
        published=str(meta.get("published", "")),
        oscal_version=str(meta.get("oscal-version", "")),
        controls=controls,
    )


def parse_profile(data: dict[str, Any]) -> frozenset[str]:
    """Return the control ids a baseline profile includes."""
    try:
        imports = data["profile"]["imports"]
    except (KeyError, TypeError) as exc:
        raise CatalogError("not an OSCAL profile (missing profile/imports)") from exc
    ids: set[str] = set()
    for imp in imports:
        for include in imp.get("include-controls", []):
            ids.update(str(i) for i in include.get("with-ids", []))
    if not ids:
        raise CatalogError("profile includes no controls")
    return frozenset(ids)


def profile_filename(classification: Classification) -> str:
    return f"ISM_{classification.profile_name}-baseline_profile.json"


def load_catalog(directory: Path, *, profiles: bool = True) -> Catalog:
    """Load ``ISM_catalog.json`` (and any baseline profiles present) from a directory."""
    path = directory / CATALOG_FILE
    if not path.is_file():
        raise CatalogError(f"{path} not found")
    try:
        catalog = parse_catalog(json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError as exc:
        raise CatalogError(f"{path} is not valid JSON: {exc}") from exc
    if profiles:
        for cls in Classification:
            ppath = directory / profile_filename(cls)
            if ppath.is_file():
                try:
                    catalog.baselines[cls] = parse_profile(json.loads(ppath.read_text("utf-8")))
                except json.JSONDecodeError as exc:
                    raise CatalogError(f"{ppath} is not valid JSON: {exc}") from exc
    return catalog
