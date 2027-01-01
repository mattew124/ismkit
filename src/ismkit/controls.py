"""Control index: whether each ISM control is technical or procedural, and how it is evidenced.

The ISM does not classify its controls this way, so the index (``data/controls/controls.yaml``) is
a reviewed human judgement. ``check_index`` compares it with a catalog release: every control must
be classified, and a control whose wording changed since review is reported.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from ismkit.catalog.oscal import Catalog, Control
from ismkit.model import Classification
from ismkit.rules.review import statement_digest

TYPES = ("technical", "procedural")
VERIFY = ("configuration", "document", "record", "inspection")


class ControlIndexError(ValueError):
    """The shipped control index is inconsistent."""


@dataclass(frozen=True)
class ControlInfo:
    id: str
    type: str
    verify: str
    document: str
    assumes: tuple[str, ...] = ()


@dataclass(frozen=True)
class DocumentType:
    id: str
    title: str
    kind: str
    required_by: tuple[str, ...]
    sections: tuple[str, ...]


@dataclass(frozen=True)
class ControlIndex:
    reviewed_against: tuple[str, ...]
    controls: dict[str, ControlInfo]
    documents: dict[str, DocumentType]
    technologies: dict[str, str]
    pins: dict[str, str] = field(default_factory=dict)

    def select(
        self,
        catalog: Catalog,
        classification: Classification | None = None,
        *,
        type_: str | None = None,
        document: str | None = None,
        verify: str | None = None,
    ) -> list[tuple[Control, ControlInfo]]:
        """Controls in catalog order, optionally limited to a baseline, type or document."""
        baseline = catalog.baseline(classification) if classification else None
        out = []
        for c in catalog.controls.values():
            info = self.controls.get(c.id)
            if info is None or (baseline is not None and c.id not in baseline):
                continue
            if type_ and info.type != type_:
                continue
            if document and info.document != document:
                continue
            if verify and info.verify != verify:
                continue
            out.append((c, info))
        return out


def parse_index(
    controls: dict[str, Any],
    documents: dict[str, Any],
    technologies: dict[str, Any],
    pins: dict[str, Any] | None = None,
) -> ControlIndex:
    techs = {str(k): str(v) for k, v in technologies["technologies"].items()}
    docs = {
        str(k): DocumentType(
            str(k),
            str(v["title"]),
            str(v["kind"]),
            tuple(v.get("required_by") or ()),
            tuple(str(s) for s in v["sections"]),
        )
        for k, v in documents["documents"].items()
    }
    infos: dict[str, ControlInfo] = {}
    for cid, raw in controls["controls"].items():
        info = ControlInfo(
            str(cid), raw["type"], raw["verify"], raw["document"], tuple(raw.get("assumes") or ())
        )
        if info.type not in TYPES or info.verify not in VERIFY:
            raise ControlIndexError(f"{cid}: bad type or verify value")
        if (info.type == "technical") != (info.verify == "configuration"):
            raise ControlIndexError(
                f"{cid}: technical controls are verified by configuration, only"
            )
        if info.document not in docs:
            raise ControlIndexError(f"{cid}: unknown document type {info.document!r}")
        for tech in info.assumes:
            if tech not in techs:
                raise ControlIndexError(f"{cid}: unknown technology {tech!r}")
        infos[info.id] = info
    for doc in docs.values():
        for cid in doc.required_by:
            if cid not in infos:
                raise ControlIndexError(f"document {doc.id}: unknown control {cid}")
    return ControlIndex(
        tuple(str(v) for v in controls["index"]["reviewed_against"]),
        infos,
        docs,
        techs,
        dict((pins or {}).get("controls", {})),
    )


@lru_cache(maxsize=1)
def load_index() -> ControlIndex:
    base = resources.files("ismkit").joinpath("data/controls")

    def y(name: str) -> dict[str, Any]:
        data: dict[str, Any] = yaml.safe_load(base.joinpath(name).read_text("utf-8"))
        return data

    pins = json.loads(base.joinpath("controls.pins.json").read_text("utf-8"))
    return parse_index(y("controls.yaml"), y("documents.yaml"), y("technologies.yaml"), pins)


def check_index(index: ControlIndex, catalog: Catalog) -> list[str]:
    """Differences between the index and a (full) catalog release. Empty means it is current."""
    problems = []
    for cid, control in catalog.controls.items():
        if cid not in index.controls:
            problems.append(f"{cid}: not classified (new in ISM {catalog.version}?)")
        elif index.pins.get(cid) != statement_digest(control.statement):
            problems.append(f"{cid}: statement changed since the index was reviewed")
    problems += [
        f"{cid}: classified, but no longer in ISM {catalog.version}"
        for cid in index.controls
        if cid not in catalog.controls
    ]
    return problems


def make_index_pins(catalog: Catalog) -> dict[str, Any]:
    return {
        "release": catalog.version,
        "controls": {c.id: statement_digest(c.statement) for c in catalog.controls.values()},
    }
