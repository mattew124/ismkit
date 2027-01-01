"""System profile: the human-written facts about a system that no scan can supply.

It names the system, declares technologies that are absent (so controls that assume them are not
applicable), records scoping decisions, and holds dated statements about individual controls.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ismkit.controls import ControlIndex
from ismkit.model import Classification

# The values ASD's system security plan annex template offers.
STATUSES = (
    "Not Assessed",
    "Effective",
    "Alternate Control",
    "Not Implemented",
    "Ineffective",
    "No Visibility",
    "Not Applicable",
)
ENTITIES = (
    "Not Assessed",
    "Cloud Service Provider",
    "Outsourced Service Provider",
    "Consumer",
    "Shared",
    "Not Applicable",
)


class SystemProfileError(ValueError):
    """The system profile is unreadable or contradicts itself."""


@dataclass(frozen=True)
class Statement:
    """A person's dated judgement of one control."""

    status: str
    comment: str
    assessed_by: str
    assessed_on: dt.date
    review_by: dt.date | None = None
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class Acceptance:
    """A named person's decision to live with a control that is not met, until a date."""

    reason: str
    accepted_by: str
    accepted_on: dt.date
    expires_on: dt.date


@dataclass
class System:
    name: str
    classification: Classification
    description: str = ""
    boundary: str = ""
    owner: str = ""
    authorising_officer: str = ""
    identifier: str = ""
    absent: dict[str, str] = field(default_factory=dict)
    not_applicable: dict[str, str] = field(default_factory=dict)
    responsible_default: str = "Not Assessed"
    responsible: dict[str, str] = field(default_factory=dict)
    statements: dict[str, Statement] = field(default_factory=dict)
    accepted: dict[str, Acceptance] = field(default_factory=dict)


def _date(value: Any, where: str) -> dt.date:
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        raise SystemProfileError(f"{where}: {value!r} is not an ISO date (YYYY-MM-DD)") from None


def _text(raw: dict[str, Any], key: str, where: str) -> str:
    value = " ".join(str(raw.get(key) or "").split())
    if not value:
        raise SystemProfileError(f"{where}: missing {key}")
    return value


def _entity(value: Any, where: str) -> str:
    if value not in ENTITIES:
        raise SystemProfileError(f"{where}: {value!r} is not one of {', '.join(ENTITIES)}")
    return str(value)


def parse_system(data: Any, index: ControlIndex) -> System:
    if not isinstance(data, dict) or not isinstance(data.get("system"), dict):
        raise SystemProfileError("a system profile needs a 'system' section")
    unknown = set(data) - {
        "system",
        "absent",
        "not_applicable",
        "responsible",
        "statements",
        "accepted",
    }
    if unknown:
        raise SystemProfileError(f"unknown section(s): {', '.join(sorted(map(str, unknown)))}")
    raw = data["system"]

    def control(cid: Any, where: str) -> str:
        key = str(cid).lower()
        if key not in index.controls:
            raise SystemProfileError(f"{where}: {cid} is not an ISM control in the index")
        return key

    absent = {}
    for tech, why in (data.get("absent") or {}).items():
        if str(tech) not in index.technologies:
            raise SystemProfileError(f"absent: unknown technology {tech!r}")
        if not why:
            raise SystemProfileError(f"absent: {tech} needs a reason")
        absent[str(tech)] = " ".join(str(why).split())
    scoped: dict[str, str] = {}
    for n, item in enumerate(data.get("not_applicable") or [], 1):
        where = f"not_applicable entry {n}"
        reason = f"{_text(item, 'reason', where)} (decided by {_text(item, 'decided_by', where)})"
        for cid in item.get("controls") or []:
            scoped[control(cid, where)] = reason
    resp = data.get("responsible") or {}
    statements = {}
    for cid, item in (data.get("statements") or {}).items():
        where = f"statement {cid}"
        if item.get("status") not in STATUSES:
            raise SystemProfileError(f"{where}: status must be one of {', '.join(STATUSES)}")
        statements[control(cid, where)] = Statement(
            item["status"],
            _text(item, "comment", where),
            _text(item, "assessed_by", where),
            _date(item.get("assessed_on"), where),
            _date(item["review_by"], where) if item.get("review_by") else None,
            tuple(str(e) for e in item.get("evidence") or ()),
        )
    accepted: dict[str, Acceptance] = {}
    for n, item in enumerate(data.get("accepted") or [], 1):
        where = f"accepted entry {n}"
        entry = Acceptance(
            _text(item, "reason", where),
            _text(item, "accepted_by", where),
            _date(item.get("accepted_on"), where),
            _date(item.get("expires_on"), where),
        )
        if entry.expires_on <= entry.accepted_on:
            raise SystemProfileError(f"{where}: expires_on must be after accepted_on")
        for cid in item.get("controls") or []:
            if accepted.setdefault(control(cid, where), entry) is not entry:
                raise SystemProfileError(f"{where}: {cid} is accepted twice")
    return System(
        name=_text(raw, "name", "system"),
        classification=Classification.parse(_text(raw, "classification", "system")),
        description=" ".join(str(raw.get("description") or "").split()),
        boundary=" ".join(str(raw.get("boundary") or "").split()),
        owner=str(raw.get("owner") or ""),
        authorising_officer=str(raw.get("authorising_officer") or ""),
        identifier=str(raw.get("identifier") or ""),
        absent=absent,
        not_applicable=scoped,
        responsible_default=_entity(resp.get("default", "Not Assessed"), "responsible"),
        responsible={
            control(cid, "responsible"): _entity(v, f"responsible {cid}")
            for cid, v in (resp.get("controls") or {}).items()
        },
        statements=statements,
        accepted=accepted,
    )


def load_system(path: Path, index: ControlIndex) -> System:
    try:
        return parse_system(yaml.safe_load(path.read_text("utf-8")), index)
    except yaml.YAMLError as exc:
        raise SystemProfileError(f"{path} is not valid YAML: {exc}") from exc
    except SystemProfileError as exc:
        raise SystemProfileError(f"{path}: {exc}") from exc


def not_applicable_reason(system: System, index: ControlIndex, cid: str) -> str:
    """Why a control does not apply to this system, or an empty string when it does."""
    if cid in system.not_applicable:
        return system.not_applicable[cid]
    for tech in index.controls[cid].assumes:
        if tech in system.absent:
            return f"{index.technologies[tech]}: not present. {system.absent[tech]}"
    return ""
