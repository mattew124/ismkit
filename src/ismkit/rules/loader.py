"""Load and validate YAML rule packs."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

OUTCOMES = {
    "approved",
    "approved-with-conditions",
    "not-approved",
    "manual-review",
    "not-applicable",
}
SUBJECTS = {"algorithm", "protocol", "cipher-suite", "ike-transform", "certificate", "inventory"}


class RulePackError(Exception):
    """A rule pack is malformed."""


@dataclass(frozen=True)
class Case:
    when: dict[str, Any]
    outcome: str
    message: str = ""
    advisory: str = ""
    sunset: str | None = None


@dataclass(frozen=True)
class Rule:
    id: str
    control: str
    subjects: tuple[str, ...]
    select: dict[str, Any]
    cases: tuple[Case, ...]
    excerpt: str = ""


@dataclass
class RulePack:
    id: str
    title: str
    version: str
    reviewed_against: list[str]
    chapters: list[str]
    extra_controls: list[str]
    manual: dict[str, str]
    rules: list[Rule]
    pins: dict[str, Any] = field(default_factory=dict)

    @property
    def control_ids(self) -> set[str]:
        return {r.control for r in self.rules} | set(self.manual)


def _case(raw: dict[str, Any], rule_id: str) -> Case:
    outcome = raw.get("outcome")
    if outcome not in OUTCOMES:
        raise RulePackError(f"rule {rule_id}: unknown outcome {outcome!r}")
    sunset = raw.get("sunset")
    return Case(
        when=raw.get("when") or {},
        outcome=outcome,
        message=str(raw.get("message", "")),
        advisory=str(raw.get("advisory", "")),
        sunset=str(sunset) if sunset else None,
    )


def parse_pack(data: dict[str, Any], pins: dict[str, Any] | None = None) -> RulePack:
    try:
        meta = data["pack"]
        raw_rules = data["rules"]
    except (KeyError, TypeError) as exc:
        raise RulePackError("rule pack needs 'pack' and 'rules' sections") from exc
    rules: list[Rule] = []
    seen: set[str] = set()
    for raw in raw_rules:
        rid = str(raw.get("id", ""))
        if not rid or rid in seen:
            raise RulePackError(f"missing or duplicate rule id {rid!r}")
        seen.add(rid)
        subj = raw.get("subject")
        subjects = tuple(subj) if isinstance(subj, list) else (subj,)
        if not subjects or any(s not in SUBJECTS for s in subjects):
            raise RulePackError(f"rule {rid}: bad subject {subj!r}")
        if not str(raw.get("control", "")).startswith("ism-"):
            raise RulePackError(f"rule {rid}: control must be an ISM id like ism-1234")
        cases = tuple(_case(c, rid) for c in raw.get("cases", []))
        if not cases:
            raise RulePackError(f"rule {rid}: no cases")
        rules.append(
            Rule(
                rid,
                raw["control"],
                subjects,
                raw.get("select") or {},
                cases,
                str(raw.get("excerpt", "")),
            )
        )
    return RulePack(
        id=str(meta["id"]),
        title=str(meta.get("title", "")),
        version=str(meta.get("version", "")),
        reviewed_against=[str(v) for v in meta.get("reviewed_against", [])],
        chapters=list(meta.get("chapters", [])),
        extra_controls=list(data.get("extra_controls", [])),
        manual={str(k): str(v) for k, v in (data.get("manual") or {}).items()},
        rules=rules,
        pins=pins or {},
    )


def load_pack(path: Path, pins_path: Path | None = None) -> RulePack:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RulePackError(f"cannot load rule pack {path}: {exc}") from exc
    pins: dict[str, Any] = {}
    pp = pins_path or path.with_suffix(".pins.json")
    if pp.is_file():
        pins = json.loads(pp.read_text(encoding="utf-8"))
    return parse_pack(data, pins)


def load_builtin_pack() -> RulePack:
    base = resources.files("ismkit").joinpath("data/rules")
    data = yaml.safe_load(base.joinpath("crypto.yaml").read_text("utf-8"))
    pins_res = base.joinpath("crypto.pins.json")
    pins = json.loads(pins_res.read_text("utf-8")) if pins_res.is_file() else {}
    return parse_pack(data, pins)
