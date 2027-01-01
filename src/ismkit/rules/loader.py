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
    requires: tuple[str, ...] = ()
    """Attributes that must be known; a missing one gives manual review, never a pass."""
    remaining: str = ""
    """What a pass of this rule does not show; the control then still needs confirming."""
    fix: str = ""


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
    subjects: dict[str, dict[str, str]] = field(default_factory=dict)
    """Asset kinds and their attributes, when the pack declares its own (configuration packs)."""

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


def _cases(raw: dict[str, Any], rule_id: str) -> tuple[Case, ...]:
    """Explicit ``cases``, or the shorthand ``pass`` / ``ok`` / ``bad`` for a yes-or-no check."""
    if "pass" not in raw:
        return tuple(_case(c, rule_id) for c in raw.get("cases", []))
    if raw.get("cases") or not raw.get("ok") or not raw.get("bad"):
        raise RulePackError(f"rule {rule_id}: 'pass' needs 'ok' and 'bad' and excludes 'cases'")
    return (
        Case(raw["pass"], "approved", str(raw["ok"])),
        Case({}, "not-approved", str(raw["bad"])),
    )


def condition_attributes(cond: dict[str, Any]) -> set[str]:
    """Every attribute name a condition mentions."""
    out: set[str] = set()
    for key, spec in cond.items():
        if key in ("all", "any"):
            for c in spec:
                out |= condition_attributes(c)
        elif key == "not":
            out |= condition_attributes(spec)
        else:
            out.add(key)
    return out


def _check_declared(rules: list[Rule], subjects: dict[str, dict[str, str]]) -> None:
    for rule in rules:
        used = set(rule.requires) | condition_attributes(rule.select)
        for case in rule.cases:
            used |= condition_attributes(case.when)
        for kind in rule.subjects:
            unknown = used - set(subjects[kind])
            if unknown:
                raise RulePackError(
                    f"rule {rule.id}: {kind} has no attribute {', '.join(sorted(unknown))}"
                )


def parse_pack(data: dict[str, Any], pins: dict[str, Any] | None = None) -> RulePack:
    try:
        meta = data["pack"]
        raw_rules = data["rules"]
    except (KeyError, TypeError) as exc:
        raise RulePackError("rule pack needs 'pack' and 'rules' sections") from exc
    declared: dict[str, dict[str, str]] = data.get("subjects") or {}
    allowed = set(declared) or SUBJECTS
    rules: list[Rule] = []
    seen: set[str] = set()
    for raw in raw_rules:
        rid = str(raw.get("id", ""))
        if not rid or rid in seen:
            raise RulePackError(f"missing or duplicate rule id {rid!r}")
        seen.add(rid)
        subj = raw.get("subject")
        subjects = tuple(subj) if isinstance(subj, list) else (subj,)
        if not subjects or any(s not in allowed for s in subjects):
            raise RulePackError(f"rule {rid}: bad subject {subj!r}")
        if not str(raw.get("control", "")).startswith("ism-"):
            raise RulePackError(f"rule {rid}: control must be an ISM id like ism-1234")
        cases = _cases(raw, rid)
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
                tuple(raw.get("requires") or condition_attributes(raw.get("pass") or {})),
                str(raw.get("remaining", "")),
                str(raw.get("fix", "")),
            )
        )
    if declared:
        _check_declared(rules, declared)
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
        subjects=declared,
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


def load_builtin_pack(name: str = "crypto") -> RulePack:
    base = resources.files("ismkit").joinpath("data/rules")
    data = yaml.safe_load(base.joinpath(f"{name}.yaml").read_text("utf-8"))
    pins_res = base.joinpath(f"{name}.pins.json")
    pins = json.loads(pins_res.read_text("utf-8")) if pins_res.is_file() else {}
    return parse_pack(data, pins)
