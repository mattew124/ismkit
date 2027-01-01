"""Evaluate rule packs against facts."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from ismkit.model import Evidence, Finding, Status
from ismkit.rules.loader import Case, Rule, RulePack


class Fact(Protocol):
    """Anything with a kind and attributes: a CBOM asset or a collected configuration asset."""

    @property
    def kind(self) -> str: ...
    @property
    def attrs(self) -> dict[str, Any]: ...
    def evidence(self) -> Evidence: ...


_OUTCOME_STATUS = {
    "approved": Status.SATISFIED,
    "approved-with-conditions": Status.MANUAL_REVIEW,
    "not-approved": Status.NOT_SATISFIED,
    "manual-review": Status.MANUAL_REVIEW,
    "not-applicable": Status.NOT_APPLICABLE,
}


def _cmp(value: Any, op: str, arg: Any) -> bool:
    if op == "exists":
        present = value is not None and value != ""
        return present == bool(arg)
    if value is None:
        return False
    if op == "eq":
        return bool(value == arg)
    if op == "ne":
        return bool(value != arg)
    if op == "in":
        return value in arg
    if op == "not_in":
        return value not in arg
    if op in ("has", "has_all"):
        if not isinstance(value, (list, tuple, set)):
            return False
        wanted = list(arg)
        return any(w in value for w in wanted) if op == "has" else all(w in value for w in wanted)
    try:
        if op == "lt":
            return bool(value < arg)
        if op == "lte":
            return bool(value <= arg)
        if op == "gt":
            return bool(value > arg)
        if op == "gte":
            return bool(value >= arg)
    except TypeError:
        return False
    raise ValueError(f"unknown condition operator {op!r}")


def matches(cond: Mapping[str, Any], attrs: Mapping[str, Any]) -> bool:
    """Evaluate a condition mapping. Keys are attribute names, or all/any/not combinators."""
    for key, spec in cond.items():
        if key == "all":
            ok = all(matches(c, attrs) for c in spec)
        elif key == "any":
            ok = any(matches(c, attrs) for c in spec)
        elif key == "not":
            ok = not matches(spec, attrs)
        else:
            value = attrs.get(key)
            if isinstance(spec, dict):
                ok = all(_cmp(value, op, arg) for op, arg in spec.items())
            elif isinstance(spec, list):
                ok = value is not None and value in spec
            else:
                ok = value is not None and value == spec
        if not ok:
            return False
    return True


class _Fmt(dict[str, Any]):
    def __missing__(self, key: str) -> str:
        return "?"


def _render(template: str, attrs: Mapping[str, Any]) -> str:
    try:
        return template.format_map(_Fmt({k: v for k, v in attrs.items()}))
    except (ValueError, IndexError, KeyError):
        return template


def _sunset_ended(sunset: str, as_of: dt.date) -> bool:
    return as_of > dt.date.fromisoformat(sunset)


def _apply(
    rule: Rule, case: Case, attrs: Mapping[str, Any], evidence: Evidence, as_of: dt.date
) -> Finding | None:
    status = _OUTCOME_STATUS[case.outcome]
    if status is Status.NOT_APPLICABLE:
        return None
    message = _render(case.message, attrs) or case.outcome
    advisories = [_render(case.advisory, attrs)] if case.advisory else []
    sunset = case.sunset
    if sunset and case.outcome in ("approved", "approved-with-conditions"):
        year = sunset[:4]
        if _sunset_ended(sunset, as_of):
            status = Status.NOT_SATISFIED
            message = f"Approval ended {sunset}: {message}"
        else:
            advisories.append(
                f"The ISM states this will not be approved beyond {year}; plan the transition "
                "(ISM-1917, ISM-2073)."
            )
    if case.outcome == "approved-with-conditions":
        message = f"Conditional: {message}"
    return Finding(rule.id, rule.control, status, message, evidence, advisories, sunset)


def evaluate(
    pack: RulePack,
    facts: Iterable[Fact],
    *,
    in_baseline: set[str] | frozenset[str],
    as_of: dt.date,
    inventory: Mapping[str, Any] | None = None,
    inventory_evidence: Evidence | None = None,
) -> list[Finding]:
    """Apply every rule whose control is in the baseline to every matching fact."""
    findings: list[Finding] = []
    fact_list = list(facts)
    for rule in pack.rules:
        if rule.control not in in_baseline:
            continue
        if "inventory" in rule.subjects:
            if inventory is not None and inventory_evidence is not None:
                for case in rule.cases:
                    if matches(case.when, inventory):
                        f = _apply(rule, case, inventory, inventory_evidence, as_of)
                        if f:
                            findings.append(f)
                        break
            continue
        for fact in fact_list:
            if fact.kind not in rule.subjects or not matches(rule.select, fact.attrs):
                continue
            missing = [a for a in rule.requires if fact.attrs.get(a) is None]
            if missing:
                text = f"Not collected for this asset: {', '.join(sorted(missing))}."
                findings.append(
                    Finding(rule.id, rule.control, Status.MANUAL_REVIEW, text, fact.evidence())
                )
                continue
            for case in rule.cases:
                if matches(case.when, fact.attrs):
                    f = _apply(rule, case, fact.attrs, fact.evidence(), as_of)
                    if f:
                        findings.append(f)
                    break
    return findings
