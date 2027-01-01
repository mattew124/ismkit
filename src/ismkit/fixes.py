"""Fix plan: how to close the failed controls, written once and checked against the register.

A fix closes one or more controls and says why it matters, what to do step by step, how to verify
it and how to undo it. ``check_plan`` makes the plan honest: every open control needs a fix or a
recorded reason for having none, and a fix marked done must have made its controls pass.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ismkit.register import FAILED, Register

RISKS = ("critical", "high", "medium", "low")
EFFORTS = ("minutes", "hours", "days", "weeks")
STATES = ("open", "in-progress", "done")


class FixPlanError(ValueError):
    """The fix plan is malformed."""


@dataclass
class Step:
    do: str
    host: str = ""
    file: str = ""
    run: str = ""


@dataclass
class Fix:
    id: str
    title: str
    controls: list[str]
    why: str
    risk: str
    effort: str
    steps: list[Step]
    verify: list[Step]
    impact: str = ""
    rollback: str = ""
    decision: str = ""
    """What the owner must decide first; empty when the fix can simply be done."""
    status: str = "open"
    depends_on: list[str] = field(default_factory=list)
    due: str = ""
    """Target date, set by the owner."""


@dataclass
class FixPlan:
    fixes: list[Fix]
    unfixed: dict[str, str]
    """Open controls with no fix, and the reason."""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _steps(raw: Any, where: str) -> list[Step]:
    out = []
    for n, s in enumerate(raw or [], 1):
        if not isinstance(s, dict) or not s.get("do") or set(s) - {"do", "host", "file", "run"}:
            raise FixPlanError(f"{where} step {n}: needs 'do', and only host, file and run besides")
        out.append(Step(**{k: str(v).strip() for k, v in s.items()}))
    return out


def parse_plan(data: Any) -> FixPlan:
    if not isinstance(data, dict) or not isinstance(data.get("fixes"), list):
        raise FixPlanError("a fix plan needs a 'fixes' list")
    fixes: dict[str, Fix] = {}
    for n, raw in enumerate(data["fixes"], 1):
        where = f"fix {raw.get('id') or n}"
        for key in ("id", "title", "controls", "why", "risk", "effort", "steps", "verify"):
            if not raw.get(key):
                raise FixPlanError(f"{where}: missing {key}")
        unknown = set(raw) - set(Fix.__dataclass_fields__)
        if unknown:
            raise FixPlanError(f"{where}: unknown field(s) {', '.join(sorted(unknown))}")
        fix = Fix(
            **{
                **raw,
                "due": str(raw.get("due") or ""),
                "controls": [str(c).lower() for c in raw["controls"]],
                "steps": _steps(raw["steps"], where),
                "verify": _steps(raw["verify"], f"{where} verify"),
            }
        )
        for value, allowed, name in (
            (fix.risk, RISKS, "risk"),
            (fix.effort, EFFORTS, "effort"),
            (fix.status, STATES, "status"),
        ):
            if value not in allowed:
                raise FixPlanError(f"{where}: {name} must be one of {', '.join(allowed)}")
        if fix.id in fixes:
            raise FixPlanError(f"{where}: id used twice")
        fixes[fix.id] = fix
    for fix in fixes.values():
        for dep in fix.depends_on:
            if dep not in fixes:
                raise FixPlanError(f"fix {fix.id}: depends on unknown fix {dep}")
    _order(fixes)
    unfixed = {
        str(k).lower(): " ".join(str(v).split()) for k, v in (data.get("unfixed") or {}).items()
    }
    return FixPlan(list(fixes.values()), unfixed)


def _order(fixes: dict[str, Fix]) -> None:
    done: set[str] = set()
    while len(done) < len(fixes):
        ready = {i for i, f in fixes.items() if i not in done and set(f.depends_on) <= done}
        if not ready:
            raise FixPlanError(
                f"fixes depend on each other: {', '.join(sorted(set(fixes) - done))}"
            )
        done |= ready


def load_plan(path: Path) -> FixPlan:
    try:
        return parse_plan(yaml.safe_load(path.read_text("utf-8")))
    except yaml.YAMLError as exc:
        raise FixPlanError(f"{path} is not valid YAML: {exc}") from exc
    except FixPlanError as exc:
        raise FixPlanError(f"{path}: {exc}") from exc


def ordered(fixes: list[Fix]) -> list[Fix]:
    """Most risk removed for least effort first, but never before what a fix depends on."""
    left = sorted(fixes, key=lambda f: (RISKS.index(f.risk), EFFORTS.index(f.effort), f.title))
    out: list[Fix] = []
    while left:
        placed = {f.id for f in out}
        nxt = next(f for f in left if set(f.depends_on) <= placed)
        out.append(nxt)
        left.remove(nxt)
    return out


def check_plan(plan: FixPlan, reg: Register) -> list[str]:
    rows = {r.id: r for r in reg.rows}
    problems = []
    covered: set[str] = set()
    for fix in plan.fixes:
        covered |= set(fix.controls)
        for cid in fix.controls:
            if cid not in rows:
                problems.append(f"fix {fix.id}: {cid.upper()} is not in the baseline")
        failing = [c.upper() for c in fix.controls if c in rows and rows[c].status in FAILED]
        if fix.status == "done" and failing:
            problems.append(f"fix {fix.id}: marked done, but still failing: {', '.join(failing)}")
        if fix.status != "done" and not failing:
            problems.append(f"fix {fix.id}: none of its controls fails any more; mark it done")
    for r in reg.rows:
        if r.open and r.id not in covered and r.id not in plan.unfixed:
            problems.append(f"{r.id.upper()}: {r.status}, but no fix and no reason for having none")
    for cid in plan.unfixed:
        if cid not in rows or not rows[cid].open:
            problems.append(f"unfixed {cid.upper()}: not an open control any more; remove it")
    return problems
