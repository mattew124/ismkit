"""Self-contained HTML dashboard: what fails, how to fix it, and the state of every control.

One file with inline style and script and no external request. Every value reaches the page as
JSON and is inserted with ``textContent``, so nothing collected from a system can run there.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from importlib import resources
from typing import Any

from ismkit.annex import label
from ismkit.controls import ControlIndex
from ismkit.fixes import FixPlan, ordered
from ismkit.register import FAILED, Register, Row

MAX_DETAILS = 40
DISCLAIMER = (
    "An automated aid and a self-assessment, not an accreditation or IRAP assessment. Controls "
    "marked not known have not been looked at or could not be decided; that is not a pass."
)


def state(r: Row) -> str:
    """The dashboard's five groups of statuses."""
    if r.status in FAILED:
        return "accepted" if r.accepted_until else "fail"
    if r.status in ("Effective", "Alternate Control"):
        return "ok"
    return "na" if r.status == "Not Applicable" else "unknown"


def _row(r: Row) -> dict[str, Any]:
    shown = [d for d in r.details if d.result != "satisfied"]
    passed = len(r.details) - len(shown)
    name = r.guideline.removeprefix("Guidelines for ")
    return {
        "id": r.id,
        "label": label(r.id),
        "text": r.statement.strip(),
        "guideline": name[:1].upper() + name[1:],
        "topic": r.topic,
        "type": r.type,
        "verify": r.verify,
        "document": r.document,
        "status": r.status,
        "state": state(r),
        "comment": r.comment,
        "until": r.accepted_until,
        "conflict": r.conflict,
        "advice": list(dict.fromkeys(r.advice)),
        "passed": passed,
        "more": max(0, len(shown) - MAX_DETAILS),
        "details": [asdict(d) for d in shown[:MAX_DETAILS]],
    }


def dashboard_data(reg: Register, plan: FixPlan | None, index: ControlIndex) -> dict[str, Any]:
    fixes = ordered(plan.fixes) if plan else []
    return {
        "system": reg.system,
        "classification": reg.classification,
        "release": reg.ism_release,
        "as_of": reg.as_of,
        "tool": reg.tool_version,
        "disclaimer": DISCLAIMER,
        "rows": [_row(r) for r in reg.rows],
        "fixes": [asdict(f) for f in fixes],
        "unfixed": plan.unfixed if plan else {},
        "documents": {d.id: d.title for d in index.documents.values()},
        "warnings": reg.warnings,
        "sources": reg.sources,
    }


def render(reg: Register, plan: FixPlan | None, index: ControlIndex) -> str:
    page = resources.files("ismkit").joinpath("data/dashboard.html").read_text("utf-8")
    data = json.dumps(dashboard_data(reg, plan, index), ensure_ascii=False, separators=(",", ":"))
    for char, code in (("<", "\\u003c"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        data = data.replace(char, code)
    return page.replace("__DATA__", data)
