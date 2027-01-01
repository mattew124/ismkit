"""System security plan annex: every control with its responsible entity, status and comments.

The first columns are those of ASD's system security plan annex template, in the same order and
with the same values, so rows can be pasted into it. ``read_changes`` takes an annex somebody
edited in a spreadsheet and turns the changes into statements for the system profile.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import uuid
from pathlib import Path
from typing import Any

import yaml

from ismkit.fixes import FixPlan, ordered
from ismkit.register import FAILED, Register, Row
from ismkit.system import ENTITIES, STATUSES

CODES = ("NC", "OS", "P", "S", "TS")
HEADER = (
    "Identifier",
    "Description",
    "Responsible Entity",
    "Implementation Status",
    "Implementation Comments",
    "Revision",
    "Updated",
    *CODES,
    "Guideline",
    "Section",
    "Topic",
    "Control type",
    "Verified by",
    "Planning document",
    "Basis of status",
    "Risk accepted until",
)
PRINCIPLE = "ism-principle-"
SHEETS = ("Principles", "Controls")
NS = "https://github.com/mattew124/ismkit/ns/oscal"
_NAMESPACE = uuid.UUID("0d5f5c0b-7c55-5c0e-9f0e-5a3b8c7d1e42")


class AnnexError(ValueError):
    """The annex cannot be written or read."""


def label(cid: str) -> str:
    """ISM-1234, or GOV-01 for a principle, as ASD's template writes them."""
    return cid.removeprefix(PRINCIPLE).upper()


def _cells(r: Row) -> list[str]:
    comment = r.comment
    if r.conflict:
        comment = f"{comment} CONFLICT: {r.conflict}".strip()
    return [
        label(r.id),
        r.statement,
        r.responsible,
        r.status,
        comment,
        r.revision,
        r.updated,
        *("Yes" if c in r.applicability else "No" for c in CODES),
        r.guideline,
        r.section,
        r.topic,
        r.type,
        r.verify,
        r.document,
        ", ".join(r.basis),
        r.accepted_until,
    ]


def _plain(value: str) -> str:
    """Stop a spreadsheet from running a cell as a formula."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t") else value


def to_csv(reg: Register) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(HEADER)
    w.writerows([_plain(c) for c in _cells(r)] for r in reg.rows)
    return buf.getvalue()


def _openpyxl() -> Any:
    try:
        import openpyxl
    except ImportError as exc:
        raise AnnexError("spreadsheets need openpyxl: pip install 'ismkit[xlsx]'") from exc
    return openpyxl


def write_xlsx(reg: Register, path: Path) -> None:
    xl = _openpyxl()
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = xl.Workbook()
    info = wb.active
    info.title = "Info"
    counts = reg.counts()
    facts = [
        ("System security plan annex", ""),
        ("System", reg.system["name"]),
        ("Classification", reg.classification),
        ("ISM release", reg.ism_release),
        ("Current as at", reg.as_of),
        ("System owner", reg.system["owner"]),
        ("Authorising officer", reg.system["authorising_officer"]),
        ("System boundary", reg.system["boundary"]),
        ("Produced by", f"ismkit {reg.tool_version}. A self-assessment, not an IRAP assessment."),
        ("", ""),
        ("Implementation status", "Controls"),
        *((s, counts[s]) for s in STATUSES),
    ]
    for line in facts:
        info.append(line)
    info["A1"].font = Font(bold=True, size=14)
    info["A11"].font = info["B11"].font = Font(bold=True)
    info.column_dimensions["A"].width, info.column_dimensions["B"].width = 26, 90
    for row in info.iter_rows():
        row[1].alignment = Alignment(wrap_text=True, vertical="top", horizontal="left")
    widths = (12, 70, 18, 18, 60, 9, 10, 5, 5, 5, 5, 5, 28, 28, 28, 12, 13, 20, 18, 14)
    fill = PatternFill("solid", fgColor="1F3A5F")
    wrap = Alignment(wrap_text=True, vertical="top")
    for title in SHEETS:
        ws = wb.create_sheet(title)
        ws.append(HEADER)
        for r in reg.rows:
            if r.id.startswith(PRINCIPLE) == (title == "Principles"):
                ws.append(_cells(r))
        for cell in ws[1]:
            cell.font, cell.fill = Font(bold=True, color="FFFFFF"), fill
        for row in ws.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = wrap
                if cell.data_type == "f":  # text that starts with "=" is not a formula here
                    cell.data_type = "s"
        for column, width in zip(ws.iter_cols(max_row=1), widths, strict=True):
            ws.column_dimensions[column[0].column_letter].width = width
        ws.freeze_panes = "C2"
        ws.auto_filter.ref = ws.dimensions
        last = max(ws.max_row, 2)
        for letter, values in (("C", ENTITIES), ("D", STATUSES)):
            dv = DataValidation(type="list", formula1=f'"{",".join(values)}"', allow_blank=False)
            ws.add_data_validation(dv)
            dv.add(f"{letter}2:{letter}{last}")
    wb.save(path)


def read_changes(path: Path, reg: Register, assessed_by: str, on: dt.date) -> str:
    """Statements (YAML for the system profile) for rows whose status a person changed."""
    wb = _openpyxl().load_workbook(path, read_only=True, data_only=True)
    rows = {label(r.id): r for r in reg.rows}
    statements: dict[str, Any] = {}
    for title in SHEETS:
        if title not in wb.sheetnames:
            raise AnnexError(f"{path} has no sheet named {title}")
        for values in wb[title].iter_rows(min_row=2, max_col=5, values_only=True):
            ident, _, _, status, comment = (str(v or "").strip() for v in values)
            row = rows.get(ident)
            if row is None or status in ("", row.status):
                continue
            if status not in STATUSES:
                raise AnnexError(f"{ident}: {status!r} is not an implementation status")
            if not comment or comment == row.comment:
                raise AnnexError(f"{ident}: changed to {status} without a comment saying why")
            statements[row.id] = {
                "status": status,
                "comment": comment,
                "assessed_by": assessed_by,
                "assessed_on": on,
            }
    return yaml.safe_dump({"statements": statements}, sort_keys=False, allow_unicode=True)


_OSCAL_STATE = {
    "Effective": "implemented",
    "Alternate Control": "alternative",
    "Ineffective": "partial",
    "Not Applicable": "not-applicable",
}


def to_oscal(reg: Register) -> str:
    """OSCAL 1.1.2 system security plan with deterministic identifiers."""
    key = f"{reg.system['name']}|{reg.classification_code}|{reg.ism_release}|{reg.as_of}"

    def uid(*parts: str) -> str:
        return str(uuid.uuid5(_NAMESPACE, "|".join((key, *parts))))

    def prop(name: str, value: str) -> dict[str, str]:
        return {"name": name, "ns": NS, "value": value}

    this = uid("component", "this-system")
    requirements = []
    for r in reg.rows:
        requirements.append(
            {
                "uuid": uid("requirement", r.id),
                "control-id": r.id,
                "props": [
                    prop("implementation-status", r.status),
                    prop("responsible-entity", r.responsible),
                    prop("control-type", r.type),
                ],
                "by-components": [
                    {
                        "component-uuid": this,
                        "uuid": uid("by-component", r.id),
                        "description": r.comment or "Not assessed.",
                        "implementation-status": {"state": _OSCAL_STATE.get(r.status, "planned")},
                    }
                ],
            }
        )
    profile = reg.classification.upper().replace(": ", "_").replace(" ", "_").replace("-", "_")
    about = reg.system["description"] or reg.system["name"]
    ssp = {
        "uuid": uid("ssp"),
        "metadata": {
            "title": f"System security plan annex: {reg.system['name']}",
            "last-modified": f"{reg.as_of}T00:00:00+00:00",
            "version": reg.as_of,
            "oscal-version": "1.1.2",
        },
        "import-profile": {"href": f"ISM_{profile}-baseline_profile.json"},
        "system-characteristics": {
            "system-ids": [{"id": reg.system["identifier"] or uid("system")}],
            "system-name": reg.system["name"],
            "description": about,
            "security-sensitivity-level": reg.classification,
            "system-information": {
                "information-types": [
                    {
                        "title": "Information held by the system",
                        "description": f"Assessed as {reg.classification}.",
                    }
                ]
            },
            "status": {"state": "operational"},
            "authorization-boundary": {
                "description": reg.system["boundary"] or "Not yet described."
            },
        },
        "system-implementation": {
            "users": [{"uuid": uid("user", "owner"), "title": "System owner"}],
            "components": [
                {
                    "uuid": this,
                    "type": "this-system",
                    "title": reg.system["name"],
                    "description": about,
                    "status": {"state": "operational"},
                }
            ],
        },
        "control-implementation": {
            "description": f"Self-assessment against ISM {reg.ism_release} by ismkit "
            f"{reg.tool_version}.",
            "implemented-requirements": requirements,
        },
    }
    return json.dumps({"system-security-plan": ssp}, indent=1, ensure_ascii=False) + "\n"


def poam(reg: Register, plan: FixPlan) -> str:
    """Plan of action and milestones as Markdown: one row per fix, then what has none."""
    rows = {r.id: r for r in reg.rows}

    def cell(text: str) -> str:
        return " ".join(text.split()).replace("|", "\\|")

    out = [
        f"# Plan of action and milestones: {reg.system['name']}",
        "",
        f"{reg.classification}, ISM {reg.ism_release}, as at {reg.as_of}.",
        "",
        "| # | Action | Controls | Risk | Effort | Status | Due | Decision needed |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for n, f in enumerate(ordered(plan.fixes), 1):
        labels = ", ".join(label(c) for c in f.controls)
        out.append(
            f"| {n} | {cell(f.title)} | {labels} | {f.risk} | {f.effort} | {f.status} "
            f"| {f.due or 'not set'} | {cell(f.decision)} |"
        )
    accepted = [r for r in reg.rows if r.status in FAILED and r.accepted_until]
    if accepted:
        out += ["", "## Accepted risks", "", "| Control | Accepted until |", "|---|---|"]
        out += [f"| {label(r.id)} | {r.accepted_until} |" for r in accepted]
    if plan.unfixed:
        out += ["", "## No action planned", "", "| Control | Status | Reason |", "|---|---|---|"]
        for cid, why in plan.unfixed.items():
            status = rows[cid].status if cid in rows else "not in baseline"
            out.append(f"| {label(cid)} | {status} | {cell(why)} |")
    return "\n".join(out) + "\n"
