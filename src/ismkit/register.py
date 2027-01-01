"""The assessment register: one status for every control in the baseline, with its basis.

Sources are combined in a fixed order of trust (docs/ssp.md):

1. scoping: an absent technology or a recorded decision makes a control not applicable;
2. automated results (``ismkit.assessment/1`` files) for technical controls;
3. audits of documents and practice (``ismkit.findings/1`` files);
4. dated statements by a person in the system profile, which fill what 2 and 3 leave open.

A failing automated check is never hidden by a statement that the control is effective. A control
nobody has looked at stays "Not Assessed"; one that an audit could not decide is "No Visibility".
Statuses are those of ASD's system security plan annex template; "risk accepted" is carried beside
the status, because ASD has no such value.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ismkit.catalog.oscal import Catalog
from ismkit.controls import ControlIndex
from ismkit.documents import DocFinding, Findings
from ismkit.report.jsonout import SCHEMA as ASSESSMENT_SCHEMA
from ismkit.system import STATUSES, Acceptance, Statement, System, not_applicable_reason

SCHEMA = "ismkit.register/1"
FAILED = ("Not Implemented", "Ineffective")


class RegisterBuildError(ValueError):
    """The inputs of a register do not belong together."""


@dataclass
class Detail:
    """One observation behind a status."""

    source: str
    result: str
    subject: str
    message: str


@dataclass
class Row:
    id: str
    statement: str
    guideline: str
    section: str
    topic: str
    revision: str
    updated: str
    type: str
    verify: str
    document: str
    applicability: list[str]
    status: str = "Not Assessed"
    responsible: str = "Not Assessed"
    comment: str = ""
    basis: list[str] = field(default_factory=list)
    accepted_until: str = ""
    conflict: str = ""
    details: list[Detail] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)

    @property
    def open(self) -> bool:
        """Needs a fix: failed, and the risk is not accepted."""
        return self.status in FAILED and not self.accepted_until


@dataclass
class Register:
    system: dict[str, str]
    classification: str
    classification_code: str
    ism_release: str
    as_of: str
    tool_version: str
    rows: list[Row]
    warnings: list[str] = field(default_factory=list)
    sources: list[dict[str, str]] = field(default_factory=list)

    def counts(self, type_: str | None = None) -> dict[str, int]:
        out = dict.fromkeys(STATUSES, 0)
        for r in self.rows:
            if type_ is None or r.type == type_:
                out[r.status] += 1
        return out


def load_assessment(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text("utf-8"))
    except json.JSONDecodeError as exc:
        raise RegisterBuildError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != ASSESSMENT_SCHEMA:
        raise RegisterBuildError(f"{path}: not an {ASSESSMENT_SCHEMA} report")
    return data


def _from_scans(row: Row, results: list[tuple[str, dict[str, Any]]]) -> str:
    """Status shown by automated results: a failure, Effective, or empty when undecided."""
    passed = failed = accepted = unknown = 0
    until: list[str] = []
    notes: list[str] = []
    for module, c in results:
        for f in c["findings"]:
            kind = f["status"]
            ev = f["evidence"]
            row.details.append(
                Detail(module, kind, str(ev.get("name") or ev.get("asset_id")), f["message"])
            )
            if kind == "satisfied":
                passed += 1
            elif kind == "not-satisfied":
                failed += 1
            elif kind == "risk-accepted":
                accepted += 1
                until.append(f["acceptance"]["expires_on"])
            else:
                unknown += 1
        if c["reason"]:
            notes.append(c["reason"])
        if c["findings"] and module not in row.basis:
            row.basis.append(module)
    if failed or accepted:
        row.status = "Ineffective" if passed else "Not Implemented"
        total = failed + accepted + passed + unknown
        bad = failed + accepted
        row.comment = f"{bad} of {total} checks failed" if total > 1 else "The check failed"
        if accepted:
            row.comment += f", {accepted} of them risk accepted until {min(until)}"
        row.comment += "."
        if not failed:
            row.accepted_until = min(until)
        return row.status
    row.comment = " ".join(notes)
    complete = all(c["status"] in ("satisfied", "not-applicable") for _, c in results)
    if passed and complete and not unknown:
        row.status = "Effective"
        row.comment = f"All {passed} checks passed." if passed > 1 else "The check passed."
        return row.status
    return ""


_RESULT = {"met": "Effective", "partly": "Ineffective", "not-met": "Not Implemented"}


def _from_audit(row: Row, f: DocFinding) -> str:
    """Status shown by a document audit: what is written, and what is done."""
    row.basis.append("audit")
    if f.documented == "not-applicable" and f.practised == "not-checked":
        row.status, row.comment = "Not Applicable", f"{f.gap} (audit of {f.source})"
        return row.status
    status = ""
    if row.verify == "document":
        status = _RESULT.get(f.documented, "")
        if f.practised in ("partly", "not-met") and status == "Effective":
            status = "Ineffective"  # written down, but not followed
    elif f.practised in _RESULT:
        status = _RESULT[f.practised]
    parts = [f"Documented: {f.documented}; practised: {f.practised} ({f.source}, {f.audited_on})."]
    if f.gap:
        parts.append(f.gap)
    row.comment = " ".join(p for p in [row.comment, *parts] if p)
    message = f.gap or f.quote or "; ".join(f.evidence)
    row.details.append(Detail("audit", f.practised, f.source, message))
    row.details += [Detail("audit", "evidence", f.source, e) for e in f.evidence]
    if f.recommendation:
        row.advice.append(f.recommendation)
    row.status = status or "No Visibility"  # looked at, and could not be decided
    return status


def _from_statement(row: Row, s: Statement, decided: str, as_of: dt.date) -> None:
    if s.review_by and as_of > s.review_by:
        row.comment = " ".join(
            x
            for x in (row.comment, f"A statement by {s.assessed_by} lapsed on {s.review_by}.")
            if x
        )
        return
    says = f"{s.comment} ({s.assessed_by}, {s.assessed_on})"
    if decided in FAILED and s.status in ("Effective", "Not Assessed", "No Visibility"):
        row.conflict = f"{s.assessed_by} recorded {s.status} on {s.assessed_on}: {s.comment}"
        return
    if decided == "Effective" and s.status not in ("Ineffective", "Not Implemented"):
        return
    row.status = s.status
    row.comment = says
    row.basis.append("statement")
    row.details += [Detail("statement", "evidence", s.assessed_by, e) for e in s.evidence]


def _accept(row: Row, a: Acceptance, as_of: dt.date) -> str:
    """Mark a failing control as accepted; its status stays. Returns a warning or nothing."""
    if row.status not in FAILED:
        return (
            f"{row.id.upper()}: risk accepted, but it is {row.status}; remove the entry."
        )
    if as_of > a.expires_on:
        return f"{row.id.upper()}: the risk acceptance by {a.accepted_by} ended on {a.expires_on}."
    if not row.accepted_until or a.expires_on.isoformat() < row.accepted_until:
        row.accepted_until = a.expires_on.isoformat()
    row.comment = f"{row.comment} Risk accepted: {a.reason} ({a.accepted_by}, {a.accepted_on})."
    row.comment = row.comment.strip()
    return ""


def build_register(
    catalog: Catalog,
    index: ControlIndex,
    system: System,
    *,
    assessments: list[dict[str, Any]],
    audits: list[Findings],
    advice: dict[str, list[str]] | None = None,
    as_of: dt.date,
    tool_version: str,
) -> Register:
    warnings: list[str] = []
    scans: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    sources = []
    for a in assessments:
        if a["classification_code"] != system.classification.value:
            raise RegisterBuildError(
                f"{a['module']} was assessed at {a['classification']}, but the system is "
                f"{system.classification.label}"
            )
        if a["ism_release"] != catalog.version:
            warnings.append(f"{a['module']} used ISM {a['ism_release']}, not {catalog.version}.")
        for c in a["controls"]:
            scans.setdefault(c["id"], []).append((a["module"], c))
        sources.append({"kind": a["module"], "name": a["subject"], "date": a["as_of"]})
    audited: dict[str, DocFinding] = {}
    for audit in audits:
        for f in audit.findings:
            previous = audited.get(f.control)
            if previous and previous.audited_on >= f.audited_on:
                continue
            audited[f.control] = f
        sources.append(
            {
                "kind": "audit",
                "name": audit.document_type or ", ".join(audit.documents),
                "date": audit.audited_on.isoformat(),
            }
        )
    rows = []
    for control, info in index.select(catalog, system.classification):
        path = (*control.group_path, "", "", "")
        row = Row(
            control.id,
            control.statement,
            path[0],
            path[1],
            path[2],
            control.revision,
            control.updated,
            info.type,
            info.verify,
            info.document,
            sorted(control.applicability),
            responsible=system.responsible.get(control.id, system.responsible_default),
            advice=list((advice or {}).get(control.id, [])),
        )
        decided = _from_scans(row, scans.get(control.id, []))
        scoped_out = not_applicable_reason(system, index, control.id)
        if scoped_out:
            if decided in FAILED:
                row.conflict = f"Declared not applicable, but checks failed: {scoped_out}"
            else:
                row.status, row.comment, row.basis = "Not Applicable", scoped_out, ["scope"]
                row.responsible = "Not Applicable"
                rows.append(row)
                continue
        finding = audited.get(control.id)
        if finding and decided not in FAILED:
            decided = _from_audit(row, finding) or decided
        if control.id in system.statements:
            _from_statement(row, system.statements[control.id], decided, as_of)
        if control.id in system.accepted:
            late = _accept(row, system.accepted[control.id], as_of)
            warnings += [late] if late else []
        if row.status == "Not Applicable":
            row.responsible = "Not Applicable"
        if row.conflict:
            warnings.append(f"{control.id.upper()}: {row.conflict}")
        rows.append(row)
    missing = [c for c in catalog.baseline(system.classification) if c not in index.controls]
    if missing:
        warnings.append(f"Not classified, so left out: {', '.join(sorted(missing))}.")
    return Register(
        {
            "name": system.name,
            "identifier": system.identifier,
            "description": system.description,
            "boundary": system.boundary,
            "owner": system.owner,
            "authorising_officer": system.authorising_officer,
        },
        system.classification.label,
        system.classification.value,
        catalog.version,
        as_of.isoformat(),
        tool_version,
        rows,
        warnings,
        sources,
    )


def dump_register(reg: Register) -> str:
    data = {"schema": SCHEMA, **asdict(reg)}
    data["counts"] = reg.counts()
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def load_register_file(path: Path) -> Register:
    try:
        data = json.loads(path.read_text("utf-8"))
    except json.JSONDecodeError as exc:
        raise RegisterBuildError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.pop("schema", None) != SCHEMA:
        raise RegisterBuildError(f"{path}: not an {SCHEMA} document")
    data.pop("counts", None)
    data["rows"] = [
        Row(**{**r, "details": [Detail(**d) for d in r["details"]]}) for r in data["rows"]
    ]
    return Register(**data)
