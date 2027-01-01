"""Plans, policies and procedures: templates, mechanical checks and audit findings.

Judging whether a document meets a control needs a reader (a person, or an assistant using the
skills in ``skills/``). This module does what a program can do reliably around that judgement: say
which controls a document must cover, check that it is complete, approved and current, and verify
that the quotes an audit relies on really are in the document that was audited.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ismkit.catalog.oscal import Catalog, Control
from ismkit.controls import ControlIndex, ControlInfo, DocumentType
from ismkit.model import Classification
from ismkit.system import System, not_applicable_reason

FINDINGS_SCHEMA = "ismkit.findings/1"
DOCUMENTED = ("met", "partly", "not-met", "not-applicable")
PRACTISED = ("met", "partly", "not-met", "not-checked")
REVIEW_DAYS = 366  # ISM-0888: reviewed at least annually
MIN_WORDS = 15
TRACE_HEADING = "Control traceability"


class DocumentError(ValueError):
    """A document or findings file cannot be used."""


@dataclass(frozen=True)
class DocFinding:
    control: str
    documented: str
    practised: str
    quote: str = ""
    gap: str = ""
    recommendation: str = ""
    evidence: tuple[str, ...] = ()
    source: str = ""
    audited_on: str = ""


@dataclass
class Findings:
    document_type: str
    documents: dict[str, str]
    """Path of each audited document and its SHA-256 at the time."""
    auditor: str
    audited_on: dt.date
    findings: list[DocFinding] = field(default_factory=list)


def requirements(
    index: ControlIndex,
    catalog: Catalog,
    document: str,
    classification: Classification,
    system: System | None = None,
) -> list[tuple[Control, ControlInfo]]:
    """The procedural controls a document must cover, without those that do not apply."""
    if document not in index.documents:
        raise DocumentError(
            f"unknown document type {document!r}; see `ismkit docs list` for the names"
        )
    rows = index.select(catalog, classification, type_="procedural", document=document)
    if system is not None:
        rows = [(c, i) for c, i in rows if not not_applicable_reason(system, index, c.id)]
    return rows


def _label(cid: str) -> str:
    return cid.upper()


def template(
    doc: DocumentType, rows: list[tuple[Control, ControlInfo]], classification: Classification
) -> str:
    """A skeleton that fails ``check_document`` until somebody has written the content."""
    out = [
        "---",
        f"ismkit_document: {doc.id}",
        f"classification: {classification.profile_name}",
        "version: '0.1'",
        "owner: TODO",
        "approved_by: TODO",
        "approved_on: TODO",
        "current_as_at: TODO",
        "---",
        "",
        f"# {doc.title}",
        "",
    ]
    for section in doc.sections:
        out += [f"## {section}", "", "TODO", ""]
    out += [
        f"## {TRACE_HEADING}",
        "",
        "Name the section above that covers each control.",
        "",
        "| Control | Requirement | Section |",
        "|---|---|---|",
    ]
    for c, _ in rows:
        text = " ".join(c.statement.split()).replace("|", "\\|")
        out.append(f"| {_label(c.id)} | {text} | TODO |")
    return "\n".join(out) + "\n"


def split_front_matter(text: str) -> tuple[dict[str, Any], str]:
    m = re.match(r"\A---\n(.*?)\n---\n", text, re.S)
    if not m:
        return {}, text
    try:
        meta = yaml.safe_load(m.group(1))
    except yaml.YAMLError as exc:
        raise DocumentError(f"front matter is not valid YAML: {exc}") from exc
    return (meta if isinstance(meta, dict) else {}), text[m.end() :]


def _sections(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    current, fenced = "", False
    for line in body.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        m = None if fenced else re.match(r"#{2,6}\s+(.*?)\s*#*$", line)
        if m:
            current = m.group(1).strip().lower()
            out[current] = ""
        elif current:
            out[current] += line + "\n"
    return out


def _trace(text: str) -> dict[str, str]:
    rows = {}
    for line in text.splitlines():
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip().strip("|"))]
        if len(cells) >= 2 and re.fullmatch(r"(?i)ism-[\w-]+", cells[0]):
            rows[cells[0].lower()] = cells[-1]
    return rows


def check_document(
    text: str,
    rows: list[tuple[Control, ControlInfo]],
    as_of: dt.date,
) -> list[str]:
    """Problems a program can see. Passing does not mean the content is adequate."""
    meta, body = split_front_matter(text)
    problems = []
    for key in ("ismkit_document", "version", "owner", "approved_by", "approved_on"):
        if meta.get(key) in (None, "", "TODO"):
            problems.append(f"front matter: {key} is not filled in")
    current = meta.get("current_as_at")
    if not isinstance(current, dt.date):
        problems.append("front matter: current_as_at needs a date (ISM-0888)")
    elif (as_of - current).days > REVIEW_DAYS:
        problems.append(f"last current as at {current}, over a year ago (ISM-0888)")
    sections = _sections(body)
    trace = _trace(sections.pop(TRACE_HEADING.lower(), ""))
    for name, content in sections.items():
        if re.search(r"\bTODO\b", content):
            problems.append(f"section {name!r} still has TODO")
    for control, _ in rows:
        label = _label(control.id)
        where = trace.get(control.id)
        if where is None:
            problems.append(f"{label}: not in the control traceability table")
        elif where in ("", "TODO"):
            problems.append(f"{label}: no section named")
        elif where.lower() not in sections:
            problems.append(f"{label}: names a section that does not exist: {where}")
        elif len(sections[where.lower()].split()) < MIN_WORDS:
            problems.append(f"{label}: section {where!r} is almost empty")
    return problems


def file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stamp(path: Path, root: Path) -> list[str]:
    """Write the documents' current SHA-256 into a findings file, as text so that its layout and
    comments stay. Only for the auditor, who has just read them; returns the changed documents."""
    text = path.read_text("utf-8")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise DocumentError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != FINDINGS_SCHEMA:
        raise DocumentError(f"{path}: not an {FINDINGS_SCHEMA} document")
    changed = []
    for doc in data.get("documents") or []:
        name, target = str(doc["path"]), root / str(doc["path"])
        if not target.is_file():
            raise DocumentError(f"audited document {name} not found under {root}")
        digest = file_digest(target)
        if doc.get("sha256") == digest:
            continue
        entry = re.compile(
            rf"^([ ]*- path: (['\"]?){re.escape(name)}\2[ ]*\n[ ]+sha256:)[^\n]*$", re.M
        )
        text, n = entry.subn(lambda m, d=digest: f"{m[1]} {d}", text)  # type: ignore[misc]
        if n != 1:
            raise DocumentError(f"{path}: write {name} as a 'path:' line followed by 'sha256:'")
        changed.append(name)
    path.write_text(text, "utf-8")
    return changed


def findings_template(
    document: str, paths: list[Path], rows: list[tuple[Control, ControlInfo]]
) -> str:
    data: dict[str, Any] = {
        "schema": FINDINGS_SCHEMA,
        "document_type": document,
        "documents": [{"path": str(p), "sha256": file_digest(p)} for p in paths],
        "auditor": "TODO",
        "audited_on": "TODO",
        "findings": [
            {
                "control": c.id,
                "documented": "TODO",
                "quote": "",
                "practised": "not-checked",
                "evidence": [],
                "gap": "",
                "recommendation": "",
            }
            for c, _ in rows
        ],
    }
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)


def _finding(raw: Any, where: str, source: str, on: str) -> DocFinding:
    if not isinstance(raw, dict) or not raw.get("control"):
        raise DocumentError(f"{where}: needs a control")
    where = f"{where} ({raw['control']})"
    f = DocFinding(
        str(raw["control"]).lower(),
        str(raw.get("documented")),
        str(raw.get("practised") or "not-checked"),
        str(raw.get("quote") or "").strip(),
        " ".join(str(raw.get("gap") or "").split()),
        " ".join(str(raw.get("recommendation") or "").split()),
        tuple(str(e) for e in raw.get("evidence") or ()),
        source,
        on,
    )
    if f.documented not in DOCUMENTED:
        raise DocumentError(f"{where}: documented must be one of {', '.join(DOCUMENTED)}")
    if f.practised not in PRACTISED:
        raise DocumentError(f"{where}: practised must be one of {', '.join(PRACTISED)}")
    if f.documented in ("met", "partly") and not f.quote:
        raise DocumentError(f"{where}: documented {f.documented} needs a quote from the document")
    if f.practised in ("met", "partly") and not f.evidence:
        raise DocumentError(f"{where}: practised {f.practised} needs evidence")
    short = f.documented in ("partly", "not-met") or f.practised in ("partly", "not-met")
    if (short or f.documented == "not-applicable") and not f.gap:
        raise DocumentError(f"{where}: say in 'gap' what is missing or why it does not apply")
    return f


def load_findings(path: Path) -> Findings:
    try:
        data = yaml.safe_load(path.read_text("utf-8"))
    except yaml.YAMLError as exc:
        raise DocumentError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != FINDINGS_SCHEMA:
        raise DocumentError(f"{path}: not an {FINDINGS_SCHEMA} document")
    on = data.get("audited_on")
    if isinstance(on, str):
        with contextlib.suppress(ValueError):
            on = dt.date.fromisoformat(on)
    if not isinstance(on, dt.date) or not data.get("auditor") or data["auditor"] == "TODO":
        raise DocumentError(f"{path}: needs an auditor and an audited_on date")
    docs = {str(d["path"]): str(d.get("sha256") or "") for d in data.get("documents") or []}
    source = next(iter(docs)) if len(docs) == 1 else path.name
    out = Findings(
        str(data.get("document_type") or ""),
        docs,
        str(data["auditor"]),
        on,
    )
    seen: set[str] = set()
    for n, raw in enumerate(data.get("findings") or [], 1):
        f = _finding(raw, f"{path} finding {n}", source, on.isoformat())
        if f.control in seen:
            raise DocumentError(f"{path}: {f.control} appears twice")
        seen.add(f.control)
        out.findings.append(f)
    return out


def _squash(text: str) -> str:
    text = re.sub(r"[*_`>#|]", " ", text.replace("\u2019", "'"))
    return re.sub(r"\s+", " ", text).strip().lower()


def verify_findings(
    findings: Findings,
    rows: list[tuple[Control, ControlInfo]],
    root: Path,
) -> list[str]:
    """Problems with an audit: a changed document, a quote that is not in any, a control missed."""
    problems, texts = [], []
    for name, digest in findings.documents.items():
        path = root / name
        if not path.is_file():
            problems.append(f"audited document {name} not found under {root}")
            continue
        if file_digest(path) != digest:
            problems.append(f"{name} has changed since it was audited; audit it again")
        texts.append(_squash(path.read_text("utf-8")))
    for f in findings.findings:
        if f.quote and not any(_squash(f.quote) in t for t in texts):
            problems.append(f"{f.control.upper()}: the quote is not in an audited document")
    covered = {f.control for f in findings.findings}
    problems += [f"{c.id.upper()}: no finding" for c, _ in rows if c.id not in covered]
    return problems
