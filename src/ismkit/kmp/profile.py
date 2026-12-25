"""The human-written key management profile (YAML).

The CBOM says what cryptography exists. Everything a CBOM cannot know (who owns a key, how it
is generated, stored, backed up, rotated, destroyed, recovered after compromise) is written here,
per key class. A field left empty, or starting with ``TODO``, is a visible gap in the plan. A
field that genuinely does not apply is written ``{na: "reason"}``; a reason is required.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ismkit.kmp.safety import check_profile

SCHEMA = "ismkit-kmp-profile/1"

# (field, label, basis). Basis says where the requirement to cover the topic comes from.
LIFECYCLE: tuple[tuple[str, str, str], ...] = (
    ("generation", "Generation", "ISM-0507 overview"),
    ("registration", "Registration", "ISM-0507 overview"),
    ("distribution", "Distribution", "ISM-0507 overview"),
    ("installation", "Installation", "ISM-0507 overview"),
    ("usage", "Usage (permitted purposes and restrictions)", "ISM-0507 overview"),
    ("protection", "Protection", "ISM-0507 overview"),
    ("storage", "Storage", "ISM-0507 overview"),
    ("access", "Access", "ISM-0507 overview"),
    ("backup", "Backup and archive", "ASD guidance; NIST SP 800-57 Pt 2 s6.2.13"),
    ("recovery", "Recovery", "ISM-0507 overview; ISM-0455"),
    ("rollover", "Rollover (routine and unplanned)", "ASD guidance"),
    ("revocation", "Revocation / suspension", "ASD guidance; NIST SP 800-57 Pt 2 s6.2.10"),
    ("destruction", "Destruction", "ISM-0507 overview"),
    ("accounting", "Accounting and audit", "ASD guidance; NIST SP 800-57 Pt 2 s6.2.8, s6.2.11"),
    ("compromise", "Compromise response", "ISM-0142; ISM-1091"),
)
LIFECYCLE_FIELDS = tuple(f for f, _, _ in LIFECYCLE)

# Tooling matrix: function -> the lifecycle field it corresponds to.
TOOL_FUNCTIONS: tuple[tuple[str, str, str], ...] = (
    ("generation", "Generation", "generation"),
    ("distribution", "Distribution", "distribution"),
    ("storage", "Storage", "storage"),
    ("rotation", "Rotation", "rollover"),
    ("backup", "Backup", "backup"),
    ("recovery", "Recovery", "recovery"),
    ("revocation", "Revocation", "revocation"),
    ("destruction", "Destruction", "destruction"),
    ("accounting", "Accounting", "accounting"),
)
TOOL_MODES = ("automated", "scheduled", "manual")
TOOL_CELL_KEYS = {"tool", "mode", "schedule", "evidence", "note"}

CLASS_KEYS = {
    "tooling",
    "proposed_cryptoperiod",
    "id",
    "name",
    "purpose",
    "match",
    "owner",
    "custodian",
    "cryptoperiod_days",
    "review_due",
    "evidence",
    "notes",
    *LIFECYCLE_FIELDS,
}
MATCH_KEYS = {
    "holder",
    "holder_name",
    "holder_property",
    "asset_type",
    "material_type",
    "name",
    "asset_property",
    "protocol",
}
PERSON_KEYS = {"name", "role", "date", "contact"}
TOP_KEYS = {
    "schema",
    "document",
    "system",
    "roles",
    "key_classes",
    "compromise",
    "recovery",
    "transport",
    "accounting",
    "trust_anchors",
    "pqc",
    "assurance",
    "risk_acceptances",
    "control_notes",
    "own_ca_subjects",
}
DOC_KEYS = {
    "title",
    "system_name",
    "version",
    "status",
    "marking",
    "system_classification",
    "owner",
    "author",
    "approver",
    "last_reviewed",
    "next_review",
    "review_interval_months",
    "change_history",
    "distribution",
}
SECTION_KEYS: dict[str, set[str]] = {
    "system": {
        "description",
        "boundary",
        "in_scope",
        "out_of_scope",
        "key_stores",
        "cryptographic_equipment",
    },
    "compromise": {"reporting", "rekey", "exercises"},
    "recovery": {"data_recovery", "key_backup", "last_tested"},
    "transport": {"keyed_equipment"},
    "accounting": {"register", "logging", "retention", "review"},
    "trust_anchors": {"management"},
    "pqc": {"plan", "owner", "plan_reviewed"},
    "assurance": {"evaluation_statement"},
}


class ProfileError(ValueError):
    """The profile is unreadable or does not follow the schema."""


@dataclass(frozen=True)
class Answer:
    """A lifecycle answer: free text, or an explicit not-applicable with its reason."""

    text: str = ""
    na: bool = False
    negative: bool = False  # an honest "this is not done": an answer, not a gap
    fix: str = ""  # suggested or planned improvement for a negative answer

    @property
    def display(self) -> str:
        if self.negative:
            return f"Not done: {self.text}"
        return f"Not applicable: {self.text}" if self.na else self.text


@dataclass(frozen=True)
class ToolCell:
    """Which tool or process performs one lifecycle function for a key class."""

    tool: str
    mode: str  # automated | scheduled | manual
    schedule: str = ""
    evidence: tuple[str, ...] = ()
    note: str = ""


@dataclass(frozen=True)
class Person:
    name: str = ""
    role: str = ""
    date: str = ""
    contact: str = ""


@dataclass
class KeyClass:
    id: str
    name: str
    purpose: str
    match: list[dict[str, Any]]
    owner: str
    custodian: str
    cryptoperiod_days: int | None
    cryptoperiod_na: str
    review_due: dt.date | None
    evidence: list[str]
    notes: str
    answers: dict[str, Answer | None]
    tooling: dict[str, ToolCell | Answer | None] = field(default_factory=dict)
    has_tooling: bool = False
    proposed_days: int | None = None
    proposed_source: str = ""


@dataclass
class Role:
    id: str
    title: str
    holder: str
    responsibilities: list[str]


@dataclass
class Profile:
    doc: dict[str, Any]
    owner: Person
    author: Person
    approver: Person
    system: dict[str, Any]
    roles: list[Role]
    classes: list[KeyClass]
    sections: dict[str, dict[str, Answer | None]]
    risk_acceptances: list[str]
    own_ca_subjects: list[str]
    control_notes: dict[str, dict[str, Any]]
    last_reviewed: dt.date | None = None
    next_review: dt.date | None = None
    extra: dict[str, Any] = field(default_factory=dict)


def _check_keys(node: Any, allowed: set[str], path: str) -> dict[str, Any]:
    if node is None:
        return {}
    if not isinstance(node, dict):
        raise ProfileError(f"{path}: expected a mapping")
    unknown = sorted(set(node) - allowed)
    if unknown:
        raise ProfileError(f"{path}: unknown key(s) {', '.join(map(str, unknown))}")
    return node


def answer(raw: Any, path: str) -> Answer | None:
    """None when the field is a gap (empty, or still a TODO)."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        if set(raw) == {"na"}:
            reason = str(raw["na"] or "").strip()
            return (
                Answer(reason, True) if reason and not reason.upper().startswith("TODO") else None
            )
        if "negative" in raw and set(raw) <= {"negative", "fix"}:
            why = str(raw["negative"] or "").strip()
            fix = str(raw.get("fix") or "").strip()
            ok = why and not why.upper().startswith("TODO")
            return Answer(why, False, True, fix) if ok else None
        raise ProfileError(
            f"{path}: use a string, {{na: <reason>}} or {{negative: <what>, fix: <improvement>}}"
        )
    if not isinstance(raw, str | int | float):
        raise ProfileError(f"{path}: expected text")
    text = str(raw).strip()
    if not text or text.upper().startswith("TODO"):
        return None
    return Answer(text)


def _date(raw: Any, path: str) -> dt.date | None:
    if raw in (None, ""):
        return None
    if isinstance(raw, dt.datetime):
        raise ProfileError(f"{path}: must be a date (YYYY-MM-DD), not a timestamp")
    if isinstance(raw, dt.date):
        return raw
    try:
        return dt.date.fromisoformat(str(raw))
    except ValueError:
        raise ProfileError(f"{path}: {raw!r} is not a date (YYYY-MM-DD)") from None


def _person(raw: Any, path: str) -> Person:
    d = _check_keys(raw, PERSON_KEYS, path)
    return Person(*(str(d.get(k) or "").strip() for k in ("name", "role", "date", "contact")))


def _str_list(raw: Any, path: str) -> list[str]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, list):
        raise ProfileError(f"{path}: expected a list")
    return [str(x).strip() for x in raw if str(x).strip() and not str(x).upper().startswith("TODO")]


def _tool_cell(raw: Any, path: str) -> ToolCell | Answer | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, dict):
        raise ProfileError(f"{path}: expected a mapping (tool, mode, ...) or na/negative")
    if set(raw) <= {"na"} or "negative" in raw:
        return answer(raw, path)
    _check_keys(raw, TOOL_CELL_KEYS, path)
    tool = str(raw.get("tool") or "").strip()
    mode = str(raw.get("mode") or "").strip().lower()
    if not tool or tool.upper().startswith("TODO"):
        return None
    if mode not in TOOL_MODES:
        raise ProfileError(f"{path}.mode: expected one of {', '.join(TOOL_MODES)}")
    ev = raw.get("evidence") or []
    evidence = (str(ev),) if isinstance(ev, str) else tuple(_str_list(ev, f"{path}.evidence"))
    return ToolCell(
        tool,
        mode,
        str(raw.get("schedule") or "").strip(),
        evidence,
        str(raw.get("note") or "").strip(),
    )


def _key_class(raw: Any, path: str) -> KeyClass:
    d = _check_keys(raw, CLASS_KEYS, path)
    cid = str(d.get("id") or "").strip()
    if not cid:
        raise ProfileError(f"{path}: id is required")
    matches = d.get("match") or []
    if not isinstance(matches, list):
        raise ProfileError(f"{path}.match: expected a list of rules")
    for i, m in enumerate(matches):
        _check_keys(m, MATCH_KEYS, f"{path}.match[{i}]")
    cp = d.get("cryptoperiod_days")
    cp_na = ""
    days: int | None = None
    if isinstance(cp, dict):
        ans = answer(cp, f"{path}.cryptoperiod_days")
        cp_na = ans.text if ans else ""
    elif cp not in (None, ""):
        if isinstance(cp, bool) or not isinstance(cp, int) or cp <= 0:
            raise ProfileError(f"{path}.cryptoperiod_days: expected a positive whole number")
        days = cp
    tooling_raw = d.get("tooling")
    tooling: dict[str, ToolCell | Answer | None] = {}
    if tooling_raw is not None:
        names = {f for f, _, _ in TOOL_FUNCTIONS}
        _check_keys(tooling_raw, names, f"{path}.tooling")
        tooling = {f: _tool_cell(tooling_raw.get(f), f"{path}.tooling.{f}") for f in sorted(names)}
    pc = d.get("proposed_cryptoperiod")
    pdays: int | None = None
    psrc = ""
    if pc is not None:
        pcd = _check_keys(pc, {"days", "source"}, f"{path}.proposed_cryptoperiod")
        v = pcd.get("days")
        if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
            raise ProfileError(
                f"{path}.proposed_cryptoperiod.days: expected a positive whole number"
            )
        pdays, psrc = v, str(pcd.get("source") or "").strip()
    return KeyClass(
        id=cid,
        name=str(d.get("name") or cid).strip(),
        purpose=str(d.get("purpose") or "").strip(),
        match=[dict(m) for m in matches if isinstance(m, dict)],
        owner=str(d.get("owner") or "").strip(),
        custodian=str(d.get("custodian") or "").strip(),
        cryptoperiod_days=days,
        cryptoperiod_na=cp_na,
        review_due=_date(d.get("review_due"), f"{path}.review_due"),
        evidence=_str_list(d.get("evidence"), f"{path}.evidence"),
        notes=str(d.get("notes") or "").strip(),
        answers={f: answer(d.get(f), f"{path}.{f}") for f in LIFECYCLE_FIELDS},
        tooling=tooling,
        has_tooling=tooling_raw is not None,
        proposed_days=pdays,
        proposed_source=psrc,
    )


def parse_profile(data: Any) -> Profile:
    """Validate parsed YAML and return the profile. Raises ProfileError / KeyMaterialError."""
    top = _check_keys(data, TOP_KEYS, "profile")
    check_profile(top)
    if top.get("schema") != SCHEMA:
        raise ProfileError(f"schema: expected {SCHEMA!r}, got {top.get('schema')!r}")
    doc = _check_keys(top.get("document"), DOC_KEYS, "document")
    system = _check_keys(top.get("system"), SECTION_KEYS["system"], "system")
    roles: list[Role] = []
    for i, r in enumerate(top.get("roles") or []):
        rd = _check_keys(r, {"id", "title", "holder", "responsibilities"}, f"roles[{i}]")
        if not str(rd.get("id") or "").strip():
            raise ProfileError(f"roles[{i}]: id is required")
        roles.append(
            Role(
                str(rd["id"]).strip(),
                str(rd.get("title") or "").strip(),
                str(rd.get("holder") or "").strip(),
                _str_list(rd.get("responsibilities"), f"roles[{i}].responsibilities"),
            )
        )
    classes = [
        _key_class(c, f"key_classes[{i}]") for i, c in enumerate(top.get("key_classes") or [])
    ]
    ids = [c.id for c in classes]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ProfileError(f"key_classes: duplicate id(s) {', '.join(dupes)}")
    sections: dict[str, dict[str, Answer | None]] = {}
    for name, allowed in SECTION_KEYS.items():
        if name == "system":
            continue
        raw = _check_keys(top.get(name), allowed, name)
        sections[name] = {k: answer(raw.get(k), f"{name}.{k}") for k in sorted(allowed)}
    notes = top.get("control_notes") or {}
    _check_keys(notes, set(notes), "control_notes")
    for cid, n in notes.items():
        _check_keys(n, {"evidence", "note"}, f"control_notes.{cid}")
    interval = doc.get("review_interval_months")
    if interval is not None and (isinstance(interval, bool) or not isinstance(interval, int)):
        raise ProfileError("document.review_interval_months: expected a whole number")
    return Profile(
        doc=doc,
        owner=_person(doc.get("owner"), "document.owner"),
        author=_person(doc.get("author"), "document.author"),
        approver=_person(doc.get("approver"), "document.approver"),
        system=system,
        roles=roles,
        classes=classes,
        sections=sections,
        risk_acceptances=_str_list(top.get("risk_acceptances"), "risk_acceptances"),
        own_ca_subjects=_str_list(top.get("own_ca_subjects"), "own_ca_subjects"),
        control_notes={str(k).lower(): dict(v or {}) for k, v in notes.items()},
        last_reviewed=_date(doc.get("last_reviewed"), "document.last_reviewed"),
        next_review=_date(doc.get("next_review"), "document.next_review"),
    )


def load_profile(path: Path) -> tuple[Profile, bytes]:
    """Read and validate a profile file; returns it with the raw bytes (for the provenance hash)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ProfileError(f"cannot read {path}: {exc}") from exc
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ProfileError(f"{path} is not valid YAML: {exc}") from exc
    return parse_profile(data), raw
