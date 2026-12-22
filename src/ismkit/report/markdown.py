"""Markdown report."""

from __future__ import annotations

from ismkit.model import Assessment, ControlResult, Status
from ismkit.report.common import DISCLAIMER, acceptance_note, by_status, one_line


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _control_block(c: ControlResult, detail: bool) -> list[str]:
    lines = [f"### {c.control_id.upper()}", "", f"> {one_line(c.statement, 600)}", ""]
    if c.reason:
        lines += [f"{c.reason}", ""]
    shown = [
        f for f in c.findings if f.status is not Status.SATISFIED or c.status is Status.SATISFIED
    ]
    ok = len(c.findings) - len([f for f in c.findings if f.status is not Status.SATISFIED])
    if detail and shown and c.status is not Status.SATISFIED:
        lines += ["| Asset | Result | Finding |", "|---|---|---|"]
        for f in shown:
            name = _cell(f.evidence.name)
            note = _cell(f.message)
            if f.advisories:
                note += " *Advisory:* " + _cell(" ".join(f.advisories))
            if f.acceptance:
                note += " *" + _cell(acceptance_note(f)) + "*"
            lines.append(f"| {name} | {f.status.value} | {note} |")
        lines.append("")
    if c.findings and ok and c.status is not Status.SATISFIED:
        lines += [f"{ok} other asset(s) satisfied this control.", ""]
    elif c.status is Status.SATISFIED and c.findings:
        notes = sorted({a for f in c.findings for a in f.advisories})
        lines += [f"{len(c.findings)} asset(s) checked, all satisfied.", ""]
        lines += [f"*Advisory:* {n}" for n in notes] + ([""] if notes else [])
    return lines


def render(a: Assessment) -> str:
    groups = by_status(a)
    c = a.counts()
    lines = [
        f"# ISM cryptography assessment: {a.classification.label}",
        "",
        f"- **Subject:** {a.subject}",
        f"- **ISM release:** {a.ism_release}",
        f"- **Assessed as at:** {a.as_of}",
        f"- **Tool:** ismkit {a.tool_version}; rule pack {', '.join(a.rule_packs)}",
        "",
        "## Summary",
        "",
        "| Not satisfied | Manual review | Risk accepted | Satisfied | Not applicable |",
        "|---:|---:|---:|---:|---:|",
        f"| {c['not-satisfied']} | {c['manual-review']} | {c['risk-accepted']} | "
        f"{c['satisfied']} | {c['not-applicable']} |",
        "",
        f"> {DISCLAIMER}",
        "",
    ]
    if a.warnings:
        lines += ["## Warnings", "", *[f"- {w}" for w in a.warnings], ""]
    titles = {
        Status.NOT_SATISFIED: "Not satisfied",
        Status.MANUAL_REVIEW: "Manual review required",
        Status.RISK_ACCEPTED: "Risk accepted",
        Status.SATISFIED: "Satisfied",
        Status.NOT_APPLICABLE: "Not applicable (no matching assets in the CBOM)",
    }
    for status, controls in groups.items():
        if not controls:
            continue
        lines += [f"## {titles[status]} ({len(controls)})", ""]
        for ctl in controls:
            lines += _control_block(ctl, detail=status is not Status.NOT_APPLICABLE)
    if a.unassessed:
        lines += ["## Assets that could not be assessed", ""]
        lines += [
            f"- {e.name} ({e.asset_kind}, {e.asset_id}): no algorithm reference"
            for e in a.unassessed
        ]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
