"""Self-contained HTML report (no external resources, no scripts)."""

from __future__ import annotations

from html import escape

from ismkit.model import Assessment, Status
from ismkit.report.common import DISCLAIMER, acceptance_note, by_status, one_line

CSS = """
body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1b1f23}
h1{font-size:1.6rem}h2{margin-top:2rem;border-bottom:1px solid #d0d7de}
table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{border:1px solid #d0d7de;padding:.3rem .5rem;text-align:left;vertical-align:top}
.s{display:inline-block;padding:0 .5rem;border-radius:1rem;font-size:.8rem;color:#fff}
.not-satisfied{background:#b42318}.manual-review{background:#9a6700}.risk-accepted{background:#0969da}.satisfied{background:#1a7f37}.not-applicable{background:#6e7781}
blockquote{margin:.4rem 0;padding-left:.8rem;border-left:3px solid #d0d7de;color:#57606a}
.sum td{text-align:center;font-size:1.3rem}.note{background:#fff8c5;padding:.6rem;border-radius:.3rem}
"""

TITLES = {
    Status.NOT_SATISFIED: "Not satisfied",
    Status.MANUAL_REVIEW: "Manual review required",
    Status.RISK_ACCEPTED: "Risk accepted",
    Status.SATISFIED: "Satisfied",
    Status.NOT_APPLICABLE: "Not applicable",
}


def _badge(status: Status) -> str:
    return f'<span class="s {status.value}">{escape(status.value)}</span>'


def render(a: Assessment) -> str:
    c = a.counts()
    out = [
        "<!DOCTYPE html>",
        '<html lang="en-AU"><head><meta charset="utf-8">',
        f"<title>ISM cryptography assessment: {escape(a.classification.label)}</title>",
        f"<style>{CSS}</style></head><body>",
        f"<h1>ISM cryptography assessment: {escape(a.classification.label)}</h1>",
        f"<p>Subject: <b>{escape(a.subject)}</b><br>ISM release: {escape(a.ism_release)}<br>"
        f"Assessed as at: {escape(a.as_of)}<br>Tool: ismkit {escape(a.tool_version)}; "
        f"rule pack {escape(', '.join(a.rule_packs))}</p>",
        '<table class="sum"><tr><th>Not satisfied</th><th>Manual review</th>'
        "<th>Risk accepted</th><th>Satisfied</th><th>Not applicable</th></tr>",
        f"<tr><td>{c['not-satisfied']}</td><td>{c['manual-review']}</td>"
        f"<td>{c['risk-accepted']}</td><td>{c['satisfied']}</td>"
        f"<td>{c['not-applicable']}</td></tr></table>",
        f'<p class="note">{escape(DISCLAIMER)}</p>',
    ]
    if a.warnings:
        out.append(
            "<h2>Warnings</h2><ul>" + "".join(f"<li>{escape(w)}</li>" for w in a.warnings) + "</ul>"
        )
    for status, controls in by_status(a).items():
        if not controls:
            continue
        out.append(f"<h2>{TITLES[status]} ({len(controls)})</h2>")
        for ctl in controls:
            out.append(f"<h3>{_badge(ctl.status)} {escape(ctl.control_id.upper())}</h3>")
            out.append(f"<blockquote>{escape(one_line(ctl.statement, 600))}</blockquote>")
            if ctl.reason:
                out.append(f"<p>{escape(ctl.reason)}</p>")
            shown = [f for f in ctl.findings if f.status is not Status.SATISFIED]
            ok = len(ctl.findings) - len(shown)
            if shown and status is not Status.SATISFIED:
                out.append("<table><tr><th>Asset</th><th>Result</th><th>Finding</th></tr>")
                for f in shown:
                    adv = (
                        f"<br><i>Advisory: {escape(' '.join(f.advisories))}</i>"
                        if f.advisories
                        else ""
                    )
                    if f.acceptance:
                        adv += f"<br><i>{escape(acceptance_note(f))}</i>"
                    out.append(
                        f"<tr><td>{escape(f.evidence.name)}</td><td>{_badge(f.status)}</td>"
                        f"<td>{escape(f.message)}{adv}</td></tr>"
                    )
                out.append("</table>")
            if ok and status is not Status.NOT_APPLICABLE:
                out.append(f"<p>{ok} asset(s) satisfied this control.</p>")
    if a.unassessed:
        out.append("<h2>Assets that could not be assessed</h2><ul>")
        out += [
            f"<li>{escape(e.name)} ({escape(e.asset_kind)}): no algorithm reference</li>"
            for e in a.unassessed
        ]
        out.append("</ul>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"
