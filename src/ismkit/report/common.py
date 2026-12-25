"""Helpers shared by the report writers."""

from __future__ import annotations

from typing import Any

from ismkit.model import Assessment, ControlResult, Evidence, Finding, Status

DISCLAIMER = (
    "This is an automated aid, not an accreditation or IRAP assessment. It assesses only what "
    "is declared in the supplied CBOM; completeness of the CBOM is the user's responsibility. "
    "Systems handling SECRET and above need ASD-evaluated HACE and a real IRAP assessment."
)

ORDER = [
    Status.NOT_SATISFIED,
    Status.MANUAL_REVIEW,
    Status.RISK_ACCEPTED,
    Status.SATISFIED,
    Status.NOT_APPLICABLE,
]


def by_status(a: Assessment) -> dict[Status, list[ControlResult]]:
    out: dict[Status, list[ControlResult]] = {s: [] for s in ORDER}
    for c in a.controls:
        out[c.status].append(c)
    return out


def control_number(control_id: str) -> str:
    return control_id.upper()


def evidence_dict(e: Evidence) -> dict[str, Any]:
    return {
        "asset": e.asset_id,
        "kind": e.asset_kind,
        "name": e.name,
        "component": e.component,
        "location": e.location,
        "line": e.line,
    }


def acceptance_dict(f: Finding) -> dict[str, Any] | None:
    a = f.acceptance
    if a is None:
        return None
    return {
        "justification": a.justification,
        "owner": a.owner,
        "accepted_on": a.accepted_on,
        "expires_on": a.expires_on,
        "original_status": a.original_status.value,
    }


def acceptance_note(f: Finding) -> str:
    """One-line human text for an accepted finding ('' for any other)."""
    a = f.acceptance
    if a is None:
        return ""
    return (
        f"Risk accepted by {a.owner} until {a.expires_on} "
        f"(was {a.original_status.value}): {a.justification}"
    )


def finding_dict(f: Finding) -> dict[str, Any]:
    out: dict[str, Any] = {
        "rule": f.rule_id,
        "status": f.status.value,
        "message": f.message,
        "advisories": f.advisories,
        "sunset": f.sunset,
        "evidence": evidence_dict(f.evidence),
    }
    accepted = acceptance_dict(f)
    if accepted:
        out["acceptance"] = accepted
    return out


def one_line(text: str, limit: int = 400) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."
