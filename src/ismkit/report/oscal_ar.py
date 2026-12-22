"""OSCAL assessment-results (v1.1.2) output.

Mapping: each assessed ISM control becomes a ``finding`` whose target is the control's
statement part (``ism-1234_smt``). OSCAL targets only allow ``satisfied`` / ``not-satisfied``,
so ``manual-review`` is reported as ``not-satisfied`` with ``reason: other`` and an
``assessment-status`` property carrying the exact ismkit status. Not-applicable controls are
left out of ``reviewed-controls`` and listed in the result description. Each (rule, asset)
finding becomes an ``observation`` with the evidence in ``relevant-evidence``.
A risk-accepted finding becomes an OSCAL ``risk`` (status ``deviation-approved``, the
justification as ``statement``, the expiry as ``deadline``) linked from the control finding
(``related-risks``) and its observation; the control reports ``not-satisfied`` / ``other`` with
an ``assessment-status`` of ``risk-accepted``.
UUIDs are derived deterministically so the same input yields byte-identical output.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from ismkit.model import Assessment, Status
from ismkit.report.common import DISCLAIMER

OSCAL_VERSION = "1.1.2"
NS = "https://github.com/mattew124/ismkit/ns/oscal"
_NAMESPACE = uuid.UUID("6f1c0a0e-5b3d-5c52-9e1b-2f0d8a4f7c11")
IMPORT_AP = "urn:ismkit:implicit-assessment-plan"


def _uid(*parts: str) -> str:
    return str(uuid.uuid5(_NAMESPACE, "|".join(parts)))


def _ts(date: str) -> str:
    return f"{date}T00:00:00+00:00"


def _prop(name: str, value: str) -> dict[str, str]:
    return {"name": name, "ns": NS, "value": value}


def to_dict(a: Assessment) -> dict[str, Any]:
    key = f"{a.classification.value}|{a.ism_release}|{a.as_of}|{a.subject}"
    observations: list[dict[str, Any]] = []
    risks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    reviewed: list[dict[str, str]] = []
    not_applicable: list[str] = []
    for c in a.controls:
        if c.status is Status.NOT_APPLICABLE:
            not_applicable.append(c.control_id)
            continue
        reviewed.append({"control-id": c.control_id})
        obs_refs: list[dict[str, str]] = []
        risk_refs: list[dict[str, str]] = []
        for f in c.findings:
            ouid = _uid(key, c.control_id, f.rule_id, f.evidence.asset_id)
            obs: dict[str, Any] = {
                "uuid": ouid,
                "title": f"{c.control_id.upper()}: {f.evidence.name}",
                "description": f.message,
                "props": [_prop("assessment-status", f.status.value), _prop("rule", f.rule_id)],
                "methods": ["EXAMINE"],
                "subjects": [
                    {
                        "subject-uuid": _uid(key, "asset", f.evidence.asset_id),
                        "type": "component",
                        "title": f.evidence.name,
                        "props": [
                            _prop("asset-kind", f.evidence.asset_kind),
                            *(
                                [_prop("location", f.evidence.location)]
                                if f.evidence.location
                                else []
                            ),
                        ],
                    }
                ],
                "collected": _ts(a.as_of),
            }
            if f.acceptance:
                acc = f.acceptance
                ruid = _uid(key, "risk", c.control_id, f.rule_id, f.evidence.asset_id)
                obs["props"].append(_prop("risk-acceptance-expires", acc.expires_on))
                risks.append(
                    {
                        "uuid": ruid,
                        "title": f"Accepted risk: {c.control_id.upper()} {f.evidence.name}",
                        "description": f.message,
                        "statement": acc.justification,
                        "status": "deviation-approved",
                        "props": [
                            _prop("risk-acceptance", "true"),
                            _prop("original-status", acc.original_status.value),
                            _prop("owner", acc.owner),
                            _prop("accepted-on", acc.accepted_on),
                        ],
                        "deadline": _ts(acc.expires_on),
                        "related-observations": [{"observation-uuid": ouid}],
                    }
                )
                risk_refs.append({"risk-uuid": ruid})
            if f.advisories:
                obs["relevant-evidence"] = [{"description": " ".join(f.advisories)}]
            observations.append(obs)
            obs_refs.append({"observation-uuid": ouid})
        state = "satisfied" if c.status is Status.SATISFIED else "not-satisfied"
        reason = {"satisfied": "pass", "not-satisfied": "fail"}[state]
        if c.status in (Status.MANUAL_REVIEW, Status.RISK_ACCEPTED):
            reason = "other"
        finding: dict[str, Any] = {
            "uuid": _uid(key, "finding", c.control_id),
            "title": c.control_id.upper(),
            "description": c.reason or " ".join(c.statement.split())[:500],
            "props": [_prop("assessment-status", c.status.value)],
            "target": {
                "type": "statement-id",
                "target-id": f"{c.control_id}_smt",
                "status": {"state": state, "reason": reason},
            },
        }
        if c.status is Status.MANUAL_REVIEW:
            finding["target"]["status"]["remarks"] = (
                "Manual review required: the tool could not determine compliance automatically."
            )
        if c.status is Status.RISK_ACCEPTED:
            finding["target"]["status"]["remarks"] = (
                "Risk accepted: every failing finding is covered by an unexpired risk acceptance."
            )
        if obs_refs:
            finding["related-observations"] = obs_refs
        if risk_refs:
            finding["related-risks"] = risk_refs
        findings.append(finding)
    na_text = (
        f" Not applicable (no matching assets): {', '.join(not_applicable)}."
        if not_applicable
        else ""
    )
    result: dict[str, Any] = {
        "uuid": _uid(key, "result"),
        "title": f"ISM cryptography assessment: {a.classification.label}",
        "description": f"CBOM assessment of '{a.subject}' against ISM {a.ism_release} at "
        f"{a.classification.label}. {DISCLAIMER}{na_text}",
        "start": _ts(a.as_of),
        "props": [
            _prop("classification", a.classification.value),
            _prop("ism-release", a.ism_release),
            _prop("module", a.module),
            *[_prop("rule-pack", p) for p in a.rule_packs],
        ],
        "reviewed-controls": {
            "control-selections": [{"include-controls": reviewed}]
            if reviewed
            else [{"include-controls": []}],
        },
        "observations": observations,
        "findings": findings,
    }
    if risks:
        result["risks"] = risks
    if a.warnings:
        result["remarks"] = " ".join(a.warnings)
    return {
        "assessment-results": {
            "uuid": _uid(key, "ar"),
            "metadata": {
                "title": f"ismkit assessment ({a.module}) - {a.classification.label}",
                "last-modified": _ts(a.as_of),
                "version": a.tool_version or "0",
                "oscal-version": OSCAL_VERSION,
            },
            "import-ap": {
                "href": IMPORT_AP,
                "remarks": "No assessment plan was supplied; the plan is implicit in the "
                "chosen classification baseline.",
            },
            "results": [result],
        }
    }


def render(a: Assessment) -> str:
    return json.dumps(to_dict(a), indent=2, ensure_ascii=False) + "\n"
