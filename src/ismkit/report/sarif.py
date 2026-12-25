"""SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers."""

from __future__ import annotations

import json
from typing import Any

from ismkit.model import Assessment, Status

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {Status.NOT_SATISFIED: "error", Status.MANUAL_REVIEW: "warning"}


def to_dict(a: Assessment) -> dict[str, Any]:
    uri = (a.source or "cbom.json").replace("\\", "/")
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for c in a.controls:
        for f in c.findings:
            shown = f.acceptance.original_status if f.acceptance else f.status
            if shown not in LEVEL:
                continue
            rules.setdefault(
                c.control_id,
                {
                    "id": c.control_id.upper(),
                    "name": c.control_id.upper(),
                    "shortDescription": {"text": f"ISM control {c.control_id.upper()}"},
                    "fullDescription": {"text": " ".join(c.statement.split())[:1000]},
                    "helpUri": "https://www.cyber.gov.au/ism",
                    "properties": {"group": c.group, "revision": c.revision},
                },
            )
            region = {"startLine": f.evidence.line or 1}
            result: dict[str, Any] = {
                "ruleId": c.control_id.upper(),
                "level": LEVEL[shown],
                "message": {"text": f"{f.message} [{a.classification.label}]"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": region,
                        },
                        "logicalLocations": [
                            {
                                "name": f.evidence.name,
                                "fullyQualifiedName": f.evidence.asset_id,
                                "kind": f.evidence.asset_kind,
                            }
                        ],
                    }
                ],
                "partialFingerprints": {
                    "ismkit/v1": f"{c.control_id}:{f.rule_id}:{f.evidence.asset_id}"
                },
                "properties": {
                    "status": f.status.value,
                    "classification": a.classification.value,
                    "advisories": f.advisories,
                },
            }
            if f.acceptance:
                a_ = f.acceptance
                result["suppressions"] = [
                    {
                        "kind": "external",
                        "status": "accepted",
                        "justification": a_.justification,
                        "properties": {
                            "owner": a_.owner,
                            "acceptedOn": a_.accepted_on,
                            "expiresOn": a_.expires_on,
                        },
                    }
                ]
            results.append(result)
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ismkit",
                        "version": a.tool_version,
                        "informationUri": "https://github.com/mattew124/ismkit",
                        "rules": list(rules.values()),
                    }
                },
                "properties": {
                    "ismRelease": a.ism_release,
                    "asOf": a.as_of,
                    "classification": a.classification.label,
                },
                "results": results,
            }
        ],
    }


def render(a: Assessment) -> str:
    return json.dumps(to_dict(a), indent=2, ensure_ascii=False) + "\n"
