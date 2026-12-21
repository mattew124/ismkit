"""Plain JSON report (stable, documented in docs/design.md)."""

from __future__ import annotations

import json
from typing import Any

from ismkit.model import Assessment
from ismkit.report.common import DISCLAIMER, evidence_dict, finding_dict

SCHEMA = "ismkit.assessment/1"


def to_dict(a: Assessment) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "module": a.module,
        "tool_version": a.tool_version,
        "classification": a.classification.label,
        "classification_code": a.classification.value,
        "ism_release": a.ism_release,
        "as_of": a.as_of,
        "subject": a.subject,
        "source": a.source,
        "rule_packs": a.rule_packs,
        "summary": a.counts(),
        "warnings": a.warnings,
        "disclaimer": DISCLAIMER,
        "controls": [
            {
                "id": c.control_id,
                "status": c.status.value,
                "group": c.group,
                "revision": c.revision,
                "statement": c.statement,
                "reason": c.reason,
                "findings": [finding_dict(f) for f in c.findings],
            }
            for c in a.controls
        ],
        "unassessed": [evidence_dict(e) for e in a.unassessed],
    }


def render(a: Assessment) -> str:
    return json.dumps(to_dict(a), indent=2, ensure_ascii=False) + "\n"
