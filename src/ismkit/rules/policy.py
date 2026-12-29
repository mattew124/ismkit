"""Organisation policy: requirements stricter than the ISM, written in the rule pack format.

A policy rule names the ISM control it tightens and may only add findings that are
``not-approved`` or ``manual-review``. A control takes its worst finding, so a policy can never
turn an ISM failure into a pass. See ``docs/policy.md``.
"""

from __future__ import annotations

from pathlib import Path

from ismkit.rules.loader import RulePack, RulePackError, load_pack

_TIGHTENING = {"not-approved", "manual-review"}


def load_policy(path: Path) -> RulePack:
    pack = load_pack(path)
    if pack.manual or pack.extra_controls:
        raise RulePackError(f"{path}: a policy holds rules only")
    for rule in pack.rules:
        loose = sorted({c.outcome for c in rule.cases} - _TIGHTENING)
        if loose:
            raise RulePackError(
                f"{path}: rule {rule.id}: a policy may only tighten "
                f"(outcome {', '.join(loose)} is not allowed)"
            )
    return pack
