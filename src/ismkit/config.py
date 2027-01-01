"""``config`` module: assess collected configuration facts against ISM technical controls.

A facts file (``ismkit.facts/1``) lists assets, each with a kind and the attributes a collector
could read. What could not be read is left out, which gives manual review rather than a pass.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ismkit import __version__
from ismkit.accept import Entry, apply_acceptances
from ismkit.catalog.oscal import Catalog
from ismkit.model import Assessment, Classification, ControlResult, Evidence, Finding, Status
from ismkit.rules import RulePack, evaluate
from ismkit.rules.review import check_pack

SCHEMA = "ismkit.facts/1"


class FactsError(ValueError):
    """A facts file is unreadable or malformed."""


@dataclass(frozen=True)
class ConfigFact:
    id: str
    kind: str
    name: str
    attrs: dict[str, Any]
    source: str = ""

    def evidence(self) -> Evidence:
        return Evidence(
            self.id, self.kind, self.name, location=self.source, attributes=dict(self.attrs)
        )


@dataclass
class Facts:
    subject: str
    collected_at: str
    assets: list[ConfigFact]


def parse_facts(data: Any, where: str = "facts") -> Facts:
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise FactsError(f"{where}: not an {SCHEMA} document")
    assets = []
    for n, raw in enumerate(data.get("assets") or [], 1):
        if not isinstance(raw, dict) or not raw.get("id") or not raw.get("kind"):
            raise FactsError(f"{where}: asset {n} needs an id and a kind")
        attrs = raw.get("attributes") or {}
        if not isinstance(attrs, dict):
            raise FactsError(f"{where}: asset {raw['id']}: attributes must be a mapping")
        known = {str(k): v for k, v in attrs.items() if v is not None}
        assets.append(
            ConfigFact(
                str(raw["id"]),
                str(raw["kind"]),
                str(raw.get("name") or raw["id"]),
                known,
                str(raw.get("source") or ""),
            )
        )
    return Facts(str(data.get("subject") or ""), str(data.get("collected_at") or ""), assets)


def load_facts(paths: list[Path]) -> Facts:
    """Load and join facts files; the oldest collection date is kept."""
    merged = Facts("", "", [])
    seen: dict[tuple[str, str], str] = {}
    for path in paths:
        try:
            facts = parse_facts(json.loads(path.read_text("utf-8")), str(path))
        except json.JSONDecodeError as exc:
            raise FactsError(f"{path} is not valid JSON: {exc}") from exc
        for a in facts.assets:
            key = (a.kind, a.id)
            if key in seen:
                raise FactsError(f"{path}: {a.kind} {a.id} is already in {seen[key]}")
            seen[key] = str(path)
        merged.assets += facts.assets
        merged.subject = merged.subject or facts.subject
        dates = [d for d in (merged.collected_at, facts.collected_at) if d]
        merged.collected_at = min(dates, default="")
    return merged


def _unknowns(facts: Facts, pack: RulePack) -> list[str]:
    out = []
    for a in facts.assets:
        declared = pack.subjects.get(a.kind)
        if declared is None:
            out.append(f"{a.id}: no rules know the asset kind {a.kind!r}")
            continue
        extra = sorted(set(a.attrs) - set(declared))
        if extra:
            out.append(f"{a.id}: unknown {a.kind} attribute(s) ignored: {', '.join(extra)}")
    return out


def assess_config(
    facts: Facts,
    catalog: Catalog,
    pack: RulePack,
    classification: Classification,
    *,
    as_of: dt.date | None = None,
    acceptances: list[Entry] | None = None,
    source: str = "",
) -> Assessment:
    as_of = as_of or dt.date.today()
    baseline = catalog.baseline(classification)
    warnings = check_pack(pack, catalog) + _unknowns(facts, pack)
    findings = evaluate(pack, facts.assets, in_baseline=baseline, as_of=as_of)
    if acceptances:
        findings, notes = apply_acceptances(findings, acceptances, as_of)
        warnings += notes
    by_control: dict[str, list[Finding]] = {}
    for f in findings:
        by_control.setdefault(f.control_id, []).append(f)
    remaining: dict[str, list[str]] = {}
    kinds: dict[str, set[str]] = {}
    for r in pack.rules:
        kinds.setdefault(r.control, set()).update(r.subjects)
        if r.remaining and r.remaining not in remaining.setdefault(r.control, []):
            remaining[r.control].append(r.remaining)
    results = []
    for cid in sorted(pack.control_ids & baseline & set(catalog.controls)):
        fs = by_control.get(cid, [])
        reason = ""
        if fs:
            status = max((f.status for f in fs), key=lambda s: s.severity)
            if status is Status.SATISFIED and remaining.get(cid):
                status = Status.MANUAL_REVIEW
                reason = "Automated checks passed. Still to confirm: "
                reason += "; ".join(remaining[cid]) + "."
        else:
            status = Status.MANUAL_REVIEW
            reason = f"No {' or '.join(sorted(kinds[cid]))} this check covers is in the facts."
        control = catalog.controls[cid]
        results.append(
            ControlResult(
                cid, status, control.statement, fs, reason, control.group, control.revision
            )
        )
    return Assessment(
        module="config",
        classification=classification,
        ism_release=catalog.version,
        as_of=as_of.isoformat(),
        subject=facts.subject or "Configuration facts",
        controls=results,
        warnings=warnings,
        tool_version=__version__,
        source=source,
        rule_packs=[f"{pack.id} {pack.version}"],
    )
