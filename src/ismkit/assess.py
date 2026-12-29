"""Assess a CBOM against ISM cryptography controls for a classification baseline."""

from __future__ import annotations

import datetime as dt
from typing import Any

from ismkit import __version__
from ismkit.accept import Entry, apply_acceptances
from ismkit.catalog.oscal import Catalog
from ismkit.catalog.store import CRYPTO_CHAPTER
from ismkit.cbom import Cbom, Fact, build_facts
from ismkit.model import Assessment, Classification, ControlResult, Evidence, Finding, Status
from ismkit.rules import RulePack, evaluate
from ismkit.rules.review import check_pack
from ismkit.trust import aggregate, trust_info


def _inventory(facts: list[Fact], n_unassessed: int) -> dict[str, Any]:
    algos = [f.attrs for f in facts if f.kind == "algorithm"]
    qv = sum(1 for a in algos if a.get("quantum_vulnerable"))
    has = {
        "ML-DSA-87": any(a.get("family") == "ml-dsa" and a.get("param_set") == "87" for a in algos),
        "ML-KEM-1024": any(
            a.get("family") == "ml-kem" and a.get("param_set") == "1024" for a in algos
        ),
        "SHA-384": any(a.get("sha2_bits") == 384 for a in algos),
        "SHA-512": any(a.get("sha2_bits") == 512 for a in algos),
        "AES-256": any(a.get("family") == "aes" and a.get("key_bits") == 256 for a in algos),
    }
    missing = [k for k, v in has.items() if not v]
    return {
        "n_assets": len(facts),
        "n_quantum_vulnerable": qv,
        "n_unassessed": n_unassessed,
        "missing": ", ".join(missing) if missing else None,
    }


def assess_cbom(
    cbom: Cbom,
    catalog: Catalog,
    pack: RulePack,
    classification: Classification,
    *,
    as_of: dt.date | None = None,
    acceptances: list[Entry] | None = None,
    policies: list[RulePack] | None = None,
) -> Assessment:
    as_of = as_of or dt.date.today()
    baseline = catalog.baseline(classification)
    facts, unassessed_assets = build_facts(cbom)
    warnings = check_pack(pack, catalog)
    if not cbom.assets:
        warnings.append(
            "The CBOM contains no cryptographic assets (components with cryptoProperties); "
            "nothing could be assessed. Completeness of the CBOM is the user's responsibility."
        )
    inv = _inventory(facts, len(unassessed_assets))
    inv_ev = Evidence("inventory", "inventory", cbom.subject or "CBOM", attributes=dict(inv))
    findings = evaluate(
        pack, facts, in_baseline=baseline, as_of=as_of, inventory=inv, inventory_evidence=inv_ev
    )
    policy_controls: set[str] = set()
    for policy in policies or []:
        warnings += [w for w in check_pack(policy, catalog) if w not in warnings]
        policy_controls |= {r.control for r in policy.rules}
        for f in evaluate(policy, facts, in_baseline=policy.control_ids, as_of=as_of):
            f.rule_id = f"policy.{policy.id}.{f.rule_id}"
            f.message = f"Stricter than the ISM ({policy.title}): {f.message}"
            findings.append(f)
    findings = aggregate(findings, trust_info(cbom, facts))
    if acceptances:
        findings, accept_warnings = apply_acceptances(findings, acceptances, as_of)
        warnings += accept_warnings
    by_control: dict[str, list[Finding]] = {}
    for f in findings:
        by_control.setdefault(f.control_id, []).append(f)

    scope = set(pack.control_ids) | set(pack.extra_controls)
    crypto_ids = {c.id for c in catalog.chapter_controls(CRYPTO_CHAPTER)}
    uncovered = sorted((crypto_ids & baseline) - scope)
    if uncovered:
        warnings.append(
            f"{len(uncovered)} cryptography control(s) in this baseline have no rule or manual "
            f"entry in the rule pack and are reported as manual-review: {', '.join(uncovered)}"
        )
    results: list[ControlResult] = []
    reported = ((scope | set(uncovered)) & baseline) | policy_controls
    for cid in sorted(reported & set(catalog.controls)):
        control = catalog.controls[cid]
        fs = by_control.get(cid, [])
        has_rules = cid in policy_controls or any(r.control == cid for r in pack.rules)
        if fs:
            status = max((f.status for f in fs), key=lambda s: s.severity)
            reason = ""
        elif cid in pack.manual:
            status, reason = Status.MANUAL_REVIEW, pack.manual[cid]
        elif cid in uncovered:
            status = Status.MANUAL_REVIEW
            reason = "No rule in the rule pack covers this control; assess it manually."
        elif has_rules:
            status = Status.NOT_APPLICABLE
            reason = "No assets governed by this control were found in the CBOM."
        else:
            status, reason = Status.MANUAL_REVIEW, "Not assessable from a CBOM."
        results.append(
            ControlResult(
                cid, status, control.statement, fs, reason, control.group, control.revision
            )
        )
    unassessed = [
        Evidence(a.id, a.asset_type, a.name, a.component, a.location) for a in unassessed_assets
    ]
    return Assessment(
        module="cbom-crypto",
        classification=classification,
        ism_release=catalog.version,
        as_of=as_of.isoformat(),
        subject=cbom.subject or cbom.source_path or "CBOM",
        controls=results,
        warnings=warnings,
        unassessed=unassessed,
        tool_version=__version__,
        source=cbom.source_path,
        rule_packs=[f"{p.id} {p.version}" for p in [pack, *(policies or [])]],
    )
