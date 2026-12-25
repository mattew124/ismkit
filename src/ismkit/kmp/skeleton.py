"""``ismkit kmp init``: write a profile skeleton from a CBOM.

The skeleton proposes key classes and match rules from what the CBOM contains (certificates and
key material by protocol; components whose keys the CBOM does not list). It does not guess any
lifecycle fact: every answer is left empty, and so appears as a gap until a person fills it in.
"""

from __future__ import annotations

import json
import re

from ismkit.cbom import Cbom
from ismkit.kmp.inventory import Item, build_inventory
from ismkit.kmp.profile import LIFECYCLE, SCHEMA, TOOL_FUNCTIONS


def _q(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def _hint(it: Item) -> tuple[str, str, str]:
    proto = it.protocols[0] if it.protocols else ""
    if it.kind == "certificate":
        return (
            f"{proto or 'x509'}-certificate",
            "certificate",
            f"{(proto or 'X.509').upper()} certificates",
        )
    if it.kind == "key-material":
        base = proto or "key-material"
        return (f"{base}-keys", "related-crypto-material", f"{base.upper()} key material")
    if proto:
        return (f"{proto}-keys", "holder", f"{proto.upper()} keys (not listed in the CBOM)")
    slug = re.sub(r"[^a-z0-9]+", "-", it.holder_name.lower()).strip("-") or "component"
    return (f"{slug}-keys", "holder", f"Keys of {it.holder_name} (no recognised protocol)")


def render_skeleton(cbom: Cbom) -> str:
    inv = build_inventory(cbom)
    groups: dict[tuple[str, str, str], list[Item]] = {}
    for it in inv.items:
        groups.setdefault(_hint(it), []).append(it)
    out: list[str] = [
        "# ismkit key management profile (skeleton).",
        "# Every empty field is a visible gap in the generated plan. Fill in what is true of the",
        '# real system; do not guess. Use {na: "reason"} where a topic genuinely does not apply.',
        "# Never put keys, passwords or tokens in this file: describe where they are held.",
        f"schema: {SCHEMA}",
        "document:",
        '  title: "Key Management Plan"',
        '  system_name: ""',
        '  version: ""',
        '  status: "Draft"',
        '  marking: ""               # classification marking, exactly as your organisation requires',
        '  system_classification: ""  # NON_CLASSIFIED | OFFICIAL_SENSITIVE | PROTECTED | SECRET | TOP_SECRET',
        '  owner: {name: "", role: ""}',
        '  author: {name: "", role: ""}',
        '  approver: {name: "", role: "", date: ""}',
        '  last_reviewed: ""          # YYYY-MM-DD',
        '  next_review: ""            # YYYY-MM-DD',
        "  review_interval_months: 12",
        '  change_history: []         # - {version: "0.1", date: "YYYY-MM-DD", author: "", summary: ""}',
        "  distribution: []",
        "system:",
        '  description: ""',
        '  boundary: ""',
        "  in_scope: []",
        "  out_of_scope: []",
        "  key_stores: []             # - {name, kind, location, protection}",
        "  cryptographic_equipment: []  # - {name, purpose, assurance}",
        "roles:                       # ids are referenced by key classes below",
        '  - {id: key-owner, title: "", holder: "", responsibilities: []}',
        '  - {id: key-custodian, title: "", holder: "", responsibilities: []}',
        "compromise:",
        '  reporting: ""   # ISM-0142: how and to whom (CISO or delegate) a compromise is reported',
        '  rekey: ""       # ISM-1091: how keying material is changed after compromise',
        '  exercises: ""',
        "recovery:",
        '  data_recovery: ""   # ISM-0455: how encrypted data is recovered if a key is lost',
        '  key_backup: ""',
        '  last_tested: ""',
        "transport:",
        '  keyed_equipment: ""  # ISM-0501, or {na: "no keyed equipment is transported"}',
        "accounting:",
        '  register: ""',
        '  logging: ""',
        '  retention: ""',
        '  review: ""',
        "trust_anchors:",
        '  management: ""',
        "pqc:",
        '  plan: ""            # ISM-2073: where the post-quantum transition plan is and what it says',
        '  owner: ""',
        '  plan_reviewed: ""',
        "assurance:",
        '  evaluation_statement: ""  # Common Criteria / other assurance of the crypto products used',
        "own_ca_subjects: []         # CA certificates you operate, kept in the inventory (globs)",
        "risk_acceptances: []         # paths to risk-acceptance registers (relative to this file)",
        'control_notes: {}            # ism-0507: {evidence: ["doc ref"], note: ""}',
        "key_classes:",
    ]
    if not groups:
        out.append("  []  # the CBOM lists no key-bearing assets; add classes by hand")
    used: set[str] = set()
    for (cid, atype, name), its in sorted(groups.items()):
        if cid in used:  # same hint for another asset type or name: keep class ids unique
            cid = f"{cid}-{atype}"
            n = 2
            while cid in used:
                cid, n = f"{cid.rsplit('-', 1)[0]}-{n}" if n > 2 else f"{cid}-{n}", n + 1
        used.add(cid)
        holders = sorted({it.holder for it in its})
        out += [
            f"  - id: {cid}",
            f"    name: {_q(name)}",
            '    purpose: ""',
            "    match:",
            f"      - asset_type: {atype}",
            f"        holder: [{', '.join(_q(h) for h in holders)}]  # tighten to a glob if suitable",
            '    owner: ""        # a role id from roles above',
            '    custodian: ""',
            '    cryptoperiod_days:    # whole days, or {na: "reason"}',
        ]
        for fld, label, _ in LIFECYCLE:
            out.append(f'    {fld}: ""   # {label}')
        out += ["    evidence: []", '    notes: ""']
        out.append(
            "    tooling:   # per function: {tool, mode: automated|scheduled|manual, schedule, evidence}"
        )
        for fn, label, _ in TOOL_FUNCTIONS:
            out.append(
                f'      {fn}: {{tool: "", mode: "", schedule: "", evidence: []}}   # {label}'
            )
    return "\n".join(out) + "\n"
