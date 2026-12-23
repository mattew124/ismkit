"""Assemble the key management plan from a CBOM, a profile and (optionally) an assessment.

Every statement in the output has one of three origins, and the document says which:

* CBOM: read mechanically from the CBOM (algorithms, key sizes, certificate validity, where).
* PROFILE: written by a person in the profile. ismkit records it; it does not verify it.
* GAP: required but absent. Never replaced with plausible text.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from ismkit import __version__
from ismkit.accept import Entry
from ismkit.catalog.oscal import Catalog
from ismkit.cbom import Cbom
from ismkit.kmp.doc import (
    Block,
    Bullets,
    Document,
    GapItem,
    Heading,
    Para,
    Table,
    gap,
)
from ismkit.kmp.inventory import (
    PQC_FAMILIES,
    VULNERABLE_FAMILIES,
    Inventory,
    Item,
    build_inventory,
    map_items,
)
from ismkit.kmp.profile import (
    LIFECYCLE,
    LIFECYCLE_FIELDS,
    TOOL_FUNCTIONS,
    Answer,
    KeyClass,
    Profile,
    ProfileError,
    ToolCell,
)
from ismkit.model import Classification

SOON_DAYS = 30
# ISM controls the traceability table covers (the catalogue test fixture keeps these too).
KMP_CONTROLS = (
    "ism-0507",
    "ism-0142",
    "ism-1091",
    "ism-0455",
    "ism-0501",
    "ism-2073",
    "ism-1917",
    "ism-2083",
    "ism-2082",
    "ism-0457",
    "ism-0465",
    "ism-0460",
    "ism-0467",
    "ism-0499",
    "ism-1802",
    "ism-0477",
    "ism-1449",
    "ism-0489",
)
SOURCES: tuple[tuple[str, str, str], ...] = (
    (
        "ISM",
        "Australian Cyber Security Centre, Information Security Manual, Guidelines for "
        "cryptography (cryptographic fundamentals: key management, compromise, recovery, "
        "transport; "
        "transitioning to post-quantum cryptography) and Guidelines for software development "
        "(cryptographic bill of materials). Machine-readable text: ISM OSCAL release below.",
        "https://www.cyber.gov.au/ism",
    ),
    (
        "Third party (not verified)",
        "Change history of ISM-0507 as mirrored by an unofficial site: key management plans "
        "recommended in earlier editions, removed November 2018, replaced June 2022 by "
        "processes and procedures. Not checked against ASD's own archive.",
        "https://ismcontrol.xyz/0507/",
    ),
    (
        "ASD guidance (not an ISM control)",
        "ASD and DISR, Managing cryptographic keys and secrets (August 2025). Referenced from the "
        "ISM; names the areas a key management plan should cover.",
        "https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/"
        "secure-by-design/managing-cryptographic-keys-and-secrets",
    ),
    (
        "NIST (not ISM)",
        "NIST SP 800-57 Part 2 Rev. 1, Best Practices for Key Management Organizations "
        "(May 2019): key management planning information, key management specification, "
        "CKMS practice statement. Used for structure where the ISM is silent.",
        "https://doi.org/10.6028/NIST.SP.800-57pt2r1",
    ),
    (
        "NIST (not ISM)",
        "NIST SP 800-130, A Framework for Designing Cryptographic Key Management Systems "
        "(August 2013): key lifecycle functions and compromise recovery topics.",
        "https://doi.org/10.6028/NIST.SP.800-130",
    ),
    (
        "NIST (not ISM)",
        "NIST SP 800-57 Part 1 Rev. 5, Recommendation for Key Management: General (May 2020). "
        "Named in the ISM as further information on general key management practice; the "
        "source of the cryptoperiod concept.",
        "https://doi.org/10.6028/NIST.SP.800-57pt1r5",
    ),
)


@dataclass
class Inputs:
    cbom: Cbom
    cbom_bytes: bytes
    cbom_name: str
    profile: Profile
    profile_bytes: bytes
    profile_name: str
    catalog: Catalog
    catalog_sha256: str
    as_of: dt.date
    generated_at: str
    assessment: dict[str, Any] | None = None
    assessment_bytes: bytes = b""
    acceptances: list[Entry] = field(default_factory=list)
    acceptance_hashes: list[tuple[str, str]] = field(default_factory=list)
    invocation: str = ""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _d(d: dt.date | None) -> str:
    return d.isoformat() if d else ""


class Builder:
    def __init__(self, inp: Inputs) -> None:
        self.i = inp
        self.p = inp.profile
        self.blocks: list[Block] = []
        self.gaps: list[GapItem] = []
        self.unmapped: list[str] = []
        self.expired: list[str] = []
        self.sec: dict[str, str] = {}
        self._n = 0
        self._sub = 0
        try:
            sc = str(self.p.doc.get("system_classification") or "").strip()
            self.classification: Classification | None = Classification.parse(sc) if sc else None
        except ValueError as exc:
            raise ProfileError(f"document.system_classification: {exc}") from None
        self.baseline: frozenset[str] | None = (
            inp.catalog.baseline(self.classification) if self.classification else None
        )
        self.inv: Inventory = build_inventory(inp.cbom, self.p.own_ca_subjects)
        self.weak: list[tuple[str, str, str]] = []
        map_items(self.inv.items, self.p.classes)
        self.role_ids = {r.id for r in self.p.roles}

    # -- helpers ---------------------------------------------------------------------------
    def gap(self, category: str, where: str, text: str) -> str:
        self.gaps.append(GapItem(f"G-{len(self.gaps) + 1:03d}", category, where, text))
        return gap(text)

    def h(self, level: int, text: str, key: str = "") -> None:
        if level == 1:
            self._n += 1
            self._sub = 0
            label = f"{self._n}. {text}"
            num = str(self._n)
        elif level == 2:
            self._sub += 1
            label = f"{self._n}.{self._sub} {text}"
            num = f"{self._n}.{self._sub}"
        else:
            label, num = text, ""
        if key:
            self.sec[key] = num
        self.blocks.append(Heading(level, label, key or f"s{len(self.blocks)}"))

    def annex(self, letter: str, text: str, key: str) -> None:
        self.sec[key] = f"Annex {letter}"
        self.blocks.append(Heading(1, f"Annex {letter}. {text}", key))

    def para(self, text: str, kind: str = "") -> None:
        self.blocks.append(Para(text, kind))

    def table(
        self, headers: list[str], rows: list[list[str]], caption: str = "", kv: bool = False
    ) -> None:
        self.blocks.append(Table(headers, rows, caption, kv))

    def need(self, value: str, category: str, where: str, what: str) -> str:
        return value if value else self.gap(category, where, f"{what} not provided")

    def ans(self, a: Answer | None, category: str, where: str, what: str) -> str:
        if a is not None and a.negative:
            self.weak.append((where, a.text, a.fix))
        return a.display if a else self.gap(category, where, f"{what} not provided")

    def ctl(self, cid: str) -> str:
        c = self.i.catalog.controls.get(cid)
        return f"{cid.upper()} (rev {c.revision})" if c else f"{cid.upper()}"

    def stmt(self, cid: str) -> str:
        c = self.i.catalog.controls.get(cid)
        if c is None:
            return f"{cid.upper()}: not present in ISM release {self.i.catalog.version}."
        return f"{cid.upper()} (revision {c.revision}, updated {c.updated}): {c.statement}"

    # -- sections --------------------------------------------------------------------------
    def build(self) -> Document:
        p = self.p
        sysname = str(p.doc.get("system_name") or "").strip()
        title = str(p.doc.get("title") or "").strip() or "Key Management Plan"
        marking = str(p.doc.get("marking") or "").strip()
        self.document_control(title, sysname, marking)
        self.summary = Para("", "notice")
        self.blocks.append(self.summary)
        self.purpose()
        self.system()
        self.roles()
        self.classes_overview()
        self.lifecycle()
        self.tooling()
        self.cryptoperiods()
        self.compromise_recovery()
        self.accounting()
        self.trust()
        self.pqc()
        self.assurance()
        self.weaknesses_head()
        self.risk()
        self.h(1, "Control traceability", "trace")
        self.traceability()
        self.weaknesses_fill()
        self.blocks.extend(self.gap_register())
        self.summary.text = (
            f"Completeness at generation: {len(self.gaps)} gap(s), {len(self.unmapped)} unmapped "
            f"key asset(s), {len(self.expired)} expired review(s). See section {self.sec['gaps']}."
        )
        self.annex_inventory()
        self.annex_provenance()
        self.annex_sources()
        doc = Document(
            title=title,
            subtitle=sysname,
            marking=marking,
            blocks=self.blocks,
            gaps=self.gaps,
            unmapped=self.unmapped,
            expired_reviews=self.expired,
            provenance=self.provenance(),
        )
        return doc

    def document_control(self, title: str, sysname: str, marking: str) -> None:
        p = self.p
        w = "Document control"
        self.h(1, "Document control", "control")
        doc = p.doc

        def person(x: Any, who: str) -> str:
            if not x.name:
                return self.gap("document-control", w, f"{who} not named")
            return (
                f"{x.name}, {x.role}"
                if x.role
                else self.gap("document-control", w, f"{who} role not stated ({x.name})")
            )

        interval = doc.get("review_interval_months")
        approver = p.approver
        if not approver.name:
            appr = self.gap("document-control", w, "approver not named; this plan is not approved")
        elif not approver.date:
            appr = self.gap("document-control", w, f"approval date not recorded ({approver.name})")
        else:
            appr = (
                f"{approver.name}, {approver.role or 'role not stated'} (approved {approver.date})"
            )
        rows = [
            ["Title", title],
            ["System", self.need(sysname, "document-control", w, "system name")],
            ["Version", self.need(str(doc.get("version") or ""), "document-control", w, "version")],
            ["Status", self.need(str(doc.get("status") or ""), "document-control", w, "status")],
            [
                "Classification marking of this document",
                marking
                if marking
                else self.gap("document-control", w, "classification marking not supplied"),
            ],
            [
                "Classification of the system (selects the ISM baseline)",
                self.classification.label
                if self.classification
                else self.gap("document-control", w, "system classification not stated"),
            ],
            ["Document owner", person(p.owner, "owner")],
            ["Author", person(p.author, "author")],
            ["Approval", appr],
            [
                "Last reviewed",
                _d(p.last_reviewed)
                or self.gap("document-control", w, "last review date not recorded"),
            ],
            [
                "Next review due",
                _d(p.next_review) or self.gap("document-control", w, "next review date not set"),
            ],
            [
                "Review interval",
                f"{interval} months"
                if interval
                else self.gap("document-control", w, "review interval not set"),
            ],
        ]
        if p.next_review and p.next_review < self.i.as_of:
            self.expired.append(f"document review was due {p.next_review}")
        self.table(["Item", "Value"], rows, kv=True)
        self.para(
            "The classification marking is quoted exactly as supplied by the document owner. "
            "ismkit does not determine, validate or apply protective markings.",
            "small",
        )
        hist = doc.get("change_history") or []
        if hist:
            hrows = [
                [
                    str(x.get("version", "")),
                    str(x.get("date", "")),
                    str(x.get("author", "")),
                    str(x.get("summary", "")),
                ]
                for x in hist
                if isinstance(x, dict)
            ]
            self.table(["Version", "Date", "Author", "Summary"], hrows, "Change history")
        else:
            self.para(self.gap("document-control", w, "change history not provided"))
        dist = doc.get("distribution") or []
        if isinstance(dist, list) and dist:
            self.para("Distribution: " + "; ".join(str(x) for x in dist))

    def purpose(self) -> None:
        self.h(1, "Purpose, status and how to read this document", "purpose")
        self.para(
            "This document supports an assessment. It is not itself an assessment, an "
            "authorisation or an approval, and it does not show that any ISM control is satisfied. "
            "An assessor decides that.",
            "warning",
        )
        self.para(
            "It describes how cryptographic keys are managed for the system named above. It was "
            "generated by ismkit from three inputs: a cryptographic bill of materials (CBOM), a "
            "human-written profile, and optionally an ismkit assessment result. The CBOM proves "
            "what cryptography exists (algorithms, key sizes, protocols, certificates and their "
            "validity, and where each is used). It cannot know who owns a key, or how it is "
            "generated, distributed, stored, backed up, rotated, revoked, destroyed, accounted "
            "for, or recovered after compromise. Those statements come from the profile."
        )
        self.table(
            ["Marker", "Meaning"],
            [
                ["CBOM", "Read mechanically from the CBOM. Reproducible from Annex B."],
                [
                    "PROFILE",
                    "Written by a person in the profile. ismkit records it and does not verify it. "
                    "An assessor must test it against the real system.",
                ],
                [
                    "GAP",
                    "Required information that was not provided (or an inconsistency found). It "
                    "is shown, never filled in. Every gap is listed in the gap register.",
                ],
            ],
            "How statements are marked",
        )
        self.para(
            "Parts of this document are mechanical and need human review: the mapping of CBOM "
            "assets to key classes (rules in the profile), the cryptoperiod comparison, the "
            "post-quantum summary, and the control traceability table. The traceability table "
            "records where this document addresses a control; it does not judge compliance.",
        )
        self.h(2, "What the ISM requires", "ism-basis")
        self.para(
            f"Basis: ISM release {self.i.catalog.version} "
            f"(published {self.i.catalog.published[:10]}). "
            "Statements below are quoted from that release's OSCAL catalogue."
        )
        self.blocks.append(
            Bullets(
                [
                    self.stmt("ism-0507"),
                    "The ISM's overview for that control says cryptographic key management "
                    "processes and procedures should cover generation, registration, "
                    "distribution, installation, usage, protection, storage, access, recovery and "
                    "destruction.",
                ]
            )
        )
        self.para(
            "The ISM does not prescribe a key management plan format or contents. The change "
            "history of ISM-0507 (as mirrored by a third party; Annex C) records that earlier "
            "editions recommended key management plans, that the recommendation was removed in "
            "November 2018 as covered by an ASD "
            "communications security instruction, and that in June 2022 it was replaced by the "
            "requirement for processes and procedures quoted above. Whether those older editions "
            "also carried a table of plan contents has not been verified from an ASD primary "
            "source, and nothing in this document relies on one. The structure used here is "
            "ISM-0507's list of lifecycle topics, supplemented by ASD's publication Managing "
            "cryptographic keys and secrets and by NIST SP 800-57 Part 2 Rev. 1 and SP 800-130. "
            "Those are not ISM requirements. Where this document goes beyond ISM-0507, the "
            "basis column says so."
        )
        self.h(2, "What this document does not cover", "scope-limits")
        self.para(
            "Commercial-grade cryptography only. High Assurance Cryptographic Equipment (HACE) is "
            "required by the ISM for SECRET and TOP SECRET data over insufficiently secure "
            "networks and for encrypting media (ISM-0460, ISM-0467), and its key management "
            "follows separate ASD doctrine (ISM-0499, ISM-1802; Australian Communications "
            "Security Instructions). ismkit does not cover that doctrine and a plan produced "
            "with it is not suitable for HACE-protected systems.",
            "warning" if self.classification in (Classification.S, Classification.TS) else "",
        )

    def system(self) -> None:
        s = self.p.system
        w = "System description and boundary"
        self.h(1, "System description and boundary", "system")
        self.table(
            ["Item", "Statement (PROFILE)"],
            [
                [
                    "Description",
                    self.need(str(s.get("description") or "").strip(), "system", w, "description"),
                ],
                [
                    "Boundary",
                    self.need(str(s.get("boundary") or "").strip(), "system", w, "boundary"),
                ],
                ["In scope", "; ".join(map(str, s.get("in_scope") or [])) or "Not stated"],
                ["Out of scope", "; ".join(map(str, s.get("out_of_scope") or [])) or "Not stated"],
            ],
            kv=True,
        )
        stores = [x for x in s.get("key_stores") or [] if isinstance(x, dict)]
        if stores:
            self.table(
                ["Key store", "Kind", "Location", "Protection"],
                [
                    [
                        str(x.get("name", "")),
                        str(x.get("kind", "")),
                        str(x.get("location", "")),
                        str(x.get("protection", ""))
                        or self.gap("system", w, f"protection of key store {x.get('name', '?')}"),
                    ]
                    for x in stores
                ],
                "Key stores and cryptographic modules (PROFILE)",
            )
        else:
            self.para(self.gap("system", w, "no key stores or cryptographic modules listed"))
        equip = [x for x in s.get("cryptographic_equipment") or [] if isinstance(x, dict)]
        if equip:
            self.table(
                ["Equipment / library", "Purpose", "Assurance (evaluation, validation)"],
                [
                    [
                        str(x.get("name", "")),
                        str(x.get("purpose", "")),
                        str(x.get("assurance", ""))
                        or self.gap("system", w, f"assurance of {x.get('name', '?')} not stated"),
                    ]
                    for x in equip
                ],
                "Cryptographic equipment, applications and libraries (PROFILE)",
            )
        c = self.i.cbom
        counts = self.inv.counts
        self.para(
            f"CBOM summary (CBOM): CycloneDX {c.spec_version}, subject "
            f"'{c.subject or 'not stated'}'; {self.inv.holders} component(s) hold cryptographic "
            f"assets: {counts.get('algorithm', 0)} algorithm(s), "
            f"{counts.get('certificate', 0)} certificate(s), "
            f"{counts.get('related-crypto-material', 0)} key/material asset(s) and "
            f"{counts.get('protocol', 0)} protocol(s)."
        )

    def roles(self) -> None:
        w = "Roles and responsibilities"
        self.h(1, "Roles and responsibilities", "roles")
        if not self.p.roles:
            self.para(self.gap("roles", w, "no roles defined"))
            return
        rows = []
        for r in self.p.roles:
            rows.append(
                [
                    r.id,
                    r.title or self.gap("roles", w, f"title of role {r.id}"),
                    r.holder or self.gap("roles", w, f"holder of role {r.id} not named"),
                    "; ".join(r.responsibilities)
                    or self.gap("roles", w, f"responsibilities of role {r.id}"),
                ]
            )
        self.table(["Role id", "Title", "Held by", "Responsibilities"], rows, "Roles (PROFILE)")
        holders = {r.holder for r in self.p.roles if r.holder}
        if len(self.p.roles) > 1 and len(holders) == 1 and all(r.holder for r in self.p.roles):
            who = next(iter(holders))
            self.para(
                f"Every role is held by one person ({who}). There is no separation of duties: "
                "no second person generates, approves, custodies or audits keys, so no "
                "key-management action is independently checked. This is a mechanical finding "
                "from the roles above and is listed under weaknesses.",
                "warning",
            )
            self.weak.append(
                (
                    "Roles",
                    f"all roles held by one person ({who}); no separation of duties or "
                    "independent oversight",
                    "",
                )
            )

    def classes_overview(self) -> None:
        w = "Key classes"
        self.h(1, "Key classes", "classes")
        if not self.p.classes:
            self.para(self.gap("key-classes", w, "no key classes defined in the profile"))
        mapped = [it for it in self.inv.items if it.klass]
        self.para(
            f"A key class groups keys that share an owner and a lifecycle. The profile maps CBOM "
            f"assets to classes by rules (mechanical; review the rules). {len(mapped)} of "
            f"{len(self.inv.items)} inventory item(s) were mapped; "
            f"{len(self.inv.trust_stores)} trust store(s) holding "
            f"{sum(t.roots for t in self.inv.trust_stores)} CA root(s) are treated separately "
            "(see Trust anchors)."
        )
        rows = []
        for c in self.p.classes:
            its = [it for it in self.inv.items if it.klass == c.id]
            rows.append(
                [
                    c.id,
                    c.name,
                    self.role_ref(c.owner, c, "owner"),
                    self.role_ref(c.custodian, c, "custodian"),
                    str(len(its)),
                    self.cp_text(c),
                ]
            )
        self.table(
            ["Class", "Name", "Owner role", "Custodian role", "CBOM items", "Cryptoperiod"],
            rows,
            "Key classes",
        )
        for it in self.inv.items:
            if not it.klass:
                self.unmapped.append(f"{it.id} ({it.kind}: {it.name})")
                self.gap(
                    "mapping",
                    w,
                    f"CBOM item {it.id} ({it.name}, holder {it.holder_name}) maps to no key class",
                )
            elif it.also_matches:
                self.para(
                    f"Note: {it.id} also matches class(es) {', '.join(it.also_matches)}; it is "
                    f"counted under {it.klass} (first match).",
                    "small",
                )

    @property
    def class_label(self) -> str:
        return self.classification.label if self.classification else ""

    def role_ref(self, role: str, c: KeyClass, what: str) -> str:
        w = f"Key class {c.id}"
        if not role:
            return self.gap("roles", w, f"{what} role not set")
        if role not in self.role_ids:
            return self.gap("roles", w, f"{what} role '{role}' is not defined in roles")
        return role

    def cp_text(self, c: KeyClass) -> str:
        if c.cryptoperiod_days:
            return f"{c.cryptoperiod_days} days"
        if c.cryptoperiod_na:
            return f"Not applicable: {c.cryptoperiod_na}"
        return gap("cryptoperiod not set")

    def lifecycle(self) -> None:
        self.h(1, "Key lifecycle by key class", "lifecycle")
        self.para(
            "For each class: what the CBOM shows is in use (CBOM), then the lifecycle statements "
            "from the profile (PROFILE). The basis column shows why the topic is expected: "
            "ISM-0507 overview, ASD guidance, or NIST (not ISM)."
        )
        for c in self.p.classes:
            w = f"Key class {c.id}"
            self.h(2, f"{c.name} ({c.id})", f"class-{c.id}")
            its = [it for it in self.inv.items if it.klass == c.id]
            rows = [
                ["Purpose", self.need(c.purpose, "lifecycle", w, "purpose")],
                ["Owner / custodian", f"{c.owner or '-'} / {c.custodian or '-'}"],
                ["Observed in CBOM", self.observed(its)],
            ]
            if not its:
                rows.append(
                    [
                        "Note",
                        "No CBOM asset matched this class. Either the keys are outside the CBOM "
                        "or the match rule is stale; algorithms and sizes are not evidenced.",
                    ]
                )
            self.table(["Item", "Value"], rows, kv=True)
            lrows = []
            for fld, label, basis in LIFECYCLE:
                a = c.answers.get(fld)
                lrows.append([label, self.ans(a, "lifecycle", f"{w} / {label}", label), basis])
            lrows.append(["Cryptoperiod", self.cp_text_gap(c, w), "NIST SP 800-57 Pt 1/Pt 2; ASD"])
            if c.proposed_days:
                lrows.append(
                    [
                        "Proposed cryptoperiod (not adopted)",
                        f"{c.proposed_days} days. Source: {c.proposed_source or 'not stated'}",
                        "PROFILE (proposal)",
                    ]
                )
            if c.evidence:
                lrows.append(["Evidence cited", "; ".join(c.evidence), "PROFILE"])
            if c.notes:
                lrows.append(["Notes", c.notes, "PROFILE"])
            self.table(["Topic", "Statement (PROFILE)", "Basis"], lrows, "Lifecycle")
            if c.review_due and c.review_due < self.i.as_of:
                self.expired.append(f"key class {c.id} review was due {c.review_due}")

    def cp_text_gap(self, c: KeyClass, where: str) -> str:
        if c.cryptoperiod_days:
            return f"{c.cryptoperiod_days} days"
        if c.cryptoperiod_na:
            return f"Not applicable: {c.cryptoperiod_na}"
        return self.gap("cryptoperiod", where, "cryptoperiod not set")

    @staticmethod
    def observed(its: list[Item]) -> str:
        if not its:
            return "Nothing matched"
        kinds: dict[str, int] = {}
        for it in its:
            kinds[it.kind] = kinds.get(it.kind, 0) + 1
        fams = sorted({f for it in its for f in it.families})
        prots = sorted({p for it in its for p in it.protocols})
        sizes = sorted({it.key_size for it in its if it.key_size})
        labels = {
            "certificate": "certificate(s)",
            "key-material": "key/material asset(s)",
            "holder": "component(s) whose keys the CBOM does not list",
        }
        bits = [f"{n} {labels.get(k, k)}" for k, n in sorted(kinds.items())]
        out = ", ".join(bits)
        if fams:
            out += f"; algorithm families: {', '.join(fams)}"
        if sizes:
            out += f"; key sizes (bits): {', '.join(map(str, sizes))}"
        if prots:
            out += f"; protocols: {', '.join(prots)}"
        return out

    def cryptoperiods(self) -> None:
        self.h(1, "Cryptoperiods against certificate validity", "cryptoperiods")
        self.para(
            "Certificate validity comes from the CBOM; the cryptoperiod is the figure the "
            "profile declares for the class. A certificate's validity is not the key's "
            "cryptoperiod: a key reused across renewals lives longer than any one certificate, "
            "and the CBOM cannot show reuse. Treat the comparison as a prompt for review. "
            f"As-of date: {self.i.as_of}."
        )
        certs = [it for it in self.inv.items if it.kind == "certificate"]
        if not certs:
            self.para("No certificates outside trust stores are in the CBOM.")
            return
        rows = []
        for it in certs:
            w = f"Certificate {it.id}"
            c = next((k for k in self.p.classes if k.id == it.klass), None)
            status = self.cert_status(it, c, w)
            rows.append(
                [
                    it.klass or gap("unmapped"),
                    it.subject or it.name,
                    _d(it.not_before),
                    _d(it.not_after),
                    str(it.validity_days) if it.validity_days is not None else "",
                    (str(c.cryptoperiod_days) if c and c.cryptoperiod_days else "-"),
                    status,
                ]
            )
        self.table(
            [
                "Class",
                "Subject",
                "Not before",
                "Not after",
                "Validity (days)",
                "Cryptoperiod (days)",
                "Status at as-of date",
            ],
            rows,
            "Certificates (CBOM) against declared cryptoperiods (PROFILE)",
        )

    def cert_status(self, it: Item, c: KeyClass | None, w: str) -> str:
        if it.validity_problem:
            return self.gap("inconsistency", w, f"{it.name}: {it.validity_problem}")
        assert it.not_after is not None
        days = (it.not_after - self.i.as_of).days
        out: list[str] = []
        if days < 0:
            out.append(
                self.gap(
                    "inconsistency",
                    w,
                    f"certificate {it.subject or it.name} expired {-days} days ago",
                )
            )
        elif days <= SOON_DAYS:
            out.append(f"expires in {days} days")
        else:
            out.append(f"valid, {days} days remaining")
        if (
            c
            and c.cryptoperiod_days
            and it.validity_days
            and it.validity_days > c.cryptoperiod_days
        ):
            out.append(
                self.gap(
                    "inconsistency",
                    w,
                    f"validity {it.validity_days} days exceeds the {c.cryptoperiod_days}-day "
                    f"cryptoperiod declared for class {c.id} ({it.subject or it.name})",
                )
            )
        return "; ".join(out)

    def compromise_recovery(self) -> None:
        sec = self.p.sections
        w = "Compromise and recovery"
        self.h(1, "Compromise, rekeying and recovery", "compromise")
        self.para(f"{self.stmt('ism-0142')}")
        self.para(f"{self.stmt('ism-1091')}")
        self.para(f"{self.stmt('ism-0455')}")
        c, r, t = sec["compromise"], sec["recovery"], sec["transport"]
        self.table(
            ["Topic", "Statement (PROFILE)", "Basis"],
            [
                [
                    "Reporting a compromise or suspected compromise",
                    self.ans(c["reporting"], "compromise", w, "reporting route and recipient"),
                    "ISM-0142",
                ],
                [
                    "Changing keying material after compromise",
                    self.ans(c["rekey"], "compromise", w, "rekeying procedure"),
                    "ISM-1091",
                ],
                [
                    "Exercising the compromise response",
                    self.ans(c["exercises"], "compromise", w, "compromise-response exercise"),
                    "ASD guidance (rollover procedures are practised and tested)",
                ],
                [
                    "Data recovery if a key is lost, damaged or fails",
                    self.ans(r["data_recovery"], "recovery", w, "data recovery means"),
                    "ISM-0455",
                ],
                [
                    "Key backup and escrow policy",
                    self.ans(r["key_backup"], "recovery", w, "key backup policy"),
                    "ASD guidance; NIST SP 800-57 Pt 2 s6.2.13",
                ],
                [
                    "Last recovery test",
                    self.ans(r["last_tested"], "recovery", w, "date of last recovery test"),
                    "ASD guidance",
                ],
                [
                    "Transport of keyed cryptographic equipment",
                    self.ans(t["keyed_equipment"], "transport", w, "keyed equipment transport"),
                    "ISM-0501",
                ],
            ],
            "Compromise, recovery and transport",
        )
        self.para(
            "Per-class compromise, backup and recovery statements are in the lifecycle tables.",
            "small",
        )

    def accounting(self) -> None:
        a = self.p.sections["accounting"]
        w = "Accounting, logging and audit"
        self.h(1, "Accounting, logging and audit", "accounting")
        self.para(
            "The ISM has no control specific to logging of key management events in the "
            "cryptography "
            "chapter; this section follows ASD guidance (oversight: auditing and monitoring) and "
            "NIST SP 800-57 Part 2 s6.2.8 and s6.2.11 (not ISM).",
        )
        self.table(
            ["Topic", "Statement (PROFILE)"],
            [
                [
                    "Register of keys and certificates",
                    self.ans(a["register"], "accounting", w, "key register"),
                ],
                [
                    "Key management events logged",
                    self.ans(a["logging"], "accounting", w, "logging"),
                ],
                ["Log retention", self.ans(a["retention"], "accounting", w, "log retention")],
                [
                    "Review of logs and the register",
                    self.ans(a["review"], "accounting", w, "review"),
                ],
            ],
            kv=True,
        )

    def tooling(self) -> None:
        self.h(1, "Key management tooling", "tooling")
        self.para(
            "Which tool or process performs each lifecycle function, whether it runs "
            "automatically, on a schedule or by hand, and where the evidence is (PROFILE). "
            "A blank cell is a gap; 'Not done' is a stated negative and is listed under "
            "weaknesses; 'N/A' is not applicable for the reason given."
        )
        # Two narrower tables: ten columns do not fit a printed page.
        halves = (TOOL_FUNCTIONS[:4], TOOL_FUNCTIONS[4:])
        rows_by_half: list[list[list[str]]] = [[], []]
        for c in self.p.classes:
            w = f"Key class {c.id} / tooling"
            if not c.has_tooling:
                for k, half in enumerate(halves):
                    row = [c.id] + [""] * len(half)
                    if k == 0:
                        row[1] = self.gap("tooling", w, "tooling matrix not provided")
                    rows_by_half[k].append(row)
                continue
            for k, half in enumerate(halves):
                row = [c.id]
                for fn, label, lifefield in half:
                    row.append(self.tool_cell(c.tooling.get(fn), c, fn, label, lifefield, w))
                rows_by_half[k].append(row)
        if self.p.classes:
            for k, half in enumerate(halves):
                self.table(
                    ["Class"] + [label for _, label, _ in half],
                    rows_by_half[k],
                    f"Tooling matrix ({k + 1} of 2)",
                )
        for c in self.p.classes:
            cells = [(fn, label, c.tooling.get(fn)) for fn, label, _ in TOOL_FUNCTIONS]
            real = [(fn, label, x) for fn, label, x in cells if isinstance(x, ToolCell)]
            if not real:
                continue
            self.h(2, f"Tooling detail: {c.name} ({c.id})", f"tool-{c.id}")
            self.table(
                ["Function", "Tool or process", "Mode", "Schedule", "Evidence"],
                [
                    [
                        label,
                        x.tool + (f" ({x.note})" if x.note else ""),
                        x.mode,
                        x.schedule
                        or (gap("schedule not stated") if x.mode == "scheduled" else "-"),
                        "; ".join(x.evidence) or "-",
                    ]
                    for _, label, x in real
                ],
            )

    def tool_cell(
        self,
        cell: ToolCell | Answer | None,
        c: KeyClass,
        fn: str,
        label: str,
        lifefield: str,
        where: str,
    ) -> str:
        if isinstance(cell, ToolCell):
            if cell.mode == "scheduled" and not cell.schedule:
                self.gap("tooling", f"{where} / {label}", "scheduled but no schedule stated")
            return f"{cell.tool} [{cell.mode}{': ' + cell.schedule if cell.schedule else ''}]"
        if isinstance(cell, Answer):
            if cell.negative:
                life = c.answers.get(lifefield)
                if life is None or not life.negative:  # the lifecycle row already lists it
                    self.weak.append((f"Key class {c.id} / {label}", cell.text, cell.fix))
                return f"Not done: {cell.text}"
            return f"N/A: {cell.text}"
        life = c.answers.get(lifefield)
        if life is not None and (life.na or life.negative):
            return "see lifecycle table"
        return self.gap("tooling", f"{where} / {label}", "tool or process not stated")

    def weaknesses_head(self) -> None:
        self.h(1, "Weaknesses and planned improvements", "weak")
        self.para(
            "Honest negatives: things the profile states are not done, or mechanical findings "
            "such as the lack of separation of duties. These are answers, not gaps: nobody "
            "failed to answer. Each is a candidate for a risk acceptance or a fix; the owner "
            "decides which.",
        )
        self.weak_table = Table(["Where", "Weakness", "Suggested or planned improvement"], [])
        self.weak_para = Para("")
        self.blocks.append(self.weak_para)
        self.blocks.append(self.weak_table)

    def weaknesses_fill(self) -> None:
        seen: set[tuple[str, str]] = set()
        for where, text, fix in self.weak:
            if (where, text) in seen:
                continue
            seen.add((where, text))
            self.weak_table.rows.append([where, text, fix or "None stated"])
        if not self.weak_table.rows:
            self.weak_para.text = "No stated negatives. This does not mean the system has none."
            self.blocks.remove(self.weak_table)

    def trust(self) -> None:
        self.h(1, "Trust anchors", "trust")
        if self.inv.ca_certs:
            self.para(
                f"{len(self.inv.ca_certs)} distinct CA certificate(s) appear in the certificate "
                "chains the CBOM records. Their keys belong to the issuing CAs, so they are not "
                "inventoried as keys this system manages (a CA the operator owns can be kept in "
                "the inventory with `own_ca_subjects`). Provenance: CBOM."
            )
            self.table(
                ["CA certificate (subject)", "Issuer", "Valid"],
                [
                    [c.subject, c.issuer, f"{_d(c.not_before)} to {_d(c.not_after)}"]
                    for c in self.inv.ca_certs
                ],
                "CA certificates in presented chains",
            )
        if not self.inv.trust_stores:
            self.para("No CA trust stores were identified in the CBOM.")
            return
        self.para(
            "CA roots held in trust stores are not keys this system generates or protects; "
            "what matters is who decides which roots are trusted. Source: NIST SP 800-130 s6.4.28 "
            "(not ISM)."
        )
        self.table(
            ["Trust store (CBOM)", "CA roots"],
            [[t.store, str(t.roots)] for t in self.inv.trust_stores],
        )
        self.para(
            self.ans(
                self.p.sections["trust_anchors"]["management"],
                "trust",
                "Trust anchors",
                "trust anchor management (who adds or removes roots, how they are reviewed)",
            )
        )

    def pqc(self) -> None:
        w = "Post-quantum transition"
        self.h(1, "Post-quantum cryptography transition", "pqc")
        self.para(self.stmt("ism-2073"))
        self.para(self.stmt("ism-1917"))
        pq = self.p.sections["pqc"]
        self.table(
            ["Topic", "Statement (PROFILE)"],
            [
                [
                    "Transition plan (location and summary)",
                    self.ans(pq["plan"], "pqc", w, "transition plan"),
                ],
                ["Plan owner", self.ans(pq["owner"], "pqc", w, "plan owner")],
                ["Plan last reviewed", self.ans(pq["plan_reviewed"], "pqc", w, "plan review date")],
            ],
            kv=True,
        )
        rows = []
        for c in self.p.classes:
            its = [it for it in self.inv.items if it.klass == c.id]
            fams = {f for it in its for f in it.families}
            vuln, post = sorted(fams & VULNERABLE_FAMILIES), sorted(fams & PQC_FAMILIES)
            if not its:
                rows.append([c.id, "Nothing matched", "", ""])
            else:
                rows.append(
                    [
                        c.id,
                        ", ".join(vuln) or "none observed",
                        ", ".join(post) or "none observed",
                        "Traditional asymmetric algorithms need a transition path"
                        if vuln and not post
                        else ("Hybrid or post-quantum present; review" if post else ""),
                    ]
                )
        if rows:
            self.table(
                [
                    "Class",
                    "Quantum-vulnerable asymmetric families (CBOM)",
                    "Post-quantum families (CBOM)",
                    "Observation",
                ],
                rows,
                "Post-quantum position by key class (mechanical; family names come from ismkit's "
                "normalisation of CBOM algorithm names)",
            )
        self.para(
            "Whether equipment and software support ML-KEM-1024, ML-DSA-87, SHA-384, SHA-512 and "
            "AES-256 is not shown by a CBOM of what is in use today; it needs supplier statements "
            "and human review.",
            "small",
        )

    def assurance(self) -> None:
        w = "Assurance"
        self.h(1, "Commercial-grade cryptography and assurance", "assurance")
        for cid in ("ism-0457", "ism-0465"):
            self.para(self.stmt(cid))
        high = self.baseline is not None and bool(self.baseline & {"ism-0460", "ism-0467"})
        needs_cc = self.baseline is not None and bool(self.baseline & {"ism-0457", "ism-0465"})
        if high:
            self.para(
                "The selected baseline includes HACE controls (ISM-0460, ISM-0467, ISM-0499, "
                "ISM-1802). Commercial-grade cryptography is not sufficient for SECRET and above "
                "where those controls apply. Key management for HACE follows ASD doctrine that "
                "this document does not cover.",
                "warning",
            )
        self.para(
            self.ans(
                self.p.sections["assurance"]["evaluation_statement"],
                "assurance",
                w,
                "statement of Common Criteria evaluation (or other assurance) of the "
                "cryptographic equipment, applications and libraries",
            )
            if needs_cc or self.baseline is None
            else "Not required by the selected baseline's controls listed above."
        )

    def risk(self) -> None:
        self.h(1, "Risk acceptances", "risk")
        acc = self.i.acceptances
        if not acc:
            self.para("No risk-acceptance register was supplied.")
            return
        rows = []
        for e in acc:
            expired = e.expired(self.i.as_of)
            if expired:
                self.expired.append(f"risk acceptance {e.label()} expired {e.expires_on}")
            rows.append(
                [
                    e.label(),
                    e.justification,
                    e.owner,
                    _d(e.accepted_on),
                    _d(e.expires_on),
                    self.gap("review", "Risk acceptances", f"acceptance of {e.label()} has expired")
                    if expired
                    else "active",
                ]
            )
        self.table(
            ["Accepted risk", "Justification", "Owner", "Accepted", "Expires", "Status"],
            rows,
            "Risk acceptances (PROFILE; register supplied)",
        )

    def traceability(self) -> None:
        self.para(
            "Where this document addresses an ISM control. 'Addressed' means the profile "
            "contains a statement for it, not that the statement is true or sufficient; "
            "'Human review' means ismkit cannot determine it. Control wording and revisions are "
            f"those of ISM release {self.i.catalog.version}."
        )
        a = self.i.assessment
        astatus = {c["id"]: c["status"] for c in (a or {}).get("controls", [])}
        sec = self.p.sections
        complete = self.lifecycle_complete()
        nclass = len(self.p.classes)
        nneg = sum(
            1 for c in self.p.classes for x in c.answers.values() if x is not None and x.negative
        )

        def have(x: Answer | None) -> bool:
            return x is not None

        def neg(x: Answer | None) -> bool:
            return x is not None and x.negative

        def doc_status(ok: bool, text: str, negative: bool = False) -> str:
            if ok and negative:
                return f"Addressed as a stated negative (see weaknesses): {text}"
            return f"Addressed: {text}" if ok else gap(f"{text} (see the gap register)")

        specs: list[tuple[str, str, str]] = [
            (
                "ism-0507",
                "lifecycle",
                doc_status(
                    nclass > 0 and complete == nclass and not self.unmapped,
                    f"{complete} of {nclass} key class(es) have every lifecycle topic answered; "
                    f"{len(self.unmapped)} CBOM item(s) unmapped"
                    + (f"; {nneg} stated negative(s), see weaknesses" if nneg else ""),
                ),
            ),
            (
                "ism-0142",
                "compromise",
                doc_status(
                    have(sec["compromise"]["reporting"]),
                    "reporting route",
                    neg(sec["compromise"]["reporting"]),
                ),
            ),
            (
                "ism-1091",
                "compromise",
                doc_status(
                    have(sec["compromise"]["rekey"]),
                    "rekeying procedure",
                    neg(sec["compromise"]["rekey"]),
                ),
            ),
            (
                "ism-0455",
                "compromise",
                doc_status(
                    have(sec["recovery"]["data_recovery"]),
                    "data recovery means",
                    neg(sec["recovery"]["data_recovery"]),
                ),
            ),
            (
                "ism-0501",
                "compromise",
                doc_status(
                    have(sec["transport"]["keyed_equipment"]),
                    "transport of keyed equipment",
                    neg(sec["transport"]["keyed_equipment"]),
                ),
            ),
            (
                "ism-2073",
                "pqc",
                doc_status(have(sec["pqc"]["plan"]), "transition plan", neg(sec["pqc"]["plan"])),
            ),
            (
                "ism-1917",
                "pqc",
                "Human review: supplier support for the named algorithms is not shown by a CBOM",
            ),
            (
                "ism-2083",
                "provenance",
                "Human review: applies to software producers; the CBOM supplied is hashed in the "
                "provenance annex",
            ),
            (
                "ism-2082",
                "provenance",
                "Human review: applies to software development using third-party components",
            ),
            (
                "ism-0457",
                "assurance",
                doc_status(
                    have(sec["assurance"]["evaluation_statement"]),
                    "evaluation statement",
                    neg(sec["assurance"]["evaluation_statement"]),
                ),
            ),
            (
                "ism-0465",
                "assurance",
                doc_status(
                    have(sec["assurance"]["evaluation_statement"]),
                    "evaluation statement",
                    neg(sec["assurance"]["evaluation_statement"]),
                ),
            ),
            ("ism-0460", "assurance", "Out of scope: HACE"),
            ("ism-0467", "assurance", "Out of scope: HACE"),
            ("ism-0499", "assurance", "Out of scope: HACE key management doctrine"),
            ("ism-1802", "assurance", "Out of scope: HACE"),
            ("ism-0477", "assessment", ""),
            ("ism-1449", "assessment", ""),
            ("ism-0489", "assessment", ""),
        ]
        rows = []
        for cid, secname, status in specs:
            ctl = self.i.catalog.controls.get(cid)
            if ctl is None:
                rows.append(
                    [
                        cid.upper(),
                        "-",
                        self.sec.get(secname, ""),
                        "Not present in this ISM release",
                        "",
                    ]
                )
                continue
            inb = self.baseline is None or cid in self.baseline
            if self.baseline is None:
                st = gap("system classification not stated; baseline unknown")
            elif not inb:
                st = f"Not in the {self.class_label} baseline"
            elif status:
                st = status
            elif cid in astatus:
                st = f"Assessment result: {astatus[cid]}"
            else:
                st = (
                    "Human review: no assessment result supplied"
                    if a is None
                    else "Human review: not in the supplied assessment"
                )
            if st.startswith("Out of scope") and inb is False:
                st = f"Not in the {self.class_label} baseline"
            note = self.p.control_notes.get(cid, {})
            ev = "; ".join(map(str, note.get("evidence") or []))
            if note.get("note"):
                ev = (ev + "; " if ev else "") + str(note["note"])
            rows.append(
                [
                    f"{cid.upper()} rev {ctl.revision}",
                    ctl.statement,
                    "ismkit assessment (separate)"
                    if secname == "assessment"
                    else f"Section {self.sec.get(secname, '')}",
                    st,
                    ev,
                ]
            )
        self.table(
            [
                "Control",
                "Statement (ISM)",
                "Where addressed",
                "Status of documentation",
                "Evidence cited (PROFILE)",
            ],
            rows,
            "Control traceability",
        )
        if a is not None:
            self.para(
                f"Assessment result supplied: {a.get('classification', '?')} against ISM "
                f"{a.get('ism_release', '?')}, as at {a.get('as_of', '?')} (ismkit "
                f"{a.get('tool_version', '?')}).",
                "small",
            )
            ac = str(a.get("classification_code", ""))
            if self.classification and ac and ac != self.classification.value:
                self.gap(
                    "inconsistency",
                    "Traceability",
                    f"assessment was run for classification {ac} but the profile states "
                    f"{self.classification.value}",
                )
            if str(a.get("ism_release", "")) != self.i.catalog.version:
                self.gap(
                    "inconsistency",
                    "Traceability",
                    f"assessment used ISM {a.get('ism_release')} but this plan uses "
                    f"{self.i.catalog.version}",
                )

    def lifecycle_complete(self) -> int:
        return sum(
            1
            for c in self.p.classes
            if all(c.answers.get(f) for f in LIFECYCLE_FIELDS)
            and (c.cryptoperiod_days or c.cryptoperiod_na)
        )

    def gap_register(self) -> list[Block]:
        blocks: list[Block] = []
        self._n += 1
        self.sec["gaps"] = str(self._n)
        blocks.append(Heading(1, f"{self._n}. Gap register", "gaps"))
        if not self.gaps:
            blocks.append(
                Para("No gaps were found. This does not mean the plan is complete or correct.")
            )
            return blocks
        blocks.append(
            Para(
                f"{len(self.gaps)} gap(s). Each is information the plan needs and does not have, "
                "or "
                "an inconsistency between the CBOM and the profile. None has been filled in.",
                "warning",
            )
        )
        blocks.append(
            Table(
                ["Id", "Category", "Where", "Gap"],
                [[g.id, g.category, g.where, g.text] for g in self.gaps],
                "Gap register",
            )
        )
        return blocks

    def annex_inventory(self) -> None:
        self.annex("A", "Key inventory (from the CBOM)", "inv")
        self.para(
            "One row per certificate, per key or material asset not covered by a certificate, "
            "and per component whose keys the CBOM does not list. Provenance: CBOM."
        )
        rows = []
        for it in self.inv.items:
            alg = ", ".join(it.algorithms[:3]) + (
                f" (+{len(it.algorithms) - 3} more)" if len(it.algorithms) > 3 else ""
            )
            size = f" {it.key_size}-bit" if it.key_size else ""
            if it.kind == "holder":
                what = "Keys not listed in the CBOM; algorithms in use: " + (alg or "none declared")
            else:
                what = (alg + size).strip()
            val = f"{_d(it.not_before)} to {_d(it.not_after)}" if it.not_after else ""
            rows.append(
                [
                    it.id,
                    it.kind,
                    it.holder_name,
                    it.klass or gap("unmapped"),
                    what,
                    (it.subject or "")
                    + (
                        f" (issuer {it.issuer})"
                        if it.issuer and not it.self_signed
                        else " (self-signed)"
                        if it.self_signed
                        else ""
                    ),
                    val,
                ]
            )
        self.table(
            [
                "Item",
                "Kind",
                "Holder",
                "Key class",
                "Algorithm / size / usage",
                "Subject (issuer)",
                "Valid",
            ],
            rows,
            "Key inventory",
        )

    def provenance(self) -> dict[str, str]:
        i = self.i
        meta: dict[str, str] = {
            "Document generated (UTC)": i.generated_at,
            "As-of date": i.as_of.isoformat(),
            "ismkit version": __version__,
            "Profile schema": "ismkit-kmp-profile/1",
            "ISM release": f"{i.catalog.version} (published {i.catalog.published[:10]})",
            "ISM catalogue sha256": i.catalog_sha256,
            "CBOM file": i.cbom_name,
            "CBOM sha256": sha256(i.cbom_bytes),
            "CBOM format": f"CycloneDX {i.cbom.spec_version}",
            "CBOM serial number": i.cbom.serial or "not present",
            "Profile file": i.profile_name,
            "Profile sha256": sha256(i.profile_bytes),
        }
        if i.assessment is not None:
            meta["Assessment sha256"] = sha256(i.assessment_bytes)
        for name, digest in i.acceptance_hashes:
            meta[f"Risk register {name} sha256"] = digest
        return meta

    def annex_provenance(self) -> None:
        self.annex("B", "Provenance and reproduction", "prov")
        prov = self.provenance()
        self.table(["Item", "Value"], [[k, v] for k, v in prov.items()], kv=True)
        self.para(
            "To reproduce: run the command below with the same inputs and compare the hashes. "
            "File names are shown without their directories. Identical inputs, as-of date and "
            "generation timestamp give an identical document.",
        )
        self.para(self.i.invocation, "small")

    def annex_sources(self) -> None:
        self.annex("C", "Sources and their standing", "sources")
        self.table(
            ["Standing", "Source", "Link"],
            [[a, b, c] for a, b, c in SOURCES],
            "Sources",
        )


def build_document(inp: Inputs) -> Document:
    return Builder(inp).build()


def dumps_gaps(doc: Document) -> str:
    return json.dumps(
        [{"id": g.id, "category": g.category, "where": g.where, "text": g.text} for g in doc.gaps],
        indent=2,
    )
