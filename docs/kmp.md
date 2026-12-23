# Key management plan (`ismkit kmp`)

`ismkit kmp` produces a **key management plan (KMP)** document for commercial-grade
cryptography from two inputs, plus an optional third:

| Input | Supplies | Authority |
|---|---|---|
| CycloneDX **CBOM** | *What* cryptography exists: algorithms, key sizes, protocols, certificates and their validity, and where they are | Mechanical (`CBOM` in the document) |
| YAML **profile** | *Who* owns each key and *how* it is generated, registered, distributed, installed, stored, backed up, rotated, revoked, destroyed, accounted for and recovered | Author's statement, not verified (`PROFILE`) |
| Assessment JSON (optional, from `cbom assess --format json`) | Result per ISM control, shown in the traceability table | Mechanical |

A CBOM cannot know ownership or procedure, so the tool never guesses. Every answer the
profile leaves empty (or leaves as `TODO`) appears in the document as a highlighted
`GAP: ...` and in a gap register (G-001, G-002, ...). `{na: "reason"}` records a deliberate
not-applicable and needs a reason.

> **Not an assessment.** The document supports an assessment. It is not an IRAP assessment,
> an authorisation or an approval, and it says so. Mechanical parts (inventory, cryptoperiod
> comparison, traceability statuses) need human review.

## Commands

```
pip install 'ismkit[docx]'                      # DOCX output is optional (python-docx)
ismkit kmp init --cbom bom.json --output kmp.yaml
ismkit kmp check --cbom bom.json --profile kmp.yaml
ismkit kmp build --cbom bom.json --profile kmp.yaml \
  --format markdown --format html --format docx --output-dir out
```

- `init` writes a YAML skeleton: proposed key classes with match rules inferred from the
  CBOM, and every lifecycle answer empty. Refuses to overwrite without `--force`.
- `check` prints gaps, unmapped key assets and expired reviews. Exit 0 when none, 1 otherwise,
  2 on errors (bad input, private key material).
- `build` writes `key-management-plan.{md,html,docx}`. Options: `--assessment FILE`,
  `--accept FILE` (risk-acceptance register, as for `cbom assess`), `--ism-release`,
  `--catalog-dir`, `--as-of DATE`, `--generated-at TIMESTAMP` (or `SOURCE_DATE_EPOCH`),
  `--strict` (exit 1 on gaps, as `check`).

The HTML is self-contained and prints with the classification marking you supplied repeated
at the top and bottom of every page (CSS `@page` margin boxes). The DOCX carries the marking
in its header and footer. If no marking is supplied the document says
`[CLASSIFICATION MARKING NOT SUPPLIED]`; the tool never chooses one for you.

## How the CBOM is mapped to key classes

Each CBOM *inventory item* is a certificate (with its public key folded in), a key-material
asset not referenced by a certificate, or a *holder*: a component that uses cryptography whose
keys the CBOM does not list (for example an SSH server seen only by its algorithms). Items are
matched against the profile's `key_classes` by rules. Within one rule all fields must match;
a class matches if any of its rules does; the first matching class wins and other matches are
noted. Match fields: `holder`, `holder_name`, `holder_property`, `asset_type`,
`material_type`, `name`, `asset_property`, `protocol` (globs allowed). An item no class
matches is an **unmapped key asset**: a gap, and `check` fails.

CA trust-store roots are counted per store, not inventoried (see the trust-anchor handling in
`design.md`); the profile states who manages each store.

## Profile reference

Top-level keys (unknown keys are rejected): `schema` (`ismkit-kmp-profile/1`), `document`
(title, owner, version, approver, approval date, review date, `system_classification`,
`marking`), `system`, `roles`, `key_classes`, `compromise`, `recovery`, `transport`,
`accounting`, `trust_anchors`, `pqc`, `assurance`, `risk_acceptances` (paths relative to the
profile), `control_notes`. Each key class carries 15 lifecycle answers: generation,
registration, distribution, installation, usage, protection, storage, access, backup,
recovery, rollover, revocation, destruction, accounting, compromise, plus an owner and a
cryptoperiod. See `examples/small-office.kmp.yaml` (fictional, with deliberate gaps).

**Cryptoperiod versus certificate validity.** The CBOM gives a certificate's validity
(notBefore to notAfter). That is not the key's cryptoperiod: a key may outlive a certificate
or be reused across renewals. The document compares the declared cryptoperiod with the
validity found and flags expired certificates, validity longer than the declared
cryptoperiod, and certificates expiring within 30 days. The comparison is mechanical.

## What the ISM actually requires, and what it does not

Basis: **ISM release 2026.12.18** (OSCAL catalogue). Provenance in every document records the
catalogue's SHA-256.

ISM requirements this tool traces (revision as in that release):

- **ISM-0507** (rev 5): "Cryptographic key management processes, and supporting cryptographic
  key management procedures, are developed, implemented and maintained." The ISM's overview
  lists generation, registration, distribution, installation, usage, protection, storage,
  access, recovery and destruction.
- **ISM-0142** (rev 5) report compromise of keying material to the CISO or delegate;
  **ISM-1091** (rev 6) change keying material when compromised; **ISM-0455** (rev 5) data
  recovery where practical; **ISM-0501** (rev 6) transport keyed equipment per the sensitivity
  of its keying material.
- **ISM-2073** (rev 0) a PQC transition plan; **ISM-1917** (rev 3) new equipment supports
  ML-DSA-87, ML-KEM-1024, SHA-384, SHA-512 and AES-256 by 2030.
- **ISM-2083 / ISM-2082** (rev 0) CBOM produced and available to software consumers; used in
  development.
- Related: ISM-0457, 0465 (evaluated products), 0460, 0467, 0499, 1802 (HACE, SECRET and
  TOP SECRET), 0477, 1449, 0489 (SSH and RSA key handling).

**The current ISM does not prescribe a KMP format or a table of contents.** The section
structure here is ISM-0507's list of lifecycle topics, supplemented by the following,
all of which are **not ISM controls**:

- ASD and DISR, [Managing cryptographic keys and secrets](https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/secure-by-design/managing-cryptographic-keys-and-secrets)
  (August 2025), referenced from the ISM; says a KMP should exist and what it should cover.
- NIST [SP 800-57 Part 2 Rev. 1](https://doi.org/10.6028/NIST.SP.800-57pt2r1) (key management
  planning information, key management specification, CKMS practice statement),
  [SP 800-130](https://doi.org/10.6028/NIST.SP.800-130) (lifecycle functions, compromise
  recovery) and [SP 800-57 Part 1 Rev. 5](https://doi.org/10.6028/NIST.SP.800-57pt1r5)
  (cryptoperiods). Used for structure where the ISM is silent.

**Historical.** Earlier ISM editions recommended a "key management plan"; per the change
history of ISM-0507 as mirrored by an unofficial site
([ismcontrol.xyz/0507](https://ismcontrol.xyz/0507/); not ASD's own archive) that was removed in
November 2018 and replaced in June 2022 by the processes-and-procedures wording above. The
authors could not confirm from an ASD primary source that older editions carried a table of KMP
contents (the New Zealand ISM, section 17.9, does have one). Nothing here relies on such a
table. If you hold an older ISM edition, check it yourself.

The traceability table maps each ISM control to a section and to evidence, a gap, or one of:
*Human review*, *Not in the baseline* (for the profile's `system_classification`), *Out of
scope: HACE*, or the assessment result.

## Limits

- **Commercial-grade cryptography only.** SECRET and TOP SECRET over insecure networks need
  ASD-evaluated HACE, whose key management follows separate ASD doctrine. This tool does not
  cover that, and a document for such a system says so.
- **Private key material is rejected.** Any PEM, OpenSSH, PuTTY or age private-key armour, a
  CBOM related-crypto-material asset of a secret type with a `value`, or a non-empty
  credential-named profile field (password, passphrase, secret, token, api_key, ...) aborts
  the run. The error never repeats the material.
- **No network calls.** `kmp` reads the cached catalogue only.
- **Handle the output at the system's classification.** A CBOM and KMP for a real system
  describe its cryptography and boundary. Process them at the system's own classification, on
  an approved system, not on a personal machine; do not send them to outside services.
- **Reproducibility.** The provenance annex gives hashes of the CBOM, profile, catalogue and
  any assessment or register, the tool version and timestamp; `--as-of` and `--generated-at`
  fix dates so an assessor can regenerate the same bytes.

## Three kinds of "no answer"

| Written as | Meaning | Where it shows |
|---|---|---|
| empty, or `TODO...` | Nobody has answered | **GAP** in the text and the gap register |
| `{negative: "what is not done", fix: "suggested improvement"}` | An honest negative: "no rotation is performed" | "Not done: ..." in place, and the *Weaknesses and planned improvements* section; not a gap |
| `{na: "reason"}` | Does not apply, with a reason | "Not applicable: ..." |

The weaknesses section also lists mechanical findings, such as every role being held by one
person (no separation of duties).

## Tooling matrix

Each key class can carry a `tooling` map: for generation, distribution, storage, rotation,
backup, recovery, revocation, destruction and accounting, the tool or process that does it,
its `mode` (`automated`, `scheduled` or `manual`), a `schedule` (required when scheduled) and
`evidence` (file path or document id). The document shows a class-by-function matrix and a
detail table per class. A class with no `tooling` key is one gap; a missing function is a gap
unless the lifecycle answer for it is not-applicable or negative.

## Proposed cryptoperiods

`cryptoperiod_days` is the adopted figure. `proposed_cryptoperiod: {days, source}` records a
suggestion with its source; it is shown as "Proposed cryptoperiod (not adopted)" and does not
satisfy the cryptoperiod requirement.

## CA certificates in presented chains

Certificates whose subject issued another certificate in the CBOM (intermediates and roots in
served chains) are not inventoried as keys the system manages; they are listed once in the
trust-anchors section. A CA you operate yourself is kept in the inventory by naming it in
`own_ca_subjects` (globs on the subject).

## Known limitations

- **Staleness is not detected.** The tool reports what the CBOM says. A host removed from the
  system but still in the CBOM is still inventoried; compare the CBOM's date with the system.
- **Release cache.** `--ism-release` and the default cache lookup need a release fetched by
  `ismkit catalog fetch`; a hand-copied cache directory can be used with `--catalog-dir`.
- **CA detection is heuristic.** "Subject issued another certificate in the CBOM" misses a
  CA certificate whose issued certificates are absent from the CBOM.
