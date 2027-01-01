# Design

ismkit assesses a system against the Australian Information Security Manual (ISM). The `cbom-crypto`
module checks a CycloneDX CBOM against the cryptography controls for a chosen classification, `config`
checks collected configuration against other technical controls, and the register combines both with
audits and statements into one status for every control (`docs/ssp.md`). Python 3.13+, typed (mypy strict),
runtime dependency PyYAML only.

## Layers

```
catalog/   fetch, verify, cache, parse and diff the ISM OSCAL release
cbom/      parse CycloneDX, normalise algorithm names, build facts
rules/     data (YAML) rules, evaluation engine, drift review
assess.py  facts + rules + baseline -> Assessment
report/    json, sarif, oscal-ar, markdown, html writers
collectors/ stand-alone scripts that read a machine's configuration
config.py  facts + rules -> Assessment (docs/config.md)
controls.py  control index: type, verification, document, assumed technologies
documents.py templates, checks and audit findings for plans and procedures
system.py  system profile; register.py  one status per control (docs/ssp.md)
annex.py, fixes.py, dashboard.py   outputs of the register
modules.py module registry (extension point)
cli.py     command line
```

### Catalog layer

- `catalog fetch [release|latest]` downloads the catalog and the five baseline profiles from
  commit-pinned raw URLs, never from a moving branch.
- Integrity: each file's sha256 is checked against `data/releases.json` shipped with ismkit.
  For an unknown release the git blob hash is checked against the GitHub tree listing. If
  neither is available the fetch fails unless `--allow-unverified` is given. A release is also
  sanity checked (minimum control counts, baselines reference known controls).
- Cache: `$ISMKIT_CACHE`, else `$XDG_CACHE_HOME/ismkit/catalogs/<tag>/` with a manifest.
- Offline: `--catalog-dir` points at any directory with the OSCAL JSON files; nothing is ever
  downloaded implicitly by `cbom assess`.
- `catalog update [--check]` finds the newest upstream release, diffs every control
  against the release the rules were reviewed against, and exits 0 (up to date),
  10 (newer, no control changed), 11 (newer, controls changed) or 2 (error).

### Rule layer

Rules are data (`src/ismkit/data/rules/crypto.yaml`), so they can be reviewed and changed
without code. A rule names a control, a subject kind (`algorithm`, `protocol`,
`cipher-suite`, `ike-transform`, `certificate`, `inventory`), and ordered cases, each with a
condition and an outcome: `approved`, `approved-with-conditions` (manual review),
`not-approved`, `manual-review` or `not-applicable`. Conditions support equality, lists,
comparison operators, `exists`, `has`, `has_all` and `all`/`any`/`not`. A case may carry a
`sunset` date.

Review declaration: the pack states `reviewed_against` (ISM releases). Each rule has an
`excerpt` that must appear in the control statement, and `crypto.pins.json` records each
covered control's revision and statement digest. `rules check` and every assessment warn when
the catalog is newer than the review, when wording changed, or when a crypto control has no rule.
Maintainers re-pin with `rules pin` after review.

### Assessment layer

Per asset and rule a finding is `satisfied`, `not-satisfied`, `manual-review` or
`not-applicable`, with evidence (asset id, name, owning component, JSON pointer, source line).
A control's status is its worst finding. A control with no findings is `manual-review` when
the pack lists a reason (procedures, configuration, physical controls, or data a CBOM cannot
hold) and `not-applicable` otherwise. Controls outside the baseline are not assessed.

Unknown algorithms are never passed silently: they become `manual-review` on the general
algorithm control.

### Trust anchors

Findings on assets that sit wholly inside a CA trust store are replaced by one `manual-review`
finding per rule and store (`trust.py`). A store is recognised from the file an asset was found
in (`evidence.occurrences`): `/etc/ssl*/certs`, `cert.pem` and `ca-bundle*` under `/etc/ssl*`,
`/usr/share/ca-certificates`, `/etc/pki`, `cacert.pem`, `ca-certificates.crt`, Java `cacerts`.
An algorithm asset, which has no location of its own, counts only when every certificate or key
that references it is a trust anchor; one shared with a leaf stays an ordinary finding.

### Risk acceptance

`accept.py` loads the register and, after trust-anchor aggregation, marks matching
`not-satisfied` / `manual-review` findings `risk-accepted` (an `Acceptance` is attached to the
`Finding`). `risk-accepted` sorts between `satisfied` and `manual-review` when a control's status
is rolled up. Entries are matched by control and/or rule id plus an `fnmatch` glob on the evidence
asset id, first entry wins; expired and unused entries produce warnings.

### Annotations

CBOMs cannot express everything the ISM asks. Optional CycloneDX component properties:

| Property | Values | Meaning |
|---|---|---|
| `ismkit:hace` | true/false | Implemented in HACE with an ASD Approval for Use |
| `ismkit:cc-evaluated` | true/false | Common Criteria evaluated against an ASD-endorsed protection profile |
| `ismkit:network` | secure/insecure | Whether traffic leaves appropriately secure areas |
| `ismkit:use` | at-rest/in-transit | What the asset protects |
| `ismkit:trust-anchor` | true/false | The asset is a CA trust-store root (see Trust anchors) |
| `cbom:use` | at-rest/in-transit (others ignored) | What the asset protects, as a CBOM generator such as cbom-kit writes it. `ismkit:use` wins when both are present. |
| `cbom:transport` | `plaintext-possible`, `plaintext`, or anything else | Whether a protocol can run without encryption (see below) |

### Data at rest: only encryption encrypts

Rules for ISM-0457, ISM-0460 and ISM-1080 select assets annotated `at-rest` **and** whose
`encrypts` attribute is not `false`. `encrypts` is derived in `cbom/facts.py` from the CycloneDX
`primitive` (block-cipher, stream-cipher, ae, key-wrap, pke, kem encrypt; hash, mac, kdf, xof, drbg,
signature, key-agree, combiner do not) and, when the primitive is missing or `other`, from the
algorithm family. If neither says, `encrypts` is `unknown` and the rule gives manual review
(ISM-0457, ISM-0460) or applies its algorithm cases (ISM-1080, which already reports an unrecognised
algorithm as manual review). Nothing unknown is passed silently.

Reasoning, in the ISM's own words:

- ISM-0460: "HACE is used when encrypting media that contains SECRET or TOP SECRET data."
- ISM-0457: "... Common Criteria evaluation against an ASD-endorsed Protection Profile are used when
  encrypting media that contains OFFICIAL: Sensitive or PROTECTED data."
- ISM-1080: "An AACA or high assurance cryptographic algorithm is used when encrypting data at rest."

All three are about *encrypting*. A hash, MAC or KDF tagged at-rest (for example the HMAC that
authenticates a backup, or scrypt deriving its key) is part of how encrypted data is protected but
does not itself encrypt, so a finding "HMAC-SHA-1 encrypts data at rest but is not HACE" was a false
statement. It is not exempt from scrutiny: ISM-0471 ("Only AACAs or high assurance cryptographic
algorithms are used") has no use filter and still fails an unapproved hash, MAC or KDF wherever it
sits, so an MD5- or SHA-1-based construction protecting data is still reported there. Only the
"you said this encrypts media" controls stop firing on things that do not encrypt.

### Transport

`cbom:transport=plaintext-possible` (the code can talk to the service without encryption, depending on
configuration) maps to ISM-1781, "All data communicated over network infrastructure is encrypted
using ASD-approved cryptography", as **manual review, never satisfied**: a CBOM records capability,
not deployment configuration, so only the operator can confirm the encrypted transport is enforced.
`cbom:transport=plaintext` (declared as only ever unencrypted) is not satisfied. Any other value
(`tls`, ...) raises nothing under this rule; the protocol rules judge the protocol itself.

## Outputs

- `json` (`ismkit.assessment/1`): summary counts, warnings, per-control results with findings.
- `sarif` 2.1.0: one result per non-satisfied finding, located on the CBOM line.
- `oscal-ar`: OSCAL 1.1.2 assessment-results with deterministic UUIDs. OSCAL targets only
  allow `satisfied`/`not-satisfied`, so manual-review maps to `not-satisfied` with reason
  `other` and an `assessment-status` property of `manual-review`.
- Accepted risks: `json` adds an `acceptance` object to the finding; `sarif` adds a `suppressions`
  entry (`kind: external`, `status: accepted`, the justification); `oscal-ar` adds an OSCAL `risk`
  (status `deviation-approved`, `statement` = justification, `deadline` = expiry) linked through
  `related-risks`, with `assessment-status` `risk-accepted`; `markdown`/`html` add a count and list
  the justification.
- `markdown`, `html`: human reports. Satisfied assets are summarised as counts.

## Manual review only

Twenty covered controls have no machine rule. They are procedures, configuration or physical
matters a CBOM cannot describe: ISM-0142 (incident reporting), 0455 (data recovery), 0462
(authenticated media handling), 0484/0485/0487/0488/0489 and 1449 (sshd and key configuration),
0490 (S/MIME version), 0499 (ASD doctrine for HACE), 0501 (transport of keyed equipment), 0507
(key management processes), 1091 (rekeying after compromise), 1312 (SNMP community strings),
2073 (post-quantum transition plan), 2164 to 2167 (CBOM and inventory process controls).
Others are partly checked and fall back to manual review when the CBOM lacks the data
(HACE annotations, IPsec mode/ESP/lifetime/PFS, TLS renegotiation and compression, 802.11w).

## Extension points

`modules.py` lists modules with status. A future module (SBOM vulnerabilities, configuration
hardening, Essential Eight, SSP generation) provides facts plus a rule pack and reuses the catalog,
`Assessment` model and report writers. See `ROADMAP.md`.

## Key management plan

`ismkit.kmp` is a separate pipeline from the assessment: profile (human statements) and CBOM
(mechanical facts) are combined into a neutral document model (`kmp.doc`), which three
renderers write out. Every statement carries an origin (CBOM, PROFILE or GAP); gaps are never
filled. See `docs/kmp.md`.
