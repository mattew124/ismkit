# Sources

## ISM OSCAL

- Authoritative page: <https://www.cyber.gov.au/ism/oscal> (ASD's Australian Cyber Security Centre).
- Machine-readable mirror used by ismkit: <https://github.com/AustralianCyberSecurityCentre/ism-oscal>,
  one tagged release per ISM publication (tags are irregular, for example `v2026.09.4`,
  `v2026.12.18`; ismkit orders them by their numeric parts).
- Cadence: roughly quarterly (March, June, September, December) with occasional extras.
- Format: OSCAL 1.1.2, published as JSON, XML and YAML. Per release:
  - `ISM_catalog.json`: every control (about 1,230), grouped by chapter and section.
  - `ISM_<NON_CLASSIFIED|OFFICIAL_SENSITIVE|PROTECTED|SECRET|TOP_SECRET>-baseline_profile.json`:
    the control ids in each classification baseline.
  - Resolved profile catalogs (not used by ismkit; the profile plus catalog is enough).
- Control properties used: `applicability` (NC, OS, P, S, TS), `revision`, `updated`.
  A control's text is its `<id>_smt` statement part.
- Licence: (c) Commonwealth of Australia, Creative Commons Attribution 4.0 International
  (CC BY 4.0). The Coat of Arms and ASD logo are excluded. ismkit does not bundle the catalog;
  it downloads it. The small test fixture is a trimmed extract with attribution (see `NOTICE`).

## Cryptography controls

The ISM chapter "Guidelines for cryptography" has 71 controls in release 2026.12.18. ismkit
covers all of them plus ten related controls from other chapters (wireless, SNMP, CBOM). Key
points taken from them:

- ASD-Approved Cryptographic Algorithms (AACAs): AES, DH, ECDH, ECDSA, ML-DSA, ML-KEM, RSA and
  SHA-2 (SHA-3/SHAKE only inside ML-DSA and ML-KEM). ChaCha20, EdDSA, SHA-1, MD5 and 3DES are not AACAs.
- ASD-Approved Cryptographic Protocols (AACPs): IPsec, MACsec, OpenPGP, SSH, S/MIME, TLS,
  WPA2, WPA3.
- Several algorithms carry a "will not be approved beyond 2030" statement. ismkit raises an
  advisory before 2030 and a failure afterwards (`--as-of` controls the date).
- ISM-1917 and ISM-2073 cover post-quantum readiness.
- High Assurance Cryptographic Equipment (HACE) applies at SECRET and TOP SECRET
  (ISM-0460, ISM-0467, ISM-0499, ISM-1802); OFFICIAL:Sensitive and PROTECTED use
  Common Criteria evaluated products instead (ISM-0457, ISM-0465).

Because applicability differs per classification, the assessed control set is exactly the
chosen baseline profile.

## CycloneDX CBOM

- Guide: <https://cyclonedx.org/capabilities/cbom/>.
- Schemas: CycloneDX 1.6 and 1.7 JSON (`cryptoProperties` with `assetType` of `algorithm`,
  `certificate`, `protocol` or `related-crypto-material`). ismkit reads 1.5 to 1.7.
  CycloneDX 1.7 adds `algorithmFamily` and `ellipticCurve`, used as hints.

## OSCAL Assessment Results

NIST OSCAL 1.1.2 assessment-results model:
<https://pages.nist.gov/OSCAL/learn/concepts/layer/assessment/assessment-results/>.
The JSON schema is vendored in `tests/data/` for the validation test.

## System security plan annex

ASD, *System security plan annex template* (June 2026), from
<https://blueprint.asd.gov.au/security-and-governance/annex/>. ismkit uses its column names, order and
list of values, and none of its text. The OSCAL output follows the OSCAL 1.1.2 system security plan
model; its schema is in `tests/data/` for the validation test.

The technical or procedural classification is ismkit's own. It was compared with the template's
"Technology addressed" column and the differences were reviewed.

## Key management

ISM-0507 and related controls are quoted from the OSCAL release. Non-ISM structure sources:
ASD, *Managing cryptographic keys and secrets* (2025); NIST SP 800-57 Parts 1 and 2, SP 800-130.
Links and the status of the historical "key management plan" wording are in `docs/kmp.md`.
