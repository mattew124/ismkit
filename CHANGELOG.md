# Changelog

## 0.1.0 (unreleased)

- `cbom assess --policy FILE`: organisation requirements stricter than the ISM, tighten-only
  (`docs/policy.md`; example: 256-bit minimum for symmetric encryption).
- Reads `cbom:use` (`at-rest`, `in-transit`) natively, alongside `ismkit:use`, which wins when both
  are present; other values such as `identity` are ignored.
- Fix: ISM-0460, ISM-0457 and ISM-1080 no longer fire on hashes, MACs, KDFs, signatures and other
  algorithms that do not encrypt, just because they are tagged at-rest. The three controls say
  "encrypting media" / "encrypting data at rest"; only block and stream ciphers, AEAD, key wrap,
  PKE and KEM encrypt. An algorithm whose purpose cannot be told goes to manual review. ISM-0471
  is unchanged, so an unapproved hash or KDF protecting data still fails there. Reasoning, with
  the control wording, in `docs/design.md` ("Data at rest: only encryption encrypts").
- New rule `transport-encrypted` (ISM-1781, now in scope): `cbom:transport=plaintext-possible` is
  manual review and can never be satisfied; `plaintext` is not satisfied.

- Python 3.13 or newer; tested on 3.13 and 3.15.
- `ismkit kmp init|build|check`: key management plan from a CBOM and a YAML profile
  (Markdown, and self-contained HTML that prints to PDF), with gap register, cryptoperiod vs
  certificate validity, control traceability, provenance, and rejection of private key
  material. See `docs/kmp.md`.
- `kmp`: per-class tooling matrix, honest negatives (`{negative:, fix:}`) with a weaknesses
  section, proposed cryptoperiods, third-party CA chain certificates kept out of the inventory
  (`own_ca_subjects`), `init` splits unrelated holders into their own classes.
- Risk-acceptance register: `cbom assess --accept FILE` turns matching findings into
  `risk-accepted` until each entry's mandatory `expires_on`; expired and unused entries warn.
  Reported in every format (OSCAL `risk`, SARIF `suppressions`, new summary count).
- CA trust-store roots are no longer assessed one by one: findings on them become one
  `manual-review` finding per trust store. Leaf certificates outside a trust store still fail.
- Catalog layer: verified fetch, cache, offline mode, update check with cryptography diff.
- Rule pack for the ISM "Guidelines for cryptography" chapter plus related controls
  (81 controls) reviewed against ISM 2026.12.18.
- `cbom assess` with json, sarif, oscal-ar, markdown and html output.
