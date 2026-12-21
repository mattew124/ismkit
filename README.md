# ismkit

An open-source toolkit for assessing systems against the Australian Government
**Information Security Manual (ISM)**, built on the ISM's own machine-readable **OSCAL**
release. Version 0.1 ships one module: **`cbom-crypto`**, which checks a
[CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) against the ISM cryptography
controls for a chosen classification (OFFICIAL:Sensitive to TOP SECRET).

> **Not an accreditation.** ismkit is an automated aid. It is not an IRAP assessment and does
> not replace one. Systems at SECRET and above need ASD-evaluated High Assurance Cryptographic
> Equipment (HACE) and a real IRAP assessment.
> **Completeness of the CBOM is the user's responsibility.** ismkit assesses only what is
> declared; an algorithm missing from the CBOM is invisible to it. Anything it cannot decide is
> reported as `manual-review`, never as a pass.

## Quick start

```
pip install ismkit            # or: pip install -e ".[dev]" from a clone
ismkit catalog fetch          # downloads and verifies the latest ISM OSCAL release
ismkit cbom assess --classification SECRET --cbom bom.json --format markdown
```

Outputs several formats at once:

```
ismkit cbom assess --classification SECRET --cbom bom.json \
  --format json --format sarif --format oscal-ar --format markdown \
  --output-dir reports --fail-on never
```

Writes `reports/ism-cbom-crypto-secret.{json,sarif,oscal.json,md}`.

| Command | Purpose |
|---|---|
| `catalog fetch [release]` | Download, verify and cache a release |
| `catalog list [--remote]` / `catalog show ISM-0471` | Inspect |
| `catalog update [--check]` | Compare the newest release with the one the rules were reviewed against. Exit 0 up to date, 10 newer, 11 newer with changed cryptography controls |
| `cbom assess` | Assess a CBOM (`--ism-release`, `--catalog-dir` for offline use, `--as-of`, `--fail-on`) |
| `rules check` / `rules pin` | Rule pack maintenance |
| `modules list` | Available and planned modules |

`cbom assess` exits 0 normally, 1 when anything is not satisfied (or manual-review with
`--fail-on manual-review`) and 2 on errors.

## Example

`examples/` holds a synthetic small-office CBOM and its reports. At SECRET it gives 14 not
satisfied, 35 manual review, 19 satisfied, 2 not applicable; at PROTECTED 12 not satisfied (the SECRET-only curve and modulus-size rules drop out). See `examples/small-office.SECRET.md` and `examples/small-office.PROTECTED.md`.

## How it works

The ISM text and baselines come from the ISM OSCAL release, not from rules baked into code, so
the control set follows the classification baseline and new releases are noticed (weekly CI
opens an issue when cryptography controls change). The assessment rules are YAML data reviewed
against a stated ISM release; ismkit warns when the catalog is newer or the wording of a covered
control has changed. See `docs/design.md` and `docs/sources.md`.

## Licence and attribution

Code: Apache-2.0. ISM content is (c) Commonwealth of Australia, CC BY 4.0, and is fetched at
run time rather than bundled; see `NOTICE`. This project is not affiliated with or endorsed by ASD.
