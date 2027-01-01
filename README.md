# ismkit

An open-source toolkit for assessing systems against the Australian Government
**Information Security Manual (ISM)**, built on the ISM's own machine-readable **OSCAL**
release. It

- checks a [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) against the cryptography
  controls for a chosen classification (OFFICIAL:Sensitive to TOP SECRET);
- classifies **every ISM control** as technical or procedural, checks technical ones against collected
  configuration, and records audits of documents and practice for the rest;
- produces a **system security plan annex** in the column layout of ASD's template, a fix plan, and a
  dashboard that shows how to close each gap.

> **Not an accreditation.** ismkit is an automated aid. It is not an IRAP assessment and does
> not replace one. Systems at SECRET and above need ASD-evaluated High Assurance Cryptographic
> Equipment (HACE) and a real IRAP assessment.
> **Completeness of the input is the user's responsibility.** ismkit assesses only what is
> declared; an algorithm missing from the CBOM, or a host missing from the facts, is invisible to it. Anything it cannot decide is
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
| `catalog update [--check]` | Compare the newest release with the one the rules were reviewed against. Exit 0 up to date, 10 newer, 11 newer with changed controls |
| `cbom assess` | Assess a CBOM (`--ism-release`, `--catalog-dir` for offline use, `--as-of`, `--fail-on`) |
| `controls list` | Every control with its type, how it is verified and the document that covers it |
| `facts collect` / `config assess` | Read configuration from a machine and assess it (`docs/config.md`) |
| `docs list`, `template`, `check`, `verify` | Write and audit plans, policies and procedures |
| `register build` | One status for every control, from scans, audits and statements (`docs/ssp.md`) |
| `ssp annex`, `ssp import`, `ssp poam` | Annex (XLSX, CSV, OSCAL), and a plan of action and milestones |
| `fixes check` / `dashboard build` | Check the fix plan; build the dashboard |
| `rules check` / `controls check` | Compare the rule packs and the control index with a release |
| `modules list` | Available and planned modules |

### The whole ISM

`docs/ssp.md` explains the steps, and `examples/system/` is a small synthetic system to try them on.
Spreadsheets need an extra: `pip install 'ismkit[xlsx]'`. `skills/` has Claude Code skills that build
documents, audit them against the controls and the actual practice, and run a whole assessment.

### Accepting a risk

Some findings cannot be fixed (vendor firmware, a protocol fixed by design). Record the
decision in a register and pass it with `--accept`:

```
ismkit cbom assess --classification SECRET --cbom bom.json --accept accepted-risks.yaml
```

```yaml
- control: ism-1765            # and/or `rule: rsa-high`
  asset: "tls:*:443/*"         # glob on the asset id shown in the report ("*" = any)
  justification: The vendor firmware offers no setting for this.
  owner: Jane Citizen
  accepted_on: 2026-12-01
  expires_on: 2027-06-30       # required: an acceptance is never open-ended
```

A matching `not-satisfied` or `manual-review` finding becomes `risk-accepted`; its message is
kept and the justification, owner and dates are reported alongside. A control whose only
failures are accepted is `risk-accepted`, not `satisfied`, and does not make `--fail-on` exit 1.
An entry past its `expires_on` is ignored (the finding returns) and reported as a warning; so is
an entry that matches nothing. See `examples/accepted-risks.example.yaml`.

### CA trust stores

A CBOM of a container image or host lists every root in its CA bundle (`/etc/ssl/certs`,
certifi's `cacert.pem`, Java's `cacerts`, ...). Those are not keys the system uses, so findings
on them (for example RSA-2048 under ISM-1765) are collapsed to **one `manual-review` finding per
trust store**: "CA trust-store root: 38 roots use RSA-2048; prune the trust store or accept".
Accept it with a register entry whose asset is `truststore:*`. Recognition uses the
`evidence.occurrences` locations that scanners such as CBOMkit-theia emit; add the component
property `ismkit:trust-anchor` = `true` to mark other anchors. A certificate outside a trust
store, such as a service's own leaf certificate, is still assessed on its own.

`cbom assess` exits 0 normally, 1 when anything is not satisfied (or manual-review with
`--fail-on manual-review`) and 2 on errors.

### Key management plan

`ismkit kmp` turns a CBOM plus a human-written YAML profile into an ISM-aligned key management
plan (Markdown, and self-contained HTML that prints to PDF). The CBOM says what
cryptography exists; the profile says who owns each key and how it is managed; anything missing
is a visible gap. `kmp init` writes a skeleton, `kmp check` exits 1 on gaps. See `docs/kmp.md`
and `examples/small-office.kmp.yaml`.

## Example

`examples/` holds a synthetic small-office CBOM and its reports. At SECRET it gives 14 not
satisfied, 35 manual review, 19 satisfied, 2 not applicable; at PROTECTED 12 not satisfied (the SECRET-only curve and modulus-size rules drop out). See `examples/small-office.SECRET.md` and `examples/small-office.PROTECTED.md`.

## How it works

The ISM text and baselines come from the ISM OSCAL release, not from rules baked into code, so
the control set follows the classification baseline and new releases are noticed (weekly CI
opens an issue when controls change). The assessment rules are YAML data reviewed
against a stated ISM release; ismkit warns when the catalog is newer or the wording of a covered
control has changed. See `docs/design.md` and `docs/sources.md`.

## Licence and attribution

Code: Apache-2.0. ISM content is (c) Commonwealth of Australia, CC BY 4.0, and is fetched at
run time rather than bundled; see `NOTICE`. This project is not affiliated with or endorsed by ASD.
