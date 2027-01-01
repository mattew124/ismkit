# The whole ISM: register, annex, fix plan and dashboard

`ismkit` classifies every ISM control and gives each one a status with its basis. The commands read
and write files; nothing is stored elsewhere. `examples/system/` holds a small synthetic system that
the tests run through every step below.

```
ismkit facts collect linux --via "ssh web1" --output web1.json
ismkit config assess --facts web1.json --classification PROTECTED --format json --output config.json
ismkit register build --system system.yaml --assessment config.json --findings audit.yaml --output register.json
ismkit ssp annex --register register.json --format xlsx --output annex.xlsx
ismkit dashboard build --register register.json --fixes fixes.yaml --output dashboard.html
```

The results list a system's weaknesses. Keep them where only the people who need them can read them.

## Technical or procedural

The ISM does not say which controls are technical, so `src/ismkit/data/controls/controls.yaml` is
this project's own reviewed judgement. Each control has:

| Field | Values |
|---|---|
| `type` | `technical`: a setting in hardware or software decides it. `procedural`: people, documents, records, buildings or cables decide it |
| `verify` | `configuration` (every technical control), `document`, `record` or `inspection` |
| `document` | the plan, policy, procedure or register that covers it (`documents.yaml`) |
| `assumes` | technologies without which it does not apply (`technologies.yaml`) |

`ismkit controls check` reports controls that are new or reworded since the review. The weekly
`catalog-watch` workflow runs it against the newest release.

## System profile

`system.yaml` holds what only a person can say: name, classification, boundary, `absent`
technologies with a reason, `not_applicable` decisions with who made them, responsible entities, and
dated `statements` about single controls (`review_by` makes one lapse).

`accepted` lists risks somebody decided to live with. The status does not change; the control moves
from "needs fixing" to "risk accepted" until `expires_on`, which every entry must have. An entry
that has ended, or whose control no longer fails, is reported as a warning:

```yaml
accepted:
  - controls: [ism-0616]
    reason: One person runs the gateway; there is nobody to share the duty with.
    accepted_by: Jo Example
    accepted_on: 2026-11-02
    expires_on: 2027-11-01
```

Declaring a technology absent removes every control that assumes it, so check each one. If a scan
then finds a failure in such a control, the failure is shown and the contradiction is reported.

## Status

| Order | Source | Effect |
|---|---|---|
| 1 | scope | Not Applicable |
| 2 | scans (`config assess`, `cbom assess`) | all failed: Not Implemented; some failed: Ineffective; all passed and nothing left to confirm: Effective |
| 3 | audits | for `document` controls what is written decides, and practice can lower it; otherwise practice decides |
| 4 | statements | fill what is still open. They never hide a failed scan: that becomes a conflict |

A control that an audit looked at and could not decide is No Visibility, and whatever is left is Not
Assessed. Neither is a pass. The values are those of ASD's annex template.
It has no value for an accepted risk, so the status stays as it is and "risk accepted until" is a
separate column.

## Audits of documents and practice

`ismkit docs list`, `docs requirements`, `docs template` and `docs check` help to write a document
and check that it is complete, approved, current and traceable. A program cannot judge whether the
text meets a control. That judgement, by a person or an assistant, goes into a findings file:

- `documented` and `practised` are answered separately;
- `met` and `partly` need an exact quote, and evidence of practice;
- `docs stamp` records the SHA-256 of the audited documents, for the auditor who has just read them.
- `docs verify` checks that each quote is in the audited documents and that they have not changed.

`skills/` holds instructions for an AI assistant (Claude Code skills) to build documents, audit them
and run a whole assessment. To use them, link the folders into `.claude/skills/` of your project.
Approvals, scope and risk acceptance stay with people.

## Annex

`ssp annex` writes XLSX, CSV or an OSCAL 1.1.2 system security plan. The first seven columns and the
classification and topic columns use the names and order of ASD's template; ismkit adds the control
type, basis and accepted-risk columns at the end. Differences from the template:

- its guidance columns are left out (ASD's text, not part of the OSCAL release);
- its Essential Eight columns are left out, because the OSCAL release holds no such mapping.

Edit the spreadsheet if you like: `ssp import --annex annex.xlsx --assessed-by NAME` turns each
changed status into a statement for `system.yaml`. A change needs a new comment.

## Fix plan

```yaml
fixes:
  - id: ssh-keys-only
    title: Accept only keys over SSH
    controls: [ism-0485]
    why: A guessed or reused password is enough to log on to web1.
    risk: high                 # critical | high | medium | low
    effort: minutes            # minutes | hours | days | weeks
    steps:
      - {do: Reload SSH., host: web1, file: /etc/ssh/sshd_config.d/10-keys.conf, run: sudo systemctl reload ssh}
    verify:
      - {do: The output must be "no"., run: sudo sshd -T | grep -i ^passwordauth}
    impact: Anybody without a key is locked out.
    rollback: Delete the file and reload SSH.
    decision: ''               # what the owner must decide first
    depends_on: []
    status: open               # open | in-progress | done
    due: ''
unfixed:
  ism-0576: Reason there is no fix.
```

`fixes check` fails when an open control has neither a fix nor a reason, when a fix marked done left
its controls failing, and when an entry is no longer needed. `ssp poam` writes the same plan as a
plan of action and milestones (ISM-1564).

## Dashboard

One HTML file with no external requests: the fixes in order with their steps, the state by guideline
and by document, and every control with its findings. Everything from your system is inserted as
text, never as markup.
