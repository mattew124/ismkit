---
name: ism-build-document
description: Write or update a security plan, policy, procedure or register that meets the ISM controls it must cover (incident response plan, system security plan, backup procedure, access control policy and so on). Use when asked to create, draft or fix ISM documentation.
---

# Build a plan, policy or procedure

The document must be true for this system, cover its controls, and be usable by the person who
follows it. A document that only restates the ISM helps nobody and fails its first audit.

## Steps

1. Choose the type (`ismkit docs list --system system.yaml`) and read what it must cover:
   `ismkit docs requirements <type> --system system.yaml`.
2. Collect what is already true: existing documents, scripts, schedules, configuration, logs. Most of
   the content is usually written somewhere; refer to it rather than copy it.
3. `ismkit docs template <type> --system system.yaml --output <file>.md`.
4. Write each section:
   - Say who does what, when, with which command or tool, and where the record is kept. Name roles,
     and who holds them.
   - Write what is done today. Mark anything planned as planned, with a date or a fix id; a plan
     written as if it were practice turns into an audit finding.
   - Give the interval or limit the control gives ("within 48 hours", "at least annually").
   - Where a control is deliberately not met, say so and name the risk acceptance. Do not hide it.
   - No secrets, and no detail that helps an attacker more than the reader.
5. Fill the control traceability table: the section that covers each control. If none does, write the
   missing content rather than pointing at something near.
6. `ismkit docs check <file>.md --system system.yaml` until only approval is missing.

## What stays with people

Leave `approved_by`, `approved_on` and risk acceptances to the system owner or authorising officer:
ask for them, never fill them in. The same goes for facts you could not find. List those as
questions instead of inventing an answer; names, dates and contact details above all.

Afterwards audit the document with the `ism-audit-document` skill, preferably in a fresh session that
did not write it.
