# Configuration facts

`config assess` checks technical controls against a facts file: a list of assets with attributes.

```json
{"schema": "ismkit.facts/1", "subject": "Example office", "collected_at": "2026-12-20T00:00:00+00:00",
 "assets": [{"id": "sshd:web1", "kind": "sshd", "name": "SSH on web1", "source": "sshd -T",
             "attributes": {"password_authentication": false}}]}
```

- **Collectors.** `ismkit facts collect linux|docker [--via "ssh host"]` runs a small read-only script
  that needs only Python on the target. `ismkit facts script linux` prints it. Run it as root for
  complete results.
- **Your own facts.** For a network, identity provider, backup system or anything else, write the
  file yourself or with a script. The kinds and attributes are listed under `subjects` in
  `src/ismkit/data/rules/config.yaml`; an unknown one gives a warning.
- **Unknown is not a pass.** Leave out what could not be read. A rule whose attribute is missing gives
  manual review.
- **Partial checks.** Where a check covers only part of a control, the rule's `remaining` text says
  what is left, and the control stays manual review until an audit or a statement confirms it.

The pack covers 135 of the technical controls. Some limits, such as the age of a successful backup,
are not in the ISM; they are this project's judgement and the rule says so. Risk acceptances work as
for the CBOM module (`--accept`).
