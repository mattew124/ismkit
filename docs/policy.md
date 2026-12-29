# Organisation policy (stricter than the ISM)

`ismkit cbom assess --policy FILE` (repeatable) adds your own requirements on top of the ISM rules.

The file uses the rule pack format (`pack` and `rules`). Each rule names the ISM control it
tightens, so results, baselines and risk acceptances work as they already do.

- Outcomes are `not-approved` or `manual-review` only. Anything else is refused: a policy can
  never make a failing control pass.
- A policy applies at every classification, including to a control that the chosen baseline does
  not contain.
- Findings say `Stricter than the ISM` and carry the rule id `policy.<policy id>.<rule id>`, which a
  risk acceptance can name with `rule:`.

Example: `examples/policy-symmetric-256.yaml` (AES-256 only).
