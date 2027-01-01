---
name: ism-assess-system
description: Assess a system against the whole ISM and produce its system security plan annex, fix plan and dashboard. Use when asked for an ISM self-assessment, an SSP annex, a plan of action and milestones, or what to fix first.
---

# Assess a system against the ISM

```text
facts ──> config assess ─┐
CBOM ───> cbom assess ───┤
documents > audits ──────┼─> register ─┬─> ssp annex (xlsx, csv, OSCAL)
system profile ──────────┘             └─> + fixes.yaml ─> dashboard, ssp poam
```

1. **Scope.** Write `system.yaml` (docs/ssp.md in the ismkit repository): classification, boundary, and the
   technologies that are absent, each with a reason. Propose these from evidence; the system owner
   confirms them. A wrong "absent" silently removes controls, so check each one.
2. **Collect facts.** `ismkit facts collect linux --via "ssh host" --output host.json` for each host,
   `docker` for container hosts. Print the collector first (`facts script linux`) if the owner wants
   to read it. Describe what no collector reads (network, identity provider, backups) in your own
   facts file; its attributes are in docs/config.md. Leave out what you do not know.
3. **Assess.** `ismkit config assess --facts *.json --classification … --format json --output …`, and
   `ismkit cbom assess` when there is a CBOM.
4. **Audit.** Use the `ism-audit-document` skill for procedural controls and for technical controls
   with no automated result.
5. **Combine.** `ismkit register build --system system.yaml --assessment … --findings … --output
   register.json`. Read the warnings; a conflict means a person and a scan disagree.
6. **Plan the fixes** in `fixes.yaml` (format in docs/ssp.md). Group controls that one change closes.
   For each fix give the reason in terms of this system, real steps with the files and commands
   involved, how to check it worked, what it can break and how to undo it. Put choices the owner must
   make in `decision`. `ismkit fixes check` must report nothing: every open control has a fix, or a
   stated reason for having none.
7. **Publish.** `ismkit ssp annex`, `ismkit ssp poam`, `ismkit dashboard build`. The results list a
   system's weaknesses: keep them where only the owner can read them.

Before reporting a failed check, confirm it on the system; a wrong finding costs more trust than a
missed one. Do not apply fixes while assessing unless asked to. Accepting risk, appointing an
authorising officer and approving documents belong to people.
