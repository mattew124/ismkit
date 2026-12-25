"""Risk-acceptance register: a reviewed, time-limited decision to live with a finding.

The register is a YAML file, either a list of entries or a mapping with an ``accepted`` list::

    - control: ism-1765          # and/or: rule: rsa-high
      asset: "tls:*:443/*"       # glob on the evidence asset id (use "*" for any)
      justification: Vendor firmware offers no setting for this.
      owner: Jane Citizen
      accepted_on: 2026-12-01
      expires_on: 2027-06-30     # required: acceptances are never open-ended

A matching not-satisfied or manual-review finding becomes ``risk-accepted``; its message and the
justification are kept. An expired entry is ignored, so its findings return, and is reported as
a warning.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ismkit.model import Acceptance, Finding, Status

REQUIRED = ("asset", "justification", "owner", "accepted_on", "expires_on")


class RegisterError(ValueError):
    """The risk-acceptance register is unreadable or an entry is invalid."""


@dataclass(frozen=True)
class Entry:
    control: str
    rule: str
    asset: str
    justification: str
    owner: str
    accepted_on: dt.date
    expires_on: dt.date
    source: str = ""

    def label(self) -> str:
        what = " ".join(x for x in (self.control.upper(), self.rule) if x)
        return f"{what} on {self.asset}"

    def matches(self, f: Finding) -> bool:
        return (
            (not self.control or self.control == f.control_id.lower())
            and (not self.rule or self.rule == f.rule_id)
            and fnmatch.fnmatchcase(f.evidence.asset_id, self.asset)
        )

    def expired(self, as_of: dt.date) -> bool:
        return as_of > self.expires_on


def _date(value: Any, where: str, name: str) -> dt.date:
    if isinstance(value, dt.datetime):
        raise RegisterError(f"{where}: {name} must be a date (YYYY-MM-DD), not a timestamp")
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        raise RegisterError(f"{where}: {name} {value!r} is not an ISO date (YYYY-MM-DD)") from None


def _entry(raw: Any, n: int, source: str) -> Entry:
    where = f"{source} entry {n}"
    if not isinstance(raw, dict):
        raise RegisterError(f"{where}: expected a mapping")
    unknown = set(raw) - {"control", "rule", *REQUIRED}
    if unknown:
        raise RegisterError(f"{where}: unknown field(s) {', '.join(sorted(map(str, unknown)))}")
    if not (raw.get("control") or raw.get("rule")):
        raise RegisterError(f"{where}: needs a control or a rule")
    for name in REQUIRED:
        if raw.get(name) in (None, ""):
            raise RegisterError(f"{where}: missing {name}")
    accepted, expires = (_date(raw[k], where, k) for k in ("accepted_on", "expires_on"))
    if expires < accepted:
        raise RegisterError(f"{where}: expires_on is before accepted_on")
    return Entry(
        control=str(raw.get("control") or "").lower(),
        rule=str(raw.get("rule") or ""),
        asset=str(raw["asset"]),
        justification=" ".join(str(raw["justification"]).split()),
        owner=str(raw["owner"]),
        accepted_on=accepted,
        expires_on=expires,
        source=source,
    )


def load_register(path: Path) -> list[Entry]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise RegisterError(f"cannot read risk-acceptance register {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise RegisterError(f"{path} is not valid YAML: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("accepted")
    if data is None:
        return []
    if not isinstance(data, list):
        raise RegisterError(f"{path}: expected a list of entries (or a mapping with 'accepted')")
    return [_entry(raw, i, path.name) for i, raw in enumerate(data, 1)]


def apply_acceptances(
    findings: list[Finding], entries: list[Entry], as_of: dt.date
) -> tuple[list[Finding], list[str]]:
    """Mark matching findings risk-accepted; also return warnings about the register."""
    warnings: list[str] = []
    live: list[Entry] = []
    for e in entries:
        if e.expired(as_of):
            warnings.append(
                f"Risk acceptance for {e.label()} (owner {e.owner}) expired on "
                f"{e.expires_on.isoformat()} and was ignored; renew or remediate."
            )
        else:
            live.append(e)
    used: set[Entry] = set()
    for f in findings:
        if f.status not in (Status.NOT_SATISFIED, Status.MANUAL_REVIEW):
            continue
        entry = next((e for e in live if e.matches(f)), None)
        if entry is None:
            continue
        used.add(entry)
        f.acceptance = Acceptance(
            justification=entry.justification,
            owner=entry.owner,
            accepted_on=entry.accepted_on.isoformat(),
            expires_on=entry.expires_on.isoformat(),
            original_status=f.status,
            control=entry.control,
            rule=entry.rule,
            asset=entry.asset,
        )
        f.status = Status.RISK_ACCEPTED
    warnings += [
        f"Risk acceptance for {e.label()} (owner {e.owner}) matched no finding; "
        "remove it if it is no longer needed."
        for e in live
        if e not in used
    ]
    return findings, warnings
