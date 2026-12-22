"""Common types shared by every ismkit module (the 'common evidence model')."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Classification(StrEnum):
    """ISM classification baselines. Values are the ISM OSCAL applicability codes."""

    NC = "NC"
    OS = "OS"
    P = "P"
    S = "S"
    TS = "TS"

    @property
    def label(self) -> str:
        return {
            "NC": "NON-CLASSIFIED",
            "OS": "OFFICIAL: Sensitive",
            "P": "PROTECTED",
            "S": "SECRET",
            "TS": "TOP SECRET",
        }[self.value]

    @property
    def profile_name(self) -> str:
        """Name fragment used by the official OSCAL profile files."""
        return {
            "NC": "NON_CLASSIFIED",
            "OS": "OFFICIAL_SENSITIVE",
            "P": "PROTECTED",
            "S": "SECRET",
            "TS": "TOP_SECRET",
        }[self.value]

    @classmethod
    def parse(cls, text: str) -> Classification:
        key = "".join(ch for ch in text.upper() if ch.isalnum())
        table = {
            "NC": cls.NC,
            "NONCLASSIFIED": cls.NC,
            "UNCLASSIFIED": cls.NC,
            "OS": cls.OS,
            "OFFICIALSENSITIVE": cls.OS,
            "OFFICIAL": cls.OS,
            "P": cls.P,
            "PROTECTED": cls.P,
            "S": cls.S,
            "SECRET": cls.S,
            "TS": cls.TS,
            "TOPSECRET": cls.TS,
        }
        try:
            return table[key]
        except KeyError:
            raise ValueError(
                f"unknown classification {text!r}; expected one of "
                "NON_CLASSIFIED, OFFICIAL_SENSITIVE, PROTECTED, SECRET, TOP_SECRET"
            ) from None


class Status(StrEnum):
    """Outcome of an assessment, per asset and per control."""

    SATISFIED = "satisfied"
    NOT_SATISFIED = "not-satisfied"
    MANUAL_REVIEW = "manual-review"
    RISK_ACCEPTED = "risk-accepted"
    NOT_APPLICABLE = "not-applicable"

    @property
    def severity(self) -> int:
        """Higher is worse; used when aggregating."""
        return {
            Status.NOT_APPLICABLE: 0,
            Status.SATISFIED: 1,
            Status.RISK_ACCEPTED: 2,
            Status.MANUAL_REVIEW: 3,
            Status.NOT_SATISFIED: 4,
        }[self]


@dataclass(frozen=True)
class Evidence:
    """A pointer to what was examined. Shared by all modules."""

    asset_id: str
    asset_kind: str
    name: str
    component: str = ""
    location: str = ""
    line: int | None = None
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Acceptance:
    """A risk acceptance (from the register) that turned a finding into ``risk-accepted``."""

    justification: str
    owner: str
    accepted_on: str
    expires_on: str
    original_status: Status
    control: str = ""
    rule: str = ""
    asset: str = ""


@dataclass
class Finding:
    """One rule applied to one asset."""

    rule_id: str
    control_id: str
    status: Status
    message: str
    evidence: Evidence
    advisories: list[str] = field(default_factory=list)
    sunset: str | None = None
    acceptance: Acceptance | None = None


@dataclass
class ControlResult:
    """Aggregated result for one ISM control."""

    control_id: str
    status: Status
    statement: str
    findings: list[Finding] = field(default_factory=list)
    reason: str = ""
    group: str = ""
    revision: str = ""


@dataclass
class Assessment:
    """Result of one module run. Common to future modules (SBOM, config, ...)."""

    module: str
    classification: Classification
    ism_release: str
    as_of: str
    subject: str
    controls: list[ControlResult]
    warnings: list[str] = field(default_factory=list)
    unassessed: list[Evidence] = field(default_factory=list)
    tool_version: str = ""
    source: str = ""
    rule_packs: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Status}
        for c in self.controls:
            out[c.status.value] += 1
        return out
