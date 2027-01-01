"""Module registry: the extension point for future ISM assessment modules.

A module turns an input (a CBOM today; an SBOM, a configuration snapshot or an Essential Eight
questionnaire later) into an :class:`ismkit.model.Assessment`, which every report writer
(JSON, SARIF, OSCAL assessment-results, Markdown, HTML) already understands.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModuleInfo:
    name: str
    title: str
    input_kind: str
    status: str  # "available" | "planned"
    command: str


REGISTRY: dict[str, ModuleInfo] = {}


def register(info: ModuleInfo) -> ModuleInfo:
    if info.name in REGISTRY:
        raise ValueError(f"module {info.name!r} already registered")
    REGISTRY[info.name] = info
    return info


register(
    ModuleInfo(
        "cbom-crypto",
        "Cryptography controls from a CycloneDX CBOM",
        "CycloneDX CBOM",
        "available",
        "ismkit cbom assess",
    )
)
register(
    ModuleInfo(
        "sbom-vuln",
        "Software supply chain and vulnerability controls",
        "CycloneDX SBOM",
        "planned",
        "",
    )
)
register(
    ModuleInfo(
        "config",
        "Technical controls from collected configuration facts",
        "ismkit facts",
        "available",
        "ismkit config assess",
    )
)
register(
    ModuleInfo(
        "essential-eight",
        "Essential Eight maturity assessment",
        "questionnaire/evidence",
        "planned",
        "",
    )
)
register(
    ModuleInfo(
        "ssp",
        "System security plan annex for the whole ISM",
        "assessments, audits and a system profile",
        "available",
        "ismkit register build",
    )
)
