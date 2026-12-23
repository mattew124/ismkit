"""Read a CycloneDX BOM (1.6 or 1.7) and extract its cryptographic assets."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SUPPORTED_SPEC = {"1.5", "1.6", "1.7"}
ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}


class CbomError(Exception):
    """The input is not a usable CycloneDX CBOM."""


@dataclass
class Asset:
    id: str
    asset_type: str
    name: str
    crypto: dict[str, Any]
    component: str = ""  # owning component name (for the library/app providing the asset)
    location: str = ""  # JSON pointer inside the BOM
    props: dict[str, str] = field(default_factory=dict)
    oid: str = ""
    version: str = ""
    line: int | None = None  # 1-based line of the bom-ref in the source file, if known
    occurrences: list[str] = field(default_factory=list)  # evidence.occurrences[].location
    related: list[str] = field(default_factory=list)  # bom-refs of the assets this one points at
    holder_ref: str = ""  # bom-ref of the component that contains this asset ("" if top level)
    holder_props: dict[str, str] = field(default_factory=dict)  # that component's properties


@dataclass
class Cbom:
    spec_version: str
    serial: str
    subject: str
    assets: list[Asset]
    by_ref: dict[str, Asset]
    source_path: str = ""
    other_components: int = 0


def _props(comp: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in comp.get("properties", []) or []:
        if isinstance(p, dict) and "name" in p:
            out[str(p["name"])] = str(p.get("value", ""))
    return out


def _occurrences(comp: dict[str, Any]) -> list[str]:
    evidence = comp.get("evidence")
    found = evidence.get("occurrences") if isinstance(evidence, dict) else None
    out: list[str] = []
    for occ in found if isinstance(found, list) else []:
        if isinstance(occ, dict) and occ.get("location"):
            out.append(str(occ["location"]))
    return out


_REF_KEYS = ("signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef")
_PROPS_KEYS = ("certificateProperties", "relatedCryptoMaterialProperties")


def _related(crypto: dict[str, Any]) -> list[str]:
    """Every bom-ref an asset points at, whichever CycloneDX field carries it."""
    out: list[str] = []
    for key in _PROPS_KEYS:
        props = crypto.get(key)
        if not isinstance(props, dict):
            continue
        out += [str(props[k]) for k in _REF_KEYS if props.get(k)]
        for rel in props.get("relatedCryptographicAssets") or []:
            if isinstance(rel, dict) and rel.get("ref"):
                out.append(str(rel["ref"]))
    return out


def _walk(
    comps: list[dict[str, Any]], pointer: str, owner: str, holder: dict[str, Any] | None = None
) -> list[tuple[dict[str, Any], str, str, dict[str, Any] | None]]:
    found: list[tuple[dict[str, Any], str, str, dict[str, Any] | None]] = []
    for i, comp in enumerate(comps):
        if not isinstance(comp, dict):
            continue
        here = f"{pointer}/{i}"
        found.append((comp, here, owner, holder))
        nested = comp.get("components")
        if isinstance(nested, list):
            name = str(comp.get("name", owner))
            found.extend(_walk(nested, f"{here}/components", name, comp))
    return found


def parse_cbom(
    data: dict[str, Any], *, source_text: str | None = None, source_path: str = ""
) -> Cbom:
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise CbomError("not a CycloneDX BOM (bomFormat != 'CycloneDX')")
    spec = str(data.get("specVersion", ""))
    if spec not in SUPPORTED_SPEC:
        raise CbomError(
            f"unsupported CycloneDX specVersion {spec!r}; supported: {sorted(SUPPORTED_SPEC)}"
        )
    comps = data.get("components", [])
    if not isinstance(comps, list):
        raise CbomError("'components' must be an array")
    meta_comp = (data.get("metadata") or {}).get("component") or {}
    subject = str(meta_comp.get("name", "")) if isinstance(meta_comp, dict) else ""
    lines = source_text.splitlines() if source_text else []
    assets: list[Asset] = []
    by_ref: dict[str, Asset] = {}
    other = 0
    for comp, pointer, owner, holder in _walk(comps, "/components", subject):
        crypto = comp.get("cryptoProperties")
        if not isinstance(crypto, dict):
            other += 1
            continue
        atype = str(crypto.get("assetType", ""))
        if atype not in ASSET_TYPES:
            continue
        ref = str(comp.get("bom-ref") or f"{pointer}")
        line = None
        if comp.get("bom-ref"):
            needle = f'"{ref}"'
            for n, text in enumerate(lines, 1):
                if needle in text and "bom-ref" in text:
                    line = n
                    break
        asset = Asset(
            id=ref,
            asset_type=atype,
            name=str(comp.get("name", ref)),
            crypto=crypto,
            component=owner,
            location=pointer,
            props=_props(comp),
            oid=str(crypto.get("oid", "")),
            version=str(comp.get("version", "")),
            line=line,
            occurrences=_occurrences(comp),
            related=_related(crypto),
            holder_ref=str(holder.get("bom-ref") or holder.get("name") or "") if holder else "",
            holder_props=_props(holder) if holder else {},
        )
        assets.append(asset)
        by_ref[ref] = asset
    return Cbom(
        spec_version=spec,
        serial=str(data.get("serialNumber", "")),
        subject=subject,
        assets=assets,
        by_ref=by_ref,
        source_path=source_path,
        other_components=other,
    )


def load_cbom(path: Path) -> Cbom:
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
    except OSError as exc:
        raise CbomError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CbomError(f"{path} is not valid JSON: {exc}") from exc
    return parse_cbom(data, source_text=text, source_path=str(path))
