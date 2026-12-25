"""Key inventory: what the CBOM shows, grouped into items and mapped to profile key classes.

An *item* is one thing a key management plan has to account for:

* a certificate (with its public key and signature algorithm resolved),
* related crypto material that no certificate points at (host keys, secret keys, ...),
* a holder (component) that uses cryptography but whose keys the CBOM does not list. The CBOM
  proves the algorithms are in use; it cannot show the keys, so the item says so.

CA roots found in trust stores are not keys the system manages. They are counted per store and
kept out of the key classes.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
from dataclasses import dataclass, field
from typing import Any

from ismkit.cbom import Asset, Cbom
from ismkit.cbom.facts import protocol_kind
from ismkit.cbom.normalise import identify
from ismkit.kmp.profile import KeyClass
from ismkit.trust import trust_anchor_stores

PQC_FAMILIES = frozenset(
    {"ml-kem", "ml-dsa", "hybrid-kem", "kyber", "slh-dsa", "sntrup", "xmss", "lms"}
)
VULNERABLE_FAMILIES = frozenset({"rsa", "dh", "ecdh", "ecdsa", "eddsa", "dsa", "elgamal", "sm2"})


@dataclass
class Item:
    id: str
    kind: str  # certificate | key-material | holder
    name: str
    holder: str  # holder bom-ref
    holder_name: str
    holder_props: dict[str, str]
    asset_props: dict[str, str]
    protocols: list[str]
    algorithms: list[str]
    families: list[str]
    material_type: str = ""
    key_size: int | None = None
    subject: str = ""
    issuer: str = ""
    not_before: dt.date | None = None
    not_after: dt.date | None = None
    validity_problem: str = ""
    fingerprint: str = ""
    klass: str = ""
    also_matches: list[str] = field(default_factory=list)

    @property
    def self_signed(self) -> bool:
        return bool(self.subject) and self.subject == self.issuer

    @property
    def validity_days(self) -> int | None:
        if self.not_before and self.not_after:
            return (self.not_after - self.not_before).days
        return None


@dataclass
class TrustStoreSummary:
    store: str
    roots: int


@dataclass
class Inventory:
    items: list[Item]
    trust_stores: list[TrustStoreSummary]
    counts: dict[str, int]
    holders: int
    ca_certs: list[Item] = field(default_factory=list)


def _parse_date(text: str) -> dt.date | None:
    if not text:
        return None
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        try:
            return dt.date.fromisoformat(text[:10])
        except ValueError:
            return None


def _family(asset: Asset) -> str:
    ap = asset.crypto.get("algorithmProperties", {}) or {}
    return str(
        identify(
            asset.name,
            hint_family=ap.get("algorithmFamily"),
            param_set=ap.get("parameterSetIdentifier"),
            curve=ap.get("ellipticCurve") or ap.get("curve"),
            mode=ap.get("mode"),
            oid=asset.oid,
        )["family"]
    )


_BUNDLES = frozenset(
    {"ca-certificates.crt", "ca-bundle.crt", "ca-bundle.pem", "tls-ca-bundle.pem", "cacert.pem"}
    | {"cert.pem", "cacerts", "jssecacerts"}
)


def _store_group(path: str) -> str:
    """A bundle file is its own store; individual roots in a directory share the directory."""
    norm = path.replace("\\", "/")
    head, _, tail = norm.rpartition("/")
    return norm if tail.lower() in _BUNDLES or not head else head + "/"


def _holder_key(a: Asset) -> str:
    return a.holder_ref or "(top level)"


def build_inventory(cbom: Cbom, own_ca_subjects: list[str] | None = None) -> Inventory:
    anchors = trust_anchor_stores(cbom)
    by_holder: dict[str, list[Asset]] = {}
    for a in cbom.assets:
        by_holder.setdefault(_holder_key(a), []).append(a)
    protocols: dict[str, list[str]] = {}
    algos: dict[str, list[str]] = {}
    fams: dict[str, list[str]] = {}
    names: dict[str, str] = {}
    props: dict[str, dict[str, str]] = {}
    for h, assets in by_holder.items():
        first = assets[0]
        names[h] = first.component or h
        props[h] = first.holder_props
        pk: set[str] = set()
        al: set[str] = set()
        fm: set[str] = set()
        for a in assets:
            if a.asset_type == "protocol":
                pp = a.crypto.get("protocolProperties", {}) or {}
                kind = protocol_kind(str(pp.get("type", "")), a.name)
                if kind != "unknown":
                    pk.add(kind)
            elif a.asset_type == "algorithm":
                al.add(a.name)
                fm.add(_family(a))
        protocols[h], algos[h], fams[h] = sorted(pk), sorted(al), sorted(fm)

    consumed: set[str] = set()
    items: list[Item] = []
    stores: dict[str, int] = {}
    referenced_by_cert = {
        str((a.crypto.get("certificateProperties") or {}).get("subjectPublicKeyRef", ""))
        for a in cbom.assets
        if a.asset_type == "certificate"
    }

    def base(a: Asset, kind: str) -> Item:
        h = _holder_key(a)
        return Item(
            id=a.id,
            kind=kind,
            name=a.name,
            holder=h,
            holder_name=names[h],
            holder_props=props[h],
            asset_props=a.props,
            protocols=protocols[h],
            algorithms=algos[h],
            families=fams[h],
        )

    for a in cbom.assets:
        if a.asset_type == "certificate":
            if a.id in anchors:
                for group in {_store_group(x.strip()) for x in anchors[a.id].split(",")}:
                    stores[group] = stores.get(group, 0) + 1
                continue
            cp = a.crypto.get("certificateProperties", {}) or {}
            it = base(a, "certificate")
            it.subject = str(cp.get("subjectName", ""))
            it.issuer = str(cp.get("issuerName", ""))
            it.fingerprint = str((cp.get("fingerprint") or {}).get("content", ""))
            nb, na = str(cp.get("notValidBefore", "")), str(cp.get("notValidAfter", ""))
            it.not_before, it.not_after = _parse_date(nb), _parse_date(na)
            if not (it.not_before and it.not_after):
                it.validity_problem = "validity dates missing or unreadable in the CBOM"
            elif it.not_after < it.not_before:
                it.validity_problem = "notValidAfter is earlier than notValidBefore"
            key = cbom.by_ref.get(str(cp.get("subjectPublicKeyRef", "")))
            if key is not None:
                consumed.add(key.id)
                rp = key.crypto.get("relatedCryptoMaterialProperties", {}) or {}
                it.material_type = str(rp.get("type", ""))
                size = rp.get("size")
                it.key_size = size if isinstance(size, int) else None
                alg = cbom.by_ref.get(str(rp.get("algorithmRef", "")))
                if alg is not None:
                    it.algorithms = [alg.name]
                    it.families = [_family(alg)]
            items.append(it)
    for a in cbom.assets:
        if a.asset_type != "related-crypto-material" or a.id in consumed or a.id in anchors:
            continue
        if a.id in referenced_by_cert:
            continue
        rp = a.crypto.get("relatedCryptoMaterialProperties", {}) or {}
        it = base(a, "key-material")
        it.material_type = str(rp.get("type", ""))
        size = rp.get("size")
        it.key_size = size if isinstance(size, int) else None
        alg = cbom.by_ref.get(str(rp.get("algorithmRef", "")))
        if alg is not None:
            it.algorithms, it.families = [alg.name], [_family(alg)]
        items.append(it)
    # Third-party CA certificates that merely appear in presented chains are not keys this
    # system manages: a certificate whose subject issued another certificate in the CBOM.
    own = own_ca_subjects or []
    issuers = {i.issuer for i in items if i.kind == "certificate" and i.issuer != i.subject}
    ca_all = [
        i
        for i in items
        if i.kind == "certificate" and i.subject in issuers and not _glob(own, i.subject)
    ]
    ca_ids = {i.id for i in ca_all}
    items = [i for i in items if i.id not in ca_ids]
    seen: set[tuple[str, str, str]] = set()
    ca_certs: list[Item] = []
    for i in ca_all:
        k = (i.subject, i.issuer, str(i.not_after))
        if k not in seen:
            seen.add(k)
            ca_certs.append(i)
    ca_certs.sort(key=lambda i: (i.subject, str(i.not_after)))
    covered = {i.holder for i in items}
    for h, assets in by_holder.items():
        if h in covered or all(a.id in anchors for a in assets):
            continue
        if not any(a.asset_type in ("algorithm", "protocol") for a in assets):
            continue
        items.append(
            Item(
                id=f"holder:{h}",
                kind="holder",
                name=names[h],
                holder=h,
                holder_name=names[h],
                holder_props=props[h],
                asset_props={},
                protocols=protocols[h],
                algorithms=algos[h],
                families=fams[h],
            )
        )
    counts: dict[str, int] = {}
    for a in cbom.assets:
        counts[a.asset_type] = counts.get(a.asset_type, 0) + 1
    return Inventory(
        items=items,
        trust_stores=[TrustStoreSummary(s, n) for s, n in sorted(stores.items())],
        counts=counts,
        holders=len(by_holder),
        ca_certs=ca_certs,
    )


def _glob(pattern: Any, value: str) -> bool:
    pats = pattern if isinstance(pattern, list) else [pattern]
    return any(fnmatch.fnmatchcase(value, str(p)) for p in pats)


def _prop_match(wanted: Any, actual: dict[str, str]) -> bool:
    if not isinstance(wanted, dict):
        return False
    return all(k in actual and _glob(v, actual[k]) for k, v in wanted.items())


def rule_matches(rule: dict[str, Any], item: Item) -> bool:
    """All keys in a rule must hold (AND); list values mean any-of; strings are globs."""
    if not rule:
        return False
    for key, want in rule.items():
        if key == "holder":
            ok = _glob(want, item.holder)
        elif key == "holder_name":
            ok = _glob(want, item.holder_name)
        elif key == "holder_property":
            ok = _prop_match(want, item.holder_props)
        elif key == "asset_property":
            ok = _prop_match(want, item.asset_props)
        elif key == "asset_type":
            ok = _glob(want, {"key-material": "related-crypto-material"}.get(item.kind, item.kind))
        elif key == "material_type":
            ok = _glob(want, item.material_type)
        elif key == "name":
            ok = _glob(want, item.name)
        elif key == "protocol":
            ok = any(_glob(want, p) for p in item.protocols)
        else:  # pragma: no cover - schema validation rejects other keys
            ok = False
        if not ok:
            return False
    return True


def map_items(items: list[Item], classes: list[KeyClass]) -> None:
    """Set ``klass`` on every item (first matching class wins); note other matches."""
    for it in items:
        hits = [c.id for c in classes if any(rule_matches(r, it) for r in c.match)]
        if hits:
            it.klass, it.also_matches = hits[0], hits[1:]
