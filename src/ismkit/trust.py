"""Trust anchors: CA roots that sit in a trust store are not keys the system uses.

CBOM generators such as CBOMkit-theia scan a container image or host and emit one certificate,
one public key and one algorithm asset for every root in the CA bundle (``/etc/ssl/certs``,
a certifi ``cacert.pem``, a Java ``cacerts``, ...). Each carries ``evidence.occurrences`` with
the file it was found in. Judging every root as if the system generated it buries the real
findings, so findings whose assets all come from a trust store are reduced to one
``manual-review`` finding per trust store ("prune the trust store or accept").

An asset counts as a trust anchor when every one of its evidence locations is a trust-store
path, or it carries the ``ismkit:trust-anchor`` property. An asset with no evidence of its own
(typically a shared algorithm asset) counts when everything that references it is a trust
anchor. A certificate that is not in a trust store (a service's own leaf certificate, a TLS
scan result) never qualifies, so it is still assessed on its own.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from ismkit.cbom.facts import Fact
from ismkit.cbom.parse import Cbom
from ismkit.model import Evidence, Finding, Status

_STORE_PATTERNS = [
    re.compile(p)
    for p in (
        r"(^|/)etc/ssl[0-9.]*/(certs(/|$)|cert\.pem$|ca-bundle|ca-certificates)",
        r"(^|/)usr/lib/ssl[0-9.]*/(certs(/|$)|cert\.pem$)",
        r"(^|/)usr/(local/)?share/ca-certificates(/|$)",
        r"(^|/)etc/ca-certificates(/|$)",
        r"(^|/)etc/pki/(ca-trust|tls/certs|tls/cert\.pem|java)",
        r"(^|/)(ca-certificates\.crt|ca-bundle\.(crt|pem)|tls-ca-bundle\.pem|cacert\.pem)$",
        r"(^|/)(jsse)?cacerts$",
    )
]
ANNOTATION = "ismkit:trust-anchor"


def is_trust_store_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    return any(p.search(norm) for p in _STORE_PATTERNS)


@dataclass(frozen=True)
class TrustInfo:
    store: str  # trust-store file(s), comma separated
    roots: frozenset[str]  # ids of the root certificates (or key assets) involved


class _Graph:
    def __init__(self, cbom: Cbom) -> None:
        self.cbom = cbom
        self.referrers: dict[str, list[str]] = defaultdict(list)
        for a in cbom.assets:
            for ref in a.related:
                self.referrers[ref].append(a.id)

    def anchors(self, aid: str, seen: frozenset[str] = frozenset()) -> set[str] | None:
        """Anchor assets that account for ``aid``, or None when it is used outside a store."""
        asset = self.cbom.by_ref.get(aid)
        if asset is None:
            return None
        annotated = asset.props.get(ANNOTATION, "").strip().lower() in ("1", "true", "yes")
        if annotated or asset.occurrences:
            ok = annotated or all(is_trust_store_path(o) for o in asset.occurrences)
            return {aid} if ok else None
        out: set[str] = set()
        for ref in self.referrers.get(aid, []):
            if ref in seen:
                continue
            sub = self.anchors(ref, seen | {aid})
            if sub is None:
                return None
            out |= sub
        return out or None

    def roots(self, anchors: set[str]) -> frozenset[str]:
        found: set[str] = set()
        for aid in anchors:
            if self.cbom.by_ref[aid].asset_type == "certificate":
                found.add(aid)
                continue
            for r in self.referrers.get(aid, []):
                if self.cbom.by_ref[r].asset_type == "certificate":
                    found.add(r)
        return frozenset(found or anchors)

    def store(self, anchors: set[str]) -> str:
        paths = {
            o
            for aid in anchors
            for o in self.cbom.by_ref[aid].occurrences
            if is_trust_store_path(o)
        }
        return ", ".join(sorted(paths)) or "annotated trust anchor"


def trust_info(cbom: Cbom, facts: list[Fact]) -> dict[str, TrustInfo]:
    """Map fact id -> trust-store membership, for facts whose asset sits wholly in a store."""
    graph = _Graph(cbom)
    cache: dict[str, TrustInfo | None] = {}
    out: dict[str, TrustInfo] = {}
    for fact in facts:
        aid = fact.asset.id
        if aid not in cache:
            anchors = graph.anchors(aid)
            cache[aid] = TrustInfo(graph.store(anchors), graph.roots(anchors)) if anchors else None
        info = cache[aid]
        if info is not None:
            out[fact.id] = info
    return out


def aggregate(findings: list[Finding], info: dict[str, TrustInfo]) -> list[Finding]:
    """Replace trust-store findings with one manual-review finding per rule and trust store."""
    Key = tuple[str, str, str, str]
    groups: dict[Key, list[Finding]] = {}
    order: list[Finding | Key] = []
    for f in findings:
        ti = info.get(f.evidence.asset_id)
        if ti is None or f.status not in (Status.NOT_SATISFIED, Status.MANUAL_REVIEW):
            order.append(f)
            continue
        key = (f.control_id, f.rule_id, f.evidence.component, ti.store)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)
    out: list[Finding] = []
    for item in order:
        if isinstance(item, Finding):
            out.append(item)
            continue
        control_id, rule_id, component, store = item
        members = groups[item]
        by_name: dict[str, set[str]] = {}
        for m in members:
            by_name.setdefault(m.evidence.name, set()).update(info[m.evidence.asset_id].roots)
        parts = "; ".join(
            f"{len(r)} root{'s' if len(r) != 1 else ''} use{'' if len(r) != 1 else 's'} {n}"
            for n, r in sorted(by_name.items())
        )
        first = members[0].evidence
        ev = Evidence(
            asset_id=f"truststore:{component}:{store}",
            asset_kind="trust-store",
            name=f"CA trust store {store}",
            component=component,
            location=first.location,
            line=first.line,
            attributes={"store": store, "roots": len(set().union(*by_name.values()))},
        )
        msg = f"CA trust-store root: {parts}; prune the trust store or accept ({store})."
        out.append(Finding(rule_id, control_id, Status.MANUAL_REVIEW, msg, ev))
    return out


def trust_anchor_stores(cbom: Cbom) -> dict[str, str]:
    """Map asset id -> trust-store description for every asset that sits wholly in a store."""
    graph = _Graph(cbom)
    out: dict[str, str] = {}
    for asset in cbom.assets:
        anchors = graph.anchors(asset.id)
        if anchors:
            out[asset.id] = graph.store(anchors)
    return out
