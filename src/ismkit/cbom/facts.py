"""Flatten CBOM assets into *facts*: dictionaries of normalised attributes the rules match on.

Fact kinds: ``algorithm``, ``protocol``, ``cipher-suite``, ``ike-transform``, ``certificate``.
Relationships in the CBOM (cipher suite -> algorithm refs, certificate -> signature algorithm,
key material -> algorithm) are resolved here so rules never need to chase references.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ismkit.cbom.normalise import curve_bits, identify, norm, normalise_curve, vocab
from ismkit.cbom.parse import Asset, Cbom
from ismkit.model import Evidence

KEY_TYPES = {"private-key", "public-key", "secret-key", "key"}


@dataclass
class Fact:
    id: str
    kind: str
    name: str
    attrs: dict[str, Any]
    asset: Asset
    parent: str = ""
    refs: list[str] = field(default_factory=list)

    def evidence(self) -> Evidence:
        loc = self.asset.location
        return Evidence(
            asset_id=self.id,
            asset_kind=self.kind,
            name=self.name,
            component=self.asset.component,
            location=loc,
            line=self.asset.line,
            attributes={k: v for k, v in self.attrs.items() if k not in ("name", "parts")},
        )


def _truthy(value: str | None) -> bool | None:
    if value is None:
        return None
    return value.strip().lower() in ("1", "true", "yes", "y")


def _annotations(asset: Asset) -> dict[str, Any]:
    """ismkit:* component properties that give context a CBOM cannot otherwise express."""
    out: dict[str, Any] = {}
    p = asset.props
    if "ismkit:hace" in p:
        out["hace"] = bool(_truthy(p["ismkit:hace"]))
    if "ismkit:cc-evaluated" in p:
        out["cc_evaluated"] = bool(_truthy(p["ismkit:cc-evaluated"]))
    if p.get("ismkit:network", "").lower() in ("secure", "insecure"):
        out["network"] = p["ismkit:network"].lower()
    use = _use(p)
    if use:
        out["use"] = use
    transport = p.get("cbom:transport", "").strip().lower()
    if transport:
        out["transport"] = transport
    return out


_USES = ("at-rest", "in-transit")


def _use(props: dict[str, str]) -> str:
    """Where the asset protects data: ``at-rest`` or ``in-transit`` (anything else is ignored).

    ``ismkit:use`` is the assessor's own annotation and wins; ``cbom:use`` is what a CBOM
    generator such as cbom-kit writes. Values such as ``identity`` or ``in-use`` say nothing the
    rules can decide on, so they leave the asset unannotated rather than guessing.
    """
    for key in ("ismkit:use", "cbom:use"):
        value = props.get(key, "").strip().lower()
        if value in _USES:
            return value
    return ""


# CycloneDX `primitive` values: which of them encrypt data.
_ENCRYPTING = {"block-cipher", "stream-cipher", "ae", "key-wrap", "pke", "kem"}
_NOT_ENCRYPTING = {
    "hash", "mac", "kdf", "xof", "drbg", "signature", "key-agree", "combiner",
}  # fmt: skip
# When the primitive is missing, "other" or "unknown", the algorithm family decides.
_CIPHER_FAMILIES = {
    "aes", "3des", "des", "rc2", "rc4", "blowfish", "cast5", "idea", "seed", "camellia", "aria",
    "sm4", "twofish", "serpent", "chacha20", "chacha20-poly1305", "elgamal", "ml-kem", "kyber",
    "sntrup", "frodokem", "hybrid-kem",
}  # fmt: skip
_NON_CIPHER_FAMILIES = {
    "sha1", "sha2", "sha3", "shake", "md2", "md4", "md5", "ripemd", "whirlpool", "blake2", "blake3",
    "gost", "sm3", "hmac", "cmac", "gmac", "poly1305", "umac", "pbkdf2", "hkdf", "scrypt", "argon2",
    "bcrypt", "drbg", "ecdsa", "dsa", "eddsa", "ml-dsa", "slh-dsa", "xmss", "lms", "ecdh", "dh",
}  # fmt: skip


def encrypts_data(primitive: str, family: str) -> bool | str:
    """Does this algorithm encrypt data? ``True``, ``False``, or ``"unknown"``.

    Hashes, MACs, KDFs and signatures never encrypt, whatever they are used for, so the controls
    about *encrypting* data at rest (ISM-0457, ISM-0460, ISM-1080) do not apply to them. An
    algorithm whose purpose cannot be told is ``"unknown"``, which the rules send to manual
    review rather than assume either way.
    """
    prim = primitive.strip().lower()
    if prim in _ENCRYPTING:
        return True
    if prim in _NOT_ENCRYPTING:
        return False
    if family in _CIPHER_FAMILIES:
        return True
    if family in _NON_CIPHER_FAMILIES:
        return False
    return "unknown"


def _algo_attrs(asset: Asset) -> dict[str, Any]:
    ap = asset.crypto.get("algorithmProperties", {}) or {}
    attrs = identify(
        asset.name,
        hint_family=ap.get("algorithmFamily"),
        param_set=ap.get("parameterSetIdentifier"),
        curve=ap.get("ellipticCurve") or ap.get("curve"),
        mode=ap.get("mode"),
        oid=asset.oid,
    )
    attrs["primitive"] = ap.get("primitive", "")
    attrs["functions"] = list(ap.get("cryptoFunctions", []) or [])
    attrs["cert_levels"] = list(ap.get("certificationLevel", []) or [])
    attrs["padding"] = ap.get("padding", "")
    attrs["encrypts"] = encrypts_data(attrs["primitive"], attrs.get("family", ""))
    attrs["classical_security_level"] = ap.get("classicalSecurityLevel")
    attrs.update(_annotations(asset))
    return attrs


_PROTO_NAMES = (
    ("wireguard", "wireguard"),
    ("openvpn", "openvpn"),
    ("pptp", "pptp"),
    ("l2tp", "l2tp"),
    ("sstp", "sstp"),
    ("snmp", "snmp"),
    ("telnet", "telnet"),
    ("macsec", "macsec"),
    ("802.1ae", "macsec"),
    ("openpgp", "openpgp"),
    ("pgp", "openpgp"),
    ("s/mime", "smime"),
    ("smime", "smime"),
    ("kerberos", "kerberos"),
    ("wpa", "wpa"),
    ("wep", "wep"),
    ("wi-fi", "wpa"),
    ("quic", "quic"),
    ("dtls", "dtls"),
    ("ipsec", "ipsec"),
    ("ikev", "ipsec"),
    ("ssh", "ssh"),
    ("tls", "tls"),
    ("ssl", "tls"),
    ("ftp", "ftp"),
)


def _protocol_kind(declared: str, name: str) -> str:
    voc = vocab()["protocols"]
    d = declared.lower()
    if d in ("ike",):
        return "ipsec"
    if d in voc and d != "unknown":
        return d
    if d == "wpa":
        return "wpa"
    low = name.lower()
    for needle, kind in _PROTO_NAMES:
        if needle in low:
            return kind
    return "unknown"


def protocol_kind(declared: str, name: str) -> str:
    """Normalised protocol kind (``tls``, ``ssh``, ``snmp`` ...) for a CBOM protocol asset."""
    return _protocol_kind(declared, name)


def _tls_version(text: str) -> str:
    t = text.lower().replace("tlsv", "tls ").replace("v", " ")
    m = re.search(r"(\d+(?:\.\d+)?)", t)
    if "ssl" in text.lower() and not m:
        return "ssl"
    if "ssl" in text.lower() and m and m.group(1).startswith("3") and "tls" not in text.lower():
        return "ssl3"
    if "ssl" in text.lower() and m and m.group(1).startswith("2"):
        return "ssl2"
    return m.group(1) if m else ""


def _protocol_attrs(asset: Asset) -> dict[str, Any]:
    pp = asset.crypto.get("protocolProperties", {}) or {}
    proto = _protocol_kind(str(pp.get("type", "")), asset.name)
    version = str(pp.get("version", "")).strip()
    attrs: dict[str, Any] = {"name": asset.name, "proto": proto}
    meta = vocab()["protocols"].get(proto, vocab()["protocols"]["unknown"])
    attrs["aacp"] = meta["aacp"]
    attrs["label"] = meta["label"]
    if proto == "tls" or proto == "dtls":
        attrs["version"] = _tls_version(version or asset.name)
    elif proto == "ssh":
        m = re.search(r"(\d+)", version or asset.name.lower().replace("ssh", ""))
        attrs["version"] = m.group(1) if m else ""
    elif proto == "ipsec":
        low = (version + " " + asset.name + " " + str(pp.get("type", ""))).lower()
        m = re.search(r"ike\s*v?(\d)", low)
        attrs["ike_version"] = m.group(1) if m else ("2" if "ikev2" in low else "")
        attrs["version"] = attrs["ike_version"]
    elif proto == "wpa":
        low = (version + " " + asset.name).lower()
        m = re.search(r"wpa\s*-?(\d)", low) or re.search(r"^\s*(\d)\s*$", version)
        attrs["version"] = m.group(1) if m else ""
        suites = " ".join(str(s.get("name", "")) for s in pp.get("cipherSuites", []) or [])
        attrs["wpa_192"] = bool(re.search(r"192|gcmp-?256|suite-?b", (low + " " + suites).lower()))
        attrs["wpa_personal"] = bool(re.search(r"psk|sae|personal", low))
        attrs["wpa_enterprise"] = bool(re.search(r"enterprise|802\.1x|eap", low))
    elif proto == "snmp":
        m = re.search(r"(\d)", version or asset.name.lower().replace("snmp", ""))
        attrs["version"] = m.group(1) if m else ""
    else:
        attrs["version"] = version
    attrs.update(_annotations(asset))
    return attrs


_TLS13 = re.compile(
    r"^TLS_(AES_(?P<bits>128|256)_(?P<mode>GCM|CCM)(?:_8)?|CHACHA20_POLY1305)_"
    r"SHA(?P<hash>256|384)$"
)


def parse_cipher_suite(name: str) -> dict[str, Any]:
    """Attributes of a TLS cipher suite given in IANA or OpenSSL notation."""
    n = re.sub(r"[-\s]", "_", name.strip().upper())
    a: dict[str, Any] = {"name": name}
    m13 = _TLS13.match(n)
    if m13:
        a.update(tls13=True, kex="ephemeral", pfs=True, anon=False, aead=True)
        if m13.group("bits"):
            a.update(
                enc_family="aes", enc_bits=int(m13.group("bits")), mode=m13.group("mode").lower()
            )
        else:
            a.update(enc_family="chacha20-poly1305", mode="aead")
        a.update(hash_family="sha2", hash_bits=int(m13.group("hash")))
        return a
    body = n[4:] if n.startswith("TLS_") else n
    kex_part, _, enc_part = body.partition("_WITH_")
    if not enc_part:  # OpenSSL style: ECDHE_RSA_AES256_GCM_SHA384
        tokens = body.split("_")
        idx = next(
            (
                i
                for i, t in enumerate(tokens)
                if re.match(r"(AES|3DES|DES|RC4|CHACHA|CAMELLIA|ARIA|SEED|NULL|IDEA)", t)
            ),
            None,
        )
        if idx is None:
            return a
        kex_part, enc_part = "_".join(tokens[:idx]), "_".join(tokens[idx:])
    kex_tokens = kex_part.split("_")
    a["anon"] = "ANON" in kex_tokens or kex_tokens[:1] in (["ADH"], ["AECDH"]) or "ANON" in n
    first = kex_tokens[0] if kex_tokens and kex_tokens[0] else ""
    a["kex"] = first.lower()
    a["pfs"] = first in ("ECDHE", "DHE", "EDH")
    a["tls13"] = False
    mm = re.search(r"AES_?(128|256)", enc_part)
    if mm:
        a["enc_family"], a["enc_bits"] = "aes", int(mm.group(1) or 0)
    elif "CHACHA20" in enc_part:
        a["enc_family"] = "chacha20-poly1305"
    elif "3DES" in enc_part:
        a["enc_family"] = "3des"
    elif re.search(r"(^|_)DES(_|$)", enc_part):
        a["enc_family"] = "des"
    elif "RC4" in enc_part:
        a["enc_family"] = "rc4"
    elif "NULL" in enc_part:
        a["enc_family"] = "null"
    else:
        for fam in ("camellia", "aria", "seed", "idea"):
            if fam.upper() in enc_part:
                a["enc_family"] = fam
    for mode in ("GCM", "CCM", "CBC"):
        if re.search(rf"(^|_){mode}(_|$)", enc_part):
            a["mode"] = mode.lower()
    if "CHACHA20" in enc_part:
        a["mode"] = "aead"
    a["aead"] = a.get("mode") in ("gcm", "ccm", "aead")
    if a.get("enc_family") in ("rc4",):
        a["mode"] = "stream"
    mh = re.search(r"_(SHA384|SHA256|SHA|MD5)$", enc_part)
    if mh:
        tok = mh.group(1)
        a["hash_family"] = {"SHA": "sha1", "MD5": "md5"}.get(tok, "sha2")
        a["hash_bits"] = {"SHA": 160, "MD5": 128, "SHA256": 256, "SHA384": 384}[tok]
    return a


def _ike_attrs(kind: str, entry: dict[str, Any]) -> dict[str, Any]:
    name = str(entry.get("name", ""))
    up = name.upper()
    a: dict[str, Any] = {"type": kind, "name": name or f"group {entry.get('group', '?')}"}
    if kind == "encr":
        a["aes"] = up.startswith("ENCR_AES")
        a["family"] = "aes" if a["aes"] else ("3des" if "3DES" in up else "other")
        a["aead"] = bool(re.search(r"GCM|CCM", up))
        a["mode"] = next((m.lower() for m in ("GCM", "CCM", "CBC", "CTR") if m in up), "")
        if entry.get("keyLength"):
            a["key_bits"] = int(entry["keyLength"])
    elif kind in ("prf", "integ"):
        a["none"] = up in ("NONE", "AUTH_NONE")
        m = re.search(r"SHA2?_?(256|384|512)", up)
        if m:
            a["hash_family"], a["hash_bits"] = "sha2", int(m.group(1))
        elif "SHA1" in up:
            a["hash_family"], a["hash_bits"] = "sha1", 160
        elif "MD5" in up:
            a["hash_family"], a["hash_bits"] = "md5", 128
        elif "AES" in up:
            a["hash_family"] = "aes"
    elif kind == "ke":
        group = entry.get("group")
        a["group"] = group
        info = vocab()["ike_groups"].get(int(group)) if group is not None else None
        a["known_group"] = info is not None
    return a


def _material_sizes(cbom: Cbom) -> dict[str, list[int]]:
    sizes: dict[str, list[int]] = {}
    for asset in cbom.assets:
        if asset.asset_type != "related-crypto-material":
            continue
        rp = asset.crypto.get("relatedCryptoMaterialProperties", {}) or {}
        ref, size = rp.get("algorithmRef"), rp.get("size")
        if ref and isinstance(size, int):
            sizes.setdefault(str(ref), []).append(size)
    return sizes


def build_facts(cbom: Cbom) -> tuple[list[Fact], list[Asset]]:
    """Return (facts, assets that could not be assessed at all)."""
    facts: list[Fact] = []
    unassessed: list[Asset] = []
    sizes = _material_sizes(cbom)
    for asset in cbom.assets:
        if asset.asset_type == "algorithm":
            attrs = _algo_attrs(asset)
            sized = sizes.get(asset.id)
            if sized and "key_bits" not in attrs and attrs["family"] in ("rsa", "dh", "aes"):
                attrs["key_bits"] = min(sized)
                attrs["key_bits_source"] = "related-crypto-material"
            facts.append(Fact(asset.id, "algorithm", asset.name, attrs, asset))
        elif asset.asset_type == "protocol":
            facts.extend(_protocol_facts(asset))
        elif asset.asset_type == "certificate":
            facts.append(_certificate_fact(asset, cbom))
        elif asset.asset_type == "related-crypto-material":
            rp = asset.crypto.get("relatedCryptoMaterialProperties", {}) or {}
            if str(rp.get("type", "")) in KEY_TYPES and not rp.get("algorithmRef"):
                unassessed.append(asset)
    return facts, unassessed


def _protocol_facts(asset: Asset) -> list[Fact]:
    attrs = _protocol_attrs(asset)
    out = [Fact(asset.id, "protocol", asset.name, attrs, asset)]
    pp = asset.crypto.get("protocolProperties", {}) or {}
    for i, suite in enumerate(pp.get("cipherSuites", []) or []):
        sname = str(suite.get("name", f"suite-{i}"))
        sa = parse_cipher_suite(sname)
        mm = re.search(r"GCM-AES(?:-XPN)?-(128|256)", sname.upper())
        if mm:
            sa.update(enc_family="aes", enc_bits=int(mm.group(1) or 0), mode="gcm", aead=True)
        sa["proto"] = attrs["proto"]
        sa["version"] = attrs.get("version", "")
        sa["algorithm_refs"] = [str(r) for r in suite.get("algorithms", []) or []]
        out.append(Fact(f"{asset.id}#suite{i}", "cipher-suite", sname, sa, asset, parent=asset.id))
    t = pp.get("ikev2TransformTypes") or {}
    for kind, key in (("encr", "encr"), ("prf", "prf"), ("integ", "integ"), ("ke", "ke")):
        entries = t.get(key) or []
        for j, entry in enumerate(entries if isinstance(entries, list) else []):
            if not isinstance(entry, dict):
                continue
            ia = _ike_attrs(kind, entry)
            ia["proto"] = "ipsec"
            fid = f"{asset.id}#{kind}{j}"
            out.append(Fact(fid, "ike-transform", ia["name"], ia, asset, parent=asset.id))
            if kind == "ke":
                out.extend(_ke_algorithm_fact(asset, fid, entry))
    return out


def _ke_algorithm_fact(asset: Asset, fid: str, entry: dict[str, Any]) -> list[Fact]:
    group = entry.get("group")
    info = vocab()["ike_groups"].get(int(group)) if group is not None else None
    if not info:
        return []
    fam = info["family"]
    base = identify(f"IKEv2 group {group}", hint_family=None)
    base.update(family=fam, origin="ike", ike_group=int(str(group)))
    meta = vocab()["families"][fam]
    base.update(
        aaca=meta["aaca"],
        quantum_vulnerable=bool(meta.get("quantum_vulnerable")),
        pq=bool(meta.get("pq")),
        block=False,
    )
    if "bits" in info:
        base["key_bits"] = info["bits"]
        base["named_group"] = not info.get("odd_group", False)
    if "curve" in info:
        base["curve"] = info["curve"]
        base["curve_bits"] = curve_bits(info["curve"])
        base["curve_nist"] = bool(vocab()["curves"][info["curve"]]["nist"])
    if "param" in info:
        base["param_set"] = info["param"]
    return [Fact(f"{fid}/algo", "algorithm", f"IKEv2 group {group}", base, asset, parent=fid)]


def _certificate_fact(asset: Asset, cbom: Cbom) -> Fact:
    cp = asset.crypto.get("certificateProperties", {}) or {}
    attrs: dict[str, Any] = {"name": asset.name, "subject": cp.get("subjectName", "")}
    sig_ref = cp.get("signatureAlgorithmRef")
    sig_asset = cbom.by_ref.get(str(sig_ref)) if sig_ref else None
    source = sig_asset.name if sig_asset else ""
    if not source:
        source = str(cp.get("signatureAlgorithm", ""))  # tolerated non-standard field
    if source:
        sa = identify(source, oid=sig_asset.oid if sig_asset else "")
        attrs["sig_family"] = sa["family"]
        attrs["sig_hash_family"] = sa.get("hash_family") or (
            sa["family"] if sa["family"] in ("sha1", "sha2", "md5", "sha3") else None
        )
        attrs["sig_hash_bits"] = sa.get("hash_bits") or sa.get("digest_bits")
        attrs["sig_name"] = source
    key_ref = cp.get("subjectPublicKeyRef")
    key_asset = cbom.by_ref.get(str(key_ref)) if key_ref else None
    if key_asset:
        attrs["pubkey_ref"] = key_asset.id
    attrs["not_valid_after"] = cp.get("notValidAfter", "")
    attrs.update(_annotations(asset))
    refs = [r for r in (str(sig_ref) if sig_ref else "", str(key_ref) if key_ref else "") if r]
    return Fact(asset.id, "certificate", asset.name, attrs, asset, refs=refs)


__all__ = ["Fact", "build_facts", "norm", "normalise_curve", "parse_cipher_suite"]
