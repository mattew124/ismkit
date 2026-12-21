"""Turn the free-text names found in CBOMs into normalised attributes.

CBOM producers name things inconsistently ("AES-256-GCM", "aes256-gcm@openssh.com",
"SHA256withRSA", "ecdsa-sha2-nistp256", "diffie-hellman-group14-sha256"...). ``identify``
extracts a family plus size/mode/curve/hash attributes; anything it cannot place becomes the
``unknown`` family, which the rules turn into a manual-review finding (never a silent pass).
"""

from __future__ import annotations

import re
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml


@lru_cache(maxsize=1)
def vocab() -> dict[str, Any]:
    text = resources.files("ismkit").joinpath("data/vocab.yaml").read_text("utf-8")
    data: dict[str, Any] = yaml.safe_load(text)
    return data


def norm(text: str) -> str:
    """Lower-case, strip vendor suffixes (``@openssh.com``), unify separators."""
    t = text.strip().lower().split("@", 1)[0]
    return re.sub(r"[\s_/]+", "-", t)


_CURVES = [
    (r"(?:secp256r1|prime256v1|nistp256|p-?256|nist-?p-?256)", "p-256"),
    (r"(?:secp384r1|nistp384|p-?384|nist-?p-?384)", "p-384"),
    (r"(?:secp521r1|nistp521|p-?521|nist-?p-?521)", "p-521"),
    (r"(?:secp224r1|nistp224|p-?224)", "p-224"),
    (r"(?:secp192r1|prime192v1|nistp192|p-?192)", "p-192"),
    (r"secp256k1", "secp256k1"),
    (r"brainpool-?p?(256|384|512)r1", "brainpool"),
    (r"(?:curve|x)25519", "x25519"),
    (r"(?:curve|x)448", "x448"),
    (r"ed25519", "ed25519"),
    (r"ed448", "ed448"),
]


def normalise_curve(text: str) -> str | None:
    t = norm(text)
    for pattern, canon in _CURVES:
        m = re.search(pattern, t)
        if m:
            return f"brainpool-p{m.group(1)}r1" if canon == "brainpool" else canon
    return None


def curve_bits(curve: str | None) -> int | None:
    if curve is None:
        return None
    info = vocab()["curves"].get(curve)
    return int(info["bits"]) if info else None


_MODES = ("gcm", "cbc", "ccm", "ctr", "ecb", "cfb", "ofb", "xts")
_DH_GROUPS = {
    "1": 1024,
    "2": 1024,
    "5": 1536,
    "14": 2048,
    "15": 3072,
    "16": 4096,
    "17": 6144,
    "18": 8192,
}


def _hash(n: str) -> tuple[str, int] | None:
    """Find a hash function mentioned in a (normalised) name."""
    for pattern, family, bits in (
        (r"sha-?1(?!\d)", "sha1", 160),
        (r"md5", "md5", 128),
        (r"md4", "md4", 128),
        (r"md2", "md2", 128),
    ):
        if re.search(pattern, n):
            return family, bits
    m = re.search(r"sha-?3-?(224|256|384|512)", n)
    if m:
        return "sha3", int(m.group(1))
    if re.search(r"shake-?(128|256)", n):
        return "shake", 0
    m = re.search(r"sha-?2-?(224|256|384|512)", n) or re.search(r"sha-?(224|256|384|512)", n)
    if m:
        return "sha2", int(m.group(1))
    return None


def _bits_token(n: str, lo: int = 112, hi: int = 16384) -> int | None:
    for m in re.finditer(r"(?<![\d.])(\d{3,5})(?![\d.])", n):
        v = int(m.group(1))
        if lo <= v <= hi:
            return v
    return None


def _mode(n: str) -> str | None:
    for mode in _MODES:
        if re.search(rf"(?<![a-z]){mode}", n):
            return mode
    return None


def identify(
    name: str,
    *,
    hint_family: str | None = None,
    param_set: str | None = None,
    curve: str | None = None,
    mode: str | None = None,
    oid: str = "",
) -> dict[str, Any]:
    """Return normalised attributes for an algorithm-ish name."""
    n = norm(name)
    a: dict[str, Any] = {"name": name}
    fam = _family(n)
    voc = vocab()
    oid_info = voc["oids"].get(oid, {}) if oid else {}
    if fam == "unknown" and hint_family:
        fam = voc["cdx_families"].get(hint_family, "unknown")
    if fam == "unknown" and oid_info.get("family"):
        fam = oid_info["family"]
    a["family"] = fam
    # composite hash (HMAC-SHA256, SHA256withRSA, ecdsa-sha2-nistp256, ...)
    h = _hash(n)
    if h and fam != h[0]:
        a["hash_family"], a["hash_bits"] = h
    if fam in ("sha1", "md5", "md4", "md2"):
        a["digest_bits"] = {"sha1": 160}.get(fam, 128)
    if fam in ("sha2", "sha3") and h:
        a["digest_bits"] = h[1]
    if fam == "hmac" and h is None and re.search(r"umac", n):
        a["family"] = "umac"
    # ssh-rsa signs with SHA-1; rsa-sha2-* use SHA-2
    if re.fullmatch(r"ssh-rsa(-cert-v01)?", n):
        a["hash_family"], a["hash_bits"] = "sha1", 160
    if fam == "rsa" and re.search(r"rsa-sha2-(256|512)", n):
        a["hash_family"], a["hash_bits"] = "sha2", int(re.search(r"rsa-sha2-(\d+)", n).group(1))  # type: ignore[union-attr]
    # modes
    m = mode.lower() if mode and mode.lower() not in ("other", "unknown") else _mode(n)
    if fam == "chacha20-poly1305":
        m = "aead"
    if m:
        a["mode"] = m
    # sizes
    ps = (param_set or "").strip()
    if fam in ("aes", "3des", "des", "camellia", "aria", "blowfish", "rc4", "rc2"):
        size = None
        mm = re.search(r"(?:aes|camellia|aria)-?(128|192|256)", n)
        size = int(mm.group(1)) if mm else None
        if size is None and ps.isdigit() and int(ps) in (128, 192, 256):
            size = int(ps)
        if size is None:
            size = oid_info.get("key_bits")
        if size is None:
            size = _bits_token(n, 128, 256)
        if fam == "3des":
            size = 168
        elif fam == "des":
            size = 56
        if size:
            a["key_bits"] = size
    elif fam == "rsa":
        bare = re.sub(r"sha-?[123]?-?\d{3}", "", n)
        size = _bits_token(bare, 512, 16384) or (
            int(ps) if ps.isdigit() and int(ps) >= 512 else None
        )
        if size:
            a["key_bits"] = size
    elif fam == "dh":
        mg = re.search(r"group-?(\d+)", n)
        size = None
        if mg and mg.group(1) in _DH_GROUPS:
            size = _DH_GROUPS[mg.group(1)]
            a["named_group"] = True
        if size is None:
            mm = re.search(r"(?:modp|ffdhe|dh|dhe)-?(\d{4,5})", n)
            size = int(mm.group(1)) if mm else _bits_token(n, 512, 16384)
            if mm and re.search(r"modp|ffdhe", n):
                a["named_group"] = True
        if size is None and ps.isdigit() and int(ps) >= 512:
            size = int(ps)
        if size:
            a["key_bits"] = size
        if "group-exchange" in n or "gex" in n:
            a["negotiated"] = True
    elif fam in ("ml-kem", "ml-dsa"):
        mm = re.search(r"(?:kem|dsa)-?(\d{2,4})", n)
        p = mm.group(1) if mm else (ps if ps.isdigit() else oid_info.get("param"))
        if p:
            a["param_set"] = str(p)
        if fam == "ml-dsa" and re.search(r"(?:^|-)hash-?ml-?dsa|prehash|pre-hash", n):
            a["prehash"] = True
        if re.search(r"determin", n):
            a["variant"] = "deterministic"
        elif re.search(r"hedged", n):
            a["variant"] = "hedged"
    elif fam in ("sha2", "sha3"):
        if "digest_bits" not in a and ps.isdigit():
            a["digest_bits"] = int(ps)
        if "digest_bits" not in a and oid_info.get("digest_bits"):
            a["digest_bits"] = oid_info["digest_bits"]
    if fam in ("hmac", "cmac", "gmac") and ps.isdigit() and "hash_bits" not in a:
        a["tag_bits"] = int(ps)
    if fam in ("cmac", "gmac") and "aes" in n:
        a["underlying"] = "aes"
        mm = re.search(r"aes-?(128|192|256)", n)
        if mm:
            a["key_bits"] = int(mm.group(1))
    # curves
    c = normalise_curve(curve) if curve else None
    if c is None:
        c = normalise_curve(n) or oid_info.get("curve")
    if c is None and ps and fam in ("ecdsa", "ecdh", "eddsa"):
        c = normalise_curve(ps)
    if fam == "eddsa" and c is None:
        c = "ed448" if "448" in n else ("ed25519" if "25519" in n else None)
    if fam == "ecdh" and c is None and re.search(r"25519", n):
        c = "x25519"
    if c:
        a["curve"] = c
        a["curve_bits"] = curve_bits(c)
        a["curve_nist"] = bool(voc["curves"].get(c, {}).get("nist"))
    if fam in ("hybrid-kem",):
        a["parts"] = _hybrid_parts(n)
    if "hash_family" not in a and oid_info.get("hash_family"):
        a["hash_family"], a["hash_bits"] = oid_info["hash_family"], oid_info["hash_bits"]
    if a["family"] == "sha2" and "digest_bits" in a:
        a["sha2_bits"] = a["digest_bits"]
    elif a.get("hash_family") == "sha2":
        a["sha2_bits"] = a["hash_bits"]
    a["uses_sha2"] = a["family"] == "sha2" or a.get("hash_family") == "sha2"
    if a["family"] == "hybrid-kem":
        a["hybrid_has_aaca"] = any(
            (p["family"] == "ml-kem" and p.get("param_set") in ("768", "1024"))
            or (p["family"] == "ecdh" and str(p.get("curve", "")).startswith("p-"))
            for p in a["parts"]
        )
    meta = voc["families"].get(a["family"], voc["families"]["unknown"])
    a["aaca"] = meta.get("aaca")
    a["quantum_vulnerable"] = bool(meta.get("quantum_vulnerable"))
    a["pq"] = bool(meta.get("pq"))
    a["block"] = bool(meta.get("block"))
    return a


def _hybrid_parts(n: str) -> list[dict[str, Any]]:
    parts: list[dict[str, Any]] = []
    m = re.search(r"(?:ml-?kem|kyber)-?(512|768|1024)", n)
    if m:
        fam = "kyber" if "kyber" in n else "ml-kem"
        parts.append({"family": fam, "param_set": m.group(1)})
    if "sntrup" in n:
        parts.append({"family": "sntrup", "param_set": "761"})
    c = normalise_curve(n)
    if c:
        parts.append({"family": "ecdh", "curve": c, "curve_bits": curve_bits(c)})
    return parts


def _family(n: str) -> str:
    if re.search(r"(?:mlkem|ml-kem|kyber|sntrup)\d*.*(?:x25519|x448|p-?256|p-?384|nistp)", n) or (
        re.search(r"(?:x25519|x448).*(?:mlkem|kyber|sntrup)", n)
    ):
        return "hybrid-kem"
    if re.search(r"ml-?kem", n):
        return "ml-kem"
    if re.search(r"ml-?dsa", n):
        return "ml-dsa"
    if re.search(r"kyber", n):
        return "kyber"
    if re.search(r"slh-?dsa|sphincs", n):
        return "slh-dsa"
    if re.search(r"sntrup", n):
        return "sntrup"
    if re.search(r"xmss", n):
        return "xmss"
    if re.search(r"(?:^|-)lms(?:-|$)", n):
        return "lms"
    if re.search(r"chacha-?20.*poly|poly1305.*chacha", n):
        return "chacha20-poly1305"
    if re.search(r"chacha", n):
        return "chacha20"
    if re.search(r"poly1305", n):
        return "poly1305"
    if re.search(r"3des|des-?ede3|tdea|triple-?des|des3", n):
        return "3des"
    if re.search(r"(?:^|-)des(?:-|$)", n):
        return "des"
    if re.search(r"rc4|arcfour", n):
        return "rc4"
    if re.search(r"(?:^|-)rc2", n):
        return "rc2"
    for pat, fam in (
        (r"blowfish", "blowfish"),
        (r"cast-?5|cast128", "cast5"),
        (r"(?:^|-)idea", "idea"),
        (r"(?:^|-)seed(?:-|$)", "seed"),
        (r"camellia", "camellia"),
        (r"(?:^|-)aria", "aria"),
        (r"(?:^|-)sm4", "sm4"),
        (r"twofish", "twofish"),
        (r"serpent", "serpent"),
    ):
        if re.search(pat, n):
            return fam
    if re.search(r"(?:^|-)(?:hmac|prf-hmac|auth-hmac)", n):
        return "hmac"
    if re.search(r"umac", n):
        return "umac"
    if re.search(r"cmac|gmac", n):
        return "cmac" if "cmac" in n else "gmac"
    if re.search(r"(?:^|-)aes|rijndael", n) or re.fullmatch(r"aes\d*.*", n):
        return "aes"
    if re.search(r"pbkdf2", n):
        return "pbkdf2"
    for pat, fam in (
        (r"hkdf", "hkdf"),
        (r"scrypt", "scrypt"),
        (r"argon2", "argon2"),
        (r"bcrypt", "bcrypt"),
    ):
        if re.search(pat, n):
            return fam
    if re.search(r"drbg|(?:^|-)csprng|random", n):
        return "drbg"
    # signature / key agreement families before bare hashes (SHA256withRSA, ecdsa-sha2-...)
    if re.search(r"eddsa|ed25519|ed448", n):
        return "eddsa"
    if re.search(r"ecdsa", n):
        return "ecdsa"
    if re.search(r"ecdh|x25519|x448|curve25519|curve448|ecmqv", n):
        return "ecdh"
    if re.search(r"diffie|(?:^|-)dhe?(?:-|$)|ffdhe|modp|(?:^|-)ffdh", n):
        return "dh"
    if re.search(r"(?:^|-)dsa(?:-|$)|dsa-sha|sha\d*withdsa", n):
        return "dsa"
    if re.search(r"elgamal", n):
        return "elgamal"
    if re.search(r"(?<![a-z])rsa|withrsa|rsassa|rsaes", n):
        return "rsa"
    if re.search(r"(?:^|-)sm2", n):
        return "sm2"
    if re.search(r"ec-?(?:dsa|dh|c)|(?:^|-)ec(?:-|$)", n):
        return "ecdsa" if "dsa" in n else "ecdh"
    for pat, fam in (
        (r"sha-?3(?!\d)|keccak", "sha3"),
        (r"shake", "shake"),
        (r"sha-?1(?!\d)", "sha1"),
        (r"sha-?2|sha-?(?:224|256|384|512)", "sha2"),
        (r"md5", "md5"),
        (r"md4", "md4"),
        (r"md2", "md2"),
        (r"ripemd|rmd160", "ripemd"),
        (r"whirlpool", "whirlpool"),
        (r"blake2", "blake2"),
        (r"blake3", "blake3"),
        (r"gost", "gost"),
        (r"(?:^|-)sm3", "sm3"),
    ):
        if re.search(pat, n):
            return fam
    return "unknown"
