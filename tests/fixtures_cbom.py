"""Synthetic CBOM builders for the tests (everything here is invented)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

_spec = importlib.util.spec_from_file_location(
    "generate_cbom", Path(__file__).resolve().parents[1] / "examples" / "generate_cbom.py"
)
assert _spec and _spec.loader
gen = importlib.util.module_from_spec(_spec)
sys.modules["generate_cbom"] = gen
_spec.loader.exec_module(gen)

Json = dict[str, Any]


def bom(components: list[Json], spec: str = "1.6") -> Json:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "fixture", "version": "1"}},
        "components": components,
    }


def compliant_secret() -> Json:
    """Only SECRET-grade choices; remaining findings are manual-review at most."""
    assets = [
        gen.algo("aes256", "AES-256-GCM", "ae", parameterSetIdentifier="256", mode="gcm"),
        gen.algo("sha384", "SHA-384", "hash", parameterSetIdentifier="384"),
        gen.algo("sha512", "SHA-512", "hash", parameterSetIdentifier="512"),
        gen.algo("p384", "ECDH P-384", "key-agree", curve="secp384r1"),
        gen.algo("rsa3072", "RSA-3072", "signature", parameterSetIdentifier="3072"),
        gen.algo("mlkem1024", "ML-KEM-1024", "kem", parameterSetIdentifier="1024"),
        gen.algo("mldsa87", "ML-DSA-87", "signature", parameterSetIdentifier="87"),
        gen.protocol(
            "tls13",
            "TLS 1.3",
            "tls",
            "1.3",
            suites=[gen.suite("TLS_AES_256_GCM_SHA384", "aes256", "sha384")],
            props=[{"name": "ismkit:network", "value": "secure"}],
        ),
    ]
    return bom([gen.holder("app", "application", "secure-app", "1.0", assets)])


def legacy_weak() -> Json:
    assets = [
        gen.algo("md5", "MD5", "hash"),
        gen.algo("sha1", "SHA-1", "hash"),
        gen.algo("des3", "3DES-CBC", "block-cipher", mode="cbc"),
        gen.algo("rc4", "RC4", "stream-cipher"),
        gen.algo("rsa1024", "RSA-1024", "signature", parameterSetIdentifier="1024"),
        gen.algo(
            "aes128ecb", "AES-128-ECB", "block-cipher", parameterSetIdentifier="128", mode="ecb"
        ),
        gen.algo("mystery", "FrobnicateX-9000", "other"),
        gen.protocol(
            "tls10",
            "TLS 1.0",
            "tls",
            "1.0",
            suites=[gen.suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "des3", "sha1")],
        ),
    ]
    return bom([gen.holder("old", "device", "legacy-box", "0.1", assets)])


def _scanned_cert(ref: str, name: str, location: str, key_ref: str, alg_ref: str) -> list[Json]:
    """A certificate plus its public key, shaped like a filesystem scanner's output."""
    where = {"occurrences": [{"location": location}]}
    cert = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "evidence": where,
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": name,
                "relatedCryptographicAssets": [{"ref": key_ref, "type": "publicKey"}],
            },
        },
    }
    key = {
        "type": "cryptographic-asset",
        "bom-ref": key_ref,
        "name": "RSA-2048",
        "evidence": where,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {
                "type": "public-key",
                "size": 2048,
                "relatedCryptographicAssets": [{"ref": alg_ref, "type": "algorithm"}],
            },
        },
    }
    return [cert, key]


def image_with_trust_store(
    *, roots: int = 3, leaf: bool = True, shared_algorithm: bool = False, store: str | None = None
) -> Json:
    """An image scan: ``roots`` RSA-2048 CA roots in a trust store, optionally one leaf outside."""
    store = store or "/etc/ssl/certs/ca-certificates.crt"
    rsa = {"algorithmFamily": "RSA", "parameterSetIdentifier": "2048", "primitive": "signature"}
    alg = {
        "type": "cryptographic-asset",
        "bom-ref": "alg-rsa2048",
        "name": "RSA-2048",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": rsa},
    }
    assets: list[Json] = [alg]
    for i in range(roots):
        assets += _scanned_cert(
            f"root{i}", f"Example Root {i}", store, f"root{i}-key", "alg-rsa2048"
        )
    if leaf:
        leaf_alg = "alg-rsa2048" if shared_algorithm else "alg-leaf"
        if not shared_algorithm:
            assets.append({**alg, "bom-ref": "alg-leaf"})
        assets += _scanned_cert(
            "leaf", "app.example.org", "/srv/app/tls/server.pem", "leaf-key", leaf_alg
        )
    return bom([gen.holder("img", "container", "example/app", "1", assets)])
