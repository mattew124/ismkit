"""Generate the synthetic example CBOM used in the README and tests.

Everything here is invented: the environment is a fictional small office. Run:

    python examples/generate_cbom.py > examples/small-office.cbom.json
"""

from __future__ import annotations

import json
import sys
from typing import Any

Json = dict[str, Any]


def algo(ref: str, name: str, primitive: str, **props: Any) -> Json:
    crypto: Json = {"primitive": primitive}
    crypto.update(props)
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": crypto},
    }


def key(ref: str, name: str, ktype: str, algorithm_ref: str, size: int) -> Json:
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {
                "type": ktype,
                "algorithmRef": algorithm_ref,
                "size": size,
                "state": "active",
            },
        },
    }


def protocol(
    ref: str,
    name: str,
    ptype: str,
    version: str,
    suites: list[Json] | None = None,
    extra: Json | None = None,
    props: list[Json] | None = None,
) -> Json:
    pp: Json = {"type": ptype, "version": version}
    if suites:
        pp["cipherSuites"] = suites
    if extra:
        pp.update(extra)
    comp: Json = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
    }
    if props:
        comp["properties"] = props
    return comp


def suite(name: str, *algos: str) -> Json:
    return {"name": name, "algorithms": list(algos)}


def holder(ref: str, ctype: str, name: str, version: str, assets: list[Json]) -> Json:
    return {"type": ctype, "bom-ref": ref, "name": name, "version": version, "components": assets}


def ssh_algos(
    prefix: str, kex: list[str], ciphers: list[str], macs: list[str], hostkeys: list[str]
) -> list[Json]:
    out: list[Json] = []
    for n in kex:
        out.append(algo(f"{prefix}-kex-{n}", n, "key-agree", cryptoFunctions=["keyderive"]))
    for n in ciphers:
        prim = "ae" if ("gcm" in n or "poly" in n) else "block-cipher"
        out.append(algo(f"{prefix}-enc-{n}", n, prim, cryptoFunctions=["encrypt", "decrypt"]))
    for n in macs:
        out.append(algo(f"{prefix}-mac-{n}", n, "mac", cryptoFunctions=["tag"]))
    for n in hostkeys:
        out.append(algo(f"{prefix}-sig-{n}", n, "signature", cryptoFunctions=["sign", "verify"]))
    return out


def build() -> Json:
    comps: list[Json] = []

    # 1. OpenSSH server with stock defaults (OpenSSH 9.x)
    d_kex = [
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group14-sha256",
    ]
    d_enc = [
        "chacha20-poly1305@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
    ]
    d_mac = [
        "umac-64-etm@openssh.com",
        "umac-128-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha1-etm@openssh.com",
        "hmac-sha1",
    ]
    d_key = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
    assets = ssh_algos("sshd", d_kex, d_enc, d_mac, d_key)
    assets.append(protocol("sshd-proto", "SSH-2 (OpenSSH defaults)", "ssh", "2.0"))
    comps.append(holder("openssh-9", "application", "openssh-server", "9.9", assets))

    # 2. A hardened SSH jump host, and a legacy appliance
    h_assets = ssh_algos(
        "jump",
        ["mlkem768x25519-sha256", "ecdh-sha2-nistp384"],
        ["aes256-gcm@openssh.com"],
        ["hmac-sha2-512-etm@openssh.com"],
        ["ecdsa-sha2-nistp384"],
    )
    h_assets.append(protocol("jump-proto", "SSH-2 (hardened jump host)", "ssh", "2.0"))
    comps.append(holder("jump-host", "application", "ssh-jump-host", "1.0", h_assets))
    l_assets = ssh_algos(
        "legacy",
        ["diffie-hellman-group1-sha1"],
        ["3des-cbc", "aes128-cbc"],
        ["hmac-sha1"],
        ["ssh-rsa"],
    )
    l_assets.append(protocol("legacy-proto", "SSH-2 (legacy appliance)", "ssh", "2.0"))
    comps.append(holder("nas-appliance", "device", "legacy-storage-appliance", "3.1", l_assets))

    # 3. TLS reverse proxy with a Let's Encrypt style ECDSA P-256 certificate
    tls = [
        algo(
            "tls-aes256gcm",
            "AES-256-GCM",
            "ae",
            mode="gcm",
            parameterSetIdentifier="256",
            cryptoFunctions=["encrypt", "decrypt"],
        ),
        algo(
            "tls-aes128gcm",
            "AES-128-GCM",
            "ae",
            mode="gcm",
            parameterSetIdentifier="128",
            cryptoFunctions=["encrypt", "decrypt"],
        ),
        algo("tls-chacha", "ChaCha20-Poly1305", "ae", cryptoFunctions=["encrypt", "decrypt"]),
        algo("tls-sha384", "SHA-384", "hash", cryptoFunctions=["digest"]),
        algo("tls-sha256", "SHA-256", "hash", cryptoFunctions=["digest"]),
        algo(
            "tls-ecdsa-p256",
            "ECDSA-P256",
            "signature",
            curve="secp256r1",
            cryptoFunctions=["sign", "verify"],
        ),
        algo(
            "tls-ecdsa-sha384",
            "ecdsa-with-SHA384",
            "signature",
            curve="secp384r1",
            cryptoFunctions=["sign", "verify"],
        ),
        algo("tls-x25519", "X25519", "key-agree", cryptoFunctions=["keyderive"]),
        algo(
            "tls-ecdhe-p256",
            "ECDH-P256",
            "key-agree",
            curve="secp256r1",
            cryptoFunctions=["keyderive"],
        ),
        key("tls-leaf-key", "leaf public key (ECDSA P-256)", "public-key", "tls-ecdsa-p256", 256),
        {
            "type": "cryptographic-asset",
            "bom-ref": "tls-leaf-cert",
            "name": "proxy.example.org (leaf)",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": "CN=proxy.example.org",
                    "issuerName": "CN=Example Issuing CA E1",
                    "notValidBefore": "2026-11-01T00:00:00Z",
                    "notValidAfter": "2027-01-30T00:00:00Z",
                    "signatureAlgorithmRef": "tls-ecdsa-sha384",
                    "subjectPublicKeyRef": "tls-leaf-key",
                },
            },
        },
        protocol(
            "tls13",
            "TLS 1.3",
            "tls",
            "1.3",
            [
                suite("TLS_AES_256_GCM_SHA384", "tls-aes256gcm", "tls-sha384"),
                suite("TLS_AES_128_GCM_SHA256", "tls-aes128gcm", "tls-sha256"),
                suite("TLS_CHACHA20_POLY1305_SHA256", "tls-chacha", "tls-sha256"),
            ],
        ),
        protocol(
            "tls12",
            "TLS 1.2",
            "tls",
            "1.2",
            [
                suite("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "tls-aes256gcm", "tls-ecdhe-p256"),
                suite("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "tls-chacha"),
                suite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "tls-aes128gcm"),
            ],
        ),
    ]
    comps.append(holder("nginx-proxy", "application", "nginx", "1.27", tls))

    # 4. Wi-Fi
    wifi = [
        protocol("wifi-guest", "WPA2-PSK (IoT SSID)", "wpa", "2"),
        protocol("wifi-staff", "WPA3-SAE (staff SSID)", "wpa", "3"),
        protocol(
            "wifi-secure",
            "WPA3-Enterprise 192-bit (secure SSID)",
            "wpa",
            "3",
            [suite("GCMP-256"), suite("BIP-GMAC-256")],
        ),
    ]
    comps.append(holder("access-points", "device", "wireless-access-points", "7.2", wifi))

    # 5. SNMPv3 (authPriv with SHA / AES-128)
    snmp = [
        algo("snmp-auth", "HMAC-SHA-1-96", "mac", cryptoFunctions=["tag"]),
        algo(
            "snmp-priv",
            "AES-128-CFB",
            "block-cipher",
            mode="cfb",
            parameterSetIdentifier="128",
            cryptoFunctions=["encrypt", "decrypt"],
        ),
        protocol("snmp-proto", "SNMPv3 USM (authPriv)", "other", "3"),
    ]
    comps.append(holder("switch-mgmt", "device", "core-switch-snmp-agent", "10.2", snmp))

    # 6. WireGuard VPN
    wg = [
        algo("wg-chacha", "ChaCha20-Poly1305", "ae", cryptoFunctions=["encrypt", "decrypt"]),
        algo("wg-x25519", "Curve25519", "key-agree", cryptoFunctions=["keyderive"]),
        algo("wg-blake2s", "BLAKE2s", "hash", cryptoFunctions=["digest"]),
        protocol("wg-proto", "WireGuard", "other", "1"),
    ]
    comps.append(holder("vpn-gw", "application", "wireguard", "1.0.20250521", wg))

    # 7. IPsec site-to-site (IKEv2)
    ipsec = [
        protocol(
            "ipsec-s2s",
            "IPsec ESP / IKEv2 site-to-site",
            "ipsec",
            "IKEv2",
            extra={
                "ikev2TransformTypes": {
                    "encr": [
                        {"name": "ENCR_AES_GCM_16", "keyLength": 256},
                        {"name": "ENCR_AES_CBC", "keyLength": 128},
                    ],
                    "prf": [{"name": "PRF_HMAC_SHA2_512"}, {"name": "PRF_HMAC_SHA1"}],
                    "integ": [{"name": "NONE"}, {"name": "AUTH_HMAC_SHA2_256_128"}],
                    "ke": [{"group": 20}, {"group": 14}],
                }
            },
        ),
    ]
    comps.append(holder("strongswan", "application", "strongswan", "6.0", ipsec))

    # 8. An OpenSSL 3.5 based application
    ossl = [
        algo(
            "app-aes256gcm",
            "AES-256-GCM",
            "ae",
            mode="gcm",
            parameterSetIdentifier="256",
            cryptoFunctions=["encrypt", "decrypt"],
        ),
        algo(
            "app-aes128cbc",
            "AES-128-CBC",
            "block-cipher",
            mode="cbc",
            parameterSetIdentifier="128",
            cryptoFunctions=["encrypt", "decrypt"],
        ),
        algo("app-sha512", "SHA-512", "hash", cryptoFunctions=["digest"]),
        algo("app-sha1", "SHA-1", "hash", cryptoFunctions=["digest"]),
        algo("app-md5", "MD5", "hash", cryptoFunctions=["digest"]),
        algo("app-rsa", "RSA-2048", "signature", cryptoFunctions=["sign", "verify"]),
        algo("app-rsa-kt", "RSA-3072", "pke", cryptoFunctions=["encrypt", "decrypt"]),
        algo("app-pbkdf2", "PBKDF2-HMAC-SHA256", "kdf", cryptoFunctions=["keyderive"]),
        algo(
            "app-mlkem",
            "ML-KEM-768",
            "kem",
            parameterSetIdentifier="768",
            cryptoFunctions=["encapsulate", "decapsulate"],
        ),
        algo(
            "app-mldsa",
            "ML-DSA-65",
            "signature",
            parameterSetIdentifier="65",
            cryptoFunctions=["sign", "verify"],
        ),
        algo("app-drbg", "CTR_DRBG", "drbg", cryptoFunctions=["generate"]),
    ]
    comps.append(holder("inventory-app", "application", "inventory-app", "2.4", ossl))

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-01T00:00:00Z",
            "component": {
                "type": "application",
                "name": "small-office-network",
                "version": "2026.12",
            },
            "properties": [{"name": "synthetic", "value": "true"}],
        },
        "components": comps,
    }


if __name__ == "__main__":
    json.dump(build(), sys.stdout, indent=2)
    sys.stdout.write("\n")
