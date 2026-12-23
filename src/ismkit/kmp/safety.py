"""Refuse inputs that contain key material.

A key management plan describes keys; it must never carry them. The CBOM and the profile are
both scanned before anything is built, and a hit stops the run with a message that names where
the material was found but never repeats it.
"""

from __future__ import annotations

import re
from typing import Any

PEM_PRIVATE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
OTHER_PRIVATE = re.compile(r"PuTTY-User-Key-File-\d|AGE-SECRET-KEY-1[0-9A-Z]{20,}")
SECRET_MATERIAL_TYPES = frozenset(
    {"private-key", "secret-key", "key", "shared-secret", "seed", "password", "credential", "token"}
)
SECRET_FIELD_NAMES = frozenset(
    {
        "password",
        "passphrase",
        "secret",
        "secret_key",
        "private_key",
        "privatekey",
        "api_key",
        "apikey",
        "token",
        "key_material",
    }
)


class KeyMaterialError(ValueError):
    """An input contains (or appears to contain) private or secret key material."""


def _scan_text(text: str, where: str) -> None:
    if PEM_PRIVATE.search(text) or OTHER_PRIVATE.search(text):
        raise KeyMaterialError(
            f"{where}: contains private key material (PEM/OpenSSH/PuTTY/age armour). "
            "Remove it; a key management plan describes keys and never contains them."
        )


def check_cbom(data: Any, where: str = "CBOM") -> None:
    """Reject a CycloneDX document that embeds private or secret key material."""

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            crypto = node.get("cryptoProperties")
            if isinstance(crypto, dict):
                rp = crypto.get("relatedCryptoMaterialProperties")
                if isinstance(rp, dict):
                    kind = str(rp.get("type", "")).lower()
                    if kind in SECRET_MATERIAL_TYPES and rp.get("value"):
                        raise KeyMaterialError(
                            f"{where}: {path} carries a value for related crypto material of "
                            f"type {kind!r}; secret material must not be placed in a CBOM."
                        )
            for k, v in node.items():
                walk(v, f"{path}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}/{i}")
        elif isinstance(node, str):
            _scan_text(node, f"{where} {path}")

    walk(data, "")


def check_profile(data: Any, where: str = "profile") -> None:
    """Reject a profile with key material, or with a field named like a credential and filled in."""

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).lower() in SECRET_FIELD_NAMES and v not in (None, "", [], {}):
                    raise KeyMaterialError(
                        f"{where}: field {path}/{k} looks like a credential and is not empty; "
                        "describe where the secret is held instead of including it."
                    )
                walk(v, f"{path}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}/{i}")
        elif isinstance(node, str):
            _scan_text(node, f"{where} {path}")

    walk(data, "")
