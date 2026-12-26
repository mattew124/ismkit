"""`cbom:use` and `cbom:transport` are read; at-rest controls apply only to encryption."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ismkit.catalog.oscal import Catalog
from ismkit.model import Assessment, Status
from ismkit.rules import RulePack

from . import fixtures_cbom as fx
from .conftest import run_assess

gen = fx.gen


def tagged(component: dict[str, Any], **props: str) -> dict[str, Any]:
    component["properties"] = [{"name": k.replace("__", ":"), "value": v} for k, v in props.items()]
    return component


def assess(
    tmp_path: Path, assets: list[dict[str, Any]], cls: str, catalog: Catalog, pack: RulePack
):  # type: ignore[no-untyped-def]
    doc = fx.bom([gen.holder("app", "application", "app", "1", assets)])
    path = tmp_path / "t.cbom.json"
    path.write_text(json.dumps(doc), "utf-8")
    return run_assess(path, cls, catalog, pack)


def findings(a: Assessment, control: str, name: str) -> list[Status]:
    ctl = next((c for c in a.controls if c.control_id == control), None)
    return [f.status for f in ctl.findings if f.evidence.name == name] if ctl else []


def rest(**extra: str) -> dict[str, str]:
    return {"cbom__use": "at-rest", **extra}


@pytest.mark.parametrize(
    ("name", "primitive"),
    [
        ("SHA-256", "hash"),
        ("HMAC-SHA-256", "mac"),
        ("PBKDF2-HMAC-SHA-256", "kdf"),
        ("scrypt", "kdf"),
        ("Ed25519", "signature"),
    ],
)
def test_non_encrypting_primitive_at_rest_is_not_data_at_rest_encryption(
    tmp_path, catalog, pack, name, primitive
):
    a = assess(
        tmp_path, [tagged(gen.algo("x", name, primitive), **rest())], "SECRET", catalog, pack
    )
    for control in ("ism-0460", "ism-1080", "ism-0457"):
        assert findings(a, control, name) == []


@pytest.mark.parametrize(
    ("name", "primitive", "mode"),
    [
        ("AES-256-GCM", "ae", "gcm"),
        ("AES-256-CBC", "block-cipher", "cbc"),
        ("ChaCha20", "stream-cipher", None),
    ],
)
def test_encryption_primitive_at_rest_is_still_assessed(
    tmp_path, catalog, pack, name, primitive, mode
):
    extra = {"mode": mode} if mode else {}
    a = assess(
        tmp_path,
        [tagged(gen.algo("x", name, primitive, **extra), **rest())],
        "SECRET",
        catalog,
        pack,
    )
    assert findings(a, "ism-0460", name) == [Status.NOT_SATISFIED]  # not annotated HACE
    assert findings(a, "ism-1080", name)


def test_unapproved_hash_or_kdf_protecting_data_still_fails_ism_0471(tmp_path, catalog, pack):
    assets = [
        tagged(gen.algo("h", "SHA-1", "hash"), **rest()),
        tagged(gen.algo("m", "HMAC-SHA-1", "mac"), **rest()),
        tagged(gen.algo("k", "PBKDF2-HMAC-MD5", "kdf"), **rest()),
    ]
    a = assess(tmp_path, assets, "SECRET", catalog, pack)
    for name in ("SHA-1", "HMAC-SHA-1", "PBKDF2-HMAC-MD5"):
        assert findings(a, "ism-0471", name) == [Status.NOT_SATISFIED], name
        assert findings(a, "ism-1080", name) == [], name  # not an encryption claim


def test_unapproved_cipher_at_rest_fails_ism_1080(tmp_path, catalog, pack):
    a = assess(
        tmp_path, [tagged(gen.algo("r", "RC4", "stream-cipher"), **rest())], "SECRET", catalog, pack
    )
    assert findings(a, "ism-1080", "RC4") == [Status.NOT_SATISFIED]
    assert findings(a, "ism-0471", "RC4") == [Status.NOT_SATISFIED]


def test_primitive_that_is_not_stated_goes_to_manual_review_not_silence(tmp_path, catalog, pack):
    a = assess(
        tmp_path,
        [tagged(gen.algo("s", "Shamir secret sharing", "other"), **rest())],
        "SECRET",
        catalog,
        pack,
    )
    assert findings(a, "ism-0460", "Shamir secret sharing") == [Status.MANUAL_REVIEW]
    assert findings(a, "ism-1080", "Shamir secret sharing") == [Status.MANUAL_REVIEW]


def test_family_decides_when_the_primitive_is_missing(tmp_path, catalog, pack):
    assets = [
        tagged(gen.algo("a", "AES-256-GCM", "other"), **rest()),
        tagged(gen.algo("h", "HMAC-SHA-256", "other"), **rest()),
    ]
    a = assess(tmp_path, assets, "SECRET", catalog, pack)
    assert findings(a, "ism-0460", "AES-256-GCM") == [Status.NOT_SATISFIED]
    assert findings(a, "ism-0460", "HMAC-SHA-256") == []


def test_cbom_use_is_read_and_other_values_are_ignored(tmp_path, catalog, pack):
    assets = [
        tagged(gen.algo("a", "AES-256-GCM", "ae", mode="gcm"), cbom__use="at-rest"),
        tagged(gen.algo("b", "AES-128-GCM", "ae", mode="gcm"), cbom__use="identity"),
        tagged(gen.algo("c", "AES-192-GCM", "ae", mode="gcm"), cbom__use="in-use"),
    ]
    a = assess(tmp_path, assets, "SECRET", catalog, pack)
    assert findings(a, "ism-0460", "AES-256-GCM") == [Status.NOT_SATISFIED]
    assert findings(a, "ism-0460", "AES-128-GCM") == []
    assert findings(a, "ism-0460", "AES-192-GCM") == []


def test_ismkit_use_wins_over_cbom_use(tmp_path, catalog, pack):
    c = tagged(
        gen.algo("a", "AES-256-GCM", "ae", mode="gcm"),
        ismkit__use="in-transit",
        cbom__use="at-rest",
    )
    a = assess(tmp_path, [c], "SECRET", catalog, pack)
    assert findings(a, "ism-0460", "AES-256-GCM") == []


def test_plaintext_possible_transport_is_manual_review_never_satisfied(tmp_path, catalog, pack):
    p = tagged(
        gen.protocol("db", "PostgreSQL client transport", "other", ""),
        cbom__transport="plaintext-possible",
        cbom__use="in-transit",
    )
    tls = tagged(gen.protocol("t", "TLS 1.3 server", "tls", "1.3"), cbom__transport="tls")
    a = assess(tmp_path, [p, tls], "PROTECTED", catalog, pack)
    assert findings(a, "ism-1781", "PostgreSQL client transport") == [Status.MANUAL_REVIEW]
    assert findings(a, "ism-1781", "TLS 1.3 server") == []
    ctl = next(c for c in a.controls if c.control_id == "ism-1781")
    assert ctl.status is Status.MANUAL_REVIEW


def test_declared_plaintext_transport_fails(tmp_path, catalog, pack):
    p = tagged(gen.protocol("f", "FTP", "other", ""), cbom__transport="plaintext")
    a = assess(tmp_path, [p], "PROTECTED", catalog, pack)
    assert findings(a, "ism-1781", "FTP") == [Status.NOT_SATISFIED]
