from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from ismkit.cbom import CbomError, load_cbom, parse_cbom
from ismkit.cbom.normalise import curve_bits, identify, normalise_curve
from ismkit.rules import RulePackError, load_pack
from ismkit.rules.loader import parse_pack

from . import fixtures_cbom as fx
from .conftest import ROOT


@pytest.mark.parametrize(
    ("name", "family", "extra"),
    [
        ("SHA-384", "sha2", {"digest_bits": 384}),
        ("SHA-256", "sha2", {}),
        ("SHA3-256", "sha3", {}),
        ("rsa-sha2-512", "rsa", {}),
        ("SHA256withRSA", "rsa", {}),
        ("AES-256-GCM", "aes", {"key_bits": 256}),
        ("3des-cbc", "3des", {}),
        ("ML-KEM-768", "ml-kem", {}),
        ("ssh-ed25519", "eddsa", {}),
        ("chacha20-poly1305@openssh.com", "chacha20-poly1305", {}),
        ("diffie-hellman-group14-sha256", "dh", {}),
        ("ecdh-sha2-nistp384", "ecdh", {}),
    ],
)
def test_identify(name, family, extra):
    a = identify(name)
    assert a["family"] == family, a
    for k, v in extra.items():
        assert a.get(k) == v, a


def test_sha384_is_not_sha3():
    assert identify("SHA-384")["family"] == "sha2"
    assert identify("sha-384")["aaca"] is True


def test_curves():
    assert normalise_curve("secp384r1") == normalise_curve("NIST P-384")
    assert curve_bits(normalise_curve("secp384r1")) == 384
    assert normalise_curve("not-a-curve") is None


def test_parse_rejects_non_cbom():
    for bad in ({}, {"bomFormat": "SPDX"}, {"bomFormat": "CycloneDX", "specVersion": "1.2"}):
        with pytest.raises(CbomError):
            parse_cbom(bad)
    with pytest.raises(CbomError):
        parse_cbom({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": {}})


def test_load_cbom_errors(tmp_path: Path):
    with pytest.raises(CbomError):
        load_cbom(tmp_path / "missing.json")
    p = tmp_path / "x.json"
    p.write_text("[")
    with pytest.raises(CbomError):
        load_cbom(p)


@pytest.mark.parametrize("spec", ["1.5", "1.6", "1.7"])
def test_parse_spec_versions(spec):
    cbom = parse_cbom(fx.bom(fx.compliant_secret()["components"], spec))
    assert cbom.assets
    assert any(a.asset_type == "protocol" for a in cbom.assets)


def test_line_numbers_from_source(tmp_path: Path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps(fx.legacy_weak(), indent=2))
    cbom = load_cbom(p)
    assert all(a.line for a in cbom.assets)


def test_non_crypto_components_are_counted():
    doc = fx.legacy_weak()
    before = parse_cbom(doc).other_components
    doc["components"].append({"type": "library", "name": "left-pad", "version": "1"})
    assert parse_cbom(doc).other_components == before + 1


def test_rule_pack_validation(tmp_path: Path):
    good = yaml.safe_load((ROOT / "src/ismkit/data/rules/crypto.yaml").read_text())
    parse_pack(good)
    for broken in (
        {},
        {"pack": good["pack"], "rules": [{"id": ""}]},
        {"pack": good["pack"], "rules": [{"id": "a", "subject": "nonsense", "control": "ism-1"}]},
        {"pack": good["pack"], "rules": [{"id": "a", "subject": "algorithm", "control": "x"}]},
        {"pack": good["pack"], "rules": [{"id": "a", "subject": "algorithm", "control": "ism-1"}]},
    ):
        with pytest.raises(RulePackError):
            parse_pack(broken)
    with pytest.raises(RulePackError):
        load_pack(tmp_path / "nope.yaml")
