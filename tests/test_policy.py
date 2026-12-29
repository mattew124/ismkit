"""Organisation policy: requirements stricter than the ISM, in the rule pack format (--policy)."""

import json
from pathlib import Path

import pytest
import yaml

from ismkit.rules.loader import RulePackError
from ismkit.rules.policy import load_policy

EXAMPLE = Path(__file__).resolve().parent.parent / "examples/policy-symmetric-256.yaml"


def _write(tmp_path, outcome):
    pack = yaml.safe_load(EXAMPLE.read_text())
    pack["rules"][0]["cases"][0]["outcome"] = outcome
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(pack))
    return p


@pytest.mark.parametrize("outcome", ["approved", "approved-with-conditions", "not-applicable"])
def test_a_policy_can_only_tighten(tmp_path, outcome):
    with pytest.raises(RulePackError, match="tighten"):
        load_policy(_write(tmp_path, outcome))


def test_example_loads():
    pack = load_policy(EXAMPLE)
    assert pack.id == "symmetric-256"
    assert {r.id for r in pack.rules} >= {"aes-algorithm", "aes-in-suite"}


def _assess(path, catalog, pack, policies, classification="SECRET"):
    from ismkit.assess import assess_cbom
    from ismkit.model import Classification

    from .conftest import AS_OF, load

    return assess_cbom(
        load(path),
        catalog,
        pack,
        Classification.parse(classification),
        as_of=AS_OF,
        policies=policies,
    )


def _aes128_cbom(tmp_path):
    from . import fixtures_cbom as fx

    assets = [
        fx.gen.algo("aes128", "AES-128-GCM", "ae", parameterSetIdentifier="128", mode="gcm"),
        fx.gen.protocol(
            "tls13",
            "TLS 1.3",
            "tls",
            "1.3",
            suites=[fx.gen.suite("TLS_AES_128_GCM_SHA256", "aes128")],
        ),
    ]
    p = tmp_path / "a.cbom.json"
    p.write_text(json.dumps(fx.bom([fx.gen.holder("app", "application", "a", "1", assets)])))
    return p


@pytest.mark.parametrize("classification", ["NC", "SECRET"])
def test_aes128_passes_the_ism_and_fails_the_policy(tmp_path, catalog, pack, classification):
    path = _aes128_cbom(tmp_path)
    plain = _assess(path, catalog, pack, None, classification)
    strict = _assess(path, catalog, pack, [load_policy(EXAMPLE)], classification)
    ism = {c.control_id: c.status.value for c in plain.controls}
    assert ism.get("ism-1769", "not-applicable") != "not-satisfied"
    control = next(c for c in strict.controls if c.control_id == "ism-1769")
    assert control.status.value == "not-satisfied"
    rules = {f.rule_id for f in control.findings}
    assert "policy.symmetric-256.aes-algorithm" in rules
    assert "policy.symmetric-256.aes-in-suite" in rules
    assert "symmetric-256 1" in strict.rule_packs


def test_cli_policy(tmp_path, capsys):
    from ismkit import cli

    from .conftest import CATALOG_DIR

    argv = ["cbom", "assess", "--cbom", str(_aes128_cbom(tmp_path)), "--classification", "SECRET"]
    argv += ["--catalog-dir", str(CATALOG_DIR), "--format", "json"]
    cli.main([*argv, "--policy", str(EXAMPLE)])
    assert "Stricter than the ISM" in capsys.readouterr().out
