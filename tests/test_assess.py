from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from ismkit.model import Status
from ismkit.report import render

from .conftest import GOLDEN, run_assess

CASES = [("compliant", "SECRET"), ("legacy", "SECRET"), ("mixed", "SECRET"), ("mixed", "PROTECTED")]


def _status(a, control: str) -> Status:
    return next(c.status for c in a.controls if c.control_id == control)


def test_compliant_secret_has_no_failures(cbom_files, catalog, pack):
    a = run_assess(cbom_files["compliant"], "SECRET", catalog, pack)
    assert a.counts()["not-satisfied"] == 0
    assert a.counts()["satisfied"] > 10
    assert not a.warnings


def test_legacy_fails_the_basics(cbom_files, catalog, pack):
    a = run_assess(cbom_files["legacy"], "SECRET", catalog, pack)
    assert _status(a, "ism-0471") is Status.NOT_SATISFIED
    assert _status(a, "ism-1139") is Status.NOT_SATISFIED
    assert _status(a, "ism-1765") is Status.NOT_SATISFIED


def test_unknown_algorithm_is_manual_review_never_a_pass(cbom_files, catalog, pack):
    a = run_assess(cbom_files["legacy"], "SECRET", catalog, pack)
    ctl = next(c for c in a.controls if c.control_id == "ism-0471")
    unknown = [f for f in ctl.findings if f.evidence.name == "FrobnicateX-9000"]
    assert unknown
    assert all(f.status is Status.MANUAL_REVIEW for f in unknown)


def test_secret_is_stricter_than_protected(cbom_files, catalog, pack):
    s = run_assess(cbom_files["mixed"], "SECRET", catalog, pack)
    p = run_assess(cbom_files["mixed"], "PROTECTED", catalog, pack)
    assert s.counts()["not-satisfied"] > p.counts()["not-satisfied"]
    assert _status(s, "ism-1761") is Status.NOT_SATISFIED
    assert (
        "ism-1761" not in {c.control_id for c in p.controls}
        or _status(p, "ism-1761") is not Status.NOT_SATISFIED
    )


def test_hace_is_secret_and_above_only(cbom_files, catalog, pack):
    s = run_assess(cbom_files["mixed"], "SECRET", catalog, pack)
    p = run_assess(cbom_files["mixed"], "PROTECTED", catalog, pack)
    ids_s = {c.control_id for c in s.controls}
    ids_p = {c.control_id for c in p.controls}
    assert "ism-1802" in ids_s
    assert "ism-1802" not in ids_p


def test_sunset_advisory_before_and_failure_after(cbom_files, catalog, pack):
    import datetime as dt

    from ismkit.assess import assess_cbom
    from ismkit.model import Classification

    from .conftest import load

    cbom = load(cbom_files["compliant"])
    before = assess_cbom(cbom, catalog, pack, Classification.P, as_of=dt.date(2026, 12, 21))
    after = assess_cbom(cbom, catalog, pack, Classification.P, as_of=dt.date(2031, 1, 1))
    adv_before = [a for c in before.controls for f in c.findings for a in f.advisories]
    assert adv_before and any("2030" in a for a in adv_before)
    assert after.counts()["not-satisfied"] > before.counts()["not-satisfied"]


def test_empty_cbom_warns(tmp_path, catalog, pack):
    from .conftest import load

    p = tmp_path / "empty.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}))
    from ismkit.assess import assess_cbom
    from ismkit.model import Classification

    a = assess_cbom(load(p), catalog, pack, Classification.S)
    assert any("no cryptographic assets" in w for w in a.warnings)


def test_newer_catalog_warns(cbom_files, catalog, pack):
    import dataclasses

    newer = dataclasses.replace(catalog, version="2027.03.01")
    from ismkit.assess import assess_cbom
    from ismkit.model import Classification

    from .conftest import load

    a = assess_cbom(load(cbom_files["compliant"]), newer, pack, Classification.S)
    assert any("newer" in w.lower() for w in a.warnings)


@pytest.mark.parametrize(("name", "cls"), CASES)
def test_golden_json(name, cls, cbom_files, catalog, pack):
    a = run_assess(cbom_files[name], cls, catalog, pack)
    text = render(a, "json")
    path: Path = GOLDEN / f"{name}.{cls}.json"
    if os.environ.get("UPDATE_GOLDEN"):
        path.write_text(text, "utf-8")
    assert text == path.read_text("utf-8")


@pytest.mark.parametrize(("name", "cls"), CASES)
def test_golden_markdown(name, cls, cbom_files, catalog, pack):
    a = run_assess(cbom_files[name], cls, catalog, pack)
    text = render(a, "markdown")
    path: Path = GOLDEN / f"{name}.{cls}.md"
    if os.environ.get("UPDATE_GOLDEN"):
        path.write_text(text, "utf-8")
    assert text == path.read_text("utf-8")
