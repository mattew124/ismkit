from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from ismkit.report import EXTENSIONS, WRITERS, render

from .conftest import ROOT, run_assess


@pytest.fixture(scope="module")
def mixed(catalog, pack):  # type: ignore[no-untyped-def]
    return run_assess(ROOT / "examples" / "small-office.cbom.json", "SECRET", catalog, pack)


def test_oscal_assessment_results_validates(mixed):
    raw = (ROOT / "tests/data/oscal_assessment-results_schema.json").read_text()
    # Python's re has no Unicode property classes; substitute equivalents.
    raw = raw.replace(r"\\p{L}", r"[^\\W\\d_]").replace(r"\\p{N}", r"\\d")
    schema = json.loads(raw)
    doc = json.loads(render(mixed, "oscal-ar"))
    jsonschema.validate(doc, schema)
    ar = doc["assessment-results"]
    assert ar["results"][0]["findings"]
    states = {f["target"]["status"]["state"] for f in ar["results"][0]["findings"]}
    assert states <= {"satisfied", "not-satisfied"}


def test_oscal_is_deterministic(mixed):
    assert render(mixed, "oscal-ar") == render(mixed, "oscal-ar")


def test_sarif_shape(mixed):
    doc = json.loads(render(mixed, "sarif"))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "ismkit"
    assert run["results"]
    assert all(r["level"] in {"error", "warning", "note"} for r in run["results"])


def test_json_has_schema_marker(mixed):
    doc = json.loads(render(mixed, "json"))
    assert doc["schema"] == "ismkit.assessment/1"
    assert doc["summary"]["not-satisfied"] == mixed.counts()["not-satisfied"]


def test_html_escapes_and_has_disclaimer(mixed):
    html = render(mixed, "html")
    assert html.startswith("<!DOCTYPE html>")
    assert "not an accreditation" in html
    assert "<script" not in html


def test_html_escapes_hostile_names(catalog, pack, tmp_path: Path):
    from ismkit.assess import assess_cbom
    from ismkit.model import Classification

    from . import fixtures_cbom as fx
    from .conftest import load

    doc = fx.legacy_weak()
    doc["components"][0]["components"][0]["name"] = "<script>alert(1)</script>"
    p = tmp_path / "x.json"
    p.write_text(json.dumps(doc))
    html = render(assess_cbom(load(p), catalog, pack, Classification.S), "html")
    assert "<script>alert" not in html


def test_every_format_has_an_extension():
    assert set(WRITERS) == set(EXTENSIONS)


def test_unknown_format_rejected(mixed):
    with pytest.raises(ValueError):
        render(mixed, "pdf")
