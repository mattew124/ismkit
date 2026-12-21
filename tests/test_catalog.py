from __future__ import annotations

import json
from pathlib import Path

import pytest

from ismkit.catalog.diff import diff_catalogs
from ismkit.catalog.oscal import (
    CatalogError,
    load_catalog,
    parse_catalog,
    parse_profile,
    profile_filename,
)
from ismkit.model import Classification

from .conftest import CATALOG_DIR


def test_fixture_catalog_parses(catalog):
    assert catalog.version == "2026.12.18"
    assert catalog.oscal_version.startswith("1.")
    assert "ism-0471" in catalog.controls
    assert catalog.controls["ism-0471"].statement.startswith("Only AACAs")
    assert len(catalog.chapter_controls("Guidelines for cryptography")) >= 60


def test_baselines_follow_applicability(catalog):
    secret = catalog.baseline(Classification.S)
    assert "ism-0460" in secret  # HACE for media: SECRET and above
    assert "ism-0460" not in catalog.baseline(Classification.P)
    for cls in Classification:
        ids = catalog.baseline(cls)
        assert ids <= set(catalog.controls)


def test_baseline_falls_back_to_applicability(tmp_path: Path, catalog):
    (tmp_path / "ISM_catalog.json").write_text((CATALOG_DIR / "ISM_catalog.json").read_text())
    cat = load_catalog(tmp_path)
    assert not cat.baselines
    assert cat.baseline(Classification.S) == catalog.baseline(Classification.S)


@pytest.mark.parametrize("bad", [{}, {"catalog": {}}, {"catalog": {"metadata": {}, "groups": []}}])
def test_parse_catalog_rejects_garbage(bad):
    with pytest.raises(CatalogError):
        parse_catalog(bad)


@pytest.mark.parametrize("bad", [{}, {"profile": {"imports": []}}])
def test_parse_profile_rejects_garbage(bad):
    with pytest.raises(CatalogError):
        parse_profile(bad)


def test_load_catalog_errors(tmp_path: Path):
    with pytest.raises(CatalogError):
        load_catalog(tmp_path)
    (tmp_path / "ISM_catalog.json").write_text("{not json")
    with pytest.raises(CatalogError):
        load_catalog(tmp_path)


def test_profile_filename():
    assert profile_filename(Classification.TS) == "ISM_TOP_SECRET-baseline_profile.json"


def test_classification_parse():
    assert Classification.parse("secret") is Classification.S
    assert Classification.parse("OFFICIAL:Sensitive") is Classification.OS
    assert Classification.parse("top-secret") is Classification.TS
    with pytest.raises(ValueError):
        Classification.parse("banana")


def test_diff_detects_changes(catalog, tmp_path: Path):
    raw = json.loads((CATALOG_DIR / "ISM_catalog.json").read_text())

    def walk(groups):
        for g in groups:
            yield from g.get("controls", [])
            yield from walk(g.get("groups", []))

    controls = list(walk(raw["catalog"]["groups"]))
    for c in controls:
        if c["id"] == "ism-0471":
            c["parts"][0]["prose"] += " Extra."
    new = parse_catalog(raw)
    chapters = ["Guidelines for cryptography"]
    d = diff_catalogs(catalog, new, chapters=chapters, extra_ids=[])
    assert d.changed
    assert [c.id for c in d.modified] == ["ism-0471"]
    assert "ism-0471" in d.to_markdown()
    assert d.to_dict()["modified"]
    same = diff_catalogs(catalog, catalog, chapters=chapters, extra_ids=[])
    assert not same.changed
    assert "No changes" in same.to_markdown()
