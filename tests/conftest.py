from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from ismkit.catalog.oscal import Catalog, load_catalog
from ismkit.cbom import Cbom, parse_cbom
from ismkit.rules import RulePack, load_builtin_pack

from . import fixtures_cbom as fx

ROOT = Path(__file__).resolve().parents[1]
CATALOG_DIR = ROOT / "tests" / "data" / "catalog"
GOLDEN = ROOT / "tests" / "golden"
AS_OF = dt.date(2026, 12, 21)


@pytest.fixture(scope="session")
def catalog() -> Catalog:
    return load_catalog(CATALOG_DIR)


@pytest.fixture(scope="session")
def pack() -> RulePack:
    return load_builtin_pack()


@pytest.fixture(scope="session")
def example_path() -> Path:
    return ROOT / "examples" / "small-office.cbom.json"


@pytest.fixture
def cbom_files(tmp_path: Path) -> dict[str, Path]:
    out = {}
    for name, doc in {"compliant": fx.compliant_secret(), "legacy": fx.legacy_weak()}.items():
        p = tmp_path / f"{name}.cbom.json"
        p.write_text(json.dumps(doc), "utf-8")
        out[name] = p
    out["mixed"] = ROOT / "examples" / "small-office.cbom.json"
    return out


def load(path: Path) -> Cbom:
    return parse_cbom(json.loads(path.read_text("utf-8")))


def run_assess(cbom_path: Path, classification: str, catalog: Catalog, pack: RulePack):  # type: ignore[no-untyped-def]
    from ismkit.assess import assess_cbom
    from ismkit.model import Classification

    return assess_cbom(
        load(cbom_path), catalog, pack, Classification.parse(classification), as_of=AS_OF
    )
