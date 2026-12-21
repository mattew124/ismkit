"""Opt-in test against the real upstream repository: ``ISMKIT_LIVE=1 pytest -m live``."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ismkit.catalog import store
from ismkit.catalog.oscal import load_catalog
from ismkit.rules import load_builtin_pack
from ismkit.rules.review import check_pack

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(os.environ.get("ISMKIT_LIVE") != "1", reason="set ISMKIT_LIVE=1 to run"),
]


def test_latest_upstream_release_parses_and_matches_rules(tmp_path: Path):
    latest = store.latest_remote(store.UrllibTransport())
    dest = store.fetch_release(latest.tag, root=tmp_path, allow_unverified=True)
    catalog = load_catalog(dest)
    assert len(catalog.controls) > store.MIN_CONTROLS
    # Informational: a new release may legitimately need a rule review.
    problems = check_pack(load_builtin_pack(), catalog)
    print(f"{latest.tag}: {len(problems)} rule pack problem(s)")
