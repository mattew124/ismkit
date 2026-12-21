from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from ismkit.catalog import store

from .conftest import CATALOG_DIR

COMMIT = "a" * 40


class FakeTransport:
    """Serves the trimmed fixture as if it were the upstream repository."""

    def __init__(self, tags=("v2030.01.1", "v2030.04.2"), tamper=False, tree=True):
        self.tags, self.tamper, self.tree = tags, tamper, tree
        self.calls: list[str] = []

    def get(self, url: str) -> bytes:
        self.calls.append(url)
        if url.endswith("/releases?per_page=100"):
            return json.dumps(
                [{"tag_name": t, "published_at": "2026-01-01"} for t in self.tags]
                + [{"tag_name": "v9.9", "prerelease": True}]
            ).encode()
        if "/git/ref/tags/" in url:
            return json.dumps({"object": {"type": "commit", "sha": COMMIT}}).encode()
        if "/git/trees/" in url:
            if not self.tree:
                raise store.FetchError("tree unavailable")
            return json.dumps(
                {
                    "tree": [
                        {"path": p.name, "type": "blob", "sha": store.git_blob_sha1(p.read_bytes())}
                        for p in CATALOG_DIR.glob("*.json")
                    ]
                }
            ).encode()
        name = url.rsplit("/", 1)[1]
        data = (CATALOG_DIR / name).read_bytes()
        return data + b" " if self.tamper else data


@pytest.fixture(autouse=True)
def small_thresholds(monkeypatch):
    monkeypatch.setattr(store, "MIN_CONTROLS", 50)
    monkeypatch.setattr(store, "MIN_CRYPTO_CONTROLS", 20)


def test_version_key_orders_irregular_tags():
    assert store.version_key("v2026.09.4") < store.version_key("v2026.12.18")
    assert store.version_key("v2026.06.18") < store.version_key("v2026.09.4")


def test_latest_remote_skips_prereleases():
    assert store.latest_remote(FakeTransport()).tag == "v2030.04.2"


def test_latest_remote_empty():
    with pytest.raises(store.FetchError):
        store.latest_remote(FakeTransport(tags=()))


def test_fetch_verifies_against_git_tree(tmp_path: Path):
    dest = store.fetch_release("v2030.01.1", transport=FakeTransport(), root=tmp_path)
    manifest = json.loads((dest / "manifest.json").read_text())
    assert manifest["verified_by"] == "git-tree"
    assert (dest / "ISM_catalog.json").is_file()
    again = FakeTransport()
    assert store.fetch_release("v2030.01.1", transport=again, root=tmp_path) == dest
    assert not again.calls  # cached


def test_fetch_rejects_tampering(tmp_path: Path):
    with pytest.raises(store.FetchError, match="mismatch"):
        store.fetch_release("v2030.01.1", transport=FakeTransport(tamper=True), root=tmp_path)
    assert not (tmp_path / "v2030.01.1").exists()


def test_fetch_unverifiable_needs_opt_in(tmp_path: Path):
    t = FakeTransport(tree=False)
    with pytest.raises(store.FetchError, match="cannot verify"):
        store.fetch_release("v2030.01.1", transport=t, root=tmp_path)
    dest = store.fetch_release(
        "v2030.01.1", transport=FakeTransport(tree=False), root=tmp_path, allow_unverified=True
    )
    assert json.loads((dest / "manifest.json").read_text())["verified_by"] == "unverified"


def test_fetch_uses_shipped_manifest(tmp_path: Path, monkeypatch):
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in CATALOG_DIR.glob("*.json")}
    monkeypatch.setattr(
        store, "shipped_manifest", lambda: {"releases": {"v1": {"commit": COMMIT, "files": files}}}
    )
    t = FakeTransport()
    dest = store.fetch_release("v1", transport=t, root=tmp_path)
    assert json.loads((dest / "manifest.json").read_text())["verified_by"] == "shipped-manifest"
    assert not any("/git/" in c for c in t.calls)
    with pytest.raises(store.FetchError, match="shipped manifest"):
        store.fetch_release("v1", transport=FakeTransport(tamper=True), root=tmp_path, force=True)


def test_implausible_release_rejected(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(store, "MIN_CONTROLS", 100000)
    with pytest.raises(store.FetchError, match="controls"):
        store.fetch_release("v2030.01.1", transport=FakeTransport(), root=tmp_path)


def test_cached_and_resolve(tmp_path: Path):
    with pytest.raises(store.FetchError, match="no cached"):
        store.resolve_catalog_dir(None, root=tmp_path)
    store.fetch_release("v2030.01.1", transport=FakeTransport(), root=tmp_path)
    store.fetch_release("v2030.04.2", transport=FakeTransport(), root=tmp_path)
    assert [r.tag for r in store.cached_releases(tmp_path)] == ["v2030.01.1", "v2030.04.2"]
    assert store.resolve_catalog_dir(None, root=tmp_path).name == "v2030.04.2"
    assert store.resolve_catalog_dir("2030.01.1", root=tmp_path).name == "v2030.01.1"
    with pytest.raises(store.FetchError):
        store.resolve_catalog_dir("1999.01", root=tmp_path)
    assert store.load_cached("2030.01.1", root=tmp_path).version == "2026.12.18"


def test_check_update(tmp_path: Path):
    t = FakeTransport()
    assert store.check_update(transport=t, root=tmp_path).newer
    store.fetch_release("v2030.04.2", transport=t, root=tmp_path)
    assert not store.check_update(transport=t, root=tmp_path).newer


def test_cache_root_env(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("ISMKIT_CACHE", str(tmp_path))
    assert store.cache_root() == tmp_path
    monkeypatch.delenv("ISMKIT_CACHE")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert store.cache_root() == tmp_path / "ismkit" / "catalogs"


def test_urllib_transport_refuses_non_https():
    with pytest.raises(store.FetchError):
        store.UrllibTransport().get("http://example.invalid/x")
    with pytest.raises(store.FetchError):
        store.UrllibTransport().get("file:///etc/passwd")
