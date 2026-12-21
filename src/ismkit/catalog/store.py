"""Fetching, verifying and caching ISM OSCAL releases.

Source of truth: the ASD/ACSC mirror ``AustralianCyberSecurityCentre/ism-oscal`` on GitHub
(https://www.cyber.gov.au/ism/oscal links to it). Files are fetched from a *commit-pinned* raw
URL, never from a moving branch, and verified before they are cached:

1. against the sha256 recorded in the shipped ``releases.json`` manifest when the release is
   known to this version of ismkit; otherwise
2. against the git blob hashes GitHub reports for the release commit (independent of the CDN
   that served the bytes); otherwise the fetch fails unless ``allow_unverified`` is set.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Protocol

from ismkit import __version__
from ismkit.catalog.oscal import (
    CATALOG_FILE,
    Catalog,
    CatalogError,
    load_catalog,
    parse_catalog,
    profile_filename,
)
from ismkit.model import Classification

REPO = "AustralianCyberSecurityCentre/ism-oscal"
API = f"https://api.github.com/repos/{REPO}"
RAW = f"https://raw.githubusercontent.com/{REPO}"
MIN_CONTROLS = 500
MIN_CRYPTO_CONTROLS = 20
CRYPTO_CHAPTER = "Guidelines for cryptography"


class FetchError(Exception):
    """Network, integrity or validation failure while obtaining a release."""


class Transport(Protocol):
    def get(self, url: str) -> bytes: ...


class UrllibTransport:
    """HTTPS-only transport. Uses ``GITHUB_TOKEN`` for API rate limits when set."""

    def __init__(self, timeout: float = 60.0) -> None:
        self.timeout = timeout

    def get(self, url: str) -> bytes:
        if not url.startswith("https://"):
            raise FetchError(f"refusing non-HTTPS URL {url}")
        headers = {"User-Agent": f"ismkit/{__version__}", "Accept": "application/vnd.github+json"}
        token = os.environ.get("GITHUB_TOKEN")
        if token and url.startswith("https://api.github.com/"):
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)  # noqa: S310 - https enforced above
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                data: bytes = resp.read()
                return data
        except (urllib.error.URLError, TimeoutError) as exc:
            raise FetchError(f"GET {url} failed: {exc}") from exc


@dataclass(frozen=True, order=True)
class ReleaseRef:
    sort_key: tuple[int, ...]
    tag: str
    published: str = ""

    @property
    def version(self) -> str:
        return self.tag.lstrip("v")


def version_key(tag: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", tag)
    return tuple(int(n) for n in nums)


def cache_root() -> Path:
    env = os.environ.get("ISMKIT_CACHE")
    if env:
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "ismkit" / "catalogs"


def release_files() -> list[str]:
    return [CATALOG_FILE, *(profile_filename(c) for c in Classification)]


def shipped_manifest() -> dict[str, Any]:
    text = resources.files("ismkit").joinpath("data/releases.json").read_text("utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def list_remote_releases(transport: Transport) -> list[ReleaseRef]:
    try:
        raw = json.loads(transport.get(f"{API}/releases?per_page=100"))
    except json.JSONDecodeError as exc:
        raise FetchError("GitHub releases response was not JSON") from exc
    out = [
        ReleaseRef(version_key(r["tag_name"]), r["tag_name"], str(r.get("published_at", "")))
        for r in raw
        if not r.get("prerelease") and not r.get("draft") and re.search(r"\d", r["tag_name"])
    ]
    return sorted(out)


def latest_remote(transport: Transport) -> ReleaseRef:
    releases = list_remote_releases(transport)
    if not releases:
        raise FetchError("no releases found upstream")
    return releases[-1]


def _commit_for_tag(transport: Transport, tag: str) -> str:
    ref = json.loads(transport.get(f"{API}/git/ref/tags/{tag}"))
    obj = ref["object"]
    if obj["type"] == "tag":  # annotated tag: dereference
        obj = json.loads(transport.get(obj["url"]))["object"]
    return str(obj["sha"])


def _tree_blobs(transport: Transport, commit: str) -> dict[str, str]:
    tree = json.loads(transport.get(f"{API}/git/trees/{commit}"))
    return {e["path"]: e["sha"] for e in tree.get("tree", []) if e.get("type") == "blob"}


def validate_release(catalog: Catalog) -> None:
    """Sanity checks that a downloaded release is a plausible ISM catalog."""
    if len(catalog.controls) < MIN_CONTROLS:
        raise FetchError(f"only {len(catalog.controls)} controls; expected at least {MIN_CONTROLS}")
    crypto = catalog.chapter_controls(CRYPTO_CHAPTER)
    if len(crypto) < MIN_CRYPTO_CONTROLS:
        raise FetchError(f"cryptography chapter has only {len(crypto)} controls")
    for cls, ids in catalog.baselines.items():
        unknown = ids - set(catalog.controls)
        if unknown:
            raise FetchError(f"{cls.label} baseline references {len(unknown)} unknown controls")


def fetch_release(
    tag: str,
    *,
    transport: Transport | None = None,
    root: Path | None = None,
    allow_unverified: bool = False,
    force: bool = False,
) -> Path:
    """Download, verify and cache one release. Returns the cache directory."""
    transport = transport or UrllibTransport()
    root = root or cache_root()
    dest = root / tag
    if (dest / "manifest.json").is_file() and not force:
        return dest
    known = shipped_manifest().get("releases", {}).get(tag)
    commit = known["commit"] if known else _commit_for_tag(transport, tag)
    blobs: dict[str, str] | None = None
    blobs_failed = False
    staged = Path(tempfile.mkdtemp(prefix=f"ismkit-{tag}-"))
    try:
        sums: dict[str, str] = {}
        verified_by = "shipped-manifest" if known else "git-tree"
        for name in release_files():
            data = transport.get(f"{RAW}/{commit}/{name}")
            sha = hashlib.sha256(data).hexdigest()
            if known:
                if known["files"].get(name) != sha:
                    raise FetchError(f"{tag}/{name}: sha256 does not match the shipped manifest")
            else:
                if blobs is None and not blobs_failed:
                    try:
                        blobs = _tree_blobs(transport, commit)
                    except (FetchError, KeyError, json.JSONDecodeError):
                        blobs_failed = True
                if blobs is not None:
                    if blobs.get(name) != git_blob_sha1(data):
                        raise FetchError(f"{tag}/{name}: git blob hash mismatch")
                elif allow_unverified:
                    verified_by = "unverified"
                else:
                    raise FetchError(
                        f"cannot verify {tag}/{name}: unknown release and the GitHub tree "
                        "listing is unavailable (use --allow-unverified to override)"
                    )
            sums[name] = sha
            (staged / name).write_bytes(data)
        validate_release(load_catalog(staged))
        (staged / "manifest.json").write_text(
            json.dumps(
                {"tag": tag, "commit": commit, "sha256": sums, "verified_by": verified_by}, indent=2
            )
            + "\n",
            encoding="utf-8",
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            shutil.rmtree(dest)
        shutil.move(str(staged), dest)
        return dest
    except CatalogError as exc:
        raise FetchError(f"{tag}: {exc}") from exc
    finally:
        shutil.rmtree(staged, ignore_errors=True)


def cached_releases(root: Path | None = None) -> list[ReleaseRef]:
    root = root or cache_root()
    if not root.is_dir():
        return []
    out = [
        ReleaseRef(version_key(p.name), p.name)
        for p in root.iterdir()
        if (p / "manifest.json").is_file()
    ]
    return sorted(out)


def resolve_catalog_dir(
    spec: str | None, *, root: Path | None = None, transport: Transport | None = None
) -> Path:
    """Turn ``--ism-release`` / ``--catalog-dir`` input into a directory of release files.

    ``spec`` may be an existing directory (offline use), a tag/version already cached, or
    ``None`` for the newest cached release. Nothing is downloaded implicitly.
    """
    if spec and Path(spec).is_dir():
        return Path(spec)
    root = root or cache_root()
    have = cached_releases(root)
    if spec:
        for ref in have:
            if spec in (ref.tag, ref.version):
                return root / ref.tag
        raise FetchError(f"release {spec!r} is not cached; run `ismkit catalog fetch {spec}`")
    if not have:
        raise FetchError("no cached ISM release; run `ismkit catalog fetch` first")
    return root / have[-1].tag


@dataclass
class UpdateStatus:
    cached: ReleaseRef | None
    latest: ReleaseRef
    newer: bool


def check_update(*, transport: Transport | None = None, root: Path | None = None) -> UpdateStatus:
    transport = transport or UrllibTransport()
    have = cached_releases(root)
    latest = latest_remote(transport)
    cached = have[-1] if have else None
    return UpdateStatus(cached, latest, cached is None or latest.sort_key > cached.sort_key)


def load_cached(spec: str | None, *, root: Path | None = None) -> Catalog:
    return load_catalog(resolve_catalog_dir(spec, root=root))


__all__ = [
    "FetchError",
    "ReleaseRef",
    "Transport",
    "UpdateStatus",
    "UrllibTransport",
    "cached_releases",
    "check_update",
    "fetch_release",
    "latest_remote",
    "list_remote_releases",
    "load_cached",
    "parse_catalog",
    "resolve_catalog_dir",
    "validate_release",
]
