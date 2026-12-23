"""``ismkit kmp``: init, build and check a key management plan."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import Any

from ismkit.accept import Entry, load_register
from ismkit.catalog import store
from ismkit.catalog.oscal import load_catalog
from ismkit.cbom import parse_cbom
from ismkit.kmp.build import Inputs, build_document, sha256
from ismkit.kmp.doc import Document
from ismkit.kmp.profile import ProfileError, load_profile
from ismkit.kmp.render import DocxUnavailableError, render_docx, render_html, render_markdown
from ismkit.kmp.safety import check_cbom
from ismkit.kmp.skeleton import render_skeleton

FORMATS = ("markdown", "html", "docx")
EXT = {"markdown": "md", "html": "html", "docx": "docx"}
ASSESSMENT_SCHEMA = "ismkit.assessment/1"


class KmpError(Exception):
    """A user-facing error from the kmp commands."""


def _load_cbom(path: Path) -> tuple[Any, bytes]:
    try:
        raw = path.read_bytes()
        data = json.loads(raw)
    except OSError as exc:
        raise KmpError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise KmpError(f"{path} is not valid JSON: {exc}") from exc
    check_cbom(data, f"CBOM {path.name}")
    return parse_cbom(data, source_text=raw.decode("utf-8"), source_path=path.name), raw


def _generated_at(arg: str | None) -> str:
    if arg:
        return arg
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    now = (
        dt.datetime.fromtimestamp(int(epoch), dt.UTC)
        if epoch and epoch.isdigit()
        else dt.datetime.now(dt.UTC)
    )
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def _inputs(args: argparse.Namespace) -> Inputs:
    cbom, cbom_bytes = _load_cbom(Path(args.cbom))
    profile_path = Path(args.profile)
    profile, profile_bytes = load_profile(profile_path)
    if args.catalog_dir:
        cat_dir = Path(args.catalog_dir)
    else:
        cat_dir = store.resolve_catalog_dir(args.ism_release)
    catalog = load_catalog(cat_dir)
    cat_sha = sha256((cat_dir / "ISM_catalog.json").read_bytes())
    as_of = dt.date.fromisoformat(args.as_of) if args.as_of else dt.date.today()
    assessment: dict[str, Any] | None = None
    assessment_bytes = b""
    if args.assessment:
        ap = Path(args.assessment)
        try:
            assessment_bytes = ap.read_bytes()
            assessment = json.loads(assessment_bytes)
        except (OSError, json.JSONDecodeError) as exc:
            raise KmpError(f"cannot read assessment {ap}: {exc}") from exc
        if not isinstance(assessment, dict) or assessment.get("schema") != ASSESSMENT_SCHEMA:
            raise KmpError(
                f"{ap} is not an ismkit JSON assessment ({ASSESSMENT_SCHEMA}); create one with "
                "'ismkit cbom assess --format json'"
            )
    entries: list[Entry] = []
    hashes: list[tuple[str, str]] = []
    paths = [Path(p) for p in args.accept or []] + [
        (profile_path.parent / p) for p in profile.risk_acceptances
    ]
    for rp in paths:
        try:
            hashes.append((rp.name, sha256(rp.read_bytes())))
        except OSError as exc:
            raise KmpError(f"cannot read risk register {rp}: {exc}") from exc
        entries += load_register(rp)
    generated = _generated_at(args.generated_at)
    invocation = (
        f"ismkit kmp build --cbom {Path(args.cbom).name} --profile {profile_path.name}"
        + (f" --assessment {Path(args.assessment).name}" if args.assessment else "")
        + "".join(f" --accept {Path(p).name}" for p in args.accept or [])
        + f" --ism-release {catalog.version} --as-of {as_of} --generated-at {generated}"
    )
    return Inputs(
        cbom=cbom,
        cbom_bytes=cbom_bytes,
        cbom_name=Path(args.cbom).name,
        profile=profile,
        profile_bytes=profile_bytes,
        profile_name=profile_path.name,
        catalog=catalog,
        catalog_sha256=cat_sha,
        as_of=as_of,
        generated_at=generated,
        assessment=assessment,
        assessment_bytes=assessment_bytes,
        acceptances=entries,
        acceptance_hashes=hashes,
        invocation=invocation,
    )


def _summary(doc: Document) -> str:
    return (
        f"{len(doc.gaps)} gap(s), {len(doc.unmapped)} unmapped key asset(s), "
        f"{len(doc.expired_reviews)} expired review(s)"
    )


def _write(doc: Document, formats: list[str], out_dir: Path | None, out: Path | None) -> None:
    if out_dir is None and out is None:
        if formats != ["markdown"]:
            raise KmpError("html and docx output need --output-dir (or --output for one format)")
        sys.stdout.write(render_markdown(doc))
        return
    targets: list[tuple[str, Path]] = []
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        targets = [(f, out_dir / f"key-management-plan.{EXT[f]}") for f in formats]
    elif out is not None:
        if len(formats) != 1:
            raise KmpError("several --format values need --output-dir")
        targets = [(formats[0], out)]
    for fmt, path in targets:
        try:
            if fmt == "docx":
                render_docx(doc, path)
            else:
                text = render_markdown(doc) if fmt == "markdown" else render_html(doc)
                path.write_text(text, encoding="utf-8")
        except DocxUnavailableError as exc:
            raise KmpError(str(exc)) from exc
        print(f"wrote {path}", file=sys.stderr)


def cmd_init(args: argparse.Namespace) -> int:
    cbom, _ = _load_cbom(Path(args.cbom))
    text = render_skeleton(cbom)
    if args.output:
        out = Path(args.output)
        if out.exists() and not args.force:
            raise KmpError(f"{out} exists; use --force to overwrite")
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}: complete it; empty fields are gaps", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def cmd_build(args: argparse.Namespace) -> int:
    doc = build_document(_inputs(args))
    _write(
        doc,
        args.format or ["markdown"],
        Path(args.output_dir) if args.output_dir else None,
        Path(args.output) if args.output else None,
    )
    print(f"key management plan: {_summary(doc)}", file=sys.stderr)
    return 1 if args.strict and (doc.gaps or doc.unmapped or doc.expired_reviews) else 0


def cmd_check(args: argparse.Namespace) -> int:
    doc = build_document(_inputs(args))
    for g in doc.gaps:
        print(f"{g.id} [{g.category}] {g.where}: {g.text}")
    for u in doc.unmapped:
        print(f"unmapped key asset: {u}")
    for e in doc.expired_reviews:
        print(f"expired review: {e}")
    print(f"key management plan: {_summary(doc)}", file=sys.stderr)
    return 1 if doc.gaps or doc.unmapped or doc.expired_reviews else 0


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--cbom", required=True, help="CycloneDX 1.5-1.7 JSON CBOM")
    p.add_argument("--profile", required=True, help="key management profile (YAML)")
    p.add_argument("--assessment", help="JSON from 'cbom assess --format json' (optional)")
    p.add_argument("--accept", action="append", metavar="FILE", help="risk-acceptance register")
    p.add_argument("--ism-release", help="cached release tag/version (default: newest cached)")
    p.add_argument("--catalog-dir", help="directory holding the ISM OSCAL JSON files (offline)")
    p.add_argument("--as-of", help="evaluate dates as at YYYY-MM-DD (default: today)")
    p.add_argument(
        "--generated-at",
        help="generation timestamp to record (default: now, or SOURCE_DATE_EPOCH); "
        "fix it for byte-identical rebuilds",
    )


def add_parser(sub: Any) -> None:
    kmp = sub.add_parser("kmp", help="key management plan from a CBOM and a profile")
    ksub = kmp.add_subparsers(dest="cmd", required=True)
    i = ksub.add_parser("init", help="write a profile skeleton from a CBOM")
    i.add_argument("--cbom", required=True)
    i.add_argument("--output")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)
    b = ksub.add_parser("build", help="generate the plan (Markdown, HTML, DOCX)")
    _common(b)
    b.add_argument(
        "--format", action="append", choices=FORMATS, help="repeatable; default markdown"
    )
    b.add_argument("--output", help="write one format to this file")
    b.add_argument("--output-dir", help="write key-management-plan.<ext> per format here")
    b.add_argument("--strict", action="store_true", help="exit 1 if the plan has gaps")
    b.set_defaults(func=cmd_build)
    c = ksub.add_parser(
        "check", help="list gaps; exit 1 on gaps, unmapped key assets or expired reviews"
    )
    _common(c)
    c.set_defaults(func=cmd_check)


__all__ = ["KmpError", "ProfileError", "add_parser"]
