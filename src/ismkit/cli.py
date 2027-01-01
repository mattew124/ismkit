"""Command-line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from ismkit import __version__, ssp_cli
from ismkit.accept import load_register
from ismkit.assess import assess_cbom
from ismkit.catalog import store
from ismkit.catalog.diff import CatalogDiff, diff_catalogs
from ismkit.catalog.oscal import Catalog, CatalogError, load_catalog
from ismkit.cbom import CbomError, load_cbom
from ismkit.controls import check_index, load_index
from ismkit.kmp import cli as kmp_cli
from ismkit.model import Classification, Status
from ismkit.modules import REGISTRY
from ismkit.report import EXTENSIONS, WRITERS, render
from ismkit.rules import RulePack, RulePackError, load_builtin_pack, load_pack
from ismkit.rules.policy import load_policy
from ismkit.rules.review import check_pack, dump_pins, make_pins

PACKS = ("crypto", "config")
EXIT_UPDATE_AVAILABLE = 10
EXIT_UPDATE_CONTROLS_CHANGED = 11


def _err(msg: str) -> int:
    print(f"ismkit: error: {msg}", file=sys.stderr)
    return 2


def _catalog_dir(args: argparse.Namespace) -> Path:
    if getattr(args, "catalog_dir", None):
        return Path(args.catalog_dir)
    return store.resolve_catalog_dir(getattr(args, "ism_release", None))


def _pack(args: argparse.Namespace) -> RulePack:
    path = getattr(args, "rules", None)
    if path in PACKS:
        return load_builtin_pack(path)
    return load_pack(Path(path)) if path else load_builtin_pack()


def cmd_catalog_fetch(args: argparse.Namespace) -> int:
    tag = args.release
    if tag in (None, "latest"):
        tag = store.latest_remote(store.UrllibTransport()).tag
    elif not tag.startswith("v"):
        tag = f"v{tag}"
    dest = store.fetch_release(tag, allow_unverified=args.allow_unverified, force=args.force)
    manifest = json.loads((dest / "manifest.json").read_text("utf-8"))
    print(f"{tag} cached at {dest} (verified by {manifest['verified_by']})")
    return 0


def cmd_catalog_list(args: argparse.Namespace) -> int:
    have = store.cached_releases()
    print("Cached releases:")
    for ref in have or []:
        print(f"  {ref.tag}")
    if not have:
        print("  (none)")
    print(f"Pinned in this version of ismkit: {', '.join(store.shipped_manifest()['releases'])}")
    if args.remote:
        print("Upstream releases (newest last):")
        for ref in store.list_remote_releases(store.UrllibTransport())[-8:]:
            print(f"  {ref.tag}  {ref.published[:10]}")
    return 0


def cmd_catalog_show(args: argparse.Namespace) -> int:
    catalog = load_catalog(_catalog_dir(args))
    control = catalog.controls.get(args.control.lower())
    if control is None:
        return _err(f"{args.control} not found in ISM {catalog.version}")
    codes = ",".join(c.value for c in Classification if c.value in control.applicability)
    print(f"{control.id.upper()} (revision {control.revision}, updated {control.updated})")
    print(f"Group: {control.group}")
    print(f"Applies to: {codes}")
    print(f"\n{control.statement}")
    return 0


def _format_diff(diff: CatalogDiff, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(diff.to_dict(), indent=2) + "\n"
    return diff.to_markdown()


def cmd_catalog_update(args: argparse.Namespace) -> int:
    transport = store.UrllibTransport()
    pack = _pack(args)
    status = store.check_update(transport=transport)
    latest = status.latest
    base_tag = args.baseline
    if base_tag is None:
        reviewed = max(pack.reviewed_against, key=store.version_key, default="")
        base_tag = f"v{reviewed}" if reviewed else (status.cached.tag if status.cached else "")
    if base_tag and not base_tag.startswith("v"):
        base_tag = f"v{base_tag}"
    print(
        f"Latest upstream release: {latest.tag}; baseline for comparison: {base_tag or 'none'}",
        file=sys.stderr,
    )
    if base_tag and store.version_key(latest.tag) <= store.version_key(base_tag):
        print(f"Up to date: rule pack was reviewed against {base_tag}.", file=sys.stderr)
        if not args.check:
            store.fetch_release(
                latest.tag, transport=transport, allow_unverified=args.allow_unverified
            )
        return 0
    new_dir = store.fetch_release(
        latest.tag, transport=transport, allow_unverified=args.allow_unverified
    )
    new = load_catalog(new_dir)
    diff = CatalogDiff(base_tag.lstrip("v"), new.version)
    if base_tag:
        old = load_catalog(
            store.fetch_release(
                base_tag, transport=transport, allow_unverified=args.allow_unverified
            )
        )
        diff = diff_catalogs(old, new, chapters=[], extra_ids={*old.controls, *new.controls})
    problems = check_pack(pack, new) + check_pack(load_builtin_pack("config"), new)
    problems += check_index(load_index(), new)
    text = _format_diff(diff, args.format)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    for p in problems:
        print(f"to review: {p}", file=sys.stderr)
    return EXIT_UPDATE_CONTROLS_CHANGED if diff.changed else EXIT_UPDATE_AVAILABLE


def cmd_rules_check(args: argparse.Namespace) -> int:
    catalog = load_catalog(_catalog_dir(args))
    pack = _pack(args)
    problems = check_pack(pack, catalog)
    for p in problems:
        print(p)
    print(
        f"{len(pack.rules)} rules checked against ISM {catalog.version}: {len(problems)} problem(s)"
    )
    return 1 if problems else 0


def cmd_rules_pin(args: argparse.Namespace) -> int:
    catalog = load_catalog(_catalog_dir(args))
    text = dump_pins(make_pins(_pack(args), catalog))
    Path(args.output).write_text(text, encoding="utf-8")
    print(f"pinned wording of {text.count('digest')} controls from ISM {catalog.version}")
    return 0


def cmd_cbom_assess(args: argparse.Namespace) -> int:
    catalog: Catalog = load_catalog(_catalog_dir(args))
    cbom = load_cbom(Path(args.cbom))
    as_of = dt.date.fromisoformat(args.as_of) if args.as_of else dt.date.today()
    entries = [e for path in args.accept or [] for e in load_register(Path(path))]
    assessment = assess_cbom(
        cbom,
        catalog,
        _pack(args),
        args.classification,
        as_of=as_of,
        acceptances=entries,
        policies=[load_policy(Path(p)) for p in args.policy or []],
    )
    formats = args.format or ["markdown"]
    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            name = f"ism-{assessment.module}-{assessment.classification.profile_name.lower()}"
            (out / f"{name}.{EXTENSIONS[fmt]}").write_text(render(assessment, fmt), "utf-8")
    elif len(formats) > 1:
        return _err("several --format values need --output-dir")
    elif args.output:
        Path(args.output).write_text(render(assessment, formats[0]), encoding="utf-8")
    else:
        sys.stdout.write(render(assessment, formats[0]))
    counts = assessment.counts()
    print(
        f"{assessment.classification.label} against ISM {assessment.ism_release}: "
        f"{counts['not-satisfied']} not satisfied, {counts['manual-review']} manual review, "
        f"{counts['risk-accepted']} risk accepted, {counts['satisfied']} satisfied, "
        f"{counts['not-applicable']} not applicable",
        file=sys.stderr,
    )
    for w in assessment.warnings:
        print(f"warning: {w}", file=sys.stderr)
    if args.fail_on == "never":
        return 0
    if counts[Status.NOT_SATISFIED.value]:
        return 1
    if args.fail_on == "manual-review" and counts["manual-review"]:
        return 1
    return 0


def cmd_modules_list(_: argparse.Namespace) -> int:
    for m in REGISTRY.values():
        print(f"{m.name:18} {m.status:10} {m.title} [{m.input_kind}]")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ismkit", description=__doc__)
    p.add_argument("--version", action="version", version=f"ismkit {__version__}")
    sub = p.add_subparsers(dest="group", required=True)

    cat = sub.add_parser("catalog", help="fetch, cache and update the ISM OSCAL catalog")
    csub = cat.add_subparsers(dest="cmd", required=True)
    f = csub.add_parser("fetch", help="download and verify an ISM OSCAL release")
    f.add_argument("release", nargs="?", help="tag or version, e.g. 2026.12.18 (default: latest)")
    f.add_argument("--allow-unverified", action="store_true")
    f.add_argument("--force", action="store_true")
    f.set_defaults(func=cmd_catalog_fetch)
    ls = csub.add_parser("list", help="list cached releases")
    ls.add_argument("--remote", action="store_true", help="also list upstream releases")
    ls.set_defaults(func=cmd_catalog_list)
    sh = csub.add_parser("show", help="print a control")
    sh.add_argument("control")
    sh.add_argument("--ism-release")
    sh.add_argument("--catalog-dir")
    sh.set_defaults(func=cmd_catalog_show)
    up = csub.add_parser(
        "update",
        help="check for a newer ISM release and report every changed control",
    )
    up.add_argument(
        "--check",
        action="store_true",
        help="do not cache a release when already up to date; exit 10/11 if newer",
    )
    up.add_argument(
        "--baseline",
        help="release to compare against (default: the release the rule pack was reviewed against)",
    )
    up.add_argument("--format", choices=["markdown", "json"], default="markdown")
    up.add_argument("--output")
    up.add_argument("--rules", help="rule pack YAML (default: built-in)")
    up.add_argument("--allow-unverified", action="store_true")
    up.set_defaults(func=cmd_catalog_update)

    rules = sub.add_parser("rules", help="rule pack maintenance")
    rsub = rules.add_subparsers(dest="cmd", required=True)
    rc = rsub.add_parser("check", help="verify the rule pack against a catalog release")
    rc.add_argument("--ism-release")
    rc.add_argument("--catalog-dir")
    rc.add_argument("--rules", help="crypto, config or a rule pack YAML (default: crypto)")
    rc.set_defaults(func=cmd_rules_check)
    rp = rsub.add_parser("pin", help="(maintainers) record control wording for drift detection")
    rp.add_argument("--ism-release")
    rp.add_argument("--catalog-dir")
    rp.add_argument("--rules", help="crypto, config or a rule pack YAML (default: crypto)")
    rp.add_argument("--output", required=True)
    rp.set_defaults(func=cmd_rules_pin)

    cb = sub.add_parser("cbom", help="CycloneDX CBOM assessment")
    bsub = cb.add_subparsers(dest="cmd", required=True)
    a = bsub.add_parser("assess", help="assess a CBOM against the ISM cryptography controls")
    a.add_argument("--cbom", required=True, help="CycloneDX 1.6/1.7 JSON file")
    a.add_argument(
        "--classification",
        required=True,
        type=ssp_cli.classification,
        help="NON_CLASSIFIED | OFFICIAL_SENSITIVE | PROTECTED | SECRET | TOP_SECRET",
    )
    a.add_argument("--ism-release", help="cached release tag/version (default: newest cached)")
    a.add_argument("--catalog-dir", help="directory holding the ISM OSCAL JSON files (offline)")
    a.add_argument("--rules", help="rule pack YAML (default: built-in)")
    a.add_argument("--as-of", help="assess as at this date, YYYY-MM-DD (default: today)")
    a.add_argument(
        "--format",
        action="append",
        choices=sorted(WRITERS),
        help="output format (repeatable with --output-dir; default markdown)",
    )
    a.add_argument(
        "--accept",
        action="append",
        metavar="FILE",
        help="risk-acceptance register (YAML); repeatable. Matching findings become "
        "risk-accepted until each entry's expires_on date",
    )
    a.add_argument(
        "--policy",
        action="append",
        metavar="FILE",
        help="requirements stricter than the ISM, in the rule pack format; repeatable "
        "(docs/policy.md)",
    )
    a.add_argument("--output", help="write to this file instead of stdout")
    a.add_argument("--output-dir", help="write one file per --format into this directory")
    a.add_argument(
        "--fail-on",
        choices=["not-satisfied", "manual-review", "never"],
        default="not-satisfied",
        help="exit 1 when this outcome is present",
    )
    a.set_defaults(func=cmd_cbom_assess)

    kmp_cli.add_parser(sub)
    ssp_cli.add_parser(sub)

    mod = sub.add_parser("modules", help="assessment modules")
    msub = mod.add_subparsers(dest="cmd", required=True)
    ml = msub.add_parser("list")
    ml.set_defaults(func=cmd_modules_list)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        store.FetchError,
        CatalogError,
        CbomError,
        RulePackError,
        kmp_cli.KmpError,
        ValueError,
        OSError,
    ) as exc:
        return _err(str(exc))
