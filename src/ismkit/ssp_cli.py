"""Commands for the whole-ISM workflow: controls, facts, config, docs, register, ssp, fixes."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shlex
import subprocess
import sys
from importlib import resources
from pathlib import Path
from typing import Any

from ismkit import __version__, annex, dashboard, documents
from ismkit.accept import load_register
from ismkit.catalog import store
from ismkit.catalog.oscal import Catalog, load_catalog
from ismkit.config import FactsError, assess_config, load_facts, parse_facts
from ismkit.controls import TYPES, VERIFY, check_index, load_index, make_index_pins
from ismkit.fixes import check_plan, load_plan
from ismkit.model import Classification
from ismkit.register import (
    Register,
    build_register,
    dump_register,
    load_assessment,
    load_register_file,
)
from ismkit.report import EXTENSIONS, WRITERS, render
from ismkit.rules import RulePack, load_builtin_pack, load_pack
from ismkit.system import System, load_system

COLLECTORS = ("linux", "docker")


def classification(text: str) -> Classification:
    try:
        return Classification.parse(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _catalog(args: argparse.Namespace) -> Catalog:
    path = Path(args.catalog_dir) if args.catalog_dir else None
    return load_catalog(path or store.resolve_catalog_dir(args.ism_release))


def _as_of(args: argparse.Namespace) -> dt.date:
    return dt.date.fromisoformat(args.as_of) if args.as_of else dt.date.today()


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _problems(problems: list[str], what: str) -> int:
    for p in problems:
        print(p)
    print(f"{what}: {len(problems)} problem(s)", file=sys.stderr)
    return 1 if problems else 0


def cmd_controls_list(args: argparse.Namespace) -> int:
    rows = load_index().select(
        _catalog(args),
        args.classification,
        type_=args.type,
        document=args.document,
        verify=args.verify,
    )
    if args.format == "json":
        data = [
            {
                "id": c.id,
                "type": i.type,
                "verify": i.verify,
                "document": i.document,
                "assumes": list(i.assumes),
                "guideline": c.group_path[0] if c.group_path else "",
                "statement": c.statement,
            }
            for c, i in rows
        ]
        print(json.dumps(data, indent=1, ensure_ascii=False))
    else:
        for c, i in rows:
            text = " ".join(c.statement.split())
            print(f"{annex.label(c.id):9} {i.type:10} {i.verify:13} {i.document:26} {text}")
    tech = sum(i.type == "technical" for _, i in rows)
    print(f"{len(rows)} controls: {tech} technical, {len(rows) - tech} procedural", file=sys.stderr)
    return 0


def cmd_controls_check(args: argparse.Namespace) -> int:
    return _problems(check_index(load_index(), _catalog(args)), "control index")


def cmd_controls_pin(args: argparse.Namespace) -> int:
    _emit(json.dumps(make_index_pins(_catalog(args)), indent=1) + "\n", args.output)
    return 0


def _script(name: str) -> str:
    return resources.files("ismkit").joinpath(f"collectors/{name}.py").read_text("utf-8")


def cmd_facts_script(args: argparse.Namespace) -> int:
    sys.stdout.write(_script(args.collector))
    return 0


def cmd_facts_collect(args: argparse.Namespace) -> int:
    argv = [*shlex.split(args.via or ""), "python3", "-"]
    try:
        run = subprocess.run(  # noqa: S603 - the user's own command, no shell
            argv,
            input=_script(args.collector),
            capture_output=True,
            text=True,
            timeout=args.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise FactsError(f"{shlex.join(argv)}: no answer in {args.timeout} s") from None
    if run.returncode:
        last = (run.stderr.strip().splitlines() or ["no message"])[-1]
        raise FactsError(f"{shlex.join(argv)} failed: {last}")
    try:
        facts = parse_facts(json.loads(run.stdout), args.collector)
    except json.JSONDecodeError as exc:
        raise FactsError(f"{shlex.join(argv)} did not print JSON: {exc}") from exc
    _emit(run.stdout, args.output)
    print(f"{len(facts.assets)} asset(s) collected", file=sys.stderr)
    return 0


def _config_pack(args: argparse.Namespace) -> RulePack:
    return load_pack(Path(args.rules)) if args.rules else load_builtin_pack("config")


def cmd_config_assess(args: argparse.Namespace) -> int:
    a = assess_config(
        load_facts([Path(p) for p in args.facts]),
        _catalog(args),
        _config_pack(args),
        args.classification,
        as_of=_as_of(args),
        acceptances=[e for p in args.accept or [] for e in load_register(Path(p))],
    )
    formats = args.format or ["markdown"]
    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            name = f"ism-{a.module}-{a.classification.profile_name.lower()}.{EXTENSIONS[fmt]}"
            (out / name).write_text(render(a, fmt), "utf-8")
    elif len(formats) > 1:
        raise ValueError("several --format values need --output-dir")
    else:
        _emit(render(a, formats[0]), args.output)
    print(", ".join(f"{n} {s}" for s, n in a.counts().items()), file=sys.stderr)
    for w in a.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 1 if args.fail_on == "not-satisfied" and a.counts()["not-satisfied"] else 0


def _system(args: argparse.Namespace) -> System | None:
    return load_system(Path(args.system), load_index()) if args.system else None


def _level(args: argparse.Namespace, system: System | None) -> Classification:
    if system is not None:
        return system.classification
    if args.classification is None:
        raise ValueError("give --system or --classification")
    level: Classification = args.classification
    return level


def cmd_docs_list(args: argparse.Namespace) -> int:
    system = _system(args)
    level = _level(args, system)
    index, catalog = load_index(), _catalog(args)
    for doc in index.documents.values():
        rows = documents.requirements(index, catalog, doc.id, level, system)
        print(f"{doc.id:26} {doc.kind:10} {len(rows):4} controls  {doc.title}")
    return 0


def _rows(args: argparse.Namespace) -> Any:
    system = _system(args)
    return documents.requirements(
        load_index(), _catalog(args), args.document, _level(args, system), system
    )


def cmd_docs_requirements(args: argparse.Namespace) -> int:
    for c, i in _rows(args):
        print(f"{annex.label(c.id)} [{i.verify}] {' '.join(c.statement.split())}\n")
    return 0


def cmd_docs_template(args: argparse.Namespace) -> int:
    rows = _rows(args)
    level = _level(args, _system(args))
    _emit(documents.template(load_index().documents[args.document], rows, level), args.output)
    return 0


def cmd_docs_check(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text("utf-8")
    meta, _ = documents.split_front_matter(text)
    args.document = args.document or str(meta.get("ismkit_document") or "")
    return _problems(documents.check_document(text, _rows(args), _as_of(args)), args.file)


def cmd_docs_findings(args: argparse.Namespace) -> int:
    paths = [Path(f) for f in args.file or []]
    _emit(documents.findings_template(args.document, paths, _rows(args)), args.output)
    return 0


def cmd_docs_stamp(args: argparse.Namespace) -> int:
    for name in args.findings:
        for doc in documents.stamp(Path(name), Path(args.root)):
            print(f"{name}: {doc} stamped")
    return 0


def cmd_docs_verify(args: argparse.Namespace) -> int:
    problems = []
    for name in args.findings:
        found = documents.load_findings(Path(name))
        args.document = found.document_type
        rows = _rows(args) if found.document_type and not args.partial else []
        root = Path(args.root)
        problems += [f"{name}: {p}" for p in documents.verify_findings(found, rows, root)]
    return _problems(problems, "audit findings")


def _advice() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for r in load_builtin_pack("config").rules:
        if r.fix and r.fix not in out.setdefault(r.control, []):
            out[r.control].append(r.fix)
    return out


def cmd_register_build(args: argparse.Namespace) -> int:
    index = load_index()
    reg = build_register(
        _catalog(args),
        index,
        load_system(Path(args.system), index),
        assessments=[load_assessment(Path(p)) for p in args.assessment or []],
        audits=[documents.load_findings(Path(p)) for p in args.findings or []],
        advice=_advice(),
        as_of=_as_of(args),
        tool_version=__version__,
    )
    _emit(dump_register(reg), args.output)
    for kind in TYPES:
        line = ", ".join(f"{n} {s}" for s, n in reg.counts(kind).items() if n)
        print(f"{kind}: {line}", file=sys.stderr)
    for w in reg.warnings:
        print(f"warning: {w}", file=sys.stderr)
    return 0


def _reg(args: argparse.Namespace) -> Register:
    return load_register_file(Path(args.register))


def cmd_ssp_annex(args: argparse.Namespace) -> int:
    reg = _reg(args)
    if args.format == "xlsx":
        if not args.output:
            raise ValueError("--format xlsx needs --output")
        annex.write_xlsx(reg, Path(args.output))
    else:
        _emit({"csv": annex.to_csv, "oscal": annex.to_oscal}[args.format](reg), args.output)
    return 0


def cmd_ssp_import(args: argparse.Namespace) -> int:
    changes = annex.read_changes(Path(args.annex), _reg(args), args.assessed_by, _as_of(args))
    _emit(changes, args.output)
    return 0


def cmd_ssp_poam(args: argparse.Namespace) -> int:
    _emit(annex.poam(_reg(args), load_plan(Path(args.fixes))), args.output)
    return 0


def cmd_fixes_check(args: argparse.Namespace) -> int:
    return _problems(check_plan(load_plan(Path(args.fixes)), _reg(args)), args.fixes)


def cmd_dashboard_build(args: argparse.Namespace) -> int:
    plan = load_plan(Path(args.fixes)) if args.fixes else None
    _emit(dashboard.render(_reg(args), plan, load_index()), args.output)
    return 0


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--ism-release", help="cached release tag/version (default: newest cached)")
    p.add_argument("--catalog-dir", help="directory holding the ISM OSCAL JSON files (offline)")
    p.add_argument("--as-of", help="as at this date, YYYY-MM-DD (default: today)")
    p.add_argument("--output", help="write to this file instead of stdout")


def _scope(p: argparse.ArgumentParser) -> None:
    p.add_argument("--system", help="system profile; gives the classification and what is absent")
    p.add_argument("--classification", type=classification)


def _group(sub: Any, name: str, text: str) -> Any:
    return sub.add_parser(name, help=text).add_subparsers(dest="cmd", required=True)


def add_parser(sub: Any) -> None:
    def command(group: Any, name: str, func: Any, text: str) -> argparse.ArgumentParser:
        p: argparse.ArgumentParser = group.add_parser(name, help=text)
        _common(p)
        p.set_defaults(func=func)
        return p

    g = _group(sub, "controls", "every ISM control, as technical or procedural")
    p = command(g, "list", cmd_controls_list, "list controls with their type")
    p.add_argument("--classification", type=classification)
    p.add_argument("--type", choices=TYPES)
    p.add_argument("--verify", choices=VERIFY)
    p.add_argument("--document", help="only controls this document type covers")
    p.add_argument("--format", choices=["text", "json"], default="text")
    command(g, "check", cmd_controls_check, "compare the index with a catalog release")
    command(g, "pin", cmd_controls_pin, "(maintainers) record the wording that was reviewed")

    g = _group(sub, "facts", "collect configuration facts from a machine, read-only")
    p = command(g, "collect", cmd_facts_collect, "run a collector and print its facts")
    p.add_argument("collector", choices=COLLECTORS)
    p.add_argument("--via", help='command that runs it elsewhere, e.g. "ssh web1" or "sudo -n"')
    p.add_argument("--timeout", type=int, default=120, help="seconds")
    p = command(g, "script", cmd_facts_script, "print a collector, to read or run by hand")
    p.add_argument("collector", choices=COLLECTORS)

    g = _group(sub, "config", "technical controls from configuration facts")
    p = command(g, "assess", cmd_config_assess, "assess facts files")
    p.add_argument("--facts", nargs="+", required=True)
    p.add_argument("--classification", type=classification, required=True)
    p.add_argument("--rules", help="rule pack YAML (default: built-in)")
    p.add_argument("--accept", action="append", metavar="FILE", help="risk-acceptance register")
    p.add_argument("--format", action="append", choices=sorted(WRITERS))
    p.add_argument("--output-dir")
    p.add_argument("--fail-on", choices=["not-satisfied", "never"], default="not-satisfied")

    g = _group(sub, "docs", "plans, policies and procedures")
    _scope(command(g, "list", cmd_docs_list, "document types and how many controls each covers"))
    for name, func, text in (
        ("requirements", cmd_docs_requirements, "the controls a document must cover"),
        ("template", cmd_docs_template, "a skeleton document"),
        ("findings-template", cmd_docs_findings, "an empty audit of a document"),
    ):
        p = command(g, name, func, text)
        p.add_argument("document", help="document type, see `docs list`")
        _scope(p)
        if name == "findings-template":
            p.add_argument("--file", action="append", help="audited document; repeatable")
    p = command(g, "check", cmd_docs_check, "completeness, approval, currency, traceability")
    p.add_argument("file")
    p.add_argument("--document", help="document type (default: from the front matter)")
    _scope(p)
    p = command(g, "stamp", cmd_docs_stamp, "record the SHA-256 of the documents just audited")
    p.add_argument("findings", nargs="+")
    p.add_argument("--root", default=".", help="directory the document paths are relative to")
    p = command(g, "verify", cmd_docs_verify, "check audit findings against the document")
    p.add_argument("findings", nargs="+")
    p.add_argument("--root", default=".", help="directory the document paths are relative to")
    p.add_argument("--partial", action="store_true", help="do not require every control")
    _scope(p)

    g = _group(sub, "register", "one status for every control in the baseline")
    p = command(g, "build", cmd_register_build, "combine scans, audits and statements")
    p.add_argument("--system", required=True)
    p.add_argument("--assessment", action="append", help="JSON report; repeatable")
    p.add_argument("--findings", action="append", help="audit findings; repeatable")

    def from_register(group: Any, name: str, func: Any, text: str) -> argparse.ArgumentParser:
        p = command(group, name, func, text)
        p.add_argument("--register", required=True)
        return p

    g = _group(sub, "ssp", "system security plan annex")
    p = from_register(g, "annex", cmd_ssp_annex, "write the annex in ASD's column layout")
    p.add_argument("--format", choices=["xlsx", "csv", "oscal"], default="csv")
    p = from_register(g, "import", cmd_ssp_import, "turn an edited annex into statements")
    p.add_argument("--annex", required=True)
    p.add_argument("--assessed-by", required=True)
    p = from_register(g, "poam", cmd_ssp_poam, "plan of action and milestones (ISM-1564)")
    p.add_argument("--fixes", required=True)

    g = _group(sub, "fixes", "fix plan")
    p = from_register(g, "check", cmd_fixes_check, "every open control has a fix or a reason")
    p.add_argument("--fixes", required=True)

    g = _group(sub, "dashboard", "HTML dashboard")
    p = from_register(g, "build", cmd_dashboard_build, "one self-contained page")
    p.add_argument("--fixes")
