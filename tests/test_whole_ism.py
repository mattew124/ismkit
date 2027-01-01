"""The whole-ISM workflow on the synthetic system in examples/system."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
from pathlib import Path

import jsonschema
import openpyxl
import pytest
import yaml

from ismkit import annex, dashboard, documents
from ismkit.cli import main
from ismkit.config import FactsError, assess_config, load_facts, parse_facts
from ismkit.controls import (
    ControlIndexError,
    check_index,
    load_index,
    make_index_pins,
    parse_index,
)
from ismkit.fixes import FixPlanError, check_plan, load_plan, ordered, parse_plan
from ismkit.model import Classification
from ismkit.register import (
    RegisterBuildError,
    build_register,
    dump_register,
    load_assessment,
    load_register_file,
)
from ismkit.report import render
from ismkit.rules import RulePackError, load_builtin_pack
from ismkit.rules.loader import parse_pack
from ismkit.rules.review import check_pack
from ismkit.system import SystemProfileError, load_system, parse_system

from .conftest import CATALOG_DIR, ROOT

EX = ROOT / "examples" / "system"
ON = dt.date(2026, 12, 21)
CAT = ["--catalog-dir", str(CATALOG_DIR), "--as-of", str(ON)]


def run(*args: object) -> int:
    return main([str(a) for a in args])


@pytest.fixture(scope="module")
def built(catalog, tmp_path_factory):  # type: ignore[no-untyped-def]
    out = tmp_path_factory.mktemp("whole")
    index = load_index()
    system = load_system(EX / "system.yaml", index)
    a = assess_config(
        load_facts([EX / "facts.json"]),
        catalog,
        load_builtin_pack("config"),
        system.classification,
        as_of=ON,
    )
    (out / "config.json").write_text(render(a, "json"))
    reg = build_register(
        catalog,
        index,
        system,
        assessments=[load_assessment(out / "config.json")],
        audits=[documents.load_findings(EX / "audit.yaml")],
        advice={"ism-1417": ["Install antivirus."]},
        as_of=ON,
        tool_version="test",
    )
    (out / "register.json").write_text(dump_register(reg))
    return out, reg, {r.id: r for r in reg.rows}


# ---- control index and rule pack ----


def test_index_classifies_the_catalog(catalog):
    index = load_index()
    assert len(index.controls) > 1200
    only = {c for c in check_index(index, catalog) if "no longer" not in c}
    assert not only, "the fixture's controls must all be classified and unchanged"
    for info in index.controls.values():
        assert (info.type == "technical") == (info.verify == "configuration")
    tech = index.select(catalog, Classification.parse("SECRET"), type_="technical")
    assert tech and all(i.type == "technical" for _, i in tech)
    assert index.select(catalog, verify="record", document="incident-response")
    assert make_index_pins(catalog)["release"] == catalog.version


def test_index_reports_changed_and_new_controls(catalog):
    index = load_index()
    cid = next(iter(catalog.controls))
    index.pins[cid], saved = "0", index.pins[cid]
    try:
        assert any(p.startswith(f"{cid}: statement changed") for p in check_index(index, catalog))
    finally:
        index.pins[cid] = saved


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"type": "odd", "verify": "record", "document": "d"}, "bad type"),
        ({"type": "technical", "verify": "record", "document": "d"}, "verified by configuration"),
        ({"type": "procedural", "verify": "record", "document": "x"}, "unknown document"),
        (
            {"type": "procedural", "verify": "record", "document": "d", "assumes": ["x"]},
            "unknown technology",
        ),
    ],
)
def test_index_rejects_bad_entries(entry, message):
    docs = {"documents": {"d": {"title": "D", "kind": "plan", "sections": []}}}
    controls = {"index": {"reviewed_against": []}, "controls": {"ism-1": entry}}
    with pytest.raises(ControlIndexError, match=message):
        parse_index(controls, docs, {"technologies": {}})


def test_index_rejects_a_document_required_by_an_unknown_control():
    docs = {
        "documents": {"d": {"title": "D", "kind": "k", "sections": [], "required_by": ["ism-9"]}}
    }
    with pytest.raises(ControlIndexError, match="unknown control"):
        parse_index({"index": {"reviewed_against": []}, "controls": {}}, docs, {"technologies": {}})


def test_config_pack_matches_the_index_and_catalog(catalog):
    pack = load_builtin_pack("config")
    assert check_pack(pack, catalog) == []
    index = load_index()
    assert all(index.controls[c].type == "technical" for c in pack.control_ids)
    assert [r.id for r in pack.rules if not r.fix] == ["log-facility"]  # it cannot fail


def test_rule_with_an_undeclared_attribute_is_rejected():
    rule = {"id": "r", "control": "ism-1501", "subject": "host", "pass": {"typo": True}}
    data = {
        "pack": {"id": "p", "title": "p", "version": "1", "reviewed_against": []},
        "subjects": {"host": {"real": "x"}},
        "rules": [rule | {"ok": "ok", "bad": "bad"}],
    }
    with pytest.raises(RulePackError, match="typo"):
        parse_pack(data)


# ---- facts ----


def test_unknown_attributes_are_manual_review_never_a_pass(built):
    _, _, rows = built
    assert rows["ism-1407"].status == "Effective"
    assert rows["ism-0484"].status == "Not Assessed"  # the grace time was not collected
    assert any(d.result == "manual-review" for d in rows["ism-0484"].details)


def test_facts_errors(tmp_path: Path):
    for bad in ({}, {"schema": "ismkit.facts/1", "assets": [{"id": "x"}]}):
        with pytest.raises(FactsError):
            parse_facts(bad)
    with pytest.raises(FactsError, match="must be a mapping"):
        parse_facts(
            {
                "schema": "ismkit.facts/1",
                "assets": [{"id": "x", "kind": "sshd", "attributes": [1]}],
            }
        )
    with pytest.raises(FactsError, match="already in"):
        load_facts([EX / "facts.json", EX / "facts.json"])
    broken = tmp_path / "x.json"
    broken.write_text("{")
    with pytest.raises(FactsError, match="not valid JSON"):
        load_facts([broken])


def test_unknown_kinds_and_attributes_warn(catalog):
    assets = [
        {"id": "a", "kind": "toaster"},
        {"id": "b", "kind": "sshd", "attributes": {"colour": "red"}},
    ]
    facts = parse_facts({"schema": "ismkit.facts/1", "assets": assets})
    a = assess_config(
        facts, catalog, load_builtin_pack("config"), Classification.parse("SECRET"), as_of=ON
    )
    assert any("toaster" in w for w in a.warnings) and any("colour" in w for w in a.warnings)


# ---- register ----


def test_register_order_of_trust(built):
    _, reg, rows = built
    assert rows["ism-1504"].status == "Effective"
    assert rows["ism-1504"].basis[-1] == "statement"
    # a statement never hides a failing scan
    assert rows["ism-0485"].status == "Not Implemented"
    assert "recorded Effective" in rows["ism-0485"].conflict
    assert any("ISM-0485" in w for w in reg.warnings)
    assert rows["ism-1311"].status == "Not Applicable"
    assert "Jane Citizen" in rows["ism-1311"].comment
    assert rows["ism-0125"].status == "Ineffective"  # documented only in part
    assert rows["ism-0576"].status == "Not Implemented"  # a document: what is written decides
    assert rows["ism-1417"].open and rows["ism-1417"].advice == ["Install antivirus."]
    assert reg.counts("technical")["Not Implemented"] >= 2


def test_register_lapsed_statement_and_absent_technology(catalog):
    index = load_index()
    data = yaml.safe_load((EX / "system.yaml").read_text())
    data["statements"]["ism-1504"]["review_by"] = dt.date(2026, 12, 2)
    system = parse_system(data, index)
    reg = build_register(
        catalog, index, system, assessments=[], audits=[], as_of=ON, tool_version="t"
    )
    rows = {r.id: r for r in reg.rows}
    assert rows["ism-1504"].status == "Not Assessed" and "lapsed" in rows["ism-1504"].comment
    absent = [r for r in reg.rows if "email-server" in index.controls[r.id].assumes]
    assert all(r.status == "Not Applicable" for r in absent)


def test_register_accepted_risk_and_wrong_level(built, catalog):
    out, _, _ = built
    index = load_index()
    system = load_system(EX / "system.yaml", index)
    a = load_assessment(out / "config.json")
    for c in a["controls"]:
        if c["id"] == "ism-1417":
            f = c["findings"][0]
            f["status"], f["acceptance"] = "risk-accepted", {"expires_on": "2027-06-30"}
    reg = build_register(
        catalog, index, system, assessments=[a], audits=[], as_of=ON, tool_version="t"
    )
    row = next(r for r in reg.rows if r.id == "ism-1417")
    assert row.status == "Not Implemented" and row.accepted_until == "2027-06-30" and not row.open
    assert dashboard.state(row) == "accepted"
    assert "Accepted risks" in annex.poam(reg, load_plan(EX / "fixes.yaml"))
    a["classification_code"] = "S"
    with pytest.raises(RegisterBuildError, match="but the system is"):
        build_register(
            catalog, index, system, assessments=[a], audits=[], as_of=ON, tool_version="t"
        )


def test_register_accepts_a_risk_until_its_end_date(built, catalog):
    out, _, _ = built
    data = yaml.safe_load((EX / "system.yaml").read_text())
    entry = {
        "controls": ["ism-0485", "ism-1504"],
        "reason": "Replaced in March.",
        "accepted_by": "Jo",
        "accepted_on": dt.date(2026, 11, 1),
        "expires_on": dt.date(2027, 3, 31),
    }

    def build(**change: object):
        data["accepted"] = [{**entry, **change}]
        system = parse_system(data, load_index())
        scans = [load_assessment(out / "config.json")]
        reg = build_register(
            catalog, load_index(), system, assessments=scans, audits=[], as_of=ON, tool_version="t"
        )
        return reg, {r.id: r for r in reg.rows}

    reg, rows = build()
    row = rows["ism-0485"]
    assert row.status == "Not Implemented" and row.accepted_until == "2027-03-31" and not row.open
    assert "Risk accepted: Replaced in March. (Jo, 2026-11-01)" in row.comment
    assert any("ISM-1504" in w and "remove the entry" in w for w in reg.warnings)
    reg, rows = build(expires_on=dt.date(2026, 11, 2))
    assert rows["ism-0485"].open and any("ended on 2026-11-02" in w for w in reg.warnings)
    for bad in ({"expires_on": ""}, {"reason": ""}, {"expires_on": dt.date(2026, 10, 1)}):
        with pytest.raises(SystemProfileError):
            build(**bad)
    data["accepted"] = [entry, entry]
    with pytest.raises(SystemProfileError, match="twice"):
        parse_system(data, load_index())


def test_register_files_are_checked(built, tmp_path: Path):
    out, reg, _ = built
    assert load_register_file(out / "register.json") == reg
    for text in ("{", "{}"):
        bad = tmp_path / "bad.json"
        bad.write_text(text)
        with pytest.raises(RegisterBuildError):
            load_register_file(bad)
        with pytest.raises(RegisterBuildError):
            load_assessment(bad)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"system": None}, "needs a 'system'"),
        ({"extra": 1}, "unknown section"),
        ({"absent": {"warp-drive": "x"}}, "unknown technology"),
        ({"absent": {"ipsec": ""}}, "needs a reason"),
        ({"not_applicable": [{"controls": ["ism-0001"]}]}, "missing reason"),
        ({"responsible": {"default": "Nobody"}}, "is not one of"),
        ({"statements": {"ism-1504": {"status": "Fine"}}}, "status must be"),
        ({"statements": {"ism-9999": {}}}, "status must be"),
    ],
)
def test_system_profile_errors(change, message, tmp_path: Path):
    data = yaml.safe_load((EX / "system.yaml").read_text()) | change
    with pytest.raises(SystemProfileError, match=message):
        parse_system(data, load_index())
    path = tmp_path / "s.yaml"
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(SystemProfileError, match=r"s\.yaml"):
        load_system(path, load_index())


# ---- annex ----


def test_annex_csv(built):
    _, reg, _ = built
    rows = list(csv.reader(io.StringIO(annex.to_csv(reg))))
    assert rows[0][:5] == [
        "Identifier",
        "Description",
        "Responsible Entity",
        "Implementation Status",
        "Implementation Comments",
    ]
    assert len(rows) == len(reg.rows) + 1
    assert annex._plain("=1+1") == "'=1+1"


def test_annex_xlsx_round_trip(built, tmp_path: Path, capsys):
    out, reg, _ = built
    path = tmp_path / "annex.xlsx"
    assert run("ssp", "annex", "--register", out / "register.json", "--format", "xlsx") == 2
    args = ("--register", out / "register.json", "--format", "xlsx", "--output", path)
    assert run("ssp", "annex", *args) == 0
    assert annex.read_changes(path, reg, "Jo", ON) == "statements: {}\n"
    wb = openpyxl.load_workbook(path)
    ws = wb["Controls"]
    assert ws.data_validations.dataValidation[1].formula1.startswith('"Not Assessed,Effective')
    line = next(r for r in ws.iter_rows(min_row=2) if r[0].value == "ISM-1417")
    line[3].value = "Alternate Control"
    wb.save(path)
    with pytest.raises(annex.AnnexError, match="without a comment"):
        annex.read_changes(path, reg, "Jo", ON)
    line[4].value = "Scanned on the gateway."
    wb.save(path)
    made = yaml.safe_load(annex.read_changes(path, reg, "Jo", ON))
    assert made["statements"]["ism-1417"]["status"] == "Alternate Control"
    line[3].value = "Fine"
    wb.save(path)
    with pytest.raises(annex.AnnexError, match="not an implementation status"):
        annex.read_changes(path, reg, "Jo", ON)
    del wb["Principles"]
    wb.save(path)
    with pytest.raises(annex.AnnexError, match="no sheet"):
        annex.read_changes(path, reg, "Jo", ON)
    capsys.readouterr()


def test_annex_text_cells_are_never_formulas(built, tmp_path: Path):
    _, reg, _ = built
    saved, reg.rows[-1].comment = reg.rows[-1].comment, '=HYPERLINK("http://x")'
    try:
        annex.write_xlsx(reg, tmp_path / "a.xlsx")
    finally:
        reg.rows[-1].comment = saved
    wb = openpyxl.load_workbook(tmp_path / "a.xlsx")
    assert not [c for ws in wb for r in ws.iter_rows() for c in r if c.data_type == "f"]


def test_annex_oscal_validates(built):
    _, reg, _ = built
    raw = (ROOT / "tests/data/oscal_ssp_schema.json").read_text()
    raw = raw.replace(r"\\p{L}", r"[^\\W\\d_]").replace(r"\\p{N}", r"\\d")
    doc = json.loads(annex.to_oscal(reg))
    jsonschema.validate(doc, json.loads(raw))
    assert annex.to_oscal(reg) == annex.to_oscal(reg)


# ---- fix plan and dashboard ----


def test_fix_plan_covers_the_register(built):
    _, reg, _ = built
    plan = load_plan(EX / "fixes.yaml")
    problems = check_plan(plan, reg)
    assert not any("ISM-0485" in p or "ISM-1417" in p for p in problems)
    assert [f.id for f in ordered(plan.fixes)] == ["ssh-keys-only", "antivirus"]
    plan.fixes[0].status = "done"
    plan.fixes[1].controls = ["ism-1407", "ism-9999"]
    plan.unfixed["ism-1407"] = "x"
    text = "\n".join(check_plan(plan, reg))
    for part in ("marked done, but", "not in the baseline", "fails any more", "ISM-1417: Not"):
        assert part in text
    assert "not an open control" in text


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"risk": "huge"}, "risk must be"),
        ({"why": ""}, "missing why"),
        ({"colour": "red"}, "unknown field"),
        ({"steps": ["x"]}, "needs 'do'"),
        ({"depends_on": ["nothing"]}, "unknown fix"),
        ({"depends_on": ["antivirus"]}, "depend on each other"),
        ({"id": "antivirus", "depends_on": []}, "id used twice"),
    ],
)
def test_fix_plan_errors(change, message):
    data = yaml.safe_load((EX / "fixes.yaml").read_text())
    data["fixes"][0] |= change
    with pytest.raises(FixPlanError, match=message):
        parse_plan(data)


def test_fix_plan_file_errors(tmp_path: Path):
    path = tmp_path / "f.yaml"
    for text in ("a: [", "a: 1"):
        path.write_text(text)
        with pytest.raises(FixPlanError, match=r"f\.yaml"):
            load_plan(path)


def test_dashboard_cannot_be_injected(built):
    _, reg, _ = built
    hostile = "</script><img src=x onerror=alert(1)>"
    saved, reg.rows[0].comment = reg.rows[0].comment, hostile
    try:
        page = dashboard.render(reg, load_plan(EX / "fixes.yaml"), load_index())
    finally:
        reg.rows[0].comment = saved
    assert hostile not in page and "innerHTML" not in page
    assert page.count("</script>") == 2
    assert "http://" not in page.replace("http://x", "") and "src=" not in page.split("<body>")[0]
    data = page.split('id="data">')[1].split("</script>")[0]
    assert json.loads(data)["rows"][0]["comment"] == hostile


# ---- documents ----


def test_template_fails_the_check_until_written(catalog, tmp_path: Path, capsys):
    path = tmp_path / "irp.md"
    scope = ("--system", EX / "system.yaml", *CAT)
    assert run("docs", "template", "incident-response", *scope, "--output", path) == 0
    assert run("docs", "check", path, *scope) == 1
    out = capsys.readouterr().out
    assert "approved_by is not filled in" in out and "still has TODO" in out
    text = path.read_text()
    for key in ("owner", "approved_by"):
        text = text.replace(f"{key}: TODO", f"{key}: Jane Citizen")
    for key in ("approved_on", "current_as_at"):
        text = text.replace(f"{key}: TODO", f"{key}: 2026-12-01")
    section = next(x[3:] for x in text.splitlines() if x.startswith("## "))
    text = text.replace("| TODO |", f"| {section} |").replace("TODO", "Real content. " * 20)
    path.write_text(text)
    assert run("docs", "check", path, *scope) == 0
    path.write_text(text.replace("current_as_at: 2026-12-01", "current_as_at: 2024-12-01"))
    assert run("docs", "check", path, *scope) == 1
    assert "over a year ago" in capsys.readouterr().out
    path.write_text(text.replace(f"| {section} |", "| Nowhere |", 1).replace("ISM-0576", "X", 1))
    assert run("docs", "check", path, *scope) == 1
    out = capsys.readouterr().out
    assert "does not exist" in out or "not in the control traceability" in out


def test_audit_findings_are_verified(tmp_path: Path, capsys):
    scope = ("--system", EX / "system.yaml", *CAT)
    args = ("docs", "verify", EX / "audit.yaml", "--root", EX, *scope)
    assert run(*args, "--partial") == 0
    assert run(*args) == 1  # the other controls of this document type were not audited
    assert "no finding" in capsys.readouterr().out
    (tmp_path / "incident-response.md").write_text("Something else.")
    changed = ("docs", "verify", EX / "audit.yaml", "--root", tmp_path, *scope, "--partial")
    assert run(*changed) == 1
    out = capsys.readouterr().out
    assert "has changed" in out and "quote is not in" in out
    assert run("docs", "verify", EX / "audit.yaml", "--root", ROOT, *scope, "--partial") == 1


@pytest.mark.parametrize(
    ("finding", "message"),
    [
        ({"control": "ism-0125", "documented": "yes"}, "documented must be"),
        ({"control": "ism-0125", "documented": "met", "practised": "odd"}, "practised must be"),
        ({"control": "ism-0125", "documented": "met"}, "needs a quote"),
        ({"control": "ism-0125", "documented": "not-met", "practised": "met"}, "needs evidence"),
        ({"control": "ism-0125", "documented": "not-met"}, "say in 'gap'"),
        ({}, "needs a control"),
    ],
)
def test_findings_errors(finding, message, tmp_path: Path):
    data = yaml.safe_load((EX / "audit.yaml").read_text())
    path = tmp_path / "f.yaml"
    path.write_text(yaml.safe_dump(data | {"findings": [finding]}))
    with pytest.raises(documents.DocumentError, match=message):
        documents.load_findings(path)
    path.write_text(yaml.safe_dump(data | {"findings": data["findings"] * 2}))
    with pytest.raises(documents.DocumentError, match="twice"):
        documents.load_findings(path)
    for text, why in (("a: [", "not valid YAML"), ("a: 1", "not an"), ("", "not an")):
        path.write_text(text)
        with pytest.raises(documents.DocumentError, match=why):
            documents.load_findings(path)


def test_audit_not_applicable_and_not_followed(catalog):
    index = load_index()
    on = "2026-12-15"
    record = index.select(
        catalog, Classification.parse("PROTECTED"), document="incident-response", verify="record"
    )[0][0].id
    found = documents.Findings("", {}, "A", ON)
    found.findings = [
        documents.DocFinding("ism-0125", "not-applicable", "not-checked", gap="None", source="f"),
        documents.DocFinding(record, "not-met", "met", evidence=("x",), gap="g", audited_on=on),
        documents.DocFinding(
            "ism-0576", "met", "not-met", quote="q", gap="Not followed", audited_on=on
        ),
    ]
    reg = build_register(
        catalog,
        index,
        load_system(EX / "system.yaml", index),
        assessments=[],
        audits=[found],
        as_of=ON,
        tool_version="t",
    )
    rows = {r.id: r.status for r in reg.rows}
    assert rows["ism-0125"] == "Not Applicable" and rows["ism-0576"] == "Ineffective"
    assert rows[record] == "Effective"  # for a record, practice decides


# ---- the command line, end to end ----


def test_cli_end_to_end(tmp_path: Path, capsys):
    scope = ("--system", EX / "system.yaml", *CAT)
    level = ("--classification", "PROTECTED", *CAT)
    assert run("controls", "list", *level, "--type", "technical") == 0
    assert "0 procedural" in capsys.readouterr().err
    assert run("controls", "list", *CAT, "--format", "json") == 0
    assert json.loads(capsys.readouterr().out)[0]["type"]
    assert run("controls", "check", *CAT) == 1  # the fixture catalog is trimmed
    assert run("controls", "pin", *CAT, "--output", tmp_path / "pins.json") == 0
    facts = ("config", "assess", "--facts", EX / "facts.json", *level)
    assert run(*facts, "--output", tmp_path / "a.md") == 1
    assert run(*facts, "--format", "json", "--format", "html") == 2
    both = ("--format", "json", "--format", "html", "--output-dir", tmp_path)
    assert run(*facts, *both, "--fail-on", "never") == 0
    reg = tmp_path / "register.json"
    built = ("register", "build", *scope, "--assessment", tmp_path / "ism-config-protected.json")
    assert run(*built, "--findings", EX / "audit.yaml", "--output", reg) == 0
    for fmt in ("csv", "oscal"):
        assert run("ssp", "annex", "--register", reg, "--format", fmt) == 0
    plan = ("--register", reg, "--fixes", EX / "fixes.yaml")
    assert run("ssp", "poam", *plan) == 0
    assert "Accept only keys over SSH" in capsys.readouterr().out
    assert run("fixes", "check", *plan) in (0, 1)
    page = tmp_path / "dashboard.html"
    assert run("dashboard", "build", *plan, "--output", page) == 0
    assert run("dashboard", "build", "--register", reg, "--output", tmp_path / "bare.html") == 0
    sheet = tmp_path / "a.xlsx"
    assert run("ssp", "annex", "--register", reg, "--format", "xlsx", "--output", sheet) == 0
    who = ("--assessed-by", "Jo", "--annex", sheet)
    assert run("ssp", "import", "--register", reg, *who) == 0


def test_cli_docs(capsys):
    scope = ("--system", EX / "system.yaml", *CAT)
    assert run("docs", "list", *scope) == 0
    assert run("docs", "list", *CAT) == 2
    assert run("docs", "requirements", "ssp", "--classification", "SECRET", *CAT) == 0
    assert run("docs", "requirements", "nonsense", *scope) == 2
    file = ("--file", EX / "incident-response.md")
    assert run("docs", "findings-template", "incident-response", *scope, *file) == 0
    made = capsys.readouterr().out
    assert "sha256: " in made and "practised: not-checked" in made


def test_stamp_records_digests_and_keeps_the_layout(tmp_path: Path, capsys):
    (tmp_path / "a.md").write_text("Logs are kept\nfor a year.\n")
    (tmp_path / "b.md").write_text("b")
    found = tmp_path / "f.yaml"
    body = (
        "# note\nschema: ismkit.findings/1\nauditor: Jo\naudited_on: '2026-11-02'\ndocuments:\n"
        "- path: a.md\n  sha256: TODO\n- path: 'b.md'\n  sha256:\nfindings:\n"
        "  - {control: ism-0859, documented: met, quote: logs are kept for a year}\n"
    )
    found.write_text(body)
    verify = ("docs", "verify", found, "--partial", "--root", tmp_path)
    scope = ("--classification", "SECRET", *CAT)
    assert run(*verify, *scope) == 1
    capsys.readouterr()
    assert run("docs", "stamp", found, "--root", tmp_path) == 0
    assert capsys.readouterr().out.count("stamped") == 2
    assert found.read_text().startswith("# note\n")
    assert run(*verify, *scope) == 0
    assert run("docs", "stamp", found, "--root", tmp_path) == 0
    capsys.readouterr()
    found.write_text(body.replace("- path: a.md\n  sha256: TODO", "- {path: a.md, sha256: x}"))
    assert run("docs", "stamp", found, "--root", tmp_path) == 2
    (tmp_path / "b.md").unlink()
    assert run("docs", "stamp", found, "--root", tmp_path) == 2
    for bad in ("schema: other", "a: [", "- 1"):
        found.write_text(bad)
        assert run("docs", "stamp", found, "--root", tmp_path) == 2


def test_cli_facts(tmp_path: Path, capsys):
    assert run("facts", "script", "linux") == 0
    assert "ismkit.facts/1" in capsys.readouterr().out

    def via(body: str) -> Path:
        path = tmp_path / "via.sh"
        path.write_text(f"#!/bin/sh\ncat > /dev/null\n{body}\n")
        path.chmod(0o755)
        return path

    good = via(f"cat {EX / 'facts.json'}")
    assert run("facts", "collect", "linux", "--via", good) == 0
    assert run("facts", "collect", "linux", "--via", via("echo no >&2; exit 3")) == 2
    assert "failed: no" in capsys.readouterr().err
    assert run("facts", "collect", "linux", "--via", via("echo text")) == 2
    assert run("facts", "collect", "linux", "--via", via("sleep 9"), "--timeout", "1") == 2
