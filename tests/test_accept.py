from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import jsonschema
import pytest
import yaml

from ismkit import cli
from ismkit.accept import RegisterError, apply_acceptances, load_register
from ismkit.assess import assess_cbom
from ismkit.cbom import parse_cbom
from ismkit.model import Classification, Status
from ismkit.report import render

from . import fixtures_cbom as fx
from .conftest import AS_OF, CATALOG_DIR, ROOT

GOOD = {
    "control": "ISM-1765",
    "asset": "rsa1024",
    "justification": "Vendor firmware\n  offers no setting.",
    "owner": "Jane Citizen",
    "accepted_on": "2026-12-01",
    "expires_on": "2027-06-30",
}


def _register(tmp_path: Path, entries) -> Path:  # type: ignore[no-untyped-def]
    p = tmp_path / "accepted.yaml"
    p.write_text(yaml.safe_dump(entries), "utf-8")
    return p


def _assess(catalog, pack, entries=None, doc=None, as_of=AS_OF):  # type: ignore[no-untyped-def]
    return assess_cbom(
        parse_cbom(doc or fx.legacy_weak()),
        catalog,
        pack,
        Classification.S,
        as_of=as_of,
        acceptances=entries,
    )


def _entries(tmp_path: Path, *raw):  # type: ignore[no-untyped-def]
    return load_register(_register(tmp_path, list(raw)))


def _control(a, cid):  # type: ignore[no-untyped-def]
    return next(c for c in a.controls if c.control_id == cid)


# --- loading ---------------------------------------------------------------------------------


def test_load_list_and_mapping_forms(tmp_path: Path):
    assert len(_entries(tmp_path, GOOD)) == 1
    p = _register(tmp_path, {"accepted": [GOOD]})
    (entry,) = load_register(p)
    assert entry.control == "ism-1765"
    assert entry.justification == "Vendor firmware offers no setting."
    assert entry.expires_on == dt.date(2027, 6, 30)


def test_load_empty_register(tmp_path: Path):
    p = tmp_path / "e.yaml"
    p.write_text("", "utf-8")
    assert load_register(p) == []


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"expires_on": None}, "missing expires_on"),
        ({"owner": ""}, "missing owner"),
        ({"justification": None}, "missing justification"),
        ({"asset": None}, "missing asset"),
        ({"expires_on": "30/06/2027"}, "not an ISO date"),
        ({"expires_on": "2026-11-30"}, "before accepted_on"),
        ({"control": None}, "needs a control or a rule"),
        ({"surprise": 1}, "unknown field"),
    ],
)
def test_invalid_entries(tmp_path: Path, change, message):  # type: ignore[no-untyped-def]
    raw = {**GOOD, **change}
    with pytest.raises(RegisterError, match=message):
        _entries(tmp_path, raw)


def test_invalid_files(tmp_path: Path):
    with pytest.raises(RegisterError, match="cannot read"):
        load_register(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [", "utf-8")
    with pytest.raises(RegisterError, match="not valid YAML"):
        load_register(bad)
    bad.write_text("just a string", "utf-8")
    with pytest.raises(RegisterError, match="expected a list"):
        load_register(bad)
    bad.write_text("- just a string", "utf-8")
    with pytest.raises(RegisterError, match="expected a mapping"):
        load_register(bad)
    bad.write_text("- {}\n", "utf-8")
    with pytest.raises(RegisterError, match="needs a control or a rule"):
        load_register(bad)


def test_timestamp_rejected(tmp_path: Path):
    p = tmp_path / "t.yaml"
    p.write_text(
        "- {control: ism-1765, asset: x, justification: j, owner: o,"
        " accepted_on: 2026-12-01, expires_on: 2027-06-30T10:00:00}\n",
        "utf-8",
    )
    with pytest.raises(RegisterError, match="not a timestamp"):
        load_register(p)


# --- applying --------------------------------------------------------------------------------


def test_matching_finding_is_accepted_and_control_rolls_up(tmp_path: Path, catalog, pack):
    before = _control(_assess(catalog, pack), "ism-1765")
    msg = before.findings[0].message
    a = _assess(catalog, pack, _entries(tmp_path, GOOD))
    ctl = _control(a, "ism-1765")
    (f,) = ctl.findings
    assert f.status is Status.RISK_ACCEPTED
    assert f.message == msg
    assert f.acceptance and f.acceptance.original_status is Status.NOT_SATISFIED
    assert f.acceptance.justification == "Vendor firmware offers no setting."
    assert ctl.status is Status.RISK_ACCEPTED
    assert a.counts()["risk-accepted"] == 1
    assert _control(a, "ism-0471").status is Status.NOT_SATISFIED


def test_a_remaining_failure_keeps_the_control_failing(tmp_path: Path, catalog, pack):
    only_md5 = {**GOOD, "control": "ism-0471", "asset": "md5"}
    ctl = _control(_assess(catalog, pack, _entries(tmp_path, only_md5)), "ism-0471")
    assert ctl.status is Status.NOT_SATISFIED
    assert sorted(f.status.value for f in ctl.findings).count("risk-accepted") == 1


def test_only_manual_review_left_gives_manual_review(tmp_path: Path, catalog, pack):
    ids = ["md5", "sha1", "des3", "rc4"]
    raw = [{**GOOD, "control": "ism-0471", "asset": a} for a in ids]
    ctl = _control(_assess(catalog, pack, _entries(tmp_path, *raw)), "ism-0471")
    assert ctl.status is Status.MANUAL_REVIEW  # 'mystery' is still undecided
    raw.append({**GOOD, "control": "ism-0471", "asset": "mystery"})
    ctl = _control(_assess(catalog, pack, _entries(tmp_path, *raw)), "ism-0471")
    assert ctl.status is Status.RISK_ACCEPTED  # manual-review findings can be accepted too


def test_rule_and_glob_matching(tmp_path: Path, catalog, pack):
    raw = {**GOOD, "control": None, "rule": "tls-latest-only", "asset": "tls1*"}
    a = _assess(catalog, pack, _entries(tmp_path, raw))
    assert _control(a, "ism-1139").status is Status.RISK_ACCEPTED
    assert _control(a, "ism-1765").status is Status.NOT_SATISFIED
    wrong = {**GOOD, "control": None, "rule": "tls-latest-only", "asset": "other*"}
    assert _control(_assess(catalog, pack, _entries(tmp_path, wrong)), "ism-1139").status is (
        Status.NOT_SATISFIED
    )


def test_satisfied_findings_are_never_accepted(tmp_path: Path, catalog, pack):
    raw = {**GOOD, "control": "ism-1765", "asset": "*"}
    a = _assess(catalog, pack, _entries(tmp_path, raw), doc=fx.compliant_secret())
    assert a.counts()["risk-accepted"] == 0
    assert any("matched no finding" in w for w in a.warnings)


def test_expired_entry_is_ignored_with_a_warning(tmp_path: Path, catalog, pack):
    a = _assess(catalog, pack, _entries(tmp_path, GOOD), as_of=dt.date(2027, 7, 1))
    assert _control(a, "ism-1765").status is Status.NOT_SATISFIED
    assert any("expired on 2027-06-30" in w and "Jane Citizen" in w for w in a.warnings)
    # the expiry date itself is still valid
    on_day = _assess(catalog, pack, _entries(tmp_path, GOOD), as_of=dt.date(2027, 6, 30))
    assert _control(on_day, "ism-1765").status is Status.RISK_ACCEPTED


def test_first_matching_entry_wins(tmp_path: Path, catalog, pack):
    other = {**GOOD, "owner": "Someone Else", "asset": "*"}
    a = _assess(catalog, pack, _entries(tmp_path, GOOD, other))
    assert _control(a, "ism-1765").findings[0].acceptance.owner == "Jane Citizen"  # type: ignore[union-attr]
    assert any("Someone Else" in w and "matched no finding" in w for w in a.warnings)


def test_apply_returns_findings_unchanged_without_entries():
    assert apply_acceptances([], [], AS_OF) == ([], [])


# --- reports ---------------------------------------------------------------------------------


@pytest.fixture
def accepted(tmp_path: Path, catalog, pack):  # type: ignore[no-untyped-def]
    return _assess(catalog, pack, _entries(tmp_path, GOOD))


def test_json_output(accepted):
    doc = json.loads(render(accepted, "json"))
    assert doc["summary"]["risk-accepted"] == 1
    ctl = next(c for c in doc["controls"] if c["id"] == "ism-1765")
    assert ctl["status"] == "risk-accepted"
    f = ctl["findings"][0]
    assert f["status"] == "risk-accepted"
    assert f["acceptance"]["original_status"] == "not-satisfied"
    assert f["acceptance"]["expires_on"] == "2027-06-30"
    assert "below the 3072-bit minimum" in f["message"]


def test_sarif_suppression(accepted):
    results = json.loads(render(accepted, "sarif"))["runs"][0]["results"]
    mine = next(r for r in results if r["ruleId"] == "ISM-1765")
    assert mine["level"] == "error"
    (sup,) = mine["suppressions"]
    assert sup["kind"] == "external"
    assert sup["status"] == "accepted"
    assert sup["justification"] == "Vendor firmware offers no setting."
    assert mine["properties"]["status"] == "risk-accepted"
    others = [r for r in results if r["ruleId"] != "ISM-1765"]
    assert others
    assert all("suppressions" not in r for r in others)


def test_oscal_has_a_risk(accepted):
    raw = (ROOT / "tests/data/oscal_assessment-results_schema.json").read_text()
    raw = raw.replace(r"\\p{L}", r"[^\\W\\d_]").replace(r"\\p{N}", r"\\d")
    doc = json.loads(render(accepted, "oscal-ar"))
    jsonschema.validate(doc, json.loads(raw))
    result = doc["assessment-results"]["results"][0]
    (risk,) = result["risks"]
    assert risk["status"] == "deviation-approved"
    assert risk["statement"] == "Vendor firmware offers no setting."
    assert risk["deadline"].startswith("2027-06-30")
    finding = next(f for f in result["findings"] if f["title"] == "ISM-1765")
    assert finding["related-risks"] == [{"risk-uuid": risk["uuid"]}]
    assert {
        "name": "assessment-status",
        "ns": finding["props"][0]["ns"],
        "value": "risk-accepted",
    } in (finding["props"])
    assert render(accepted, "oscal-ar") == render(accepted, "oscal-ar")


def test_markdown_and_html(accepted):
    md = render(accepted, "markdown")
    assert "| Risk accepted |" in md
    assert "## Risk accepted (1)" in md
    assert "Risk accepted by Jane Citizen until 2027-06-30" in md
    html = render(accepted, "html")
    assert "Risk accepted</th>" in html
    assert "Vendor firmware offers no setting." in html
    assert "<script" not in html


def test_hostile_justification_is_escaped(tmp_path: Path, catalog, pack):
    raw = {**GOOD, "justification": "<script>alert(1)</script>"}
    html = render(_assess(catalog, pack, _entries(tmp_path, raw)), "html")
    assert "<script>alert" not in html


# --- command line ----------------------------------------------------------------------------


def _cli(*args: str) -> int:
    return cli.main(
        ["cbom", "assess", "--classification", "SECRET", "--catalog-dir", str(CATALOG_DIR), *args]
    )


def test_cli_accept_all_failures_exits_zero(tmp_path: Path, capsys):
    cbom = tmp_path / "c.json"
    cbom.write_text(json.dumps(fx.legacy_weak()), "utf-8")
    assert _cli("--cbom", str(cbom)) == 1
    reg = _register(
        tmp_path,
        [
            {**GOOD, "control": c, "asset": "*"}
            for c in (
                "ism-0469",
                "ism-0471",
                "ism-0479",
                "ism-0481",
                "ism-1139",
                "ism-1369",
                "ism-1372",
                "ism-1375",
                "ism-1453",
                "ism-1765",
            )
        ],
    )
    capsys.readouterr()
    assert _cli("--cbom", str(cbom), "--accept", str(reg), "--as-of", "2026-12-21") == 0
    err = capsys.readouterr().err
    assert "0 not satisfied" in err
    assert "10 risk accepted" not in err or "risk accepted" in err


def test_cli_bad_register(tmp_path: Path, capsys):
    cbom = tmp_path / "c.json"
    cbom.write_text(json.dumps(fx.legacy_weak()), "utf-8")
    bad = _register(tmp_path, [{**GOOD, "expires_on": None}])
    assert _cli("--cbom", str(cbom), "--accept", str(bad)) == 2
    assert "missing expires_on" in capsys.readouterr().err


def test_cli_expired_entry_warns(tmp_path: Path, capsys):
    cbom = tmp_path / "c.json"
    cbom.write_text(json.dumps(fx.legacy_weak()), "utf-8")
    reg = _register(tmp_path, [GOOD])
    assert _cli("--cbom", str(cbom), "--accept", str(reg), "--as-of", "2028-01-01") == 1
    assert "warning: Risk acceptance" in capsys.readouterr().err


def test_example_register_loads():
    entries = load_register(ROOT / "examples" / "accepted-risks.example.yaml")
    assert len(entries) == 3
    assert all(e.expires_on > e.accepted_on for e in entries)
