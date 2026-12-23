"""Key management plan: profile, safety, inventory, build, renderers and CLI (synthetic data)."""

from __future__ import annotations

import copy
import datetime as dt
import json
import re
import zipfile
from typing import Any

import pytest
import yaml

from ismkit import cli
from ismkit.catalog.oscal import Catalog
from ismkit.cbom import Cbom, load_cbom, parse_cbom
from ismkit.kmp import render
from ismkit.kmp.build import KMP_CONTROLS, Inputs, build_document, sha256
from ismkit.kmp.doc import Heading, Table, is_gap
from ismkit.kmp.inventory import build_inventory, map_items
from ismkit.kmp.profile import ProfileError, load_profile, parse_profile
from ismkit.kmp.safety import KeyMaterialError, check_cbom, check_profile
from ismkit.kmp.skeleton import render_skeleton

from . import fixtures_cbom as fx
from .conftest import CATALOG_DIR, GOLDEN, ROOT

EXAMPLE_CBOM = ROOT / "examples" / "small-office.cbom.json"
EXAMPLE_PROFILE = ROOT / "examples" / "small-office.kmp.yaml"
AS_OF = dt.date(2026, 12, 21)
STAMP = "2026-12-21T00:00:00Z"
CAT = ["--catalog-dir", str(CATALOG_DIR)]
FIXED = ["--as-of", "2026-12-21", "--generated-at", STAMP]


def example_data() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(EXAMPLE_PROFILE.read_text("utf-8"))
    return data


def complete_data() -> dict[str, Any]:
    """The example profile with every deliberate gap filled in."""
    d = example_data()
    d["document"]["approver"]["date"] = "2026-12-01"
    d["system"]["cryptographic_equipment"][1]["assurance"] = "FIPS 140-3 validated module"
    d["accounting"]["review"] = "Quarterly."
    d["pqc"] = {"plan": "See PQC roadmap v1.", "owner": "ciso", "plan_reviewed": "2026-11-01"}
    for c in d["key_classes"]:
        if c["id"] == "ssh-host":
            c["tooling"]["destruction"] = {"tool": "Rebuild script", "mode": "manual"}
        for f in ("registration", "recovery", "destruction", "backup"):
            if not c.get(f):
                c[f] = "Documented."
    return d


def make_inputs(
    data: dict[str, Any], cbom: Cbom | None = None, catalog: Catalog | None = None, **kw: Any
) -> Inputs:
    from ismkit.catalog.oscal import load_catalog

    raw = EXAMPLE_CBOM.read_bytes()
    profile = parse_profile(copy.deepcopy(data))
    return Inputs(
        cbom=cbom or load_cbom(EXAMPLE_CBOM),
        cbom_bytes=raw,
        cbom_name="small-office.cbom.json",
        profile=profile,
        profile_bytes=yaml.safe_dump(data).encode(),
        profile_name="p.yaml",
        catalog=catalog or load_catalog(CATALOG_DIR),
        catalog_sha256="0" * 64,
        as_of=kw.pop("as_of", AS_OF),
        generated_at=STAMP,
        invocation="ismkit kmp build ...",
        **kw,
    )


def doc_text(doc: Any) -> str:
    return render.render_markdown(doc)


# -- safety ------------------------------------------------------------------------------------
def test_cbom_with_private_key_value_is_rejected():
    bad = fx.bom(
        [
            {
                "type": "cryptographic-asset",
                "bom-ref": "k",
                "name": "k",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": "private-key", "value": "AAAA"},
                },
            }
        ]
    )
    with pytest.raises(KeyMaterialError, match="private-key"):
        check_cbom(bad)


def test_public_key_value_is_allowed():
    ok = fx.bom(
        [
            {
                "type": "cryptographic-asset",
                "bom-ref": "k",
                "name": "k",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": "public-key", "value": "AAAA"},
                },
            }
        ]
    )
    check_cbom(ok)


@pytest.mark.parametrize(
    "armour",
    [
        "-----BEGIN RSA PRIVATE KEY-----\nabc",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "PuTTY-User-Key-File-3: ssh-ed25519",
    ],
)
def test_pem_private_key_anywhere_is_rejected(armour):
    doc = fx.bom([])
    doc["metadata"]["note"] = armour
    with pytest.raises(KeyMaterialError, match="private key material"):
        check_cbom(doc)
    with pytest.raises(KeyMaterialError):
        check_profile({"system": {"description": armour}})


def test_message_does_not_repeat_the_material():
    with pytest.raises(KeyMaterialError) as e:
        check_profile({"notes": "-----BEGIN PRIVATE KEY-----\nSECRETBYTES"})
    assert "SECRETBYTES" not in str(e.value)


def test_credential_named_field_must_be_empty():
    check_profile({"a": {"password": ""}})
    with pytest.raises(KeyMaterialError, match="credential"):
        check_profile({"a": {"password": "hunter2"}})


def test_profile_loader_rejects_key_material(tmp_path):
    d = example_data()
    d["system"]["description"] = "-----BEGIN EC PRIVATE KEY-----"
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(d))
    with pytest.raises(KeyMaterialError):
        load_profile(p)


# -- profile -----------------------------------------------------------------------------------
def test_example_profile_loads():
    prof, raw = load_profile(EXAMPLE_PROFILE)
    assert prof.classes[0].id == "tls-server"
    assert prof.classes[0].cryptoperiod_days == 90
    assert prof.classes[1].cryptoperiod_na.startswith("Host keys")
    assert raw


def test_gap_semantics_empty_and_todo():
    d = example_data()
    d["key_classes"][0]["generation"] = "TODO describe"
    d["key_classes"][0]["storage"] = None
    d["key_classes"][0]["access"] = {"na": ""}
    prof = parse_profile(d)
    a = prof.classes[0].answers
    assert a["generation"] is None and a["storage"] is None and a["access"] is None
    assert a["usage"] is not None


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d.update(bogus=1), "unknown key"),
        (lambda d: d.update(schema="x"), "schema"),
        (lambda d: d["document"].update(nope=1), "document: unknown"),
        (lambda d: d["key_classes"][0].update(nope=1), "key_classes[0]: unknown"),
        (lambda d: d["key_classes"][0]["match"].append({"nope": 1}), "match[1]"),
        (lambda d: d["key_classes"].append(dict(d["key_classes"][0])), "duplicate"),
        (lambda d: d["key_classes"][0].update(cryptoperiod_days=-5), "positive whole"),
        (lambda d: d["key_classes"][0].update(cryptoperiod_days=True), "positive whole"),
        (lambda d: d["key_classes"][0].update(generation={"x": 1}), "{na:"),
        (lambda d: d["document"].update(last_reviewed="soon"), "not a date"),
        (lambda d: d["document"].update(review_interval_months="x"), "whole number"),
        (lambda d: d["roles"].append({"title": "x"}), "id is required"),
        (lambda d: d["key_classes"].append({"name": "x"}), "id is required"),
        (lambda d: d["key_classes"][0].update(match="x"), "list of rules"),
        (lambda d: d.update(compromise={"rekey": ["a"]}), "expected text"),
    ],
)
def test_profile_validation(mutate, message):
    d = example_data()
    mutate(d)
    with pytest.raises(ProfileError, match=message.replace("[", r"\[").replace("{", r"\{")):
        parse_profile(d)


def test_profile_file_errors(tmp_path):
    with pytest.raises(ProfileError, match="cannot read"):
        load_profile(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [unclosed")
    with pytest.raises(ProfileError, match="not valid YAML"):
        load_profile(bad)


def test_timestamp_date_rejected():
    d = example_data()
    d["document"]["last_reviewed"] = dt.datetime(2026, 1, 1, 12, 0)
    with pytest.raises(ProfileError, match="not a timestamp"):
        parse_profile(d)


# -- inventory ---------------------------------------------------------------------------------
def test_inventory_items_and_mapping():
    cbom = load_cbom(EXAMPLE_CBOM)
    inv = build_inventory(cbom)
    prof = parse_profile(example_data())
    map_items(inv.items, prof.classes)
    by = {it.id: it for it in inv.items}
    assert by["tls-leaf-cert"].klass == "tls-server"
    assert by["tls-leaf-cert"].validity_days == 90
    assert by["tls-leaf-cert"].families == ["ecdsa"]
    assert by["tls-leaf-cert"].key_size == 256
    assert by["holder:strongswan"].klass == "vpn"
    assert by["holder:openssh-9"].klass == "ssh-host"
    assert all(it.klass for it in inv.items)
    # the leaf public key is folded into its certificate, not listed twice
    assert "tls-leaf-key" not in by


def test_first_match_wins_and_ambiguity_is_noted():
    cbom = load_cbom(EXAMPLE_CBOM)
    inv = build_inventory(cbom)
    d = example_data()
    d["key_classes"][0]["match"].append({"holder": "openssh-9"})
    d["key_classes"][3]["match"].append({"holder": "openssh-9"})
    prof = parse_profile(d)
    map_items(inv.items, prof.classes)
    it = next(i for i in inv.items if i.id == "holder:openssh-9")
    assert it.klass == "tls-server" and "ssh-host" in it.also_matches


@pytest.mark.parametrize(
    ("rule", "expect"),
    [
        ({"holder_name": "open*"}, True),
        ({"holder": ["x", "openssh-9"]}, True),
        ({"protocol": "ssh", "asset_type": "holder"}, True),
        ({"protocol": "ssh", "asset_type": "certificate"}, False),
        ({"holder_property": {"k": "v*"}}, True),
        ({"holder_property": {"k": "z"}}, False),
        ({"asset_property": {"missing": "*"}}, False),
        ({"material_type": "public-key"}, False),
        ({"name": "open*"}, True),
        ({}, False),
    ],
)
def test_rule_semantics(rule, expect):
    from ismkit.kmp.inventory import Item, rule_matches

    it = Item(
        "holder:openssh-9",
        "holder",
        "openssh-9",
        "openssh-9",
        "openssh-9",
        {"k": "v1"},
        {},
        ["ssh"],
        [],
        [],
    )
    assert rule_matches(rule, it) is expect


def test_trust_store_roots_are_counted_not_inventoried():
    def cert(i: int, loc: str) -> dict[str, Any]:
        return {
            "type": "cryptographic-asset",
            "bom-ref": f"c{i}",
            "name": f"Root {i}",
            "evidence": {"occurrences": [{"location": loc}]},
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": f"CN=Root {i}",
                    "issuerName": f"CN=Root {i}",
                    "notValidBefore": "2020-01-01T00:00:00Z",
                    "notValidAfter": "2040-01-01T00:00:00Z",
                },
            },
        }

    comps = [
        fx.gen.holder(
            "img",
            "application",
            "image",
            "1",
            [
                cert(1, "/etc/ssl/certs/a.pem"),
                cert(2, "/etc/ssl/certs/b.pem"),
                cert(3, "/srv/leaf.pem"),
            ],
        )
    ]
    inv = build_inventory(parse_cbom(fx.bom(comps)))
    assert [t.roots for t in inv.trust_stores] == [2]
    assert [i.id for i in inv.items] == ["c3"]


def test_certificate_with_bad_dates_is_flagged():
    comps = [
        fx.gen.holder(
            "h",
            "application",
            "h",
            "1",
            [
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "c",
                    "name": "c",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {
                            "subjectName": "CN=a",
                            "issuerName": "CN=b",
                            "notValidBefore": "2026-05-01",
                            "notValidAfter": "2026-01-01",
                        },
                    },
                },
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "d",
                    "name": "d",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": {"subjectName": "CN=a", "notValidAfter": "junk"},
                    },
                },
            ],
        )
    ]
    inv = build_inventory(parse_cbom(fx.bom(comps)))
    probs = {i.id: i.validity_problem for i in inv.items}
    assert "earlier" in probs["c"] and "missing or unreadable" in probs["d"]


def test_top_level_asset_without_holder_gets_its_own_item():
    comps = [
        fx.gen.key("k1", "orphan key", "secret-key", "a1", 256),
        fx.gen.algo("a1", "AES-256-GCM", "ae"),
    ]
    inv = build_inventory(parse_cbom(fx.bom(comps)))
    assert [i.kind for i in inv.items] == ["key-material"]


# -- build -------------------------------------------------------------------------------------
def test_complete_profile_has_no_gaps():
    doc = build_document(make_inputs(complete_data()))
    assert [g.text for g in doc.gaps] == []
    assert doc.unmapped == [] and doc.expired_reviews == []


def test_example_gaps_are_visible_and_numbered():
    doc = build_document(make_inputs(example_data()))
    assert len(doc.gaps) == 13
    assert [g.id for g in doc.gaps] == [f"G-{n:03d}" for n in range(1, 14)]
    text = doc_text(doc)
    assert "**GAP**: Registration not provided" in text
    assert "Completeness at generation: 13 gap(s)" in text


def test_nothing_is_invented_for_an_empty_skeleton(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(render_skeleton(load_cbom(EXAMPLE_CBOM)), "utf-8")
    prof, raw = load_profile(p)
    inp = make_inputs(yaml.safe_load(raw))
    doc = build_document(inp)
    # every item is unmapped (skeleton rules are filled, so they map) but all text is a gap
    lifecycle_rows = [
        r
        for b in doc.blocks
        if isinstance(b, Table) and b.caption == "Lifecycle"
        for r in b.rows
        if r[0] not in ("Cryptoperiod",)
    ]
    assert lifecycle_rows and all(is_gap(r[1]) for r in lifecycle_rows)
    assert len(doc.gaps) > 80
    assert prof.classes


def test_unmapped_items_are_reported():
    d = complete_data()
    d["key_classes"] = [c for c in d["key_classes"] if c["id"] != "vpn"]
    doc = build_document(make_inputs(d))
    assert len(doc.unmapped) == 2
    assert any(g.category == "mapping" for g in doc.gaps)


def test_role_references_must_resolve():
    d = complete_data()
    d["key_classes"][0]["owner"] = "nobody"
    d["key_classes"][1]["custodian"] = ""
    doc = build_document(make_inputs(d))
    texts = " ".join(g.text for g in doc.gaps)
    assert "'nobody' is not defined" in texts and "custodian role not set" in texts


def cbom_with_cert(not_before: str, not_after: str) -> Cbom:
    raw = json.loads(EXAMPLE_CBOM.read_text("utf-8"))
    for comp in raw["components"]:
        for a in comp.get("components", []):
            cp = a.get("cryptoProperties", {}).get("certificateProperties")
            if cp:
                cp["notValidBefore"], cp["notValidAfter"] = not_before, not_after
    return parse_cbom(raw)


def test_expired_certificate_is_an_inconsistency():
    inp = make_inputs(
        complete_data(), cbom=cbom_with_cert("2025-01-01T00:00:00Z", "2025-03-01T00:00:00Z")
    )
    doc = build_document(inp)
    assert any("expired" in g.text and g.category == "inconsistency" for g in doc.gaps)


def test_validity_longer_than_cryptoperiod_is_flagged_and_expiry_soon_is_not():
    inp = make_inputs(
        complete_data(), cbom=cbom_with_cert("2026-12-01T00:00:00Z", "2027-01-05T00:00:00Z")
    )
    assert not [g for g in build_document(inp).gaps]
    d = complete_data()
    d["key_classes"][0]["cryptoperiod_days"] = 20
    doc = build_document(
        make_inputs(d, cbom=cbom_with_cert("2026-12-01T00:00:00Z", "2027-01-05T00:00:00Z"))
    )
    assert any("exceeds the 20-day cryptoperiod" in g.text for g in doc.gaps)
    assert "expires in 15 days" in doc_text(doc)


def test_bad_certificate_dates_become_gaps():
    inp = make_inputs(complete_data(), cbom=cbom_with_cert("2026-05-01", "2026-01-01"))
    assert any("earlier than" in g.text for g in build_document(inp).gaps)


def test_reviews_expire():
    d = complete_data()
    d["document"]["next_review"] = "2026-06-01"
    d["key_classes"][0]["review_due"] = "2026-01-01"
    doc = build_document(make_inputs(d))
    assert any("document review was due" in e for e in doc.expired_reviews)
    assert any("key class tls-server" in e for e in doc.expired_reviews)


def test_risk_acceptances_listed_and_expiry_counted(tmp_path):
    from ismkit.accept import load_register

    reg = tmp_path / "r.yaml"
    reg.write_text(
        yaml.safe_dump(
            [
                {
                    "control": "ism-0507",
                    "asset": "*",
                    "justification": "j",
                    "owner": "o",
                    "accepted_on": "2026-01-01",
                    "expires_on": "2026-06-30",
                },
                {
                    "control": "ism-1091",
                    "asset": "*",
                    "justification": "j",
                    "owner": "o",
                    "accepted_on": "2026-01-01",
                    "expires_on": "2027-06-30",
                },
            ]
        )
    )
    doc = build_document(make_inputs(complete_data(), acceptances=load_register(reg)))
    assert len(doc.expired_reviews) == 1
    text = doc_text(doc)
    assert "active" in text and "has expired" in text


def test_baseline_controls_follow_the_stated_classification():
    d = complete_data()
    d["document"]["system_classification"] = "SECRET"
    text = doc_text(build_document(make_inputs(d)))
    assert "Out of scope: HACE" in text
    assert "commercial-grade cryptography is not sufficient" in text.replace("\n", " ").lower() or (
        "Commercial-grade cryptography is not sufficient" in text
    )
    d["document"]["system_classification"] = ""
    doc = build_document(make_inputs(d))
    assert any("classification not stated" in g.text for g in doc.gaps)
    with pytest.raises(ProfileError, match="system_classification"):
        build_document(
            make_inputs({**d, "document": {**d["document"], "system_classification": "x"}})
        )


def test_assessment_is_woven_into_traceability_and_mismatches_flagged():
    assessment = {
        "schema": "ismkit.assessment/1",
        "classification": "PROTECTED",
        "classification_code": "P",
        "ism_release": "2026.12.18",
        "as_of": "2026-12-21",
        "tool_version": "0.1.0",
        "controls": [{"id": "ism-1449", "status": "not-satisfied"}],
    }
    doc = build_document(
        make_inputs(complete_data(), assessment=assessment, assessment_bytes=b"{}")
    )
    text = doc_text(doc)
    assert "Assessment result: not-satisfied" in text
    assert "Human review: not in the supplied assessment" in text
    bad = {**assessment, "classification_code": "S", "ism_release": "2020.01"}
    doc = build_document(make_inputs(complete_data(), assessment=bad, assessment_bytes=b"{}"))
    cats = [g.text for g in doc.gaps]
    assert any("classification S" in t for t in cats) and any("ISM 2020.01" in t for t in cats)


def test_traceability_covers_every_declared_control():
    doc = build_document(make_inputs(complete_data()))
    table = next(
        b for b in doc.blocks if isinstance(b, Table) and b.caption == "Control traceability"
    )
    got = {r[0].split()[0].lower() for r in table.rows}
    assert got == set(KMP_CONTROLS)


def test_provenance_hashes_inputs():
    inp = make_inputs(complete_data())
    doc = build_document(inp)
    assert doc.provenance["CBOM sha256"] == sha256(EXAMPLE_CBOM.read_bytes())
    assert doc.provenance["ISM release"].startswith("2026.12.18")
    assert doc.provenance["Document generated (UTC)"] == STAMP


def test_document_states_it_is_not_an_assessment():
    text = doc_text(build_document(make_inputs(complete_data())))
    assert "not itself an assessment" in text
    assert "need human review" in text
    assert "has not been verified from an ASD primary source" in text
    assert "HACE" in text


# -- renderers ---------------------------------------------------------------------------------
def test_html_is_self_contained_and_escapes_everything():
    d = complete_data()
    d["document"]["marking"] = "</style><script>alert(1)</script>"
    d["system"]["description"] = "<img src=x onerror=alert(1)>"
    html = render.render_html(build_document(make_inputs(d)))
    assert "<script" not in html.lower().replace("&lt;script", "")
    assert "<img" not in html
    assert "http://" not in html
    assert not re.search(r"<[^>]*\ssrc=", html) and "<link" not in html
    assert html.count("</style>") == 1


def test_html_marks_gaps_and_has_print_marking():
    html = render.render_html(build_document(make_inputs(example_data())))
    assert 'class="gap"' in html
    assert '@top-center{content:"OFFICIAL: Sensitive"' in html


def test_missing_marking_is_shown_not_invented():
    d = complete_data()
    d["document"]["marking"] = ""
    doc = build_document(make_inputs(d))
    assert doc_text(doc).startswith("**[CLASSIFICATION MARKING NOT SUPPLIED]**")
    assert any("marking not supplied" in g.text for g in doc.gaps)


def test_docx_round_trip(tmp_path):
    docx = pytest.importorskip("docx")
    out = tmp_path / "plan.docx"
    doc = build_document(make_inputs(example_data()))
    render.render_docx(doc, out)
    back = docx.Document(str(out))
    headings = [p.text for p in back.paragraphs if p.style.name.startswith("Heading")]
    assert any(h.startswith("16. Control traceability") for h in headings)
    assert len(back.tables) >= 20
    assert "OFFICIAL: Sensitive" in back.sections[0].header.paragraphs[0].text
    cells = [c.text for t in back.tables for r in t.rows for c in r.cells]
    assert any(c.startswith("GAP:") for c in cells)
    with zipfile.ZipFile(out) as z:
        assert z.testzip() is None
        assert "w:shd" in z.read("word/document.xml").decode()


def test_docx_without_dependency_gives_a_clear_error(tmp_path, monkeypatch):
    import builtins

    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "docx" or name.startswith("docx."):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(render.DocxUnavailableError, match=r"ismkit\[docx\]"):
        render.render_docx(build_document(make_inputs(example_data())), tmp_path / "x.docx")


def test_headings_are_numbered_in_order():
    doc = build_document(make_inputs(complete_data()))
    tops = [b.text for b in doc.blocks if isinstance(b, Heading) and b.level == 1]
    assert tops[0].startswith("1. ") and tops[16].startswith("17. Gap register")
    assert tops[-3:] == [
        "Annex A. Key inventory (from the CBOM)",
        "Annex B. Provenance and reproduction",
        "Annex C. Sources and their standing",
    ]


def test_golden_markdown():
    text = doc_text(build_document(make_inputs(example_data())))
    golden = GOLDEN / "kmp-small-office.md"
    import os

    if os.environ.get("UPDATE_GOLDEN"):
        golden.write_text(text, "utf-8")
    assert text == golden.read_text("utf-8")


# -- CLI ---------------------------------------------------------------------------------------
def run(*argv: str) -> int:
    return cli.main(list(argv))


BASE = ["--cbom", str(EXAMPLE_CBOM), "--profile", str(EXAMPLE_PROFILE), *CAT, *FIXED]


def test_cli_init_writes_loadable_skeleton(tmp_path, capsys):
    out = tmp_path / "p.yaml"
    assert run("kmp", "init", "--cbom", str(EXAMPLE_CBOM), "--output", str(out)) == 0
    assert run("kmp", "init", "--cbom", str(EXAMPLE_CBOM), "--output", str(out)) == 2
    assert "exists" in capsys.readouterr().err
    assert run("kmp", "init", "--cbom", str(EXAMPLE_CBOM), "--output", str(out), "--force") == 0
    prof, _ = load_profile(out)
    assert {c.id for c in prof.classes} >= {"ssh-keys", "tls-certificate"}
    assert run("kmp", "init", "--cbom", str(EXAMPLE_CBOM)) == 0
    assert "schema: ismkit-kmp-profile/1" in capsys.readouterr().out


def test_skeleton_for_a_cbom_without_keys():
    text = render_skeleton(parse_cbom(fx.bom([])))
    assert "key_classes:\n  []" in text
    assert yaml.safe_load(text)["schema"] == "ismkit-kmp-profile/1"


def test_skeleton_round_trips_to_a_build(tmp_path):
    p = tmp_path / "p.yaml"
    run("kmp", "init", "--cbom", str(EXAMPLE_CBOM), "--output", str(p))
    assert run("kmp", "check", "--cbom", str(EXAMPLE_CBOM), "--profile", str(p), *CAT, *FIXED) == 1


def test_cli_check_exit_codes(capsys, tmp_path):
    assert run("kmp", "check", *BASE) == 1
    cap = capsys.readouterr()
    assert "G-001" in cap.out and "13 gap(s)" in cap.err
    p = tmp_path / "full.yaml"
    p.write_text(yaml.safe_dump(complete_data()))
    args = ["kmp", "check", "--cbom", str(EXAMPLE_CBOM), "--profile", str(p), *CAT, *FIXED]
    assert run(*args) == 0
    d = complete_data()
    d["document"]["next_review"] = "2026-01-01"
    p.write_text(yaml.safe_dump(d))
    assert run(*args) == 1
    assert "expired review" in capsys.readouterr().out


def test_cli_check_reports_unmapped(tmp_path, capsys):
    d = complete_data()
    d["key_classes"] = d["key_classes"][:1]
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(d))
    assert run("kmp", "check", "--cbom", str(EXAMPLE_CBOM), "--profile", str(p), *CAT, *FIXED) == 1
    assert "unmapped key asset" in capsys.readouterr().out


def test_cli_build_all_formats_and_reproducible(tmp_path):
    pytest.importorskip("docx")
    a, b = tmp_path / "a", tmp_path / "b"
    for out in (a, b):
        rc = run(
            "kmp",
            "build",
            *BASE,
            "--format",
            "markdown",
            "--format",
            "html",
            "--format",
            "docx",
            "--output-dir",
            str(out),
        )
        assert rc == 0
    for name in ("key-management-plan.md", "key-management-plan.html"):
        assert (a / name).read_bytes() == (b / name).read_bytes()
    assert (a / "key-management-plan.docx").stat().st_size > 5000
    assert sha256(EXAMPLE_CBOM.read_bytes()) in (a / "key-management-plan.md").read_text()


def test_cli_build_strict_and_stdout(capsys, tmp_path):
    assert run("kmp", "build", *BASE) == 0
    assert capsys.readouterr().out.startswith("**OFFICIAL: Sensitive**")
    assert run("kmp", "build", *BASE, "--strict") == 1
    assert run("kmp", "build", *BASE, "--format", "html") == 2
    assert "need --output-dir" in capsys.readouterr().err
    out = tmp_path / "x.html"
    assert run("kmp", "build", *BASE, "--format", "html", "--output", str(out)) == 0
    assert out.read_text().startswith("<!DOCTYPE html>")
    assert (
        run("kmp", "build", *BASE, "--format", "html", "--format", "markdown", "--output", str(out))
        == 2
    )


def test_cli_docx_missing_dependency(tmp_path, monkeypatch, capsys):
    def boom(*_a: Any) -> None:
        raise render.DocxUnavailableError("needs ismkit[docx]")

    monkeypatch.setattr("ismkit.kmp.cli.render_docx", boom)
    rc = run("kmp", "build", *BASE, "--format", "docx", "--output-dir", str(tmp_path))
    assert rc == 2 and "ismkit[docx]" in capsys.readouterr().err


def test_cli_rejects_cbom_with_key_material(tmp_path, capsys):
    doc = fx.bom([])
    doc["metadata"]["x"] = "-----BEGIN PRIVATE KEY-----"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc))
    rc = run("kmp", "check", "--cbom", str(bad), "--profile", str(EXAMPLE_PROFILE), *CAT, *FIXED)
    assert rc == 2 and "private key material" in capsys.readouterr().err


def test_cli_input_errors(tmp_path, capsys):
    assert (
        run(
            "kmp",
            "check",
            "--cbom",
            str(tmp_path / "no.json"),
            "--profile",
            str(EXAMPLE_PROFILE),
            *CAT,
        )
        == 2
    )
    notjson = tmp_path / "n.json"
    notjson.write_text("{")
    assert run("kmp", "check", "--cbom", str(notjson), "--profile", str(EXAMPLE_PROFILE), *CAT) == 2
    bad_assess = tmp_path / "a.json"
    bad_assess.write_text('{"schema": "other"}')
    assert run("kmp", "check", *BASE, "--assessment", str(bad_assess)) == 2
    assert run("kmp", "check", *BASE, "--assessment", str(tmp_path / "missing.json")) == 2
    assert run("kmp", "check", *BASE, "--accept", str(tmp_path / "missing.yaml")) == 2
    assert "cannot read" in capsys.readouterr().err


def test_cli_uses_assessment_and_registers(tmp_path, capsys):
    out = tmp_path / "ass.json"
    run(
        "cbom",
        "assess",
        "--cbom",
        str(EXAMPLE_CBOM),
        "--classification",
        "PROTECTED",
        *CAT,
        "--format",
        "json",
        "--output",
        str(out),
        "--fail-on",
        "never",
    )
    reg = tmp_path / "reg.yaml"
    reg.write_text(
        yaml.safe_dump(
            [
                {
                    "control": "ism-0507",
                    "asset": "*",
                    "justification": "j",
                    "owner": "o",
                    "accepted_on": "2026-01-01",
                    "expires_on": "2027-01-01",
                }
            ]
        )
    )
    prof = complete_data()
    prof["risk_acceptances"] = ["reg.yaml"]
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump(prof))
    rc = run(
        "kmp",
        "build",
        "--cbom",
        str(EXAMPLE_CBOM),
        "--profile",
        str(p),
        "--assessment",
        str(out),
        *CAT,
        *FIXED,
        "--output",
        str(tmp_path / "o.md"),
    )
    assert rc == 0
    text = (tmp_path / "o.md").read_text()
    assert "Assessment result supplied: PROTECTED" in text and "ISM-0507" in text
    assert "reg.yaml sha256" in text and "--assessment ass.json" in text


def test_source_date_epoch_sets_the_timestamp(monkeypatch, tmp_path):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1766275200")
    out = tmp_path / "o.md"
    run(
        "kmp",
        "build",
        "--cbom",
        str(EXAMPLE_CBOM),
        "--profile",
        str(EXAMPLE_PROFILE),
        *CAT,
        "--as-of",
        "2026-12-21",
        "--output",
        str(out),
    )
    assert "2025-12-21T00:00:00Z" in out.read_text()


def test_skeleton_class_ids_are_unique(monkeypatch):
    """Holder items and key material with the same protocol hint must not share an id."""
    from ismkit.kmp import skeleton

    real = skeleton._hint

    def hint(it):
        _, atype, name = real(it)
        return ("ssh-keys", atype, name)

    monkeypatch.setattr(skeleton, "_hint", hint)
    text = render_skeleton(load_cbom(EXAMPLE_CBOM))
    ids = [c["id"] for c in yaml.safe_load(text)["key_classes"]]
    assert len(ids) == len(set(ids)) and len(ids) > 1


# -- tooling, negatives, proposals, CA chains -------------------------------------------------
def test_negative_answer_is_not_a_gap_and_is_listed_as_a_weakness():
    data = complete_data()
    data["key_classes"][0]["backup"] = {"negative": "no backup exists", "fix": "Add one."}
    doc = build_document(make_inputs(data))
    assert doc.gaps == []
    text = doc_text(doc)
    assert "Not done: no backup exists" in text
    assert "Weaknesses and planned improvements" in text and "Add one." in text
    assert "stated negative" in text


def test_tooling_cell_rules():
    data = complete_data()
    data["key_classes"][0]["tooling"]["rotation"] = {"tool": "cron job", "mode": "scheduled"}
    data["key_classes"][0]["tooling"]["backup"] = {"negative": "not backed up"}
    data["key_classes"][1]["tooling"]["revocation"] = None
    doc = build_document(make_inputs(data))
    texts = [g.text for g in doc.gaps]
    assert any("scheduled but no schedule" in t for t in texts)
    assert any("tool or process not stated" in t for t in texts)
    assert "Not done: not backed up" in doc_text(doc)


def test_class_without_tooling_matrix_is_one_visible_gap():
    data = complete_data()
    del data["key_classes"][0]["tooling"]
    doc = build_document(make_inputs(data))
    assert [g.category for g in doc.gaps] == ["tooling"]


@pytest.mark.parametrize(
    "cell",
    [
        {"tool": "x", "mode": "sometimes"},
        {"tool": "x", "mode": "manual", "extra": 1},
        "free text",
        {"negative": "x", "unknown": "y"},
    ],
)
def test_bad_tooling_cells_are_rejected(cell):
    data = complete_data()
    data["key_classes"][0]["tooling"]["rotation"] = cell
    with pytest.raises(ProfileError):
        parse_profile(data)


def test_unknown_tooling_function_and_bad_proposal_rejected():
    data = complete_data()
    data["key_classes"][0]["tooling"]["teleport"] = {"tool": "x", "mode": "manual"}
    with pytest.raises(ProfileError):
        parse_profile(data)
    data = complete_data()
    data["key_classes"][0]["proposed_cryptoperiod"] = {"days": -1}
    with pytest.raises(ProfileError):
        parse_profile(data)


def test_proposed_cryptoperiod_is_marked_not_adopted():
    data = complete_data()
    data["key_classes"][0]["proposed_cryptoperiod"] = {"days": 90, "source": "NIST SP 800-57"}
    text = doc_text(build_document(make_inputs(data)))
    assert "Proposed cryptoperiod (not adopted)" in text and "90 days" in text


def test_single_person_holding_every_role_is_reported():
    data = complete_data()
    for r in data["roles"]:
        r["holder"] = "Sam Sample"
    text = doc_text(build_document(make_inputs(data)))
    assert "no separation of duties" in text


def _chain_cbom():
    def cert(ref, subj, issuer):
        return {
            "type": "cryptographic-asset",
            "name": subj,
            "bom-ref": ref,
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": subj,
                    "issuerName": issuer,
                    "notValidBefore": "2026-01-01T00:00:00Z",
                    "notValidAfter": "2027-01-01T00:00:00Z",
                },
            },
        }

    comp = {
        "type": "application",
        "name": "web",
        "bom-ref": "tls:web",
        "components": [
            cert("c1", "CN=leaf", "CN=Public CA"),
            cert("c2", "CN=Public CA", "CN=Public Root"),
            cert("c3", "CN=Public Root", "CN=Public Root"),
            cert("c4", "CN=self-signed device", "CN=self-signed device"),
        ],
    }
    return parse_cbom(fx.bom([comp]))


def test_third_party_ca_certificates_leave_the_inventory():
    inv = build_inventory(_chain_cbom())
    assert sorted(i.subject for i in inv.items) == ["CN=leaf", "CN=self-signed device"]
    assert sorted(c.subject for c in inv.ca_certs) == ["CN=Public CA", "CN=Public Root"]
    own = build_inventory(_chain_cbom(), ["CN=Public CA"])
    assert "CN=Public CA" in [i.subject for i in own.items]


def test_skeleton_splits_unrelated_holders():
    text = render_skeleton(load_cbom(EXAMPLE_CBOM))
    ids = [c["id"] for c in yaml.safe_load(text)["key_classes"]]
    assert "unclassified-keys" not in ids


def test_negative_in_lifecycle_and_tooling_is_listed_once():
    data = complete_data()
    c = data["key_classes"][0]
    c["rollover"] = {"negative": "never rotated", "fix": "Rotate yearly."}
    c["tooling"]["rotation"] = {"negative": "never rotated", "fix": "Rotate yearly."}
    doc = build_document(make_inputs(data))
    rows = [
        r for b in doc.blocks if isinstance(b, Table) and b.headers[0] == "Where" for r in b.rows
    ]
    assert len([r for r in rows if "never rotated" in r[1] and c["id"] in r[0]]) == 1
