from __future__ import annotations

import pytest

from ismkit.assess import assess_cbom
from ismkit.cbom import parse_cbom
from ismkit.model import Classification, Status
from ismkit.trust import is_trust_store_path

from . import fixtures_cbom as fx


def _run(doc, catalog, pack):  # type: ignore[no-untyped-def]
    return assess_cbom(parse_cbom(doc), catalog, pack, Classification.S)


def _control(a, cid="ism-1765"):  # type: ignore[no-untyped-def]
    return next(c for c in a.controls if c.control_id == cid)


@pytest.mark.parametrize(
    "path",
    [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/certs/ISRG_Root_X1.pem",
        "/etc/ssl1.1/cert.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/usr/share/ca-certificates/mozilla/Root.crt",
        "/usr/local/share/ca-certificates/corp.crt",
        "/usr/lib/python3/site-packages/certifi/cacert.pem",
        "/opt/java/lib/security/cacerts",
        "/etc/ssl/certs/java/cacerts",
    ],
)
def test_trust_store_paths(path):
    assert is_trust_store_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "/srv/app/tls/server.pem",
        "/app/tests/fixtures/cert.pem",
        "/etc/ssl/private/server.key",
        "/etc/nginx/ssl/site.crt",
        "/data/cacerts-backup.txt",
    ],
)
def test_other_paths(path):
    assert not is_trust_store_path(path)


def test_roots_collapse_to_one_manual_review_finding(catalog, pack):
    ctl = _control(_run(fx.image_with_trust_store(roots=5, leaf=False), catalog, pack))
    assert ctl.status is Status.MANUAL_REVIEW
    assert len(ctl.findings) == 1
    f = ctl.findings[0]
    assert f.status is Status.MANUAL_REVIEW
    assert f.evidence.asset_kind == "trust-store"
    assert f.message.startswith("CA trust-store root: 5 roots use RSA-2048;")
    assert "prune the trust store or accept" in f.message
    assert "/etc/ssl/certs/ca-certificates.crt" in f.message


def test_single_root_wording(catalog, pack):
    f = _control(_run(fx.image_with_trust_store(roots=1, leaf=False), catalog, pack)).findings[0]
    assert "1 root uses RSA-2048" in f.message


def test_leaf_outside_trust_store_still_fails(catalog, pack):
    ctl = _control(_run(fx.image_with_trust_store(roots=4), catalog, pack))
    assert ctl.status is Status.NOT_SATISFIED
    failing = [f for f in ctl.findings if f.status is Status.NOT_SATISFIED]
    assert [f.evidence.asset_id for f in failing] == ["alg-leaf"]
    assert sum(f.evidence.asset_kind == "trust-store" for f in ctl.findings) == 1


def test_algorithm_shared_with_a_leaf_is_not_demoted(catalog, pack):
    ctl = _control(_run(fx.image_with_trust_store(roots=2, shared_algorithm=True), catalog, pack))
    assert ctl.status is Status.NOT_SATISFIED
    assert not any(f.evidence.asset_kind == "trust-store" for f in ctl.findings)


def test_each_store_is_its_own_finding(catalog, pack):
    doc = fx.image_with_trust_store(roots=2, leaf=False)
    other = fx.image_with_trust_store(roots=2, leaf=False, store="/opt/app/certifi/cacert.pem")
    for comp in other["components"][0]["components"]:
        comp["bom-ref"] = "b-" + comp["bom-ref"]
        props = comp["cryptoProperties"].get("certificateProperties")
        if props:
            props["relatedCryptographicAssets"][0]["ref"] = "b-" + str(
                props["relatedCryptographicAssets"][0]["ref"]
            )
        rel = comp["cryptoProperties"].get("relatedCryptoMaterialProperties")
        if rel:
            rel["relatedCryptographicAssets"][0]["ref"] = "b-alg-rsa2048"
    doc["components"][0]["components"] += other["components"][0]["components"]
    ctl = _control(_run(doc, catalog, pack))
    stores = sorted(f.evidence.attributes["store"] for f in ctl.findings)
    assert stores == ["/etc/ssl/certs/ca-certificates.crt", "/opt/app/certifi/cacert.pem"]


def test_annotation_marks_an_anchor(catalog, pack):
    doc = fx.image_with_trust_store(roots=0, leaf=True)
    for comp in doc["components"][0]["components"]:
        if str(comp["bom-ref"]).startswith("leaf"):
            comp["properties"] = [{"name": "ismkit:trust-anchor", "value": "true"}]
    ctl = _control(_run(doc, catalog, pack))
    # the annotated leaf key and certificate are anchors, so its algorithm is a trust-store finding
    assert [
        f.evidence.asset_kind for f in ctl.findings if f.evidence.asset_id != "alg-rsa2048"
    ] == ["trust-store"]


def test_no_trust_store_means_no_change(catalog, pack):
    ctl = _control(_run(fx.legacy_weak(), catalog, pack))
    assert [f.evidence.asset_id for f in ctl.findings] == ["rsa1024"]
