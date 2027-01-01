from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from ismkit import cli
from ismkit.catalog import store

from .conftest import CATALOG_DIR, ROOT
from .test_store import FakeTransport

CAT = ["--catalog-dir", str(CATALOG_DIR)]


def run(*argv: str) -> int:
    return cli.main(list(argv))


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        run("--version")
    assert e.value.code == 0
    assert "ismkit" in capsys.readouterr().out


def test_assess_stdout_and_exit_code(cbom_files, capsys):
    rc = run(
        "cbom", "assess", "--cbom", str(cbom_files["legacy"]), "--classification", "SECRET", *CAT
    )
    cap = capsys.readouterr()
    assert rc == 1
    assert cap.out.startswith("# ISM cryptography assessment: SECRET")
    assert "not satisfied" in cap.err


def test_assess_fail_on_never(cbom_files, capsys):
    args = ["cbom", "assess", "--cbom", str(cbom_files["legacy"]), "--classification", "S", *CAT]
    assert run(*args, "--fail-on", "never") == 0


def test_assess_fail_on_manual_review(cbom_files, capsys):
    args = ["cbom", "assess", "--cbom", str(cbom_files["compliant"]), "--classification", "SECRET"]
    assert run(*args, *CAT) == 0
    assert run(*args, *CAT, "--fail-on", "manual-review") == 1


def test_assess_output_dir_all_formats(cbom_files, tmp_path: Path, capsys):
    out = tmp_path / "o"
    fmts = ["json", "sarif", "oscal-ar", "markdown", "html"]
    argv = ["cbom", "assess", "--cbom", str(cbom_files["compliant"]), "--classification", "SECRET"]
    for f in fmts:
        argv += ["--format", f]
    assert run(*argv, *CAT, "--output-dir", str(out)) == 0
    names = sorted(p.name for p in out.iterdir())
    assert names == [
        "ism-cbom-crypto-secret.html",
        "ism-cbom-crypto-secret.json",
        "ism-cbom-crypto-secret.md",
        "ism-cbom-crypto-secret.oscal.json",
        "ism-cbom-crypto-secret.sarif",
    ]


def test_assess_several_formats_need_dir(cbom_files, capsys):
    rc = run(
        "cbom", "assess", "--cbom", str(cbom_files["compliant"]), "--classification", "S",
        "--format", "json", "--format", "sarif", *CAT,
    )  # fmt: skip
    assert rc == 2


def test_assess_output_file_and_as_of(cbom_files, tmp_path: Path):
    out = tmp_path / "r.json"
    rc = run(
        "cbom", "assess", "--cbom", str(cbom_files["compliant"]), "--classification", "S",
        "--format", "json", "--output", str(out), "--as-of", "2031-01-01",
        "--fail-on", "never", *CAT,
    )  # fmt: skip
    assert rc == 0
    assert json.loads(out.read_text())["as_of"] == "2031-01-01"


def test_assess_bad_inputs(tmp_path: Path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    assert run("cbom", "assess", "--cbom", str(bad), "--classification", "S", *CAT) == 2


def test_assess_bad_classification(cbom_files):
    with pytest.raises(SystemExit):
        run(
            "cbom",
            "assess",
            "--cbom",
            str(cbom_files["compliant"]),
            "--classification",
            "nope",
            *CAT,
        )


def test_assess_no_catalog(cbom_files, tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("ISMKIT_CACHE", str(tmp_path / "empty"))
    rc = run("cbom", "assess", "--cbom", str(cbom_files["compliant"]), "--classification", "S")
    assert rc == 2
    assert "ismkit catalog fetch" in capsys.readouterr().err


def test_rules_check_and_pin(tmp_path: Path, capsys):
    assert run("rules", "check", *CAT) == 0
    out = tmp_path / "pins.json"
    assert run("rules", "pin", *CAT, "--output", str(out)) == 0
    assert json.loads(out.read_text())


def test_rules_check_detects_drift(tmp_path: Path, capsys):
    d = tmp_path / "cat"
    shutil.copytree(CATALOG_DIR, d)
    p = d / "ISM_catalog.json"
    p.write_text(p.read_text().replace("Only AACAs", "Only some AACAs"))
    assert run("rules", "check", "--catalog-dir", str(d)) == 1
    assert "ism-0471" in capsys.readouterr().out


def test_catalog_show_and_list(capsys, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ISMKIT_CACHE", str(tmp_path))
    assert run("catalog", "show", "ISM-0471", *CAT) == 0
    out = capsys.readouterr().out
    assert "ISM-0471" in out and "Applies to" in out
    assert run("catalog", "show", "ISM-9999", *CAT) == 2
    assert run("catalog", "list") == 0
    assert "(none)" in capsys.readouterr().out


def test_modules_list(capsys):
    assert run("modules", "list") == 0
    out = capsys.readouterr().out
    assert "cbom-crypto" in out and "planned" in out


@pytest.fixture
def fake_net(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("ISMKIT_CACHE", str(tmp_path))
    monkeypatch.setattr(store, "MIN_CONTROLS", 50)
    monkeypatch.setattr(store, "MIN_CRYPTO_CONTROLS", 20)
    holder = {"t": FakeTransport(tags=("v2030.01.1",))}
    monkeypatch.setattr(store, "UrllibTransport", lambda *a, **k: holder["t"])
    return holder


def test_catalog_fetch(fake_net, tmp_path: Path, capsys):
    assert run("catalog", "fetch", "latest") == 0
    assert "v2030.01.1" in capsys.readouterr().out
    assert run("catalog", "list", "--remote") == 0


def _reviewed(monkeypatch, tag: str):
    from ismkit.rules import loader

    real = loader.load_builtin_pack

    def patched(name="crypto"):
        pack = real(name)
        pack.reviewed_against[:] = [tag]
        return pack

    monkeypatch.setattr(cli, "load_builtin_pack", patched)


def test_update_up_to_date(fake_net, monkeypatch, capsys):
    _reviewed(monkeypatch, "2030.01.1")
    assert run("catalog", "update", "--check") == 0
    assert "Up to date" in capsys.readouterr().err
    assert run("catalog", "update") == 0


def test_update_newer_without_crypto_change(fake_net, monkeypatch, capsys):
    _reviewed(monkeypatch, "2030.01.1")
    fake_net["t"] = FakeTransport(tags=("v2030.01.1", "v2030.04.2"))
    assert run("catalog", "update", "--check") == cli.EXIT_UPDATE_AVAILABLE
    assert "No changes" in capsys.readouterr().out


def test_update_newer_with_crypto_change(fake_net, monkeypatch, tmp_path: Path, capsys):
    _reviewed(monkeypatch, "2030.01.1")

    # Serve a modified catalog for the newer commit only.
    class Two(FakeTransport):
        def get(self, url: str) -> bytes:
            data = super().get(url)
            if "/git/ref/tags/v2030.04.2" in url:
                return json.dumps({"object": {"type": "commit", "sha": "b" * 40}}).encode()
            if url.endswith("ISM_catalog.json") and "/" + "b" * 40 + "/" in url:
                return data.replace(b"Only AACAs", b"Just AACAs")
            if "/git/trees/" + "b" * 40 in url:
                tree = json.loads(super().get(url.replace("b" * 40, "a" * 40)))
                for e in tree["tree"]:
                    if e["path"] == "ISM_catalog.json":
                        e["sha"] = store.git_blob_sha1(
                            (CATALOG_DIR / "ISM_catalog.json")
                            .read_bytes()
                            .replace(b"Only AACAs", b"Just AACAs")
                        )
                return json.dumps(tree).encode()
            return data

    fake_net["t"] = Two(tags=("v2030.01.1", "v2030.04.2"))
    out = tmp_path / "diff.json"
    rc = run("catalog", "update", "--check", "--format", "json", "--output", str(out))
    assert rc == cli.EXIT_UPDATE_CONTROLS_CHANGED
    assert json.loads(out.read_text())["modified"]


def test_main_module_entrypoint():
    import runpy

    with pytest.raises(SystemExit) as e:
        runpy.run_module("ismkit", run_name="__main__")
    assert e.value.code in (0, 2)
    assert ROOT.exists()
