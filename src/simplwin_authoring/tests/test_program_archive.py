import json
import shutil
import zipfile
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from simpl_compiler.tests import test_pinned_build as pinned
from simpl_compiler.tests.test_first_run import _publishable_job
from simplwin_authoring import ide_save
from simplwin_authoring.engine import AuthoringError
from smw_parser import integrity

PRODUCTS = {"Job.lpz": b"locked program", "Job.bin": b"locked binary"}
OUTPUTS = {"Job.sm2", "Job_archive.zip", "Job_compiled.zip", "Job_CrosspointList.txt"}
KEYS = {"archive", "autosave", "entrypoint", "sha256", "autosave_sha256", "members"}
GATE_CODE = b"SmC=901\r\n"


def _adopt(root, monkeypatch, compile_save=None, products=PRODUCTS, gate_code=None):
    """The pinned-build panel job, adopted with build products already beside its program."""
    def with_products(folder):
        program = _publishable_job(folder)
        if gate_code is not None:
            data = program.read_bytes()
            assert data.count(GATE_CODE) == 1
            program.write_bytes(data.replace(GATE_CODE, b"SmC=%d\r\n" % gate_code))
        for name, data in products.items():
            (program.parent / name).write_bytes(data)
        return program

    monkeypatch.setattr(pinned, "_panel_job", with_products)
    return pinned._adopted(root, compile_save)


def _build(adopted, root):
    return pinned._build(adopted, root / "build", pinned.CLOCKS[0], pinned.ZONES[0], pinned.PIN)


def _create(adopted, output, build_result=None, **options):
    return ide_save.create_program_archive(adopted["manifest"], adopted["lock"], adopted["store"], output,
                                           build_result=build_result, **options)


def _members(path):
    with zipfile.ZipFile(path) as archive:
        return {info.filename: archive.read(info) for info in archive.infolist()}


def _source(adopted):
    return (Path(adopted["project_root"]) / adopted["entrypoint"]).read_bytes()


def _handoff(result, output, source):
    assert set(result) == KEYS and json.loads(json.dumps(result)) == result
    assert sorted(path.name for path in output.iterdir()) == ["Job.smw.ASV", "Job.zip"]
    assert not [path for path in output.parent.iterdir() if path.name.startswith(".simplwin-archive-")]
    archive = Path(result["archive"]).read_bytes()
    assert (result["sha256"], result["autosave_sha256"]) == (sha256(archive).hexdigest(), sha256(source).hexdigest())
    files = _members(result["archive"])
    assert list(files) == result["members"] and result["entrypoint"] == "Job.smw" and "Job_Manifest.arcv" in files
    assert Path(result["autosave"]).read_bytes() == files["Job.smw"] == source
    assert not [name for name in files if name.casefold().endswith((".asv", ".sm2", ".zip"))]
    return files


def _proved(build):
    names = {item["name"] for item in json.loads((build / "compile-result.json").read_bytes())["artifacts"]}
    assert "Job.lpz" in names
    return names - OUTPUTS


def test_archives_the_locked_companions_or_only_the_proved_build_beside_a_recovery_copy(tmp_path, monkeypatch):
    adopted = _adopt(tmp_path, monkeypatch)
    source = _source(adopted)
    files = _handoff(_create(adopted, tmp_path / "locked"), tmp_path / "locked", source)
    assert {name: files[name] for name in PRODUCTS} == PRODUCTS

    build = _build(adopted, tmp_path)
    (build / "Job.smw.ASV").write_bytes(b"never an archive input")
    files = _handoff(_create(adopted, tmp_path / "built", build / "compile-result.json"), tmp_path / "built", source)
    companions = _proved(build)
    assert {name for name in files if name.startswith("Job.")} - {"Job.smw"} == companions
    assert {name: files[name] for name in companions} == {name: (build / name).read_bytes() for name in companions}

    exported = ide_save.export_locked_archive(adopted["manifest"], adopted["lock"], adopted["store"],
                                              tmp_path / "source.zip")
    assert set(exported) == {"archive", "sha256", "entrypoint"}
    files = _members(exported["archive"])
    assert files["Job.smw"] == source and "Job.lpz" not in files


def test_old_lock_cannot_export_every_adjacent_xml(tmp_path, monkeypatch):
    adopted = _adopt(tmp_path, monkeypatch)
    context, store, inputs = ide_save._archive_context(adopted["manifest"], adopted["lock"], adopted["store"], None)
    inputs.previous.extend(replace(inputs.source, name=name) for name in ("Controls.xml", "Personal.xml"))
    monkeypatch.setattr(ide_save, "_archive_context", lambda *_: (context, store, inputs))
    monkeypatch.setattr("simplwin_authoring.program_archive._table_source_identity", lambda *_: r"C:\Jobs\Job")
    members = _create(adopted, tmp_path / "out")["members"]
    assert "Controls.xml" in members and "Personal.xml" not in members


def test_an_edited_program_refuses_its_stale_locked_build_and_takes_the_proved_one(tmp_path, monkeypatch):
    adopted = _adopt(tmp_path, monkeypatch, compile_save=0)
    source = _source(adopted)
    assert b"Edited Panel" in source
    with pytest.raises(AuthoringError, match="predate the edited source"):
        _create(adopted, tmp_path / "stale")
    assert not (tmp_path / "stale").exists()

    build = _build(adopted, tmp_path)
    assert {"Job.sm2", "Job_archive.zip", "Job_compiled.zip"} <= {path.name for path in build.iterdir()}
    files = _handoff(_create(adopted, tmp_path / "built", build / "compile-result.json"), tmp_path / "built", source)
    assert {name for name in files if name.startswith("Job.")} - {"Job.smw"} == _proved(build)
    assert files["Job.lpz"] == (build / "Job.lpz").read_bytes()


def _artifacts(report):
    return [*report["artifacts"], *report["compiler"]["artifacts"]]


def _resize(report):
    for item in _artifacts(report):
        if item["name"] == "Job.lpz":
            item["bytes"] += 1


def _foreign(report):
    for listing in (report["artifacts"], report["compiler"]["artifacts"]):
        listing.append({"name": "Other.lpz", "bytes": 1, "sha256": "0" * 64})
    report["build_graph"]["artifact_verification"]["artifacts"]["Other.lpz"] = "0" * 64


def _without_lpz(report):
    for owner in (report, report["compiler"]):
        owner["artifacts"] = [item for item in owner["artifacts"] if item["name"] != "Job.lpz"]
    del report["build_graph"]["artifact_verification"]["artifacts"]["Job.lpz"]


RECEIPTS = {
    "failed": (lambda r: r.update(success=False), "not a successful native IDE publication"),
    "diagnostic": (lambda r: r["compiler"].update(output_profile="native-diagnostic"), "not a successful native IDE"),
    "stale-source": (lambda r: r["project"].update(source_sha256="0" * 64), "stale or belongs to another"),
    "other-lock": (lambda r: r["project"].update(lock_sha256="1" * 64), "stale or belongs to another"),
    "other-target": (lambda r: r["project"].update(target_profile="other-room"), "stale or belongs to another"),
    "other-entrypoint": (lambda r: r["project"].update(entrypoint="Program/Other.smw"), "stale or belongs to another"),
    "resized": (_resize, "Job.lpz differs from its build result"),
    "unverified": (lambda r: r["build_graph"]["artifact_verification"]["artifacts"].update({"Job.lpz": "0" * 64}),
                   "ambiguously or inconsistently"),
    "malformed": (lambda r: r["artifacts"][0].update(bytes=True), "artifact list is malformed"),
    "foreign": (_foreign, "other than this program's IDE publication"),
    "no-lpz": (_without_lpz, "or no .lpz"),
}


def test_refuses_a_build_result_that_does_not_prove_the_current_build(tmp_path, monkeypatch):
    adopted = _adopt(tmp_path, monkeypatch)
    build = _build(adopted, tmp_path)
    report = json.loads((build / "compile-result.json").read_bytes())
    listed = {item["name"] for item in report["artifacts"]}
    unlisted = next(name for name in ("Job.dip", "Job_CrosspointList.txt", "Job.sig", "Job.smft") if name not in listed)
    outputs = tmp_path / "outputs"
    outputs.mkdir()

    def refused(case, match, mutate=None, change=None, text=None, receipt="compile-result.json"):
        folder = tmp_path / "cases" / case
        shutil.copytree(build, folder)
        edited = json.loads(json.dumps(report))
        if mutate:
            mutate(edited)
        (folder / "compile-result.json").write_text(text or json.dumps(edited), encoding="utf-8")
        if change:
            change(folder)
        if receipt != "compile-result.json":
            (folder / "compile-result.json").rename(folder / receipt)
        with pytest.raises(AuthoringError, match=match):
            _create(adopted, outputs / case, folder / receipt)
        assert list(outputs.iterdir()) == []

    for case, (mutate, match) in RECEIPTS.items():
        refused(case, match, mutate)
    refused("duplicate-key", "not readable JSON", text='{"success": true, "success": true}')
    refused("deep-json", "not readable JSON", text="[" * 4000 + "]" * 4000)
    refused("renamed-receipt", "must be the compile-result.json", receipt="stale-compile-result.json")
    refused("edited-lpz", "Job.lpz differs from its build result", change=lambda f: (f / "Job.lpz").write_bytes(b"other"))
    refused("renamed-lpz", "lacks the reported Job.lpz", change=lambda f: (f / "Job.lpz").rename(f / "JOB.LPZ"))
    refused("unlisted", f"holds {unlisted}, which its build result does not list",
            change=lambda f: (f / unlisted).write_bytes(b"an older build"))

    elsewhere = tmp_path / "elsewhere.lpz"
    shutil.copyfile(build / "Job.lpz", elsewhere)
    try:
        (tmp_path / "probe").symlink_to(elsewhere)
    except OSError:
        return

    def linked(folder):
        (folder / "Job.lpz").unlink()
        (folder / "Job.lpz").symlink_to(elsewhere)

    refused("linked-lpz", "Job.lpz is not a readable regular non-symlink file", change=linked)


def test_publishes_both_files_or_nothing_and_refuses_drift(tmp_path, monkeypatch):
    adopted = _adopt(tmp_path, monkeypatch, products={"Job.lpz": b""})
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    with pytest.raises(ValueError, match="pass --build-result"):
        _create(adopted, outputs / "placeholder")
    existing = outputs / "existing"
    existing.mkdir()
    (existing / "Job.zip").write_bytes(b"mine")
    with pytest.raises(AuthoringError, match="needs a new folder"):
        _create(adopted, existing)
    assert [path.name for path in existing.iterdir()] == ["Job.zip"] and (existing / "Job.zip").read_bytes() == b"mine"
    existing.joinpath("Job.zip").unlink()
    existing.rmdir()

    build = _build(adopted, tmp_path)
    write = ide_save._write_staged
    written = []

    def interrupted(stage, parts, content):
        if written:
            raise OSError("disk full")
        written.append(parts)
        write(stage, parts, content)

    with monkeypatch.context() as patch:
        patch.setattr(ide_save, "_write_staged", interrupted)
        with pytest.raises(OSError, match="disk full"):
            _create(adopted, outputs / "handoff", build / "compile-result.json")
    assert written == [("Job.zip",)] and list(outputs.iterdir()) == []
    files = _handoff(_create(adopted, outputs / "handoff", build / "compile-result.json"), outputs / "handoff",
                     _source(adopted))
    assert files["Job.lpz"] == (build / "Job.lpz").read_bytes()

    entry = Path(adopted["project_root"]) / adopted["entrypoint"]
    entry.write_bytes(entry.read_bytes() + b"\r\n")
    with pytest.raises(ValueError, match="disagree with lock|entrypoint changed"):
        _create(adopted, outputs / "drift", build / "compile-result.json")
    assert not (outputs / "drift").exists()


SEVERITY_3 = r"integrity\.symbol_code \(IDE severity 3\): .* code 65000 .*use --allow-integrity-errors"


def test_archives_an_ide_severity_3_finding_only_on_explicit_request(tmp_path, monkeypatch):
    adopted = _adopt(tmp_path, monkeypatch, gate_code=65000)
    source = _source(adopted)
    assert b"SmC=65000\r\n" in source
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    for options in ({}, {"allow_integrity_errors": False}):
        with pytest.raises(ValueError, match=SEVERITY_3):
            _create(adopted, outputs / "refused", **options)
    with pytest.raises(ValueError, match="must be a boolean"):
        _create(adopted, outputs / "truthy", allow_integrity_errors="yes")
    with pytest.raises(ValueError, match=SEVERITY_3):
        ide_save.export_locked_archive(adopted["manifest"], adopted["lock"], adopted["store"], tmp_path / "source.zip")
    assert list(outputs.iterdir()) == [] and not (tmp_path / "source.zip").exists()

    files = _handoff(_create(adopted, outputs / "allowed", allow_integrity_errors=True), outputs / "allowed", source)
    assert {name: files[name] for name in PRODUCTS} == PRODUCTS


def test_the_integrity_override_keeps_severity_4_and_every_other_refusal(tmp_path, monkeypatch):
    adopted = _adopt(tmp_path, monkeypatch, gate_code=65000)
    allow = {"allow_integrity_errors": True}
    outputs = tmp_path / "outputs"
    outputs.mkdir()

    # The one severity-4 rule, a smart object without its symbol, is a roundtrip reference error before this gate.
    lint = integrity.lint_integrity

    def promoted(doc, library=None):
        return [replace(item, ide_severity=4) if item.rule == "integrity.symbol_code" else item
                for item in lint(doc, library)]

    with monkeypatch.context() as patch:
        patch.setattr(integrity, "lint_integrity", promoted)
        with pytest.raises(ValueError, match=r"integrity\.symbol_code \(IDE severity 4\)") as refused:
            _create(adopted, outputs / "severity-4", **allow)
    assert "--allow-integrity-errors" not in str(refused.value)

    receipt = tmp_path / "build" / "compile-result.json"
    receipt.parent.mkdir()
    receipt.write_text('{"success": false}', encoding="utf-8")
    with pytest.raises(AuthoringError, match="not a successful native IDE publication"):
        _create(adopted, outputs / "receipt", receipt, **allow)

    context, store, inputs = ide_save._archive_context(adopted["manifest"], adopted["lock"], adopted["store"], None)
    unpaneled = replace(inputs, dependencies=[i for i in inputs.dependencies if i.name.casefold() != "panel.sgd_"])
    assert len(unpaneled.dependencies) == len(inputs.dependencies) - 1
    with monkeypatch.context() as patch:
        patch.setattr(ide_save, "_archive_context", lambda *_: (context, store, unpaneled))
        with pytest.raises(ValueError, match="archive is missing panel definition"):
            _create(adopted, outputs / "panel", **allow)

    existing = outputs / "existing"
    existing.mkdir()
    with pytest.raises(AuthoringError, match="needs a new folder"):
        _create(adopted, existing, **allow)

    entry = Path(adopted["project_root"]) / adopted["entrypoint"]
    entry.write_bytes(entry.read_bytes() + b"\r\n")
    with pytest.raises(ValueError, match="disagree with lock|entrypoint changed"):
        _create(adopted, outputs / "drift", **allow)
    assert list(outputs.iterdir()) == [existing] and not list(existing.iterdir())
