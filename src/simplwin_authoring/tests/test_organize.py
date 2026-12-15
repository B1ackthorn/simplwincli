from hashlib import sha256
import json
from pathlib import Path

import pytest

from simplwin_assets import AssetStore, canonical_json
from simplwin_authoring import organize
from simplwin_project import ProjectManifest, ProjectResolver, load_locked_project
from simplwin_project.cli import main
from smw_parser.parse_smw import RawDocument

SOURCE = Path(__file__).resolve().parents[3] / "examples/and-gate/AndGate.smw"
LAYOUT = {"groups": [{"first": 20, "path": ["Locations", "101 Boardroom"]}]}


def locked_example(project, assets):
    store = AssetStore(assets, create=True)
    source = project / "Program" / SOURCE.name
    source.parent.mkdir(parents=True)
    source.write_bytes(SOURCE.read_bytes())
    job = ProjectManifest("example", "smw", (f"Program/{SOURCE.name}",), "cp4", ())
    lock = ProjectResolver(store).resolve(job, project_root=project)
    manifest_path = project / "simplwin.project.json"
    lock_path = project / "simplwin.lock.json"
    manifest_path.write_bytes(canonical_json(job.to_dict()))
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    return manifest_path, lock_path, store.root


@pytest.fixture
def inputs(tmp_path):
    return locked_example(tmp_path / "job", tmp_path / "store")


def test_cli_lists_previews_and_writes_only_the_checked_source(inputs, tmp_path, capsys):
    manifest, lock, assets = inputs
    job = manifest.parent
    source = job / "Program" / SOURCE.name
    (job / "old.lpz").write_bytes(b"not current")
    original = {p: p.read_bytes() for p in (manifest, lock, source)}
    layout = tmp_path / "layout.json"
    layout.write_text(json.dumps(LAYOUT))
    output = tmp_path / "copy"

    def run(*args, success=True):
        rc = main(["--store", str(assets), "organize", *map(str, args)])
        streams = capsys.readouterr()
        assert (rc == 0) is success, streams
        return json.loads(streams.out if success else streams.err)

    info = run(job)
    assert info["mode"] == "list" and info["logic_root"] == 1
    assert [c["handle"] for c in info["children"]] == [20]
    assert len(run(manifest, "--standard")["folders"]) == 5
    plan = run(job, "--layout", layout)
    assert plan["mode"] == "preview" and plan["moved"] == 1
    args = (job, "--layout", layout, "--output", output)
    assert "plan_sha256" in run(*args, success=False)["detail"]
    assert "preview" in run(*args, "--plan-sha256", "0" * 64, success=False)["detail"]
    assert not output.exists()
    saved = run(*args, "--plan-sha256", plan["plan_sha256"])
    assert saved["mode"] == "applied" and saved["build_required"]
    assert set(saved["project_files"]) == {p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file()}
    assert Path(saved["manifest"]) == output / manifest.name
    assert Path(saved["lock"]) == output / lock.name
    assert not (output / "old.lpz").exists()
    data = Path(saved["program"]).read_bytes()
    assert sha256(data).hexdigest() == plan["candidate_sha256"] != plan["source_sha256"]
    loaded = load_locked_project(saved["manifest"], saved["lock"], AssetStore(assets, read_only=True), output)
    assert loaded.lock.source_digests[saved["entrypoint"]] == plan["candidate_sha256"]
    assert all(p.read_bytes() == contents for p, contents in original.items())
    refusal = run(*args, "--plan-sha256", plan["plan_sha256"], success=False)
    assert not refusal["success"] and Path(saved["program"]).read_bytes() == data
    leaf = next(x for x in plan["folders"] if x["label"] == "101 Boardroom")
    assert run(output, "--parent", leaf["handle"])["children"][0]["handle"] == 20
    reuse = organize.organize_program(saved["manifest"], saved["lock"], assets,
                                      {"folders": [["Locations", "101 Boardroom"]]})
    assert reuse["source_sha256"] == reuse["candidate_sha256"]
    assert all(not item["created"] for item in reuse["folders"])


def test_plan_binds_the_layout_source_and_lock(inputs, tmp_path):
    preview = organize.organize_program(*inputs, LAYOUT)
    output = tmp_path / "copy"
    request = dict(output=output, plan_sha256=preview["plan_sha256"])
    with pytest.raises(ValueError, match="preview"):
        organize.organize_program(*inputs, {"folders": [["Other"]]}, **request)
    manifest, lock, _ = inputs
    prior = json.loads(lock.read_bytes())
    prior["created_utc"] = "2001-01-01T00:00:00Z"
    lock.write_bytes(canonical_json(prior))
    with pytest.raises(ValueError, match="preview"):
        organize.organize_program(*inputs, LAYOUT, **request)
    (manifest.parent / "Program" / SOURCE.name).write_bytes(b"changed")
    with pytest.raises(ValueError, match="lock"):
        organize.organize_program(*inputs, LAYOUT, **request)
    assert not output.exists()


def test_failed_publish_discards_staged_project_and_refuses_nested_output(inputs, tmp_path, monkeypatch):
    plan = organize.organize_program(*inputs, LAYOUT)["plan_sha256"]
    output = tmp_path / "new"
    for nested in (inputs[0].parent, inputs[2]):
        with pytest.raises(ValueError, match="outside"):
            organize.organize_program(*inputs, LAYOUT, output=nested / "new", plan_sha256=plan)
        assert not (nested / "new").exists()

    def collision(stage, target):
        target.mkdir()
        (target / "existing").write_bytes(b"preserve")
        raise OSError("interrupted")

    monkeypatch.setattr(organize, "_finalize_publish", collision)
    with pytest.raises(OSError, match="interrupted"):
        organize.organize_program(*inputs, LAYOUT, output=output, plan_sha256=plan)
    assert list(output.iterdir()) == [output / "existing"]
    assert not list(tmp_path.glob(".simplwin-organize-*"))


def test_store_reached_through_an_alias_cannot_be_used_for_output(inputs, tmp_path):
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(inputs[2].parent, target_is_directory=True)
    except OSError:
        pytest.skip("the platform cannot create a directory symlink")
    plan = organize.organize_program(*inputs, LAYOUT)["plan_sha256"]
    with pytest.raises(ValueError, match="outside"):
        organize.organize_program(*inputs[:2], alias / inputs[2].name, LAYOUT,
                                  output=inputs[2] / "nested", plan_sha256=plan)
    assert not (inputs[2] / "nested").exists()


def test_verify_candidate_independently_of_the_editor(inputs, monkeypatch):
    transform = organize.organize_logic

    def change_a_pin(doc, layout):
        changes = transform(doc, layout)
        gate = next(b for b in doc.of_type("Sm") if b.get("H") == "20")
        gate.set("I1", "5")
        return changes

    monkeypatch.setattr(organize, "organize_logic", change_a_pin)
    with pytest.raises(ValueError, match="wiring"):
        organize.organize_program(*inputs, LAYOUT)


@pytest.mark.parametrize(
    "text", ['{"groups":[],"groups":[]}', "[]", "null", " " * 262145, "[" * 5000],
    ids=["duplicate-key", "array", "null", "oversize", "deeply-nested"],
)
def test_layout_reader_refuses_ambiguous_or_unbounded_input(tmp_path, text):
    path = tmp_path / "layout.json"
    path.write_text(text)
    with pytest.raises(ValueError):
        organize.read_layout(path)


def test_order_proof_catches_reordering_that_would_preserve_pin_data():
    def project(children):
        data = ("[\nObjTp=Sm\nH=4\nSmC=156\nmC=2\nC1=%d\nC2=%d\n]\n" % children
                + "".join(f"[\nObjTp=Sm\nH={h}\nSmC=1\nPrH=4\n]\n" for h in (5, 6)))
        return organize._projection(RawDocument.parse_bytes(data.encode()), 4, {4, 5, 6}, set())

    assert project((5, 6)) != project((6, 5))


def test_spare_preview_binds_names_and_keeps_unreviewed_findings(inputs, tmp_path):
    from smw_parser.dead_logic_lint import dead_logic_findings

    signal = {"handle": 6, "name": "Output_1"}
    layout = {"spare_signals": [signal]}
    plan = organize.organize_program(*inputs, layout)
    assert plan["spare_signals"][0]["pin"] == "O1"
    assert plan["spare_signals"][0]["missing"] == "destination"
    args = dict(output=tmp_path / "copy", plan_sha256=plan["plan_sha256"])
    with pytest.raises(ValueError, match="preview"):
        organize.organize_program(*inputs, {"spare_signals": [signal, {"handle": 4, "name": "Input_1"}]}, **args)
    assert not args["output"].exists()
    result = organize.organize_program(*inputs, layout, **args)
    saved = Path(result["program"]).read_bytes()
    assert result["build_required"] and result["spare_signals"] == plan["spare_signals"]
    assert saved == SOURCE.read_bytes().replace(b"Nm=Output_1", b"Nm=//Output_1")
    assert (inputs[0].parent / "Program" / SOURCE.name).read_bytes() == SOURCE.read_bytes()
    findings = dead_logic_findings(RawDocument.parse_bytes(saved))
    assert [f.rule for f in findings] == ["pin.read_never_written"] * 2


@pytest.mark.parametrize(("handle", "name"), [(4, "//Input_1"), (6, "Wrong"), (6, "Output_1")])
def test_spare_proof_refuses_any_other_signal_change(inputs, monkeypatch, handle, name):
    transform = organize.organize_logic

    def corrupt(doc, layout):
        result = transform(doc, layout)
        signal = next(b for b in doc.of_type("Sg") if b.get_int("H") == handle)
        signal.set("Nm", name)
        return result

    monkeypatch.setattr(organize, "organize_logic", corrupt)
    with pytest.raises(ValueError, match="wiring"):
        organize.organize_program(*inputs, {"spare_signals": [{"handle": 6, "name": "Output_1"}]})
