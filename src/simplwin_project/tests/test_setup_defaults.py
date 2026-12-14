from contextlib import nullcontext
from hashlib import sha256
import json
from pathlib import Path
import sys
import zipfile

import pytest

from simpl_compiler.tests.test_first_run import _installation
from simplwin_assets import canonical_json
from simplwin_catalog import library_ingest
from simplwin_project import crestron_update, local_doctor, setup, setup_defaults


def _program(path, rows):
    lines = ["[SNIPPET_INFO]", f"NumSnippets={len(rows)}"]
    lines.extend(f"SnippetInfo{i}={row}" for i, row in enumerate(rows, 1))
    boot = "\r\n".join(lines).encode("ascii")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("boot.bt", boot)
    return sha256(boot).hexdigest()


@pytest.fixture
def installation(tmp_path, monkeypatch):
    source = tmp_path / "installation"
    programming = _installation(source)
    program = tmp_path / "Program.lpz"
    _program(program, ["Symlib2.Tio 9001"] * 2)
    monkeypatch.setattr(local_doctor, "prerequisites", lambda: {})
    monkeypatch.setattr(crestron_update, "public_program_sdk", lambda scratch: None)
    args = ["--from", str(source), "--store", str(tmp_path / "store"), "--licensed", "--program", str(program)]
    return programming, program, args


def test_program_snippets_match_explicit_flags_and_pin_both_programs(installation, tmp_path, capsys):
    _, program, args = installation
    other = tmp_path / "Other.lpz"
    digest = _program(other, ["Symlib2.Tio 9001"] * 2)
    assert setup.main([*args, "--program", str(other)]) == 0
    inferred = json.loads(capsys.readouterr().out)
    assert inferred["snippet_sources"]["boot_bt_sha256"] == dict.fromkeys(map(str, (program, other)), digest)
    names_digest = sha256(canonical_json(["Symlib2.Tio"])).hexdigest()
    assert inferred["snippet_sources"]["symbol"] == {"source": "--program", "sha256": names_digest}
    assert inferred["registry_sha256"] == sha256(Path(inferred["registry"]).read_bytes()).hexdigest()
    assert setup.main([*args, "--symbol-snippets", "Symlib2.Tio", "--device-snippets", "Symlib2.Tio"]) == 0
    explicit = json.loads(capsys.readouterr().out)
    assert explicit["tables"] == inferred["tables"]
    assert explicit["snippet_sources"]["symbol"]["source"] == "--symbol-snippets"
    assert explicit["snippet_sources"]["boot_bt_sha256"] == {}


def test_program_disagreement_shows_both_lists_and_paths(installation, tmp_path, capsys):
    _, program, args = installation
    other = tmp_path / "Other.lpz"
    _program(other, ["Another.tio 3"] * 2)
    assert setup.main([*args, "--program", str(other)]) == 2
    detail = capsys.readouterr().err
    for value in (str(program), str(other), "[['Symlib2.Tio', '9001'], ['Symlib2.Tio', '9001']]",
                  "[['Another.tio', '3'], ['Another.tio', '3']]"):
        assert value in detail


def test_undelimited_lists_take_the_boundary_from_either_flag(tmp_path):
    program = tmp_path / "ordered.lpz"
    names = ["First.tio", "First.tio", "Last file.tio"]
    _program(program, [f"{name} 2" for name in names])
    with pytest.raises(ValueError, match="no symbol/device boundary"):
        setup_defaults.snippet_selection([program], None, None)
    for flags in ((names[:1], None), (None, names[1:])):
        assert setup_defaults.snippet_selection([program], *flags)[:2] == (names[:1], names[1:])
    assert setup_defaults.snippet_selection([program], None, [])[:2] == (names, [])
    for flags, side in (((["Other.tio"], None), "start"), ((None, ["Other.tio"]), "end"), ((None, [*names, "Extra.tio"]), "end")):
        with pytest.raises(ValueError, match=f"is not the {side} of boot.bt's list"):
            setup_defaults.snippet_selection([program], *flags)
    _program(program, [])
    assert setup_defaults.snippet_selection([program], None, None)[:2] == ([], [])


@pytest.mark.parametrize("body", ["[OTHER]\nNumSnippets=0", "[SNIPPET_INFO]\nNumSnippets=1",
                                  "[SNIPPET_INFO]\nNumSnippets=1\nSnippetInfo2=a.tio 1",
                                  "[SNIPPET_INFO]\nNumSnippets=1\nSnippetInfo1=../a.tio 1",
                                  "[SNIPPET_INFO]\nNumSnippets=0\n[SNIPPET_INFO]"])
def test_malformed_snippet_sections_refuse(tmp_path, body):
    path = tmp_path / "invalid.lpz"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("boot.bt", body)
    with pytest.raises(ValueError, match="invalid.lpz"):
        setup_defaults.snippet_selection([path], None, None)


def test_program_must_match_installed_snippet_release(installation, capsys):
    _, program, args = installation
    _program(program, ["Symlib2.Tio 100"] * 2)
    assert setup.main(args) == 2
    assert "differ from the installation" in capsys.readouterr().err


def test_unreachable_sdk_packages_refuse_without_a_traceback(installation, monkeypatch, capsys):
    def unreachable(*_args, **_kwargs):
        raise crestron_update.UpdateError("sdk-packages-unreachable", "Crestron's public SDK packages could not be fetched: no route")

    monkeypatch.setattr(setup, "install", unreachable)
    assert setup.main(installation[2]) == 2
    assert "setup refused: Crestron's public SDK packages could not be fetched" in capsys.readouterr().err


def test_snippet_defaults_require_one_root_boot_but_explicit_lists_do_not(tmp_path):
    path = tmp_path / "runtime.lpz"
    for names in (["nested/boot.bt"], ["boot.bt", "BOOT.BT"]):
        with zipfile.ZipFile(path, "w") as archive:
            for name in names:
                archive.writestr(name, "[SNIPPET_INFO]\nNumSnippets=0\n")
        with pytest.raises(ValueError, match="one root boot.bt"):
            setup_defaults.snippet_selection([path], None, None)
        assert setup_defaults.snippet_selection([path], [], [])[:2] == ([], [])


class Registry:
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_READ = 0x200, 0x100, 1
    HKEY_LOCAL_MACHINE, REG_SZ = 0, 1

    def __init__(self, root):
        self.keys = {
            (self.KEY_WOW64_32KEY, "Crestron Database"): {"CrestronDBPath": str(root), "Version": "6.7"},
            (self.KEY_WOW64_32KEY, "Device Database"): {"Version": "8.9"},
        }

    def OpenKey(self, hive, path, reserved, access):
        assert (hive, reserved) == (self.HKEY_LOCAL_MACHINE, 0)
        parent, name = path.rsplit("\\", 1)
        assert parent == setup_defaults.REGISTRY_KEY
        try:
            return nullcontext(self.keys[(access ^ self.KEY_READ, name)])
        except KeyError:
            raise FileNotFoundError(path) from None

    def QueryValueEx(self, handle, name):
        return handle[name], self.REG_SZ


def test_registry_precedence_and_native_location(installation, tmp_path, monkeypatch, capsys):
    programming, _, args = installation
    export = tmp_path / "installation/databases.reg"
    explicit = tmp_path / "explicit.reg"
    explicit.write_text(export.read_text().replace("8.9", "8.10"))
    registry = Registry(programming.parent)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(sys.modules, "winreg", registry)
    for extra, expected, version in ((["--registry", str(explicit)], str(explicit), "8.10"), ([], str(export), "8.9"),
                                     ([], "HKEY_LOCAL_MACHINE\\" + setup_defaults.REGISTRY_KEY, "8.9")):
        if expected.startswith("HKEY"):
            export.unlink()
        assert setup.main(args + extra) == 0
        result = json.loads(capsys.readouterr().out)
        assert (result["registry"], result["versions"]["device-database"]) == (expected, version)
    registry.keys[(registry.KEY_WOW64_64KEY, "Device Database")] = {"Version": "8.10"}
    registry.keys[(registry.KEY_WOW64_64KEY, "Crestron Database")] = registry.keys[(registry.KEY_WOW64_32KEY, "Crestron Database")]
    with pytest.raises(ValueError, match="conflicts across registry views"):
        setup_defaults.database_registry(None, programming)
    other = tmp_path / "elsewhere/Programming"
    other.mkdir(parents=True)
    with pytest.raises(ValueError, match="CrestronDBPath.*--registry FILE"):
        setup_defaults.database_registry(None, other)


def test_other_platforms_use_only_the_export(installation, monkeypatch):
    programming, _, _ = installation
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setitem(sys.modules, "winreg", None)
    with pytest.raises(ValueError, match="simplwin setup --from FOLDER --registry FILE"):
        setup_defaults.database_registry(None, programming)


@pytest.mark.parametrize("source", ["program", "export", "registry"])
def test_source_change_during_setup_keeps_the_receipt(installation, tmp_path, monkeypatch, capsys, source):
    programming, program, args = installation
    export = tmp_path / "installation/databases.reg"
    registry = Registry(programming.parent)
    if source == "registry":
        export.unlink()
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setitem(sys.modules, "winreg", registry)
    assert setup.main(args) == 0
    receipt = tmp_path / "store/installation.json"
    before = receipt.read_bytes()
    capsys.readouterr()

    def change(*args):
        if source == "export":
            export.write_bytes(export.read_bytes() + b"\n")
        elif source == "registry":
            registry.keys[(registry.KEY_WOW64_32KEY, "Device Database")]["Version"] = "8.10"
        else:
            _program(program, [])
        return {}

    monkeypatch.setattr(library_ingest, "ensure_official_library", change)
    assert setup.main(args) == 2
    assert "changed during setup" in capsys.readouterr().err
    assert receipt.read_bytes() == before


def test_import_serves_device_names_once_and_replaces_a_failed_update(installation, tmp_path, monkeypatch, capsys):
    from simplwin_catalog import cli as catalog_cli
    from simplwin_catalog import device_generation

    programming, _, args = installation
    export = programming.parents[3] / "databases.reg"
    export.write_text(export.read_text().replace('"6.7"', '"228.70.002.00"').replace('"8.9"', '"200.475.002.00"'))
    store = tmp_path / "store"
    store.mkdir()
    (store / crestron_update.STATUS_FILE).write_text(json.dumps({"status": "failed", "failed": {"reason": "credentials-missing"}}))
    assert setup.main(args) == 0
    progress = capsys.readouterr().err.splitlines()
    assert len(progress) == 4 and "indexing the devices of 228.70.002.00+200.475.002.00" in progress
    assert catalog_cli.main(["lookup", "--store", str(store), "CP4N"]) == 0
    assert "refusal" not in json.loads(capsys.readouterr().out)
    last = crestron_update.read_status(store)["last_update"]
    assert (last["status"], last["failed"], last["mode"]) == ("promoted", None, "import")

    monkeypatch.setattr(device_generation, "refresh_generation", lambda **_: pytest.fail("indexed again"))
    assert setup.main(args) == 0
    assert not any("devices" in line for line in capsys.readouterr().err.splitlines())
