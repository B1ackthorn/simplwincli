"""An installed wheel, an empty store, and a synthetic SIMPL Windows installation."""

import json
import os
from pathlib import Path
from hashlib import sha256
import shlex
import subprocess
import sys
import sysconfig
import venv
import zipfile

from release.build_reproducible_wheel import build_wheel
from release.verify_product_wheel import verify
from simplwin_toolchain.tests.test_installed_generation import _pe, _tio
from smw_parser.parse_smw import RawDocument
from smw_parser.roundtrip_lint import SEGMENT_ORDER
from smw_parser.tests.test_roundtrip_lint import program as synthetic_document
from .table_route_fixtures import DEVICE_TABLES, ROLE_PATHS, _panel_job

ROOT = Path(__file__).resolve().parents[3]


def _installation(root):
    vendor = root / "Program Files (x86)/Crestron"
    ide = vendor / "SIMPL/smpwin.exe"
    ide.parent.mkdir(parents=True)
    ide.write_bytes(_pe("1.2300", identity={"ProductName": "SIMPL Windows", "CompanyName": "Crestron Electronics, Inc.",
                                       "FileDescription": "SIMPL Windows Application"}))
    for role, logical_path in ROLE_PATHS.items():
        path = vendor / "CresDB" / logical_path
        path.parent.mkdir(parents=True, exist_ok=True)
        data = DEVICE_TABLES[role]
        if role == "symlib":
            data = _tio("9001") + data
        elif role == "iodev":
            data = data.replace(b"ObjTp=FSgntr", b"ObjTp=FSgntr\n  Sgntr=DVCTIO\n  LibVer=9001")
        elif role == "symlib2":
            data = data.replace(b"ObjTp=FSgntr", b"ObjTp=FSgntr\n  Sgntr=SYMTIO")
        path.write_bytes(data)
    modules = vendor / "CresDB/Modules"
    modules.mkdir()
    (modules / "Fixture.cmc").write_bytes(b"[\r\nObjTp=Sm\r\nH=1\r\nSmC=55\r\n]\r\n")
    with zipfile.ZipFile(vendor / "CresDB/Programming/Include4.dat", "w") as archive:
        archive.writestr("Version.ini", "[Version]\nInclude.dat (PRO3)=1.2.3\n[ExtractAdditionalLogos]\nFile1=Example.dat\n")
        archive.writestr("Example.dat", b"synthetic runtime")
    company = r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Crestron Electronics Inc."
    (root / "databases.reg").write_text(
        f'Windows Registry Editor Version 5.00\n\n[{company}\\Crestron Database]\n"Version"="6.7"\n\n'
        f'[{company}\\Device Database]\n"Version"="8.9"\n'
    )
    return vendor / "CresDB/Programming"


def _wheel_cli(tmp_path):
    wheels = tmp_path / "wheels"
    build_wheel(ROOT, wheels)
    wheel, = wheels.glob("*.whl")
    assert verify(wheel)["success"]
    env = tmp_path / "venv"
    venv.EnvBuilder(with_pip=False).create(env)
    scripts = env / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    subprocess.run([sys.executable, "-m", "pip", "--python", str(python), "install", "--no-index", "--no-deps",
                    str(wheel)], cwd=tmp_path, check=True, capture_output=True)
    # Use the test runner's installed dependencies offline, without processing its editable-checkout .pth files.
    site = subprocess.check_output([str(python), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True)
    Path(site.strip(), "test-dependencies.pth").write_text(sysconfig.get_path("purelib") + "\n")
    return scripts / ("simplwin.exe" if os.name == "nt" else "simplwin")


def _publishable_job(tmp_path):
    job = _panel_job(tmp_path)
    document = RawDocument.parse_bytes(job.read_bytes())
    document.blocks[:0] = synthetic_document().blocks[:2]
    next(b for b in document.blocks if b.obj_type == "Hd").pairs.append(("PrNm", job.name))
    next(b for b in document.blocks if b.obj_type == "Dv").pairs.append(("Ad", "00"))
    document.blocks.sort(key=lambda block: SEGMENT_ORDER.index(block.obj_type))
    job.write_bytes(document.to_bytes())
    return job


def _listing_converter(folder, monkeypatch):
    from simpl_compiler.table_route import crosspoints

    labels = {name: ("fixture " + name).encode() for name in crosspoints.FORMATS}
    (folder / "cmcvtbin.dll").write_bytes(b"\0".join(labels.values()) + b"\0")
    monkeypatch.setattr(crosspoints, "FORMATS", {name: (len(data), sha256(data).hexdigest()) for name, data in labels.items()})


def test_doctor_requires_the_converter_and_a_paired_module_index(tmp_path, monkeypatch, capsys):
    from simplwin_assets import AssetStore
    from simplwin_catalog import cli as catalog
    from simplwin_catalog.library_ingest import import_library
    from simplwin_project import local_doctor, setup

    source = tmp_path / "installation"
    programming = _installation(source)
    snippets = ["Symlib2.Tio"]
    inputs = setup.discover(source, None, [], snippets, None)
    root = tmp_path / "assets"
    gates = dict.fromkeys(("integrity", "provenance", "license"), "passed")
    receipt = setup.install(root, inputs, gates, snippets, snippets, None)
    (root / setup.RECEIPT).write_text(json.dumps(receipt))
    monkeypatch.setattr(local_doctor, "prerequisites", lambda: {})
    _listing_converter(inputs.ide.parent, monkeypatch)
    import_library(AssetStore(root), programming.parent, library_id="earlier", version="unpaired",
                   origin="official", generation="6.7", device_database="8.8")
    assert local_doctor.check_local(root, as_json=True) == 1
    problem, = json.loads(capsys.readouterr().out)["problems"]
    command = shlex.split(problem.split(". Run ", 1)[1])
    assert command[:2] == ["simplwin", "catalog"]
    assert "--generation" not in command and "--device-database" not in command
    assert catalog.main([*command[2:], "--device-database", "8.8"]) == 2
    assert "versions differ from the installed" in capsys.readouterr().err
    assert catalog.main(command[2:]) == 0
    capsys.readouterr()
    monkeypatch.setenv("SIMPLWIN_NETCF35_REFERENCE_DIR", str(tmp_path / "absent"))
    assert local_doctor.check_local(root, as_json=True) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["problems"] == []
    assert "3-Series" in report["netcf35_references"] and "SIMPLWIN_NETCF35_REFERENCE_DIR" in report["netcf35_references"]
    (inputs.ide.parent / "cmcvtbin.dll").write_bytes(b"unrecognized")
    assert local_doctor.check_local(root, as_json=True) == 1
    problem, = json.loads(capsys.readouterr().out)["problems"]
    assert "lacks recognized formats" in problem and "simplwin setup" in problem


def test_wheel_setup_adopt_build_archive(tmp_path):
    cli = _wheel_cli(tmp_path)
    source = tmp_path / "installation"
    programming = _installation(source)
    store = tmp_path / "assets"
    environment = {k: v for k, v in os.environ.items() if k not in {
        "PYTHONPATH", "CRESTRON_USER_MODULES_DIR", "CRESTRON_SPLUS_MODULES_DIR", "SIMPLWIN_ASSET_STORE"}}

    def run(*args, expected=0):
        done = subprocess.run([str(cli), *map(str, args)], cwd=tmp_path, env=environment,
                              capture_output=True, text=True, timeout=90)
        assert done.returncode == expected, done.stdout + done.stderr
        return done.stdout if expected == 0 else done.stdout + done.stderr

    assert "setup --from" in run("doctor", "--local", "--store", store, expected=1)
    setup = ["setup", "--from", source, "--store", store, "--licensed",
             "--symbol-snippets", "symlib2.tio", "--device-snippets", "symlib2.tio"]
    preview = json.loads(run(*setup, "--dry-run"))
    assert preview["dry_run"] and not store.exists()
    imported = json.loads(run(*setup, "--ide", "smpwin.exe"))
    assert imported["tables"] == preview["tables"] and imported["runtime"] == preview["runtime"]
    assert imported["runtime_files"] == 2 and imported["versions"]["device-database"] == "8.9"
    from simplwin_assets import AssetStore
    from simplwin_catalog.device_cues import ASSET
    from simplwin_catalog.installed_library import installed_library

    assert AssetStore(store, read_only=True).list_assets(prefix=ASSET)
    with installed_library(store, imported["tables"].split("@")) as library:
        assert library.macro_selection("Fixture.cmc")["version"] == "6.7"
    assert json.loads(run(*setup))["modules"]["reused"]
    partial_store = tmp_path / "partial-store"
    refused = run("setup", "--from", programming, "--ide", imported["ide"], "--registry", source / "databases.reg",
                  "--store", partial_store, "--licensed", "--symbol-snippets", "symlib2.tio",
                  "--device-snippets", "symlib2.tio", expected=2)
    assert "no official modules found" in refused and not (partial_store / "installation.json").exists()
    receipt = (store / "installation.json").read_bytes()
    table = programming / "cfg/LogosIns.cfg"
    table.unlink()
    assert str(table) in run(*setup, expected=2)
    assert (store / "installation.json").read_bytes() == receipt
    problems = json.loads(run("doctor", "--local", "--store", store, "--json", expected=1))["problems"]
    assert any("listing formats" in p and "--smpwin-ini" in p for p in problems)
    assert imported["modules"]["counts"]["symbol"] > 0
    assert not any("official-module index" in p for p in problems)
    job = _publishable_job(tmp_path)
    project = tmp_path / "project"
    adopt = ["project", "--store", store, "adopt", job.parent, project]
    assert "cmcvtbin.dll is missing" in run(*adopt, expected=2)
    assert not project.exists()
    ini = Path(imported["ide"]).with_name("smpwin.ini")
    ini.write_text("[CompilerSettings]\nAutoIncludeArchiveOnCompile=False\nGenerateCrosspointRouteFile=False\n")
    adopted = json.loads(run(*adopt))
    assert any(s["role"] == "device-cues" for s in adopted["snapshots"])
    output = tmp_path / "output"
    built = json.loads(run("build", "smw", "--store", store, "--manifest", adopted["manifest"],
                           "--lock", adopted["lock"], "--output", output))
    assert (built["compiler"]["route"], built["compiler"]["fallback"]) == ("table-route/v1", "none")
    assert not (output / "Job_archive.zip").exists()
    with zipfile.ZipFile(output / "Job.lpz") as bundle:
        assert all(entry.create_version == 0 for entry in bundle.infolist())
        assert bundle.getinfo("boot.bt").internal_attr == 1 and bundle.getinfo("Job.bin").internal_attr == 0
        assert b"SourceEnvironmentVersion=SIMPL Windows v1.2300\r\n" in bundle.read("boot.bt")
        assert "Source Env:   SIMPL Windows v1.2300\r\n".encode("utf-16-le") in bundle.read("Job.bin")
    archive = tmp_path / "Job-sources.zip"
    export = ["project", "--store", store, "export-archive", adopted["manifest"], adopted["lock"], archive]
    assert json.loads(run(*export))["archive"] == str(archive)
    assert "new file" in run(*export, expected=2)
    with zipfile.ZipFile(archive) as bundle:
        assert bundle.read(job.name) == job.read_bytes()
        assert bundle.read("PANEL.SGD_") == job.with_name("PANEL.SGD_").read_bytes()
    round_trip = tmp_path / "reopened"
    run("project", "--store", store, "adopt", archive, round_trip, "--installed")
    assert (round_trip / "Program" / job.name).read_bytes() == job.read_bytes()

    handoff = tmp_path / "handoff"
    archive_cmd = ["project", "--store", store, "archive"]
    create = [*archive_cmd, project, handoff, "--build-result", output / "compile-result.json"]
    packet = json.loads(run(*create))
    assert sorted(path.name for path in handoff.iterdir()) == ["Job.smw.ASV", "Job.zip"]
    assert "new folder" in run(*create, expected=2)
    with zipfile.ZipFile(packet["archive"]) as bundle:
        assert packet["members"] == bundle.namelist()
        assert bundle.read("Job.lpz") == (output / "Job.lpz").read_bytes()
        assert bundle.read("Job.smw") == Path(packet["autosave"]).read_bytes() == job.read_bytes()
        assert bundle.read("PANEL.SGD_") == job.with_name("PANEL.SGD_").read_bytes()
        assert "Job_Manifest.arcv" in bundle.namelist()
        assert "Job.smw.ASV" not in bundle.namelist()
    restored = tmp_path / "restored"
    run("project", "--store", store, "adopt", packet["archive"], restored)
    assert (restored / "Program" / job.name).read_bytes() == job.read_bytes()

    recovery = job.with_name("Job.smw.ASV")
    recovery.write_bytes(b"previous unsaved edits")
    for selected, name in ((job, "file"), (job.parent, "folder"), (project, "locked")):
        shared = json.loads(run(*archive_cmd, selected, tmp_path / name))
        assert Path(shared["autosave"]).read_bytes() == job.read_bytes()
        assert "Job.lpz" not in shared["members"]
    assert recovery.read_bytes() == b"previous unsaved edits"
    job.with_name("Other.smw").write_bytes(job.read_bytes())
    assert "2 top-level" in run(*archive_cmd, job.parent, tmp_path / "ambiguous", expected=2)
    assert not (tmp_path / "ambiguous").exists()

    original = job.read_bytes()
    reordered = RawDocument.parse_bytes(original)
    reordered.blocks.append(reordered.blocks.pop(next(i for i, b in enumerate(reordered.blocks) if b.obj_type == "Dv")))
    job.write_bytes(reordered.to_bytes())
    copied = json.loads(run(*archive_cmd, job, tmp_path / "original-order"))
    with zipfile.ZipFile(copied["archive"]) as bundle:
        assert bundle.read("Job.smw") == job.read_bytes() == Path(copied["autosave"]).read_bytes()

    job.write_bytes(original.replace(b"SmC=905\r\n", b"SmC=65000\r\n"))
    assert "IDE severity 3" in run(*archive_cmd, job, tmp_path / "review", expected=2)
    assert not (tmp_path / "review").exists()
    reviewed = json.loads(run(*archive_cmd, job, tmp_path / "review", "--allow-integrity-errors"))
    assert Path(reviewed["autosave"]).read_bytes() == job.read_bytes()
    job.write_bytes(original)

    module = b"[\r\nObjTp=Sm\r\nH=71\r\nSmC=155\r\nNm=Timing.umc\r\n]\r\n"
    marker = b"[\r\nObjTp=CED"
    job.write_bytes(job.read_bytes().replace(marker, module + marker, 1))
    error = run(*archive_cmd, job, tmp_path / "incomplete", "--allow-integrity-errors", expected=2)
    assert "Timing.umc" in error and not (tmp_path / "incomplete").exists()
