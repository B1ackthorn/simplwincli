"""A build with a pinned compile time is the same bytes whatever the wall clock and the time zone."""

from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import time
import zipfile

import pytest

from simpl_compiler import project_build
from simpl_compiler.dataset import snapshot as snap
from simpl_compiler.result import write_result
from simpl_compiler.tests.table_route_fixtures import DEVICE_TABLES, ROLE_PATHS, _panel_job
from simplwin_assets import AssetRef, AssetSnapshot, AssetStore
from simplwin_project.adopt import adopt_program_project

# 2:30 AM does not exist on this date in the second zone: its clocks jump from 2:00 to 3:00.
PIN = "3/8/2026 2:30 AM"
ZONES = ("UTC0", "EST5EDT,M3.2.0,M11.1.0")
# Later than any checkout, so an unpinned build never finds its source ahead of the clock.
CLOCKS = (datetime.fromisoformat("2036-12-05T10:00:00+00:00"), datetime.fromisoformat("2036-12-06T23:59:30-05:00"))
TABLES = ("crestron/programming-tables", "1.0")
GATES = {"integrity": "passed", "provenance": "passed", "license": "passed"}
INSTALLATION = {
    snap.ARCHIVE_WRITER_VERSION_KEY: "9.1234.56", snap.SOURCE_ENVIRONMENT_VERSION_KEY: "9.1234",
    snap.INCLUDE_DAT_VERSION_KEY: "1.2.3", snap.CRESTRON_DATABASE_KEY: "6.7",
    snap.DEVICE_DATABASE_KEY: "8.9", snap.SNIPPET_LISTS_KEY: "[[],[]]",
}
# How the build treats a source edited since SIMPL Windows last saved it: the CompileSave preference, None for no edit.
SAVES = {"unchanged": None, "saved-before-compile": 0, "compiled-without-save": 1}

pytestmark = pytest.mark.usefixtures("relaxed_store_durability")


def _adopted(root: Path, compile_save: int | None) -> dict:
    """The fixture panel job, locked against fixture tables with every archive and the hash file switched on."""

    program = _panel_job(root)
    central = AssetStore(root / "central", create=True)
    scratch = root / "tables"
    scratch.mkdir()
    refs = []
    for role, data in DEVICE_TABLES.items():
        (scratch / role).write_bytes(data)
        descriptor = central.import_file(
            scratch / role, asset_id=f"crestron/database/{role}", version=TABLES[1], kind="database",
            logical_path=ROLE_PATHS[role], source_uri="test://tables", license_class="organization-licensed",
            distribution="full-mirror", metadata={},
        )
        refs.append(AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256))
    central.create_snapshot(AssetSnapshot(*TABLES, tuple(refs), state="validated", created_utc="2000-01-01T00:00:00Z",
                                          compatibility=INSTALLATION))
    central.mark_validated(*TABLES, GATES)
    (program.parent / "smpwin.ini").write_text(
        f"[User]\nCompileSave={compile_save or 0}\n[CompilerSettings]\nGenerateCrosspointRouteFile=False\n"
        "GenerateHash=True\nAutoArchiveOnCompile=True\nAutoIncludeArchiveOnCompile=True\n")
    options = {}
    if compile_save is not None:
        edited = root / "Edited.smw"
        edited.write_bytes(program.read_bytes().replace(b"Lobby Panel", b"Edited Panel"))
        options["entrypoint_source"] = edited
    return adopt_program_project(program, root / "project", root / "store", gates=GATES, library_store=central.root,
                                 tables=TABLES, **options)


def _build(adopted: dict, output: Path, clock: datetime, zone: str, compiled_on: str | None) -> Path:
    """One build with the wall clock replaced and, where the platform can change it in a process, the time zone."""

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.astimezone(tz) if tz else clock.astimezone().replace(tzinfo=None)

    tzset = getattr(time, "tzset", lambda: None)
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(project_build, "datetime", Clock)
            patch.setenv("TZ", zone)
            tzset()
            result = project_build.compile_locked_project(
                adopted["manifest"], adopted["lock"], adopted["store"], compiled_on=compiled_on)
    finally:
        tzset()
    return write_result(result, output)


def _members(data: bytes, prefix: str) -> dict[str, tuple]:
    found = {}
    with zipfile.ZipFile(BytesIO(data)) as archive:
        for info in archive.infolist():
            content = archive.read(info)
            name = prefix + info.filename
            found[name] = (info.date_time, info.external_attr, info.compress_type, content)
            if zipfile.is_zipfile(BytesIO(content)):
                found.update(_members(content, name + "/"))
    return found


def differences(first: Path, second: Path) -> list[str]:
    """Every file and every archive member, nested archives included, that is not the same in both builds."""

    found = []
    for name in sorted({p.name for p in first.iterdir()} | {p.name for p in second.iterdir()}):
        left, right = first / name, second / name
        if not left.is_file() or not right.is_file():
            found.append(name)
            continue
        a, b = left.read_bytes(), right.read_bytes()
        if zipfile.is_zipfile(BytesIO(a)) and zipfile.is_zipfile(BytesIO(b)):
            members_a, members_b = _members(a, name + "/"), _members(b, name + "/")
            found += [member for member in sorted(members_a.keys() | members_b.keys())
                      if members_a.get(member) != members_b.get(member)]
        if a != b:
            found.append(name)
    return found


def _report(output: Path) -> dict:
    return json.loads((output / "compile-result.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("compile_save", SAVES.values(), ids=SAVES)
def test_a_pinned_build_reads_no_clock_and_no_zone(tmp_path, compile_save):
    adopted = _adopted(tmp_path, compile_save)
    first = _build(adopted, tmp_path / "first", CLOCKS[0], ZONES[0], PIN)
    second = _build(adopted, tmp_path / "second", CLOCKS[1], ZONES[1], PIN)

    assert differences(first, second) == []
    assert _report(first)["build_graph"]["key"] == _report(second)["build_graph"]["key"]
    expected = {None: "clean", 0: "saved-before-compile", 1: "compiled-without-save"}[compile_save]
    assert _report(first)["compiler"]["ide_save"]["decision"] == expected
    assert (first / "Job.lpz.hash").read_bytes() == b"2026-03-08T02:30:00Z"
    with zipfile.ZipFile(first / "Job.lpz") as program:
        packed = program.read("Job_archive.zip")
    assert packed == (first / "Job_archive.zip").read_bytes()
    with zipfile.ZipFile(first / "Job_compiled.zip") as archive:
        times = {info.filename: info.date_time for info in archive.infolist()}
    with zipfile.ZipFile(BytesIO(packed)) as archive:
        times["source archive manifest"] = archive.getinfo("Job_Manifest.arcv").date_time
    written = ("Job.lpz", "Job.lpz.hash", "Job.sig", "Job.smft", "Job_Manifest.arcv", "source archive manifest")
    assert {name: times[name] for name in written} == dict.fromkeys(written, (2026, 3, 8, 2, 30, 0))


def test_the_comparison_sees_an_unpinned_build_move(tmp_path):
    adopted = _adopted(tmp_path, None)
    first = _build(adopted, tmp_path / "first", CLOCKS[0], ZONES[0], None)
    second = _build(adopted, tmp_path / "second", CLOCKS[1], ZONES[1], None)

    found = differences(first, second)
    assert {"Job.lpz", "Job.lpz.hash", "Job_archive.zip", "Job_compiled.zip", "compile-result.json"} <= set(found)
    assert {"Job.lpz/Job_archive.zip/Job_Manifest.arcv", "Job_compiled.zip/Job.smft"} <= set(found)
    assert _report(first)["build_graph"]["key"] != _report(second)["build_graph"]["key"]
