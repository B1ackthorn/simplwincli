"""Reuse of a project's compiled SIMPL+ module output: every accepted and every refused case, on synthetic files."""

from __future__ import annotations

import os
import struct
import zipfile
from pathlib import Path
from threading import Event, get_ident
from types import SimpleNamespace

import pytest

from simpl_compiler.splus import SPLUS_COMPILER_STAMP
from simpl_compiler.splus_assembly_identity import read_identity, read_references, references_member
from simpl_compiler.splus_library import SPlusLibraryError
from simpl_compiler.splus_managed import COMPACT_DIRECTORY, CompactFrameworkError, compact_problem, compact_references
from simpl_compiler.splus_translate import carries_socket_setup
from simpl_compiler.table_route import splus_assemblies as assemblies
from simpl_compiler.table_route import splus_reuse as reuse
from simpl_compiler.tests.splus_map_fixture import PROGRAM_DIRECTORY, module_map

INCLUDE = "9.8.7"
CF_TOKEN = bytes.fromhex("969db8053d3322ac")
DESKTOP_TOKEN = bytes.fromhex("b77a5c561934e089")
SDK_TOKEN = bytes.fromhex("1099c178b3b54c3b")
NAME = "Mod One.usp"
ASSEMBLY = "Mod_One.dll"
SOURCE = b"// source of the module\n"


def _managed(
    name: str,
    references: tuple[tuple[str, tuple[int, int, int, int], bytes], ...] = (),
    version=(1, 0, 0, 0),
    members: tuple[tuple[str, str, str], ...] = (),
    public_key: bytes = b"",
) -> bytes:
    """A minimal PE with CLI metadata: an assembly row, the given assembly references and (namespace, type, member) references."""

    strings = bytearray(b"\0")
    blobs = bytearray(b"\0")

    def string(text: str) -> int:
        at = len(strings)
        strings.extend(text.encode() + b"\0")
        return at

    def blob(data: bytes) -> int:
        at = len(blobs)
        blobs.extend(bytes([len(data)]) + data)
        return at

    module = struct.pack("<HHHHH", 0, string(name + ".dll"), 1, 0, 0)
    assembly = struct.pack("<IHHHHIHHH", 0x8004, *version, int(bool(public_key)), blob(public_key) if public_key else 0, string(name), 0)
    rows = b"".join(
        struct.pack("<HHHHIHHHH", *ref_version, 0, blob(token), string(ref_name), 0, 0)
        for ref_name, ref_version, token in references
    )
    # Each member's type is resolved through the module; a member's parent is its type reference (coded tag 1).
    type_refs = b"".join(struct.pack("<HHH", (1 << 2) | 0, string(type_name), string(namespace)) for namespace, type_name, _ in members)
    member_refs = b"".join(struct.pack("<HHH", (row << 3) | 1, string(member), blob(b"\x20\x00\x01")) for row, (_, _, member) in enumerate(members, 1))
    present = [(0x00, 1, module), (0x01, len(members), type_refs), (0x0A, len(members), member_refs), (0x20, 1, assembly), (0x23, len(references), rows)]
    present = [item for item in present if item[1]]
    valid = sum(1 << table for table, _, _ in present)
    counts = b"".join(struct.pack("<I", count) for _, count, _ in present)
    tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0) + counts + b"".join(data for _, _, data in present)
    guid = bytes(16)
    heaps = [("#~", bytes(tables)), ("#Strings", bytes(strings)), ("#GUID", guid), ("#Blob", bytes(blobs))]
    version_text = b"v2.0.50727\0\0"
    header_length = 16 + len(version_text) + 4 + sum(8 + ((len(heap_name) + 1 + 3) // 4) * 4 for heap_name, _ in heaps)
    offset = header_length
    headers = b""
    body = b""
    for heap_name, heap in heaps:
        padded = heap + bytes((-len(heap)) % 4)
        label = heap_name.encode() + b"\0"
        label += bytes((-len(label)) % 4)
        headers += struct.pack("<II", offset + len(body), len(padded)) + label
        body += padded
    metadata = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version_text)) + version_text + struct.pack("<HH", 0, len(heaps)) + headers + body
    cli = struct.pack("<IHHII", 72, 2, 5, 0x1100, len(metadata)) + bytes(72 - 16)
    section = bytearray(0x400)
    section[: len(cli)] = cli
    section[0x100 : 0x100 + len(metadata)] = metadata
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<II", optional, 96 + 14 * 8, 0x1000, 72)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x2102)
    section_header = b".text\0\0\0" + struct.pack("<IIIIIIHHI", len(section), 0x1000, len(section), 0x200, 0, 0, 0, 0, 0x60000020)
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    head = bytes(dos) + b"PE\0\0" + coff + bytes(optional) + section_header
    return head + bytes(0x200 - len(head)) + bytes(section)


def _map(compiler=SPLUS_COMPILER_STAMP, include=INCLUDE, version=6, **changes):
    return module_map(compiler, include, version=version, **changes)


RUNTIME = {
    "Runtime.dll": _managed("Runtime", (("mscorlib", (3, 5, 0, 0), CF_TOKEN),)),
    "Other.dll": _managed("Other", (("mscorlib", (3, 5, 0, 0), CF_TOKEN), ("System", (3, 5, 0, 0), CF_TOKEN))),
}
OUTPUT = _managed(
    "Mod_One",
    (
        ("mscorlib", (3, 5, 0, 0), CF_TOKEN),
        ("System.Core", (3, 5, 0, 0), CF_TOKEN),
        ("Runtime", (1, 0, 0, 0), b""),
    ),
)


def _project(tmp_path: Path, *, output: bytes | None = OUTPUT, map_bytes: bytes | None = None, source: bytes = SOURCE, newer: int = 0) -> Path:
    """A project directory with the module source and its output folder; returns the program source path."""

    project = tmp_path / "project"
    work = project / "SPlsWork"
    work.mkdir(parents=True)
    (project / NAME).write_bytes(source)
    (work / "Mod_One.cs").touch()
    (work / "Mod One.inf").write_bytes(_map() if map_bytes is None else map_bytes)
    if output is not None:
        (work / ASSEMBLY).write_bytes(output)
    os.utime(project / NAME, (1_700_000_000 + newer, 1_700_000_000 + newer))
    if output is not None:
        os.utime(work / ASSEMBLY, (1_700_000_000, 1_700_000_000))
    return project


def _decide(project: Path, **changes):
    arguments = dict(
        name=NAME,
        source=project / NAME,
        source_bytes=SOURCE,
        assembly=ASSEMBLY,
        outputs=reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY),
        references=dict(RUNTIME),
        shipped=dict(RUNTIME),
        libraries={},
    )
    arguments.update(changes)
    return reuse.decide(**arguments)


def _tree(root: Path):
    return {
        str(path.relative_to(root)): (path.read_bytes() if path.is_file() else None, path.stat().st_mtime_ns)
        for path in sorted(root.rglob("*"))
    }


def test_a_reference_to_what_the_build_only_compiles_against_does_not_pin_its_version(tmp_path):
    project = _project(tmp_path)
    output = _managed(
        "Mod_One", (("mscorlib", (3, 5, 0, 0), CF_TOKEN), ("Runtime", (1, 0, 0, 0), b""), ("HostOnly", (1, 0, 5, 5), SDK_TOKEN))
    )
    (project / "SPlsWork" / ASSEMBLY).write_bytes(output)
    os.utime(project / "SPlsWork" / ASSEMBLY, (1_700_000_000, 1_700_000_000))
    host = {**RUNTIME, "HostOnly.dll": _managed("HostOnly", version=(1, 0, 9, 9))}
    assert _decide(project, references=host)[1].outcome == reuse.REUSED
    assert _decide(project)[1].reason == reuse.REFERENCE_UNSATISFIED


def test_synthetic_assembly_reads_back():
    assert read_identity(OUTPUT).name == "Mod_One"
    assert [(item.name, item.version, item.public_key_token) for item in read_references(OUTPUT)] == [
        ("mscorlib", (3, 5, 0, 0), CF_TOKEN),
        ("System.Core", (3, 5, 0, 0), CF_TOKEN),
        ("Runtime", (1, 0, 0, 0), b""),
    ]


def test_reuse_needs_no_host_copy_for_the_exact_signed_reference_in_the_runtime(tmp_path):
    host = ("HostOnly", (1, 0, 5, 5), SDK_TOKEN)
    output = _managed("Mod_One", (host,))
    project = _project(tmp_path, output=output)
    shipped = {**RUNTIME, "NeedsHost.dll": _managed("NeedsHost", (host,))}
    def unused():
        pytest.fail("looked for compile-only inputs to reuse a current output")

    assert _decide(project, shipped=shipped, load_hosts=unused)[0] == output
    for other in (("HostOnly", (1, 0, 5, 4), SDK_TOKEN), ("HostOnly", host[1], DESKTOP_TOKEN)):
        changed = {**RUNTIME, "Changed.dll": _managed("Changed", (other,))}
        assert _decide(project, shipped=changed)[1].reason == reuse.REFERENCE_UNSATISFIED
        assert _decide(project, shipped=shipped | changed)[1].reason == reuse.REFERENCE_UNSATISFIED


def test_current_output_is_reused_byte_for_byte(tmp_path):
    project = _project(tmp_path)
    data, decision = _decide(project)
    assert data == OUTPUT
    assert decision == reuse.Decision(NAME, reuse.REUSED, reuse.CURRENT, decision.sha256)
    assert len(decision.sha256) == 64


def test_a_crestron_module_reads_the_map_named_for_its_source_stem(tmp_path):
    project = _project(tmp_path)
    source = project / "Mod One.csp"
    (project / NAME).rename(source)
    (project / "SPlsWork" / "Mod One.inf").write_bytes(_map(name=source.name))
    data, decision = _decide(project, name=source.name, source=source)
    assert (data, decision.reason) == (None, reuse.STOCK_SOURCE_UNKNOWN)
    (project / "SPlsWork" / "Mod One.inf").rename(project / "SPlsWork" / "Mod One.csp.inf")
    assert _decide(project, name=source.name, source=source)[1].reason == reuse.MAP_MISSING


def test_equal_or_older_source_and_same_second_are_current(tmp_path):
    project = _project(tmp_path)
    os.utime(project / NAME, ns=(1_700_000_000_900_000_000, 1_700_000_000_900_000_000))
    os.utime(project / "SPlsWork" / ASSEMBLY, ns=(1_700_000_000_100_000_000, 1_700_000_000_100_000_000))
    assert _decide(project)[1].outcome == reuse.REUSED
    os.utime(project / NAME, (1_600_000_000, 1_600_000_000))
    assert _decide(project)[1].outcome == reuse.REUSED


def test_folder_names_match_without_regard_to_case(tmp_path):
    project = _project(tmp_path)
    (project / "SPlsWork").rename(project / "splswork")
    assert reuse.find_work(project) == project / "splswork"
    assert _decide(project, outputs=reuse.ProjectOutputs(project / "splswork", INCLUDE, PROGRAM_DIRECTORY))[1].outcome == reuse.REUSED


def test_reuse_and_refusal_leave_the_project_untouched(tmp_path):
    project = _project(tmp_path)
    before = _tree(project)
    _decide(project)
    _decide(project, outputs=reuse.ProjectOutputs(project / "SPlsWork", "0.0.0"))
    assert _tree(project) == before


CASES = {
    "no folder requested": (reuse.NOT_REQUESTED, {}, {"outputs": None}),
    "source newer by a second": (reuse.SOURCE_NEWER, {"newer": 1}, {}),
    "project source differs": (reuse.SOURCE_DIFFERS, {"source": b"changed"}, {}),
    "assembly missing": (reuse.ASSEMBLY_MISSING, {"output": None}, {}),
    "assembly not managed": (reuse.ASSEMBLY_UNREADABLE, {"output": b"MZ" + bytes(200)}, {}),
    "assembly of another name": (reuse.ASSEMBLY_NAME, {"output": _managed("Elsewhere")}, {}),
    "map missing": (reuse.MAP_MISSING, {}, {}),
    "map version unknown": (reuse.MAP_UNREADABLE, {"map_bytes": _map(version=7)}, {}),
    "map truncated": (reuse.MAP_UNREADABLE, {"map_bytes": _map()[:6]}, {}),
    "compiler stamp differs": (reuse.COMPILER_STAMP_DIFFERS, {"map_bytes": _map(compiler="4.05.01")}, {}),
    "include stamp differs": (reuse.INCLUDE_STAMP_DIFFERS, {"map_bytes": _map(include="9.8.6")}, {}),
    "include stamp empty": (reuse.INCLUDE_STAMP_DIFFERS, {"map_bytes": _map(include="")}, {}),
    "include stamp not supplied": (
        reuse.INCLUDE_STAMP_NOT_SUPPLIED,
        {},
        {"outputs": reuse.ProjectOutputs(Path("unused"), "")},
    ),
    "runtime has no framework": (reuse.FRAMEWORK_UNKNOWN, {}, {"shipped": {}}),
    "shipped runtime spans two frameworks": (
        reuse.FRAMEWORK_UNKNOWN,
        {},
        {"shipped": {**RUNTIME, "Third.dll": _managed("Third", (("mscorlib", (4, 0, 0, 0), DESKTOP_TOKEN),))}},
    ),
    "reference of another version": (
        reuse.REFERENCE_UNSATISFIED,
        {},
        {
            "references": {**RUNTIME, "Runtime.dll": _managed("Runtime", (("mscorlib", (3, 5, 0, 0), CF_TOKEN),), version=(1, 0, 1, 0))},
            "shipped": {**RUNTIME, "Runtime.dll": _managed("Runtime", (("mscorlib", (3, 5, 0, 0), CF_TOKEN),), version=(1, 0, 1, 0))},
        },
    ),
    "reference outside the build and its framework": (
        reuse.REFERENCE_UNSATISFIED,
        {"output": _managed("Mod_One", (("mscorlib", (3, 5, 0, 0), CF_TOKEN), ("Unknown", (1, 0, 0, 0), SDK_TOKEN)))},
        {},
    ),
    "output built for another framework": (
        reuse.REFERENCE_UNSATISFIED,
        {"output": _managed("Mod_One", (("mscorlib", (4, 0, 0, 0), DESKTOP_TOKEN),))},
        {},
    ),
}


@pytest.mark.parametrize("label", sorted(CASES))
def test_every_doubt_translates_and_names_its_cause(tmp_path, label):
    reason, project_changes, call_changes = CASES[label]
    if label == "map missing":
        project = _project(tmp_path)
        (project / "SPlsWork" / "Mod One.inf").unlink()
    else:
        project = _project(tmp_path, **project_changes)
    if call_changes.get("outputs") is not None:
        call_changes = {"outputs": reuse.ProjectOutputs(project / "SPlsWork", call_changes["outputs"].include_dat, PROGRAM_DIRECTORY)}
    data, decision = _decide(project, **call_changes)
    assert data is None
    assert (decision.outcome, decision.reason) == (reuse.TRANSLATED, reason)


def test_source_that_is_not_beside_the_output_folder_translates(tmp_path):
    project = _project(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / NAME).write_bytes(SOURCE)
    (project / NAME).unlink()
    data, decision = _decide(project, source=elsewhere / NAME)
    assert (data, decision.reason) == (None, reuse.SOURCE_ORIGIN_UNKNOWN)


def test_external_source_uses_the_program_output_and_retains_its_own_time(tmp_path):
    project = _project(tmp_path, map_bytes=_map(directory=r"C:\Shared"))
    user = tmp_path / "user"
    user.mkdir()
    source = (project / NAME).rename(user / NAME)
    work = project / "SPlsWork"
    outputs = reuse.ProjectOutputs(work, INCLUDE, PROGRAM_DIRECTORY, {user: r"C:\Shared"})
    (user / "SPlsWork").mkdir()
    (user / "SPlsWork" / ASSEMBLY).write_bytes(b"unrelated precompile")
    assert _decide(project, source=source, outputs=outputs)[0] == OUTPUT
    os.utime(source, (1_700_000_001, 1_700_000_001))
    assert _decide(project, source=source, outputs=outputs)[1].reason == reuse.SOURCE_NEWER
    (work / ASSEMBLY).unlink()
    assert _decide(project, source=source, outputs=outputs)[1].reason == reuse.ASSEMBLY_MISSING


def test_project_source_shadows_an_external_copy(tmp_path):
    project = _project(tmp_path)
    user = tmp_path / "user"
    user.mkdir()
    source = user / NAME
    source.write_bytes(SOURCE)
    outputs = reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY, {user: r"C:\Shared"})
    assert _decide(project, source=source, outputs=outputs)[0] == OUTPUT
    (project / NAME).write_bytes(b"different")
    assert _decide(project, source=source, outputs=outputs)[1].reason == reuse.SOURCE_DIFFERS


def test_different_serialized_map_filename_invalidates_the_stamps(tmp_path):
    project = _project(tmp_path, map_bytes=_map(work=r"D:\Other"))
    assert _decide(project)[1].reason == reuse.MAP_PATH_DIFFERS


@pytest.mark.parametrize("directory", ["", r"C:\Other"])
def test_debug_source_fields_do_not_decide_target_freshness(tmp_path, directory):
    project = _project(tmp_path, map_bytes=_map(directory=directory))
    assert _decide(project)[0] == OUTPUT
    outputs = reuse.ProjectOutputs(project / "SPlsWork", INCLUDE)
    assert _decide(project, outputs=outputs)[1].reason == reuse.SOURCE_ORIGIN_UNKNOWN
    os.utime(project / NAME, (1_700_000_001, 1_700_000_001))
    assert _decide(project)[1].reason == reuse.SOURCE_NEWER


def test_stamps_and_paths_in_unframed_data_do_not_prove_a_current_map(tmp_path):
    project = _project(tmp_path, map_bytes=_map() + b"trailing")
    assert _decide(project)[1].reason == reuse.MAP_UNREADABLE


def test_missing_generated_source_and_ambiguous_output_translate(tmp_path):
    project = _project(tmp_path)
    work = project / "SPlsWork"
    (work / "Mod_One.cs").unlink()
    assert _decide(project)[1].reason == reuse.GENERATED_MISSING
    (work / "Mod_One.cs").touch()
    if (work / ASSEMBLY.upper()).exists():
        pytest.skip("case-insensitive filesystem")
    (work / ASSEMBLY.upper()).write_bytes(OUTPUT)
    assert _decide(project)[1].reason == reuse.AMBIGUOUS


def test_library_target_and_recorded_times_decide_the_link_and_parser_separately(tmp_path):
    paths = (r"C:\Job\SPlsWork\Lib.dll", r"C:\Job\SPlsWork\Lib.h", r"C:\Job\SPlsWork\Lib.dll", r"C:\Job\Lib.clz")
    project = _project(tmp_path, map_bytes=_map(library_files=paths))
    library = _managed("Lib")
    container = project / "Lib.clz"
    with zipfile.ZipFile(container, "w") as bundle:
        bundle.writestr("lib.DLL", library)
    dll, header = project / "SPlsWork/Lib.dll", project / "SPlsWork/Lib.h"
    dll.write_bytes(library)
    header.write_bytes(b"synthetic header")
    for path in (container, dll, header):
        os.utime(path, (1_700_000_000, 1_700_000_000))
    containers = {"lib": container.read_bytes()}
    arguments = {"containers": containers, "references": {**RUNTIME, "Lib.dll": library}}
    (project / "SPlsWork/Mod_One.cs").write_text("class Mod_One {}")
    data, decision = _decide(project, **arguments)
    assert data is None and decision.outcome == reuse.RELINKED and not decision.reparsed
    assert decision.reason == reuse.LINK_TARGET_STALE
    assert decision.link_source == "class Mod_One {}"
    assert _decide(project, containers={"lib": b"other"})[1].reason == reuse.LIBRARY_COPY_DIFFERS
    os.utime(header, (1_700_000_001, 1_700_000_001))
    data, decision = _decide(project, **arguments)
    assert data is None and decision.reparsed and decision.reason == reuse.LIBRARY_TIME_RELINK
    assert _decide(project, containers=containers)[1].reason == reuse.LIBRARY_COPY_DIFFERS
    other = library + b"other build"
    dll.write_bytes(other)
    _, decision = _decide(project, **arguments)
    assert decision.outcome == reuse.RELINKED and decision.reason == reuse.LIBRARY_COPY_DIFFERS
    data, decision = _decide(project, containers=containers, references={**RUNTIME, "Lib.dll": other})
    assert data is None and decision.outcome == reuse.RELINKED and decision.reason == reuse.LIBRARY_COPY_DIFFERS
    checked, = decision.reference_checks
    assert checked.name == "Lib.dll" and checked.alternate == library
    wrong = _managed("Wrong")
    _, decision = _decide(project, containers=containers, references={**RUNTIME, "Lib.dll": wrong})
    assert decision.outcome == reuse.TRANSLATED and decision.reason == reuse.LIBRARY_COPY_DIFFERS
    os.utime(dll, (1_700_000_000,) * 2)
    _, decision = _decide(project, **arguments)
    assert decision.outcome == reuse.RELINKED and decision.reference_checks[0].alternate == other
    dll.write_bytes(wrong)
    _, decision = _decide(project, **arguments)
    assert decision.outcome == reuse.TRANSLATED and decision.reason == reuse.LIBRARY_RESTORE_UNPROVEN
    dll.write_bytes(library)
    sibling = project / "SPlsWork/Lib.cs"
    sibling.touch()
    assert _decide(project, **arguments)[1].reason == reuse.LINK_TARGET_UNPROVEN
    sibling.unlink()
    os.utime(project / NAME, (1_700_000_001, 1_700_000_001))
    assert _decide(project, **arguments)[1].reason == reuse.SOURCE_NEWER
    header.unlink()
    assert _decide(project, **arguments)[1].reason == reuse.LIBRARY_TIME_DIFFERS


def test_relink_checks_every_combination_of_reference_choices():
    from simpl_compiler.splus_managed import ReferenceSelectionError, compile_assembly
    from simplwin_clz.open_compiler import OpenCompileError, discover_open_toolchain

    try:
        discover_open_toolchain()
    except OpenCompileError as error:
        pytest.skip(str(error))
    primary, alternatives = {}, []
    for name in ("Left", "Right"):
        source = "public class %s { public const int Value = %d; }"
        first, second = (compile_assembly(source % (name, value), name, {}) for value in (0, 1))
        primary[name + ".dll"] = first
        alternatives.append((name + ".dll", second))
    options = {"references": primary, "alternate_references": alternatives}
    assert compile_assembly("public class Plain { }", "Plain", **options)
    with pytest.raises(ReferenceSelectionError):
        compile_assembly("public class Uses { public int Value() { return Left.Value & Right.Value; } }", "Uses", **options)


@pytest.mark.parametrize("configured_source", [False, True])
def test_locked_external_output_survives_relocation_with_captured_paths_bytes_and_times(tmp_path, monkeypatch, configured_source):
    from hashlib import sha256

    from simplwin_assets import AssetStore
    from simplwin_project import splus_outputs

    drive = tmp_path / "prefix/drive_c"
    original = _project(drive, map_bytes=_map(directory=r"C:\Shared")).rename(drive / "Job")
    user = drive / "Shared"
    user.mkdir()
    source = (original / NAME).rename(user / NAME)
    identities = {original: PROGRAM_DIRECTORY, original / "SPlsWork": r"C:\Job\SPlsWork", user: r"C:\Shared"}
    monkeypatch.setattr(splus_outputs, "_windows_directory", lambda path: identities.get(path, ""))
    store = AssetStore(tmp_path / "store", create=True, read_only=False)
    selected = [(source, NAME.swapcase(), sha256(SOURCE).hexdigest())]
    configured_user = user
    snapshot = splus_outputs.carry(store, None, "project", original, [source] if configured_source else [],
                                   [] if configured_source else selected, configured_user)
    inputs = [(store.get_asset(ref.asset_id, ref.version), store.blob_path(ref.sha256).read_bytes()) for ref in snapshot.assets]
    (original / "SPlsWork" / ASSEMBLY).write_bytes(b"replaced")
    source.unlink()
    work, program, directories, copies, stock = splus_outputs.materialize(inputs, tmp_path / "relocated")
    project = tmp_path / "locked"
    project.mkdir()
    staged = project / NAME
    staged.write_bytes(SOURCE)
    outputs = reuse.ProjectOutputs(work, INCLUDE, program, directories, copies, stock)
    assert _decide(project, source=staged, outputs=outputs)[0] == OUTPUT
    assert _decide(project, source=staged, outputs=outputs, source_bytes=b"changed")[1].reason == reuse.SOURCE_DIFFERS


def test_locked_stock_output_requires_the_selected_archive_member_bytes_and_clock(tmp_path, monkeypatch):
    from dataclasses import replace
    from simplwin_assets import AssetStore
    from simplwin_project import splus_outputs

    name = "Mod One.csp"
    project = _project(tmp_path, map_bytes=_map(name=name, directory="."))
    source = (project / NAME).rename(tmp_path / name)
    work = project / "SPlsWork"
    archive = tmp_path / reuse.STOCK_ARCHIVE
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(zipfile.ZipInfo(name, (2019, 4, 5, 6, 7, 8)), SOURCE)
    member = reuse.stock_members(archive, {name.casefold()})[name.casefold()]
    monkeypatch.setattr(splus_outputs, "_windows_directory", {project: PROGRAM_DIRECTORY, work: r"C:\Job\SPlsWork"}.__getitem__)
    store = AssetStore(tmp_path / "store", create=True, read_only=False)
    attrs = dict(version="one", source_uri="fixture:stock", license_class="organization-licensed", distribution="server-only", compatibility={"origin": "official"})
    container = store.import_file(archive, asset_id="stock/archive", logical_path=archive.name, kind="component-archive", **attrs)
    selected = store.import_file(source, asset_id="stock/module", logical_path=name, kind="crestron-simplplus-source",
                                 metadata={"archive_asset_id": container.asset_id, "archive_sha256": container.sha256, "archive_member": name}, **attrs)
    snapshot = splus_outputs.carry(store, None, "project", project, [], [], None, stock_store=store, stock_assets=[selected])
    inputs = [(store.get_asset(r.asset_id, r.version), store.blob_path(r.sha256).read_bytes()) for r in snapshot.assets]
    assert not splus_outputs.materialize(inputs, tmp_path / "different-selection")[-1]
    other = replace(selected, metadata={**selected.metadata, "archive_sha256": "0" * 64})
    assert not splus_outputs.materialize(inputs, tmp_path / "ambiguous", stock_assets=[selected, other])[-1]
    relocated, original, dirs, copies, stock = splus_outputs.materialize(inputs, tmp_path / "new", stock_assets=[selected])
    outputs = reuse.ProjectOutputs(relocated, INCLUDE, original, dirs, copies, stock)
    assert _decide(project, name=name, source=source, outputs=outputs)[0] == OUTPUT
    os.utime(relocated / ASSEMBLY, (member.local_seconds + 1800,) * 2)
    assert _decide(project, name=name, source=source, outputs=outputs)[1].reason == reuse.STOCK_SOURCE_UNKNOWN
    assert _decide(project, name=name, source=source, outputs=outputs, source_bytes=b"different stock bytes")[1].reason == reuse.STOCK_SOURCE_UNKNOWN
    with zipfile.ZipFile(archive, "a") as bundle:
        bundle.writestr(name.upper(), SOURCE)
    assert not reuse.stock_members(archive, {name.casefold()})


def test_output_that_is_a_link_translates(tmp_path):
    project = _project(tmp_path)
    real = tmp_path / "real.dll"
    real.write_bytes(OUTPUT)
    (project / "SPlsWork" / ASSEMBLY).unlink()
    (project / "SPlsWork" / ASSEMBLY).symlink_to(real)
    assert _decide(project)[1].reason == reuse.ASSEMBLY_MISSING


def test_output_folder_that_is_a_link_is_not_a_project_folder(tmp_path):
    project = _project(tmp_path)
    (project / "SPlsWork").rename(tmp_path / "moved")
    (project / "SPlsWork").symlink_to(tmp_path / "moved")
    assert reuse.find_work(project) is None


def test_library_copy_must_match_the_library_the_build_links(tmp_path):
    project = _project(tmp_path)
    library = _managed("Lib", version=(3, 3, 0, 14979))
    output = _managed(
        "Mod_One", (("mscorlib", (3, 5, 0, 0), CF_TOKEN), ("Lib", (3, 3, 0, 14979), b""), ("Runtime", (1, 0, 0, 0), b""))
    )
    (project / "SPlsWork" / ASSEMBLY).write_bytes(output)
    os.utime(project / "SPlsWork" / ASSEMBLY, (1_700_000_000, 1_700_000_000))
    references = {**RUNTIME, "Lib.dll": library}
    assert _decide(project, references=references, libraries={"Lib.dll": library})[1].outcome == reuse.REUSED
    (project / "SPlsWork" / "Lib.dll").write_bytes(library + b"\0")
    assert _decide(project, references=references, libraries={"Lib.dll": library})[1].reason == reuse.LIBRARY_COPY_DIFFERS
    (project / "SPlsWork" / "Lib.dll").write_bytes(library)
    assert _decide(project, references=references, libraries={"Lib.dll": library})[1].outcome == reuse.REUSED
    other = _managed("Lib", version=(3, 3, 0, 15000))
    assert _decide(project, references={**RUNTIME, "Lib.dll": other}, libraries={"Lib.dll": other})[1].reason == reuse.REFERENCE_UNSATISFIED


def _flat():
    instance = SimpleNamespace(compiled=True, block={"Nm": NAME}, stored=None, stored_from="", definition=None)
    return SimpleNamespace(instances=[instance])


class _Finder:
    series = None

    def __init__(self, path):
        self.path = path

    def find(self, name):
        return self.path if name == NAME else None


def _runtime():
    return [assemblies.RuntimeFile(name, data, index) for index, (name, data) in enumerate(RUNTIME.items())]


@pytest.mark.parametrize("series", [3, 4])
def test_a_changed_source_library_rebuilds_its_callers_and_links_only_once(tmp_path, monkeypatch, series):
    from simpl_compiler.table_route import splus
    from simpl_compiler.table_route.flatten import ModuleFinder

    source = b'#USER_LIBRARY "Twice"\nDIGITAL_INPUT go;\nANALOG_OUTPUT y;\nPUSH go {y=DoubleIt(2);}\n'
    project = _project(tmp_path, source=source)
    outputs = reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY)
    (project / "Second.usp").write_bytes(source)
    (project / "Twice.usl").write_bytes(b'#USER_LIBRARY "Gain"\nINTEGER_FUNCTION DoubleIt(INTEGER n){RETURN(Scale(n));}')
    flat = _flat()
    flat.instances.append(_flat().instances[0])
    flat.instances[-1].block["Nm"] = "Second.usp"
    for instance in flat.instances:
        instance.stored = 0
        instance.libraries = ()
    framework = {"mscorlib.dll": b"compact"}
    monkeypatch.setattr(assemblies, "compact_references", lambda: framework)
    calls = []

    def compile_it(text, name, references, **options):
        assert options.get("compact_framework") == (framework if series == 3 else None)
        if name == "Twice":
            assert "Gain.dll" in references
        elif name != "Gain":
            assert "Twice.dll" in references
        calls.append((name, text))
        return _managed(name, (("mscorlib", (3, 5, 0, 0), CF_TOKEN),))

    monkeypatch.setattr(assemblies, "compile_assembly", compile_it)
    for factor in [2, 3]:
        calls.clear()
        (project / "Gain.usl").write_text(f"INTEGER_FUNCTION Scale(INTEGER n) {{RETURN(n*{factor});}}")
        result = assemblies.build_inputs(flat, ModuleFinder([project], series=series), _runtime(), {}, outputs)
        assert [name for name, _ in calls[:2]] == ["Gain", "Twice"]
        assert sorted(name for name, _ in calls[2:]) == ["Mod_One", "Second"]
        assert f"N * {factor}" in calls[0][1]
        assert all(item.reason == reuse.SOURCE_LIBRARIES for item in result.decisions)
        assert list(splus.arrange(flat.instances, result).linked) == [ASSEMBLY, "Twice.dll", "Gain.dll", "Second.dll"]


def test_a_source_library_cannot_replace_a_module_or_runtime_assembly(tmp_path, monkeypatch):
    from simpl_compiler.table_route.flatten import ModuleFinder

    project = _project(tmp_path)
    monkeypatch.setattr(assemblies, "compile_assembly", lambda *_a, **_k: pytest.fail("unexpected compile"))
    for name in ("Mod_One", "Runtime", "mscorlib", "System"):
        (project / NAME).write_text(f'#USER_LIBRARY "{name}"\nDIGITAL_INPUT go;\n')
        (project / f"{name}.usl").write_text("FUNCTION LogMsg() { }")
        with pytest.raises(assemblies.SplusRefused) as refused:
            assemblies.build_inputs(_flat(), ModuleFinder([project], series=4), _runtime(), {})
        assert refused.value.refusals[0].code == assemblies.SOURCE_LIBRARY_CONFLICT


def test_compact_target_checks_references_even_when_the_metadata_label_matches():
    compact = ("mscorlib", (3, 5, 0, 0), CF_TOKEN)
    legacy = ("mscorlib", (2, 0, 0, 0), DESKTOP_TOKEN)
    desktop = ("mscorlib", (4, 0, 0, 0), DESKTOP_TOKEN)
    assert compact_problem(_managed("Lib", (compact,))) is None
    assert compact_problem(_managed("Lib", (compact, legacy))) is None
    for ref in [legacy, desktop, ("mscorlib", (3, 5, 0, 0), DESKTOP_TOKEN), ("netstandard", (2, 0, 0, 0), b""),
                ("System.Runtime", (8, 0, 0, 0), b"")]:
        assert "Compact Framework 3.5" in compact_problem(_managed("Lib", (ref,)))
    assert "mscorlib 4.0" in compact_problem(_managed("Lib", (compact, desktop)))
    assert "System.Data" in compact_problem(_managed("Lib", (compact, ("System.Data", (4, 0, 0, 0), DESKTOP_TOKEN))))
    assert "core reference" in compact_problem(_managed("Lib"))
    assert compact_problem(_managed("Helper"), require_core=False) is None
    assert "mscorlib 4.0" in compact_problem(_managed("Helper", (desktop,)), require_core=False)
    assert compact_problem(b"unreadable")


def test_a_missing_or_desktop_reference_pack_cannot_target_series_three(tmp_path, monkeypatch):
    monkeypatch.setenv(COMPACT_DIRECTORY, str(tmp_path))
    with pytest.raises(CompactFrameworkError, match=COMPACT_DIRECTORY):
        compact_references()
    (tmp_path / "mscorlib.dll").write_bytes(_managed("mscorlib", version=(4, 0, 0, 0)))
    with pytest.raises(CompactFrameworkError, match="Compact Framework 3.5"):
        compact_references()


@pytest.mark.parametrize("offender", ["Lib.dll", "Dependency.dll"])
def test_a_series_three_library_must_fit_including_its_dependencies(tmp_path, monkeypatch, offender):
    project = _project(tmp_path)
    finder = _Finder(project / NAME)
    finder.series = 3
    flat = _flat()
    flat.instances[0].stored = 0
    flat.instances[0].libraries = ("Lib",)
    archive = tmp_path / "Lib.clz"
    with zipfile.ZipFile(archive, "w") as out:
        for member in ("Lib.dll", "Dependency.dll"):
            target = ((4, 0, 0, 0), DESKTOP_TOKEN) if member == offender else ((3, 5, 0, 0), CF_TOKEN)
            out.writestr(member, _managed(member[:-4], (("mscorlib", *target),)))
    monkeypatch.setattr(assemblies, "translate_module_bytes", lambda *_a, **_k: pytest.fail("unexpected translation"))
    with pytest.raises(assemblies.SplusRefused) as refused:
        assemblies.build_inputs(flat, finder, _runtime(), {"lib": archive.read_bytes()})
    finding, = refused.value.refusals
    assert finding.code == assemblies.FRAMEWORK_MISMATCH
    assert offender in finding.details and "3-Series" in finding.cause
    assert finding.to_dict()["incompatible_library"] == {"container": "Lib.clz", "assembly": offender}
    assert NAME not in str(finding.to_dict())


@pytest.mark.parametrize("offender", ["Lib.dll", "Dependency.dll"])
def test_three_series_requires_signatures_before_reusing_a_compiled_caller(tmp_path, monkeypatch, offender):
    from simpl_compiler import splus_managed

    project = _project(tmp_path)
    finder = _Finder(project / NAME)
    finder.series = 3
    flat = _flat()
    flat.instances[0].stored = 0
    flat.instances[0].libraries = ("Lib",)
    archive = tmp_path / "Lib.clz"
    with zipfile.ZipFile(archive, "w") as out:
        for member in ("Lib.dll", "Dependency.dll"):
            out.writestr(member, _managed(member[:-4], (("mscorlib", (3, 5, 0, 0), CF_TOKEN),)))
    monkeypatch.setattr(splus_managed, "has_authenticode_certificate", lambda data: read_identity(data).name != offender[:-4])
    monkeypatch.setattr(assemblies, "translate_module_bytes", lambda *_a, **_k: pytest.fail("unexpected translation"))
    with pytest.raises(assemblies.SplusRefused) as refused:
        assemblies.build_inputs(flat, finder, _runtime(), {"lib": archive.read_bytes()})
    finding, = refused.value.refusals
    assert finding.code == "simplsharp-library-signature"
    assert "3-Series" in finding.cause and "signature" in finding.cause
    assert finding.to_dict()["incompatible_library"] == {"container": "Lib.clz", "assembly": offender}
    assert NAME not in str(finding.to_dict())


def test_the_selected_framework_reaches_the_compiler_and_the_result_is_checked(tmp_path, monkeypatch):
    project = _project(tmp_path)
    finder = _Finder(project / NAME)
    framework = {"mscorlib.dll": b"compact"}
    monkeypatch.setattr(assemblies, "compact_references", lambda: framework)
    desktop = _managed("Mod_One", (("mscorlib", (4, 0, 0, 0), DESKTOP_TOKEN),))
    calls = []

    def compile_it(source, name, references, **options):
        calls.append(options.get("compact_framework"))
        return desktop

    monkeypatch.setattr(assemblies, "compile_assembly", compile_it)
    finder.series = 3
    with pytest.raises(assemblies.SplusRefused) as refused:
        assemblies.build_inputs(_flat(), finder, _runtime(), {})
    assert refused.value.refusals[0].code == assemblies.FRAMEWORK_MISMATCH
    finder.series = 4
    assert assemblies.build_inputs(_flat(), finder, _runtime(), {}).members[ASSEMBLY] == desktop
    assert calls == [framework, None]


WAITS_PER_MODULE = 2  # each stubbed translation stands for a module with this many unlabelled waits


@pytest.fixture
def toolchain(monkeypatch):
    calls = {"translate": 0, "compile": 0}

    def translate(source, *, stem, simplsharp, session, crestron_module, series):
        calls["translate"] += 1
        calls.setdefault("socket_setup", []).append(session.generate())
        calls.setdefault("first_wait", []).append(session.number_waits(WAITS_PER_MODULE))
        calls.setdefault("crestron_module", []).append(crestron_module)
        return SimpleNamespace(csharp="class T {}")

    def compile_it(csharp, name, references):
        calls["compile"] += 1
        return b"translated-assembly"

    monkeypatch.setattr(assemblies, "translate_module_bytes", translate)
    monkeypatch.setattr(assemblies, "compile_assembly", compile_it)
    return calls


def _build(project: Path, supply: bool = True):
    outputs = reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY) if supply else None
    return assemblies.build_inputs(_flat(), _Finder(project / NAME), _runtime(), {}, outputs)


def test_a_current_module_is_not_translated(tmp_path, toolchain):
    inputs = _build(_project(tmp_path))
    assert inputs.members[ASSEMBLY] == OUTPUT
    assert toolchain == {"translate": 0, "compile": 0}
    assert [(item.module, item.outcome, item.reason) for item in inputs.decisions] == [(NAME, reuse.REUSED, reuse.CURRENT)]


def test_a_current_desktop_assembly_cannot_be_reused_on_series_three(tmp_path):
    references = (("mscorlib", (4, 0, 0, 0), DESKTOP_TOKEN),)
    desktop = _managed("Mod_One", references)
    project = _project(tmp_path, output=desktop)
    finder = _Finder(project / NAME)
    outputs = reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY)
    runtime = [assemblies.RuntimeFile("Runtime.dll", _managed("Runtime", references), 0)]
    finder.series = 4
    assert assemblies.build_inputs(_flat(), finder, runtime, {}, outputs).decisions[0].outcome == reuse.REUSED
    finder.series = 3
    with pytest.raises(assemblies.SplusRefused) as refused:
        assemblies.build_inputs(_flat(), finder, runtime, {}, outputs)
    assert refused.value.refusals[0].code == assemblies.FRAMEWORK_MISMATCH


def test_a_changed_module_is_translated_and_the_reason_is_kept(tmp_path, toolchain):
    inputs = _build(_project(tmp_path, newer=5))
    assert inputs.members[ASSEMBLY] == b"translated-assembly"
    assert toolchain == {"translate": 1, "compile": 1, "socket_setup": [True], "first_wait": [0], "crestron_module": [False]}
    assert [(item.outcome, item.reason) for item in inputs.decisions] == [(reuse.TRANSLATED, reuse.SOURCE_NEWER)]


def test_without_a_project_folder_every_module_is_translated(tmp_path, toolchain):
    inputs = _build(_project(tmp_path), supply=False)
    assert toolchain == {"translate": 1, "compile": 1, "socket_setup": [True], "first_wait": [0], "crestron_module": [False]}
    assert [(item.outcome, item.reason) for item in inputs.decisions] == [(reuse.TRANSLATED, reuse.NOT_REQUESTED)]


def test_build_reports_only_the_missing_reference_its_compiler_needs(tmp_path, monkeypatch):
    from simpl_compiler.splus_managed import compile_assembly
    from simplwin_clz.open_compiler import OpenCompileError, discover_open_toolchain

    try:
        discover_open_toolchain()
    except OpenCompileError as error:
        pytest.skip(str(error))
    name = "SmartThreadPoolCE.dll"
    pool = compile_assembly("public class WorkItem {}", "SmartThreadPoolCE", {})
    api = compile_assembly("public class Api { public static WorkItem Get() => null; }", "Api", {name: pool})
    version = b"[ExtractLogos]\nFile1=SmartThreadPoolCE.dll\nFile2=ManagedUtilities.dll\n"
    runtime = [assemblies.RuntimeFile("Version.ini", version), assemblies.RuntimeFile("Api.dll", api, 0)]
    finder = _Finder(_project(tmp_path) / NAME)
    flat = _flat()
    flat.instances[0].stored = 0
    flat.instances[0].libraries = ()
    csharp = "public class Probe {}"
    monkeypatch.setattr(assemblies, "translate_module_bytes", lambda *a, **kw: SimpleNamespace(csharp=csharp))
    assert assemblies.build_inputs(flat, finder, runtime, {}).members[ASSEMBLY].startswith(b"MZ")

    csharp = "public class Probe { public object Run() => Api.Get(); }"
    with pytest.raises(assemblies.SplusRefused) as caught:
        assemblies.build_inputs(flat, finder, runtime, {})
    finding, = caught.value.refusals
    report = finding.to_dict()
    assert report["code"] == assemblies.COMPILE_REFUSED and report["cause"] == "CS0012"
    assert report["missing_compile_references"] == [name]
    assert "--extraction" in report["remedy"] and "--installed" in report["remedy"]
    runtime.append(assemblies.RuntimeFile(name, pool))
    built = assemblies.build_inputs(flat, finder, runtime, {})
    assert built.members[ASSEMBLY].startswith(b"MZ") and built.runtime == ["Api.dll"]


@pytest.fixture(scope="module")
def delegate_runtime():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from simpl_compiler import splus_thread_pool as pool
    from simpl_compiler.splus_managed import compile_assembly
    from simplwin_clz.open_compiler import OpenCompileError, discover_open_toolchain

    try:
        discover_open_toolchain()
    except OpenCompileError as error:
        pytest.skip(str(error))
    numbers = rsa.generate_private_key(65537, 2048).public_key().public_numbers()
    rsa_blob = struct.pack("<BBHIIII", 6, 2, 0, 0x2400, 0x31415352, 2048, numbers.e) + numbers.n.to_bytes(256, "little")
    key = struct.pack("<III", 0x2400, 0x8004, len(rsa_blob)) + rsa_blob
    delegate = "Amib.Threading.Internal.SmartThreadSPLUSGLobalEventHandler"
    namespace, name = delegate.rsplit(".", 1)
    surface = (f"namespace {namespace} {{ public delegate object {name}(object e); }}"
               "public class SuppliedOnly {}")
    api = {}
    for version, name in (("2.3.4.5", "Events"), ("4.3.2.1", "OtherEvents")):
        attrs = f'[assembly: System.Reflection.AssemblyVersion("{version}")][assembly: System.Reflection.AssemblyCulture("fr")]'
        reference = compile_assembly(attrs + surface, pool.NAME, {}, reference_public_key=key)
        api[name] = compile_assembly(f"public class {name} {{ public static void Add({delegate} h) {{}} }}",
                                     name, {pool.FILE: reference})
        if name == "Events":
            api["pool"] = reference
    api["donor"] = compile_assembly("public class Carrier {}", "Carrier", {}, reference_public_key=key)
    return api


@pytest.mark.parametrize("relink", [False, True])
def test_event_delegate_reference_compile_only_and_real_file_preference(tmp_path, monkeypatch, delegate_runtime, relink):
    from simpl_compiler import splus_thread_pool as pool
    from simplwin_project.setup import compile_reference_status

    csharp = "public class Handler { public void Bind() { Events.Add(e => e); } }"
    finder = _Finder(_project(tmp_path) / NAME)
    flat = _flat()
    flat.instances[0].stored = 0
    flat.instances[0].libraries = ()
    if relink:
        monkeypatch.setattr(reuse, "decide", lambda **kw: (
            None, reuse.Decision(NAME, reuse.RELINKED, reuse.LIBRARY_TIME_RELINK, link_source=csharp)))
        monkeypatch.setattr(assemblies.splus_nvram, "claim", lambda _: 0)
    else:
        monkeypatch.setattr(assemblies, "translate_module_bytes", lambda *a, **kw: SimpleNamespace(csharp=csharp))
    version = b"[ExtractLogos]\nFile1=SmartThreadPoolCE.dll\n"
    files = {"Events.dll": delegate_runtime["Events"], "Carrier.exe": delegate_runtime["donor"]}
    runtime = [assemblies.RuntimeFile(name, data, i) for i, (name, data) in enumerate(files.items())]
    assert compile_reference_status(version, files, files.items()) == {
        "missing_compile_references": [], "thread_pool_reference": "stand-in"}
    measured = {}
    if relink:
        flat.instances[0].stored = None
        flat.instances[0].storage_cause = ""
        assert assemblies.settle_storage(flat, finder, runtime, {}, measured_links=measured) == []
        assert ASSEMBLY in measured
    built = assemblies.build_inputs(flat, finder, runtime, {}, measured_links=measured)
    assert built.decisions[0].to_dict()["thread_pool_reference"] == "stand-in"
    assert read_identity(delegate_runtime["pool"]) in read_references(built.members[ASSEMBLY])
    assert set(built.members) == {*files, ASSEMBLY} and built.runtime == list(files)
    monkeypatch.setattr(pool.StandIn, "build", lambda self: pytest.fail("supplied file must take precedence"))
    supplied = assemblies.build_inputs(flat, finder, runtime, {}, load_hosts=lambda: {pool.FILE: delegate_runtime["pool"]})
    assert supplied.decisions[0].to_dict()["thread_pool_reference"] == "supplied"
    assert supplied.members == built.members and supplied.runtime == built.runtime


@pytest.mark.parametrize("conflict", [False, True])
def test_unproven_event_delegate_identity_names_missing_file_and_remedy(tmp_path, monkeypatch, delegate_runtime, conflict):
    from simpl_compiler import splus_thread_pool as pool
    from simplwin_project.setup import compile_reference_status

    files = {"Events.dll": delegate_runtime["Events"]}
    if conflict:
        files.update({"Carrier.exe": delegate_runtime["donor"], "OtherEvents.dll": delegate_runtime["OtherEvents"]})
    version = b"[ExtractLogos]\nFile1=SmartThreadPoolCE.dll\n"
    assert compile_reference_status(version, files, files.items()) == {
        "missing_compile_references": [pool.FILE], "thread_pool_reference": "unavailable"}
    csharp = "public class Handler { public void Bind() { Events.Add(e => e); } }"
    monkeypatch.setattr(assemblies, "translate_module_bytes", lambda *a, **kw: SimpleNamespace(csharp=csharp))
    flat = _flat()
    flat.instances[0].stored = 0
    flat.instances[0].libraries = ()
    runtime = [assemblies.RuntimeFile(name, data, i) for i, (name, data) in enumerate(files.items())]
    with pytest.raises(assemblies.SplusRefused) as caught:
        assemblies.build_inputs(flat, _Finder(_project(tmp_path) / NAME), runtime, {})
    report = caught.value.refusals[0].to_dict()
    assert report["code"] == assemblies.COMPILE_REFUSED and report["missing_compile_references"] == [pool.FILE]
    assert "--extraction" in report["remedy"] and "--installed" in report["remedy"]


def test_setup_and_doctor_derive_reference_from_stored_runtime(tmp_path, capsys, delegate_runtime):
    import json
    from simpl_compiler import splus_thread_pool as pool
    from simpl_compiler.tests.test_first_run import _installation
    from simplwin_assets import AssetStore
    from simplwin_project import local_doctor, setup

    source = tmp_path / "installation"
    programming = _installation(source)
    (programming / "Include4.dat").unlink()
    work = programming / "SPlsWork"
    work.mkdir()
    (work / "Events.dll").write_bytes(delegate_runtime["Events"])
    (work / "Carrier.exe").write_bytes(delegate_runtime["donor"])
    (work / "Version.ini").write_text(
        "[Version]\nInclude.dat (PRO3)=1.2.3\n[ExtractAdditionalLogos]\nFile1=Events.dll\nFile2=Carrier.exe\n"
        "[ExtractLogos]\nFile1=SmartThreadPoolCE.dll\nFile2=ManagedUtilities.dll\n")
    root = tmp_path / "store"
    snippets = ["symlib2.tio"]
    inputs = setup.discover(source, None, [], snippets, None)
    receipt = setup.install(root, inputs, dict.fromkeys(("license", "provenance", "integrity"), "passed"),
                            snippets, snippets, None)
    assert receipt["thread_pool_reference"] == "stand-in" and receipt["missing_compile_references"] == ["ManagedUtilities.dll"]
    assert set(receipt["runtime_members"]) == {"Events.dll", "Carrier.exe", "Version.ini"}
    store = AssetStore(root, read_only=True)
    assert all(Path(asset.logical_path).name != pool.FILE for asset in store.list_assets())
    del receipt["thread_pool_reference"]
    receipt["missing_compile_references"].append(pool.FILE)
    (root / setup.RECEIPT).write_text(json.dumps(receipt))
    assert local_doctor.check_local(root, as_json=True) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["thread_pool_reference"] == "stand-in" and report["missing_compile_references"] == ["ManagedUtilities.dll"]


def test_reuse_does_not_change_what_a_refused_module_reports(tmp_path, monkeypatch):
    def refuse(source, *, stem, simplsharp, session, crestron_module):
        raise assemblies.SPlusTranslateError("line 3: nothing here")

    monkeypatch.setattr(assemblies, "translate_module_bytes", refuse)
    with pytest.raises(assemblies.SplusRefused) as raised:
        _build(_project(tmp_path, newer=5))
    assert [item.code for item in raised.value.refusals] == [assemblies.TRANSLATION_REFUSED]


SECOND = "Mod Two.usp"
SOCKET_INFO = ("Crestron.Logos.SplusObjects", "SocketInfo", ".ctor")


def test_member_references_name_their_external_type():
    image = _managed("Mod_One", members=(SOCKET_INFO, ("Other.Space", "Thing", "Run")))
    assert references_member(image, *SOCKET_INFO)
    assert references_member(image, "Other.Space", "Thing", "Run")
    assert not references_member(image, "Other.Space", "SocketInfo", ".ctor")
    assert not references_member(image, "Crestron.Logos.SplusObjects", "SocketInfo", "Run")
    assert carries_socket_setup(image)
    assert not carries_socket_setup(_managed("Mod_One", members=(("Other.Space", "Thing", "Run"),)))
    with pytest.raises(SPlusLibraryError):
        references_member(b"MZ" + bytes(126), *SOCKET_INFO)


def _modules_project(tmp_path: Path, outputs: dict[str, tuple[bytes | None, int]]) -> Path:
    """One source per entry, name -> (its output or None, seconds the source is newer than the output)."""

    project = tmp_path / "project"
    work = project / "SPlsWork"
    work.mkdir(parents=True)
    for name, (output, newer) in outputs.items():
        stem = name.rsplit(".", 1)[0]
        (project / name).write_bytes(SOURCE)
        (work / (stem + ".inf")).write_bytes(_map(name=name))
        (work / (stem.replace(" ", "_") + ".cs")).touch()
        os.utime(project / name, (1_700_000_000 + newer, 1_700_000_000 + newer))
        if output is not None:
            (work / (stem.replace(" ", "_") + ".dll")).write_bytes(output)
            os.utime(work / (stem.replace(" ", "_") + ".dll"), (1_700_000_000, 1_700_000_000))
    return project


def _build_modules(project: Path, names: list[str]):
    instances = [SimpleNamespace(compiled=True, block={"Nm": name}, stored=None, stored_from="", definition=None) for name in names]
    finder = SimpleNamespace(series=None, find=lambda name: project / name if name in names else None)
    return assemblies.build_inputs(SimpleNamespace(instances=instances), finder, _runtime(), {}, reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY))


def _output(name: str, *, runtime=(1, 0, 0, 0), members=()) -> bytes:
    return _managed(name, (("mscorlib", (3, 5, 0, 0), CF_TOKEN), ("Runtime", runtime, b"")), members=members)


def test_parallel_compiles_keep_translation_and_member_order(tmp_path, monkeypatch):
    current = "Retained.usp"
    names = [NAME, current, SECOND]
    project = _modules_project(tmp_path, {NAME: (None, 5), current: (_output("Retained"), 0), SECOND: (None, 5)})
    caller = get_ident()
    finished_second = Event()
    compiled = []

    def translate(source, *, stem, session, **kwargs):
        assert get_ident() == caller
        return SimpleNamespace(csharp=f"{stem} {session.generate()} {session.number_waits(2)}")

    def compile_it(csharp, name, references):
        if get_ident() != caller and name == "Mod_One":
            assert finished_second.wait(10)
        compiled.append(name)
        if name == "Mod_Two":
            finished_second.set()
        return csharp.encode()

    monkeypatch.setattr(assemblies, "translate_module_bytes", translate)
    monkeypatch.setattr(assemblies, "compile_assembly", compile_it)
    monkeypatch.setenv(assemblies.COMPILE_WORKERS_ENV, "1")
    sequential = _build_modules(project, names)
    assert compiled == ["Mod_One", "Mod_Two"]
    assert sequential.members[ASSEMBLY] == b"Mod One True 0"
    assert sequential.members["Mod_Two.dll"] == b"Mod Two False 2"

    compiled.clear()
    finished_second.clear()
    monkeypatch.setenv(assemblies.COMPILE_WORKERS_ENV, "2")
    parallel = _build_modules(project, names)
    assert compiled == ["Mod_Two", "Mod_One"]
    assert [item.module for item in parallel.decisions] == names
    assert parallel == sequential
    assert list(parallel.members.items()) == list(sequential.members.items())


def test_parallel_refusals_follow_module_order_across_preparation_and_compile(tmp_path, monkeypatch):
    absent = "Absent.usp"
    names = [NAME, absent, SECOND]
    project = _modules_project(tmp_path, {name: (None, 5) for name in (NAME, SECOND)})
    caller = get_ident()
    finished_second = Event()

    def compile_it(csharp, name, references):
        if get_ident() != caller and name == "Mod_One":
            assert finished_second.wait(10)
        if name == "Mod_Two":
            finished_second.set()
        raise assemblies.ManagedCompileError("compile failed", f"error CS1234: '{name}'")

    monkeypatch.setattr(assemblies, "translate_module_bytes", lambda *a, **kw: SimpleNamespace(csharp="class T {}"))
    monkeypatch.setattr(assemblies, "compile_assembly", compile_it)
    monkeypatch.setenv(assemblies.COMPILE_WORKERS_ENV, "1")
    with pytest.raises(assemblies.SplusRefused) as sequential:
        _build_modules(project, names)
    finished_second.clear()
    monkeypatch.setenv(assemblies.COMPILE_WORKERS_ENV, "2")
    with pytest.raises(assemblies.SplusRefused) as parallel:
        _build_modules(project, names)
    findings = parallel.value.refusals
    assert findings == sequential.value.refusals
    assert [r.code for r in findings] == [assemblies.COMPILE_REFUSED, assemblies.SOURCE_MISSING, assemblies.COMPILE_REFUSED]
    assert [(r.cause, r.details) for r in findings[::2]] == [("CS1234", (NAME, "Mod_One")), ("CS1234", (SECOND, "Mod_Two"))]


@pytest.mark.parametrize("workers", ["1", "2"])
def test_compiler_io_failure_precedes_a_later_preparation_failure(tmp_path, monkeypatch, toolchain, workers):
    project = _modules_project(tmp_path, {name: (None, 5) for name in (NAME, SECOND)})
    decide = reuse.decide

    def select_module(**kwargs):
        if kwargs["name"] == SECOND:
            raise OSError("could not read reference")
        return decide(**kwargs)

    def compile_it(*args):
        raise OSError("could not write assembly")

    monkeypatch.setenv(assemblies.COMPILE_WORKERS_ENV, workers)
    monkeypatch.setattr(reuse, "decide", select_module)
    monkeypatch.setattr(assemblies, "compile_assembly", compile_it)
    with pytest.raises(OSError, match="could not write assembly"):
        _build_modules(project, [NAME, SECOND])


@pytest.mark.parametrize(("available", "expected"), [(2, 2), (12, 9), (None, 1)])
def test_compile_worker_default_uses_available_cpus(monkeypatch, available, expected):
    monkeypatch.delenv(assemblies.COMPILE_WORKERS_ENV, raising=False)
    monkeypatch.delattr(os, "sched_getaffinity", raising=False)
    monkeypatch.setattr(os, "process_cpu_count", lambda: available, raising=False)
    assert assemblies._compile_workers() == expected


@pytest.mark.parametrize("value", ["0", "-1", "two", ""])
def test_compile_workers_override_requires_a_positive_integer(monkeypatch, value):
    monkeypatch.setenv(assemblies.COMPILE_WORKERS_ENV, value)
    with pytest.raises(ValueError, match=assemblies.COMPILE_WORKERS_ENV):
        assemblies._compile_workers()


def test_only_the_first_module_the_compile_generates_carries_the_socket_set_up(tmp_path, toolchain):
    project = _modules_project(tmp_path, {NAME: (_output("Mod_One"), 5), SECOND: (_output("Mod_Two"), 5)})
    _build_modules(project, [NAME, SECOND])
    assert toolchain["socket_setup"] == [True, False]


def test_a_current_module_is_skipped_before_anything_is_generated(tmp_path, toolchain):
    project = _modules_project(tmp_path, {NAME: (_output("Mod_One"), 0), SECOND: (_output("Mod_Two"), 5)})
    inputs = _build_modules(project, [NAME, SECOND])
    assert [item.outcome for item in inputs.decisions] == [reuse.REUSED, reuse.TRANSLATED]
    assert toolchain["socket_setup"] == [True]


@pytest.mark.parametrize("members, carried", [((SOCKET_INFO,), True), ((), False)])
def test_an_output_the_vendor_would_ship_keeps_the_set_up_it_was_generated_with(tmp_path, toolchain, members, carried):
    shipped = _output("Mod_One", runtime=(2, 0, 0, 0), members=members)
    project = _modules_project(tmp_path, {NAME: (shipped, 0), SECOND: (_output("Mod_Two"), 5)})
    inputs = _build_modules(project, [NAME, SECOND])
    assert [item.reason for item in inputs.decisions] == [reuse.REFERENCE_UNSATISFIED, reuse.SOURCE_NEWER]
    assert toolchain["socket_setup"] == [carried, True]


def test_the_compile_numbers_unlabelled_waits_on_across_the_modules_it_generates(tmp_path, toolchain):
    project = _modules_project(tmp_path, {NAME: (_output("Mod_One"), 5), SECOND: (_output("Mod_Two"), 5)})
    _build_modules(project, [NAME, SECOND])
    assert toolchain["first_wait"] == [0, WAITS_PER_MODULE]


def test_a_current_module_takes_no_wait_numbers(tmp_path, toolchain):
    project = _modules_project(tmp_path, {NAME: (_output("Mod_One"), 0), SECOND: (_output("Mod_Two"), 5)})
    _build_modules(project, [NAME, SECOND])
    assert toolchain["first_wait"] == [0]


def test_an_inconclusive_relink_translates_in_the_retained_modules_session(tmp_path, toolchain, monkeypatch):
    from dataclasses import replace

    project = _modules_project(tmp_path, {NAME: (_output("Mod_One"), 0), SECOND: (_output("Mod_Two"), 5)})
    decide = reuse.decide

    def uncertain(**kwargs):
        data, decision = decide(**kwargs)
        if data is not None:
            return None, replace(decision, outcome=reuse.RELINKED, link_source="class Retained {}")
        return data, decision

    def reject(*args):
        raise assemblies.ReferenceSelectionError("different outputs")

    monkeypatch.setattr(reuse, "decide", uncertain)
    monkeypatch.setattr(assemblies, "_link", reject)
    inputs = _build_modules(project, [NAME, SECOND])
    assert inputs.decisions[0].reason == reuse.LINK_REFERENCE_UNPROVEN
    assert inputs.decisions[0].outcome == reuse.TRANSLATED
    assert toolchain["socket_setup"] == [False, True]


@pytest.mark.parametrize(("body", "generated_waits", "first_wait"), [
    (b'FUNCTION Main() { WAIT(F(2,3)) {} WAIT(10, Timer) { WAIT(A[1,2]) {} } } // WAIT(9)\n', 1, 2),
    (b'#USER_SIMPLPLUS_LIBRARY "Extra"\n', 0, 0),
    (b'#USER_SIMPLPLUS_LIBRARY "Extra"\n', 1, None),
])
def test_a_library_reparse_consumes_the_session_while_relinking_the_previous_csharp(tmp_path, toolchain, monkeypatch, body, generated_waits, first_wait):
    from dataclasses import replace

    project = _modules_project(tmp_path, {NAME: (_output("Mod_One"), 0), SECOND: (_output("Mod_Two"), 5)})
    (project / NAME).write_bytes(body)
    os.utime(project / NAME, (1_700_000_000,) * 2)
    decide = reuse.decide

    def reparse(**kwargs):
        data, decision = decide(**kwargs)
        if data is not None:
            return None, replace(decision, outcome=reuse.RELINKED, reason=reuse.LIBRARY_TIME_RELINK,
                                 link_source="class Retained {}", reparsed=True)
        return data, decision

    monkeypatch.setattr(reuse, "decide", reparse)
    monkeypatch.setitem(globals(), "WAITS_PER_MODULE", generated_waits)
    if first_wait is None:
        with pytest.raises(assemblies.SplusRefused) as caught:
            _build_modules(project, [NAME, SECOND])
        assert [item.code for item in caught.value.refusals] == [assemblies.REPARSE_SESSION_UNKNOWN]
        assert toolchain["compile"] == 1
        return
    inputs = _build_modules(project, [NAME, SECOND])
    assert inputs.members[ASSEMBLY] == b"translated-assembly"
    assert inputs.decisions[0].outcome == reuse.RELINKED
    assert toolchain["compile"] == 2
    assert toolchain["socket_setup"] == [False]
    assert toolchain["first_wait"] == [first_wait]


def test_an_output_the_vendor_would_ship_keeps_its_own_wait_numbers(tmp_path, toolchain, monkeypatch):
    monkeypatch.setattr(assemblies, "first_unlabelled_wait", lambda data: 7)
    shipped = _output("Mod_One", runtime=(2, 0, 0, 0))
    project = _modules_project(tmp_path, {NAME: (shipped, 0), SECOND: (_output("Mod_Two"), 5)})
    _build_modules(project, [NAME, SECOND])
    assert toolchain["first_wait"] == [7, 0]


def test_an_unreadable_shipped_output_is_refused(tmp_path, toolchain, monkeypatch):
    def unreadable(data):
        raise SPlusLibraryError("member references are unreadable")

    monkeypatch.setattr(assemblies, "carries_socket_setup", unreadable)
    project = _modules_project(tmp_path, {NAME: (_output("Mod_One", runtime=(2, 0, 0, 0)), 0)})
    with pytest.raises(assemblies.SplusRefused) as raised:
        _build_modules(project, [NAME])
    assert [item.code for item in raised.value.refusals] == [assemblies.OUTPUT_SESSION_UNREADABLE]


def test_a_module_whose_source_is_a_csp_is_generated_as_a_crestron_module(tmp_path, toolchain):
    crestron = "Mod Three.csp"
    project = _modules_project(tmp_path, {NAME: (_output("Mod_One"), 5), crestron: (_output("Mod_Three"), 5)})
    _build_modules(project, [NAME, crestron])
    assert toolchain["crestron_module"] == [False, True]
