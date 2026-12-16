import re
from dataclasses import asdict, replace
from datetime import datetime
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import pytest

from simplwin_project.ide_archive import ArchiveFile, Preferences, ide_list_order, preferences, project_archive


def test_archive_stamp_identifies_the_application_by_its_pe_resources(tmp_path):
    from hashlib import sha256
    from simplwin_project.ide_archive import InstalledIde, folder_index, installed_ide
    from simplwin_toolchain.tests.test_installed_generation import _pe

    info = {"ProductName": "SIMPL Windows", "CompanyName": "Crestron Electronics, Inc.",
            "FileDescription": "SIMPL Windows Application"}
    data = _pe("1.23", identity=info)
    (tmp_path / "unrelated.exe").write_bytes(_pe("2", identity={"ProductName": "Compiler"}))
    assert installed_ide(folder_index(tmp_path)) is None
    application = tmp_path / "application.exe"
    application.write_bytes(_pe("1.23", "1.23.00", identity=info))
    with pytest.raises(ValueError, match="ProductVersion"):
        installed_ide(folder_index(tmp_path))
    application.write_bytes(data)
    assert installed_ide(folder_index(tmp_path)) == InstalledIde(application, "9.99.99", "1.23", sha256(data).hexdigest())
    (tmp_path / "other.exe").write_bytes(data)
    with pytest.raises(ValueError, match="ambiguous"):
        installed_ide(folder_index(tmp_path))

OLD = datetime(2024, 2, 3, 4, 5, 7)
NEW = datetime(2026, 5, 4, 3, 2, 1)
PROGRAM = b"[\r\nObjTp=Hd\r\n]\r\n"


def test_preference_keys_keep_their_individual_windows_parse_rules():
    assert preferences(b"") == Preferences()
    data = ("[CompilerSettings]\r\nAutoArchiveOnCompile=off\r\nAutoIncludeArchiveOnCompile=False\r\n"
            "GenerateHash='false'\r\nGenerateHash=True\r\nGenerateCrosspointRouteFile=on\r\nSigToLpz=yes\r\n"
            "[User]\r\nCompileSave=2x\r\nArchiveOnSave=yes\r\nArchiveUMCOnSave=TrUe")
    wanted = replace(Preferences(), embed_archive=False, generate_hash=False, sig_to_lpz=True,
                     archive_on_save=False, archive_crosspoint_file=False, compile_save=2)
    assert preferences(data.encode("utf-16")) == wanted
    assert Preferences.from_dict(asdict(wanted)) == wanted
    with pytest.raises(ValueError):
        Preferences.from_dict({**asdict(wanted), "generate_hash": 1})


@pytest.mark.parametrize("compiled", [True, False])
def test_source_and_compiled_archives_follow_the_manifest_and_keep_input_times(compiled):
    items = [ArchiveFile("Room.smw", PROGRAM, OLD, 0x2020), ArchiveFile("Room.lpz", b"packed", NEW),
             ArchiveFile("Button.ush", b"interface", OLD, scope=2),
             ArchiveFile("Button.usp", b"body", OLD, scope=2, in_manifest=False),
             ArchiveFile("Help.pdf", b"help", OLD, scope=2, module="Button.ush"),
             ArchiveFile("Help.pdf", b"help", OLD, scope=2, module="Toggle.umc")]
    data = project_archive("Room.smw", "9.1234.56", items, NEW, compiled=compiled)
    with ZipFile(BytesIO(data)) as z:
        assert z.namelist() == ["Room.smw", *(["Room.lpz"] if compiled else []), "Button.ush",
                                "Button.usp", "Help.pdf", "Room_Manifest.arcv"]
        for i in z.infolist():
            assert (i.compress_type, i.create_system, i.create_version, i.extract_version, i.flag_bits) == (ZIP_DEFLATED, 0, 0, 20, 0)
            assert (i.extra, i.comment) == (b"", b"")
        assert z.infolist()[0].external_attr == 0x2020
        assert z.infolist()[0].date_time == (2024, 2, 3, 4, 5, 6)
        manifest = z.read("Room_Manifest.arcv")
        assert manifest.startswith(b"[BEGIN]\r\n  ObjTp=FSgntr\r\n  Sgntr=ArchiveManifest\r\n  RelVrs=9.1234.56\r\n"
                                   b"  IsProgram=1\r\n  TopLevelProgram=Room.smw\r\n[END]\r\n")
        assert b"File=Room.lpz\r\n" in manifest and b"Button.usp" not in manifest
        assert manifest.count(b"  File=Help.pdf\r\n") == 2
        assert manifest.endswith(b"  File=Help.pdf\r\n  Scope=2\r\n  Module=Toggle.umc\r\n[END]\r\n")


def test_project_archive_rejects_colliding_or_nonflat_members():
    first = ArchiveFile("Room.smw", PROGRAM, OLD)
    for item in (replace(first, data=b"b"), replace(first, name="room.smw"), replace(first, name="../Room.smw")):
        with pytest.raises(ValueError):
            project_archive(first.name, "1", [first, item], OLD, compiled=True)


def test_writing_or_reusing_an_incomplete_archive_names_the_missing_panel():
    from simplwin_project.archive_import import archived_program

    source = PROGRAM + b"[\r\nObjTp=VTP\r\nGuiExtType=1\r\nSGDFile=Display.sgd\r\n]\r\n"
    items = [ArchiveFile("Room.smw", source, OLD)]
    with pytest.raises(ValueError, match=r"missing panel definition Display.sgd_"):
        project_archive("Room.smw", "1", items, OLD, compiled=False)
    old_archive = BytesIO()
    with ZipFile(old_archive, "w") as z:
        z.writestr("Room.smw", source)
    with pytest.raises(ValueError, match=r"missing panel definition Display.sgd_"):
        archived_program(old_archive.getvalue(), "Room.smw")


@pytest.mark.parametrize("enabled", [False, True])
def test_module_save_uses_its_own_archive_preference_and_previous_bytes(enabled):
    from simplwin_project.ide_archive import ArchiveInputs

    original = ArchiveFile("Switch.umc", b"previous", OLD, scope=2)
    inputs = ArchiveInputs(ArchiveFile("Room.smw", PROGRAM, OLD), [], [original], None)
    prefs = replace(Preferences(), archive_on_save=not enabled, archive_umc_on_save=enabled)
    data = b"[\r\nObjTp=FSgntr\r\nSgntr=UserMacro\r\n]\r\n"
    updated, sides = inputs.on_save(original.name, data, NEW, prefs, "9.1")
    assert sides[0] == replace(original, name="Switch.sm2")
    assert updated.source.data == data
    assert len(sides) == 1 + enabled
    if enabled:
        with ZipFile(BytesIO(sides[1].data)) as archive:
            assert archive.namelist() == ["Switch.umc", "Switch_Manifest.arcv"]
            assert b"IsProgram=0\r\n" in archive.read("Switch_Manifest.arcv")


def test_save_as_uses_the_destination_name_and_does_not_back_up_an_absent_file():
    from simplwin_project.ide_archive import ArchiveInputs

    inputs = ArchiveInputs(ArchiveFile("Room.smw", b"previous", OLD), [], [], None)
    _, sides = inputs.on_save("Room.smw", PROGRAM, NEW, Preferences(), "9.1", save_as="Copy.smw")
    assert [i.name for i in sides] == ["Copy_archive.zip"]
    with ZipFile(BytesIO(sides[0].data)) as archive:
        assert archive.read("Copy.smw") == PROGRAM
        assert b"TopLevelProgram=Copy.smw\r\n" in archive.read("Copy_Manifest.arcv")


@pytest.mark.parametrize("compiled", [False, True])
@pytest.mark.parametrize("name", ["Test.smw", "Test.umc"])
def test_export_rejects_integrity_errors_unless_explicitly_allowed(compiled, name):
    from smw_parser.integrity import IntegrityGate

    program = ArchiveFile(name, b"[\r\nObjTp=Cm\r\nH=2\r\nDvH=9\r\n]\r\n", NEW)
    with pytest.raises(ValueError, match="IDE severity 3"):
        project_archive(program.name, "4.0", [program], NEW, compiled=compiled)
    data = project_archive(program.name, "4.0", [program], NEW, compiled=compiled,
                           integrity=IntegrityGate(allow_integrity_errors=True))
    with ZipFile(BytesIO(data)) as archive:
        assert archive.read(program.name) == program.data


def _blocks(*blocks):
    return "".join("[\r\n" + "".join(f"{key}={value}\r\n" for key, value in block.items()) + "]\r\n"
                   for block in blocks).encode()


def _header(name, *libraries, help_file=""):
    lines = ["ObjTp=Symbol", f"Name={name}", f"PdfHelp={help_file}", *(f"clz{i}={lib}" for i, lib in enumerate(libraries, 1))]
    return ("[BEGIN]\r\n" + "".join(f"  {line}\r\n" for line in lines) + "[END]\r\n").encode()


def test_manifest_names_libraries_by_placement_and_relists_sources_of_nested_modules(tmp_path):
    from simplwin_project.ide_archive import dependencies

    def symbol(handle, kind, name):
        return {"ObjTp": "Sm", "H": handle, "SmC": kind, "Nm": name}

    files = {
        "Room.smw": PROGRAM + _blocks(symbol(2, 103, "Top.usp"), symbol(3, 155, "Outer.umc"), symbol(4, 103, "Top.usp")),
        "Outer.umc": _blocks(symbol(1, 103, "Inner.usp"), symbol(2, 155, "Nested.umc")),
        "Nested.umc": _blocks(symbol(1, 103, "Deep.usp"), symbol(2, 103, "Inner.usp")),
        "Top.ush": _header("Top Symbol", "Lib", help_file="Top Help.pdf"),
        "Inner.ush": _header("Inner Volume/Tuner", "Lib", "Other", "Absent"),
        "Deep.ush": _header("Deep Symbol", "Other"),
        **{name: b"source" for name in ("Top.usp", "Inner.usp", "Deep.usp")},
        "Lib.clz": b"lib", "Other.clz": b"other", "Top Help.pdf": b"help",
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    modules = [tmp_path / name for name in files if name != "Room.smw"]

    items = dependencies(files["Room.smw"], modules, [], [], tmp_path)

    assert [(item.name, item.module, item.in_manifest) for item in items] == [
        ("Top.ush", "", True), ("Top.usp", "", False), ("Top Help.pdf", "Top.ush", True), ("Lib.clz", "Top.ush", True),
        ("Outer.umc", "", True), ("Inner.ush", "", True), ("Inner.usp", "", False), ("Other.clz", "Inner Volume/Tuner", True),
        ("Nested.umc", "", True), ("Deep.ush", "", True), ("Deep.usp", "", False),
        ("Deep.usp", "", True), ("Other.clz", "", True),
    ]
    data = project_archive("Room.smw", "4.1", [ArchiveFile("Room.smw", files["Room.smw"], OLD), *items], NEW, compiled=False)
    with ZipFile(BytesIO(data)) as archive:
        assert archive.namelist() == ["Room.smw", "Top.ush", "Top.usp", "Top Help.pdf", "Lib.clz", "Outer.umc", "Inner.ush",
                                      "Inner.usp", "Other.clz", "Nested.umc", "Deep.ush", "Deep.usp", "Room_Manifest.arcv"]
        manifest = archive.read("Room_Manifest.arcv").decode()
    listed = [(entry["File"], entry.get("Module", "")) for entry in
              (dict(line.strip().split("=", 1) for line in block.splitlines() if "=" in line)
               for block in manifest.split("[BEGIN]")[2:])]
    assert listed == [("Room.smw", ""), ("Top.ush", ""), ("Top Help.pdf", "Top.ush"), ("Lib.clz", "Top.ush"), ("Outer.umc", ""),
                      ("Inner.ush", ""), ("Other.clz", "Inner Volume/Tuner"), ("Nested.umc", ""), ("Deep.ush", ""),
                      ("Deep.usp", ""), ("Other.clz", "")]
    with pytest.raises(ValueError, match="single-line manifest value"):
        project_archive("Room.smw", "4.1", [ArchiveFile("Room.smw", files["Room.smw"], OLD),
                                            replace(items[0], module="Two\r\nLines")], NEW, compiled=False)


def test_manifest_leaves_out_a_panel_saved_without_its_type_and_import_accepts_it(tmp_path):
    from simplwin_project.archive_import import import_archive
    from simplwin_project.ide_archive import dependencies

    source = PROGRAM + _blocks({"ObjTp": "VTP", "GuiExtType": 1, "SGDFile": "Typed.sgd"},
                               {"ObjTp": "VTP", "SGDFile": ".\\Untyped.sgd"})
    graphics = [tmp_path / "Typed.sgd_", tmp_path / "Untyped.sgd_"]
    for path in graphics:
        path.write_bytes(b"definition")

    alias = tmp_path / "other" / "TYPED.sgd_"
    alias.parent.mkdir()
    alias.hardlink_to(graphics[0])
    items = dependencies(source, [], [*graphics, alias], [], tmp_path)

    assert [(item.name, item.scope, item.in_manifest) for item in items] == [("Typed.sgd_", 1, True), ("Untyped.sgd_", 1, False)]
    top = ArchiveFile("Room.smw", source, OLD)
    archive = tmp_path / "Room_archive.zip"
    archive.write_bytes(project_archive("Room.smw", "4.1", [top, *items], NEW, compiled=False))
    with ZipFile(archive) as z:
        assert z.namelist() == ["Room.smw", "Typed.sgd_", "Untyped.sgd_", "Room_Manifest.arcv"]
        manifest = z.read("Room_Manifest.arcv")
    assert b"File=Typed.sgd_\r\n" in manifest and b"Untyped" not in manifest
    with import_archive(archive, {}) as staged:
        assert {m["file"]: m["scope"] for m in staged.report["members"]} == {
            "Room.smw": 1, "Typed.sgd_": 1, "Untyped.sgd_": None, "Room_Manifest.arcv": None}

    archive.write_bytes(project_archive("Room.smw", "4.1", [top, replace(items[0], in_manifest=False), items[1]], NEW,
                                        compiled=False))
    with pytest.raises(ValueError, match="no manifest scope: Typed.sgd_"):
        with import_archive(archive, {}):
            pass


SHIFTED_SOURCE = b"FeSchVr=001\r\n" + bytes([0x8D, 0x0A, 0x0D, 0x41, 0x0A])
UTF16_SOURCE = "PUSH go\n{\n}\n".encode("utf-16")
LINE_ENDING_CASES = [
    (b"// note\nPUSH go\n{\n}\n", b"// note\r\nPUSH go\r\n{\r\n}\r\n"),
    (b"// note\rPUSH go\r{\r}\r", b"// note\r\nPUSH go\r\n{\r\n}\r\n"),
    (b"// note\r\nPUSH go\r\n", b"// note\r\nPUSH go\r\n"),
    (b"// note\nPUSH go\r\n{\r}", b"// note\r\nPUSH go\r\n{\r\n}"),
    (SHIFTED_SOURCE, SHIFTED_SOURCE),
    (UTF16_SOURCE, UTF16_SOURCE),
]


@pytest.mark.parametrize("compiled", [False, True])
@pytest.mark.parametrize(("source", "expected"), LINE_ENDING_CASES)
def test_archives_carry_simplplus_sources_in_crlf_and_other_forms_unchanged(compiled, source, expected):
    items = [ArchiveFile("Room.smw", PROGRAM, OLD), ArchiveFile("Button.ush", b"interface\n", OLD, scope=2),
             ArchiveFile("Button.usp", source, OLD, scope=2, in_manifest=False),
             ArchiveFile("Shared.usl", source, OLD, scope=2), ArchiveFile("Notes.txt", b"a\nb", OLD)]
    with ZipFile(BytesIO(project_archive("Room.smw", "9.1", items, NEW, compiled=compiled))) as z:
        assert z.read("Button.usp") == expected and z.read("Shared.usl") == expected
        assert z.read("Button.ush") == b"interface\n" and z.read("Notes.txt") == b"a\nb"


def test_a_crlf_program_archive_is_the_same_bytes_as_without_conversion(monkeypatch):
    from simplwin_project import ide_archive

    items = [ArchiveFile("Room.smw", PROGRAM, OLD), ArchiveFile("Button.usp", b"PUSH go\r\n{\r\n}\r\n", OLD, scope=2),
             ArchiveFile("Shared.usl", SHIFTED_SOURCE, OLD, scope=2)]
    converted = project_archive("Room.smw", "9.1", items, NEW, compiled=False)
    monkeypatch.setattr(ide_archive, "with_crlf", lambda data: data)
    assert project_archive("Room.smw", "9.1", items, NEW, compiled=False) == converted


@pytest.mark.parametrize(("source", "expected"), LINE_ENDING_CASES)
def test_a_reused_archive_gets_crlf_sources_and_keeps_its_other_members(source, expected):
    from simplwin_project.ide_archive import with_crlf_sources

    buffer = BytesIO()
    with ZipFile(buffer, "w") as z:
        for name, data in (("Room.smw", PROGRAM), ("Button.usp", source), ("Notes.txt", b"a\nb")):
            info = ZipInfo(name, (2024, 2, 3, 4, 5, 6))
            info.compress_type, info.external_attr = ZIP_DEFLATED, 0x21
            z.writestr(info, data)
    original = buffer.getvalue()
    rewritten = with_crlf_sources(original)
    if expected == source:
        assert rewritten is original
    with ZipFile(BytesIO(rewritten)) as z:
        assert z.namelist() == ["Room.smw", "Button.usp", "Notes.txt"]
        assert [z.read(n) for n in z.namelist()] == [PROGRAM, expected, b"a\nb"]
        assert {(i.date_time, i.external_attr, i.compress_type) for i in z.infolist()} == {((2024, 2, 3, 4, 5, 6), 0x21, ZIP_DEFLATED)}


def test_save_writes_simplplus_sources_beside_the_program_in_crlf(tmp_path):
    from simplwin_authoring.ide_save import _write

    items = [ArchiveFile(f"M{index}.usp", source, OLD) for index, (source, _) in enumerate(LINE_ENDING_CASES)]
    _write(tmp_path, [*items, ArchiveFile("Lib.usl", b"a\nb", OLD), ArchiveFile("Room.smw", b"[\nObjTp=Hd\n]\n", OLD)])
    assert [(tmp_path / f"M{index}.usp").read_bytes() for index in range(len(items))] == [e for _, e in LINE_ENDING_CASES]
    assert (tmp_path / "Lib.usl").read_bytes() == b"a\r\nb"
    assert (tmp_path / "Room.smw").read_bytes() == b"[\nObjTp=Hd\n]\n"


def test_deflated_members_are_the_bytes_zipfile_writes_and_shared_across_archives(monkeypatch):
    from os import urandom

    import simplwin_project.ide_archive as ide_archive

    shared = urandom(300_000) + b"repeat" * 50_000
    items = [ArchiveFile("Room.smw", PROGRAM, OLD), ArchiveFile("Room.lpz", b"packed", NEW),
             ArchiveFile("Help.pdf", shared, OLD, scope=2), ArchiveFile("Empty.xml", b"", OLD)]
    cache = ide_archive.ArchiveCache()
    streamed = [project_archive("Room.smw", "4.1", items, NEW, compiled=compiled, cache=cache)
                for compiled in (False, True)]
    compressed = []
    original = ide_archive._deflate
    monkeypatch.setattr(ide_archive, "_deflate", lambda data: compressed.append(data) or original(data))
    again = project_archive("Room.smw", "4.1", items, NEW, compiled=True, cache=cache)
    assert again == streamed[1] and compressed == []

    def plain(archive, info, data, _cache):
        archive.writestr(info, data)

    monkeypatch.setattr(ide_archive, "_write_deflated", plain)
    assert streamed == [project_archive("Room.smw", "4.1", items, NEW, compiled=compiled) for compiled in (False, True)]


def test_a_build_reads_its_program_panels_once_and_still_refuses_a_missing_one(monkeypatch):
    import simpl_compiler.table_route.blocks as blocks
    import simplwin_project.ide_archive as ide_archive

    parsed = []
    original = blocks.blocks_from_bytes
    monkeypatch.setattr(blocks, "blocks_from_bytes", lambda data: parsed.append(data) or original(data))
    cache = ide_archive.ArchiveCache()
    items = [ArchiveFile("Room.smw", PROGRAM, OLD), ArchiveFile("Room.lpz", b"packed", NEW)]
    for compiled in (False, True):
        project_archive("Room.smw", "4.1", items, NEW, compiled=compiled, cache=cache)
    assert parsed == [PROGRAM]

    panel = PROGRAM + b"[\r\nObjTp=VTP\r\nGuiExtType=1\r\nSGDFile=Display.sgd\r\n]\r\n"
    for _ in range(2):
        with pytest.raises(ValueError, match="missing panel definition Display.sgd_"):
            project_archive("Room.smw", "4.1", [ArchiveFile("Room.smw", panel, OLD)], NEW, compiled=False, cache=cache)


ANDGATE = {"AndGate.smw": PROGRAM, "AndGate.sig": b"signatures", "AndGate.lpz": b"PK\x03\x04compiled",
           "AndGate.smft": b"firmware manifest", "AndGate.lpz.hash": b"hash"}


def _listed(manifest):
    return re.findall(rb"  File=([^\r\n]*)\r\n", manifest)


def test_manual_archive_matches_the_ide_example_and_shares_the_automatic_manifest(tmp_path):
    from simplwin_project.ide_archive import capture, inventory_bytes, read_inventory

    for name, data in ANDGATE.items():
        (tmp_path / name).write_bytes(data)
    captured = capture(tmp_path / "AndGate.smw", [], [], [])
    inputs = read_inventory(inventory_bytes(captured))
    assert inputs.previous == captured.previous
    assert {item.name: item.data for item in inputs.previous} == {k: v for k, v in ANDGATE.items() if k != "AndGate.smw"}
    items = inputs.items(inputs.source.data, Preferences(), {}, NEW)
    archives = {mode: project_archive("AndGate.smw", "4.3200.02", items, NEW, **flags) for mode, flags in (
        ("manual", {"compiled": False, "manual": True}), ("compiled", {"compiled": True}), ("save", {"compiled": False}))}
    manifests = {}
    for mode, data in archives.items():
        with ZipFile(BytesIO(data)) as z:
            manifests[mode] = z.read("AndGate_Manifest.arcv")
            names = z.namelist()
            if mode == "manual":
                assert names == ["AndGate.lpz", "AndGate.lpz.hash", "AndGate.sig", "AndGate.smft", "AndGate.smw",
                                 "AndGate_Manifest.arcv"]
                assert {name: z.read(name) for name in ANDGATE} == ANDGATE
        assert not any(name.casefold().endswith(".asv") for name in names)
        assert ("AndGate.lpz" in names) == (mode != "save")
    assert manifests["manual"] == manifests["compiled"] == manifests["save"]
    assert _listed(manifests["manual"]) == [b"AndGate.smw", b"AndGate.sig", b"AndGate.lpz", b"AndGate.smft", b"AndGate.lpz.hash"]


@pytest.mark.parametrize(("a", "b", "expected"), [
    ("Zone9.umc", "Zone10.umc", -1), ("AndGate.lpz", "AndGate.lpz.hash", -1), ("AndGate.smw", "AndGate_Manifest.arcv", -1),
    ("a.smw", "B.smw", -1), ("x01.a", "x1.a", -1), ("a1000000", "a999999", -1), ("Room.smw", "Room.smw", 0),
])
def test_ide_list_order_compares_digit_runs_by_value_and_the_rest_without_case(a, b, expected):
    assert ide_list_order(a, b) == expected
    assert ide_list_order(b, a) == -expected


def test_manual_archive_sorts_dependencies_by_the_ide_file_list_and_keeps_the_manifest_order():
    names = ["Room.smw", "Room.lpz", "Zone10.umc", "Zone2.ush", "Zone9.umc", "Lib.clz", "button.ush", "Room10.xml", "Room9.xml"]
    items = [ArchiveFile(name, PROGRAM if name == "Room.smw" else b"x", OLD) for name in names]
    with ZipFile(BytesIO(project_archive("Room.smw", "4.1", items, NEW, compiled=False, manual=True))) as z:
        assert z.namelist() == ["button.ush", "Lib.clz", "Room.lpz", "Room.smw", "Room9.xml", "Room10.xml",
                                "Room_Manifest.arcv", "Zone2.ush", "Zone9.umc", "Zone10.umc"]
        assert _listed(z.read("Room_Manifest.arcv")) == [name.encode() for name in names]


@pytest.mark.parametrize("job,user,module_first", [("Jobs", "Catalog", True), ("Jobs", "UserMacros", False)])
def test_manual_archive_sorts_across_folders_without_storing_their_paths(tmp_path, job, user, module_first):
    from simplwin_project.ide_archive import capture, inventory_bytes, read_inventory

    program = tmp_path / job / "Room.smw"
    module = tmp_path / user / "Lights.umc"
    program.parent.mkdir()
    module.parent.mkdir()
    program.write_bytes(PROGRAM + b"[\r\nObjTp=Sm\r\nSmC=155\r\nNm=Lights.umc\r\n]\r\n")
    module.write_bytes(PROGRAM)
    blob = inventory_bytes(capture(program, [module], [], []))
    assert str(tmp_path).encode() not in blob
    inputs = read_inventory(blob)
    items = inputs.items(program.read_bytes(), Preferences(), {}, NEW)
    data = project_archive(program.name, "4.1", items, NEW, compiled=False, manual=True)
    with ZipFile(BytesIO(data)) as z:
        assert z.namelist()[0 if module_first else -1] == "Lights.umc"
        assert b"File=Lights.umc\r\n  Scope=2" in z.read("Room_Manifest.arcv")
        assert z.read("Lights.umc") == module.read_bytes()


@pytest.mark.parametrize("original,xml", [(r"C:\Jobs\Room.smw", "Controls.xml"), (r"D:\Jobs\Room.smw", "Devices.xml")])
def test_manual_archive_companions_and_xml_selection(tmp_path, original, xml):
    from simplwin_project.ide_archive import capture

    program = tmp_path / "Room.smw"
    program.write_bytes(PROGRAM)
    for name in ("Room.bin", "Room.csz", "Room.cloud", "Room.sig", "Room.dip", "Room.dsc", "Room.sm2",
                 "Room.smw.ASV", "Controls.xml", "Devices.xml", "Room.xml", "Unrelated.xml"):
        (tmp_path / name).write_bytes(b"example")
    inputs = capture(program, [], [], [], original_source_path=original)
    items = inputs.items(program.read_bytes(), Preferences(), {}, NEW)
    assert [item.name for item in items] == ["Room.smw", "Room.bin", "Room.sig", "Room.csz", "Room.dip", xml]


def test_xml_selection_uses_the_local_drive_without_an_original_path(tmp_path):
    from simplwin_project.ide_archive import capture

    program = tmp_path / "Room.smw"
    program.write_bytes(PROGRAM)
    drive = program.drive[:1] or "C"
    (tmp_path / f"{drive}-Panel.xml").write_bytes(b"example")
    items = capture(program, [], [], []).items(PROGRAM, Preferences(), {}, NEW)
    assert [item.name for item in items] == ["Room.smw", f"{drive}-Panel.xml"]


def test_manual_archive_text_flag_depends_on_payload():
    items = [ArchiveFile("Room.smw", PROGRAM, OLD), ArchiveFile("Room.sig", b"\x00\x01", OLD),
             ArchiveFile("Room.lpz.hash", b"checksum", OLD), ArchiveFile("Room.smft", b"\x1aabc", OLD)]
    with ZipFile(BytesIO(project_archive("Room.smw", "4.1", items, NEW, compiled=False, manual=True))) as z:
        assert {item.filename for item in z.infolist() if item.internal_attr} == {
            "Room.smw", "Room.lpz.hash", "Room.smft", "Room_Manifest.arcv",
        }


def test_manual_archive_refuses_a_legacy_lpz_placeholder_until_the_current_build_supplies_it():
    from simplwin_project.ide_archive import ArchiveInputs

    inputs = ArchiveInputs(ArchiveFile("Room.smw", PROGRAM, OLD), [ArchiveFile("Room.lpz", b"", OLD)], [], None)
    legacy = inputs.items(PROGRAM, Preferences(), {}, NEW)
    for compiled in (False, True):
        project_archive("Room.smw", "4.1", legacy, NEW, compiled=compiled)
    with pytest.raises(ValueError, match="Re-adopt the job or pass --build-result"):
        project_archive("Room.smw", "4.1", legacy, NEW, compiled=False, manual=True)
    current = inputs.items(PROGRAM, Preferences(), {"Room.lpz": b"current"}, NEW, compiled=True)
    with ZipFile(BytesIO(project_archive("Room.smw", "4.1", current, NEW, compiled=False, manual=True))) as z:
        assert z.read("Room.lpz") == b"current"
    with pytest.raises(ValueError, match="not a compiled archive"):
        project_archive("Room.smw", "4.1", current, NEW, compiled=True, manual=True)


def test_capture_reads_the_adjacent_lpz_under_the_archive_input_limits(tmp_path, monkeypatch):
    import simplwin_project.ide_archive as ide_archive

    program = tmp_path / "Room.smw"
    program.write_bytes(PROGRAM)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "Room.lpz").write_bytes(b"compiled")
    (tmp_path / "Room.lpz").symlink_to(elsewhere / "Room.lpz")
    with pytest.raises(ValueError, match="regular non-symlink"):
        ide_archive.capture(program, [], [], [])
    (tmp_path / "Room.lpz").unlink()
    (tmp_path / "Room.lpz").write_bytes(b"compiled")
    original = ide_archive.read_bounded

    def grows(path, **limits):
        data = original(path, **limits)
        if path.name == "Room.lpz":
            with path.open("ab") as stream:
                stream.write(b"more")
        return data

    monkeypatch.setattr(ide_archive, "read_bounded", grows)
    with pytest.raises(ValueError, match="changed during capture"):
        ide_archive.capture(program, [], [], [])


def _instance(kind, name):
    return {"ObjTp": "Sm", "SmC": kind, "Nm": name}


def test_a_portable_archive_refuses_an_unedited_program_whose_user_module_was_never_captured(tmp_path):
    from simplwin_project.ide_archive import capture, inventory_bytes, read_inventory

    program = tmp_path / "Room.smw"
    program.write_bytes(PROGRAM + _blocks(_instance(155, "GenD1.umc")))
    inputs = read_inventory(inventory_bytes(capture(program, [], [], [])))
    items = inputs.items(inputs.source.data, Preferences(), {}, NEW)
    for manual in (False, True):
        with ZipFile(BytesIO(project_archive("Room.smw", "4.1", items, NEW, compiled=False, manual=manual))) as z:
            assert z.namelist() == ["Room.smw", "Room_Manifest.arcv"]
    with pytest.raises(ValueError, match=r"missing GenD1\.umc.*Restore"):
        inputs.require_user_files()

    module = tmp_path / "GenD1.umc"
    module.write_bytes(PROGRAM)
    inputs = read_inventory(inventory_bytes(capture(program, [module], [], [])))
    assert [item.name for item in inputs.dependencies] == ["GenD1.umc"]
    inputs.require_user_files()


def test_a_portable_archive_follows_nested_modules_and_leaves_stock_modules_alone():
    from simplwin_project.ide_archive import ArchiveInputs

    room = ArchiveFile("Room.smw", PROGRAM + _blocks(_instance(155, "Outer.umc"), _instance(155, "Stock Macro.cmc"),
                                                     _instance(103, "Stock.csp"), _instance(103, "Top.usp")), OLD)
    outer = ArchiveFile("Outer.umc", PROGRAM + _blocks(_instance(155, r"C:\Macros\Inner.umc"), _instance(103, "Deep.ush")),
                        OLD, scope=2)
    inner = ArchiveFile("Inner.umc", PROGRAM, OLD, scope=2)
    top = ArchiveFile("Top.usp", b"source", OLD)
    deep = [ArchiveFile("Deep.ush", _header("Deep"), OLD, scope=2),
            ArchiveFile("Deep.usp", b"source", OLD, scope=2, in_manifest=False)]

    ArchiveInputs(room, [], [outer, inner, top, *deep], None).require_user_files()
    with pytest.raises(ValueError, match=r"missing Deep\.usp, Inner\.umc") as refused:
        ArchiveInputs(room, [], [outer, top, deep[0]], None).require_user_files()
    assert "Stock" not in str(refused.value)


def _usl_header(name, *libraries, help_file="", containers=()):
    lines = ["ObjTp=Symbol", f"Name={name}", f"PdfHelp={help_file}", *(f"Usl{i}={lib}" for i, lib in enumerate(libraries, 1)),
             *(f"clz{i}={lib}" for i, lib in enumerate(containers, 1))]
    return ("[BEGIN]\r\n" + "".join(f"  {line}\r\n" for line in lines) + "[END]\r\n").encode()


def test_a_portable_archive_refuses_a_listed_user_library_its_locked_inputs_lack_by_name():
    from simplwin_project.ide_archive import ArchiveInputs

    room = ArchiveFile("Room.smw", PROGRAM + _blocks(_instance(103, "Button.usp")), OLD)
    source = ArchiveFile("Button.usp", b"source", OLD, scope=2, in_manifest=False)
    library = ArchiveFile("Shared.usl", b"library", OLD, scope=2)

    def header(*entries):
        return ArchiveFile("Button.ush", _usl_header("Button", *entries), OLD, scope=2)

    ArchiveInputs(room, [], [header("Crestron.csl"), source], None).require_user_files()
    ArchiveInputs(room, [], [header("Shared.usl"), source, library], None).require_user_files()
    refusal = r"Shared\.usl \(listed by Button\.ush\).*SIMPL\+ user directory"
    with pytest.raises(ValueError, match=refusal):
        ArchiveInputs(room, [], [header("Shared.usl"), source], None).require_user_files()
    # A same-named flat file is not the copy a qualified entry names.
    with pytest.raises(ValueError, match=refusal):
        ArchiveInputs(room, [], [header(r"Libs\Shared.usl"), source, library], None).require_user_files()
    with pytest.raises(ValueError, match=r"missing Button\.usp.*Shared\.usl \(listed by Button\.ush\)"):
        ArchiveInputs(room, [], [header("Shared.usl")], None).require_user_files()


USL_JOB = {
    "Plus.smw": PROGRAM + _blocks(_instance(103, "RelayCue.usp")),
    "RelayCue.ush": _usl_header("RelayCue", "SampleUtil.usl"),
    "RelayCue.usp": b'#SYMBOL_NAME "RelayCue"\r\n#USER_LIBRARY "SampleUtil"\r\nDIGITAL_INPUT Trigger;\r\n',
    "SampleUtil.usl": b"INTEGER_FUNCTION One()\r\n{\r\n    RETURN (1);\r\n}\r\n",
    # Siblings that nothing declares stay out of the archive.
    "Other.usl": b"INTEGER_FUNCTION Two()\r\n{\r\n    RETURN (2);\r\n}\r\n",
    "Other.usp": b'#USER_LIBRARY "Other"\r\n',
}
USL_MANIFEST = (b"[BEGIN]\r\n  ObjTp=FSgntr\r\n  Sgntr=ArchiveManifest\r\n  RelVrs=4.3200.02\r\n  IsProgram=1\r\n"
                b"  TopLevelProgram=Plus.smw\r\n[END]\r\n"
                b"[BEGIN]\r\n  ObjTp=ArchiveItem\r\n  File=Plus.smw\r\n  Scope=1\r\n[END]\r\n"
                b"[BEGIN]\r\n  ObjTp=ArchiveItem\r\n  File=RelayCue.ush\r\n  Scope=1\r\n[END]\r\n"
                b"[BEGIN]\r\n  ObjTp=ArchiveItem\r\n  File=SampleUtil.usl\r\n  Scope=1\r\n  Module=RelayCue.ush\r\n[END]\r\n")


@pytest.mark.parametrize("place", ["program", "user", "imported"])
def test_archives_carry_the_user_library_a_compiled_header_lists_from_where_adoption_found_it(tmp_path, place):
    from simplwin_project.ide_archive import capture, inventory_bytes, read_inventory
    from simplwin_project.module_selection import UserModuleSearch, select_modules

    job, user, imported = (tmp_path / name for name in ("job", "user", "imported"))
    for folder in (job, user, imported):
        folder.mkdir()
    for name, data in USL_JOB.items():
        (job / name).write_bytes(data)
    program = job / "Plus.smw"
    library = job / "SampleUtil.usl"
    if place != "program":
        library = library.rename((user if place == "user" else imported) / library.name)
    files = [path for path in job.iterdir() if path != program] + ([library] if place == "imported" else [])
    modules, report = select_modules(program, files, search=UserModuleSearch(job, None, user, set(), imported={".usl": imported}))
    assert report["mode"] == "referenced"
    assert sorted(path.name for path in modules) == ["RelayCue.ush", "RelayCue.usp", "SampleUtil.usl"]

    blob = inventory_bytes(capture(program, modules, [], []))
    assert str(tmp_path).encode() not in blob
    inputs = read_inventory(blob)
    inputs.require_user_files()
    scope = 1 if place == "program" else 2
    manifest = USL_MANIFEST.replace(b"SampleUtil.usl\r\n  Scope=1", b"SampleUtil.usl\r\n  Scope=%d" % scope)
    members = ["Plus.smw", "Plus_Manifest.arcv", "RelayCue.ush", "RelayCue.usp"]
    items = inputs.items(inputs.source.data, Preferences(), {}, NEW)
    for manual, order in ((True, ["SampleUtil.usl", *members] if place == "imported" else [*members, "SampleUtil.usl"]),
                          (False, ["Plus.smw", "RelayCue.ush", "RelayCue.usp", "SampleUtil.usl", "Plus_Manifest.arcv"])):
        with ZipFile(BytesIO(project_archive("Plus.smw", "4.3200.02", items, NEW, compiled=False, manual=manual))) as z:
            assert z.namelist() == order
            assert z.read("Plus_Manifest.arcv") == manifest
            assert all(z.read(name) == USL_JOB[name] for name in order if name != "Plus_Manifest.arcv")

    edited = inputs.source.data + _blocks({"ObjTp": "Sg", "H": 9, "Nm": "Extra"})
    saved = inputs.for_save("Plus.smw", edited, NEW)
    assert [(i.name, i.scope, i.module) for i in saved.dependencies] == [
        ("RelayCue.ush", 1, ""), ("RelayCue.usp", 1, ""), ("SampleUtil.usl", scope, "RelayCue.ush")]


def test_stale_simplplus_header_cannot_hide_a_user_library(tmp_path):
    from simplwin_project.ide_archive import capture

    program, header, source = (tmp_path / name for name in ("Room.smw", "Button.ush", "Button.usp"))
    program.write_bytes(PROGRAM + _blocks(_instance(103, "Button.usp")))
    source.write_bytes(b'#USER_LIBRARY "Extra"\r\n')
    header.write_bytes(_header("Button"))
    with pytest.raises(ValueError, match=r"Button\.ush omits Extra\.usl.*Recompile"):
        capture(program, [header, source], [], []).require_user_files()


def test_manual_archive_requires_user_managed_library_but_ignores_stock_and_template_libraries(tmp_path):
    from simplwin_project.ide_archive import capture

    program = tmp_path / "Room.smw"
    program.write_bytes(PROGRAM + _blocks({"ObjTp": "Sm", "H": 20, "SmC": 103, "Nm": "Control.usp"}))
    body, header, library = (tmp_path / name for name in ("Control.usp", "Control.ush", "Math.clz"))
    body.write_bytes(b'#CRESTRON_SIMPLSHARP_LIBRARY "Stock"\r\n'
                     b'#USER_SIMPLSHARP_LIBRARY "[**SimplSharp Library Name**]"\r\n'
                     b'// #USER_SIMPLSHARP_LIBRARY "Old"\r\n#USER_SIMPLSHARP_LIBRARY "Math"\r\n')
    header.write_bytes(_header("Control", "Stock", "Math"))
    with pytest.raises(ValueError, match="Math.clz"):
        capture(program, [body, header], [], []).require_user_files()
    library.write_bytes(b"module")
    capture(program, [body, header, library], [], []).require_user_files()


def test_header_libraries_follow_help_lead_simplsharp_libraries_and_appear_once(tmp_path):
    from simplwin_project.ide_archive import dependencies

    files = {
        "Room.smw": PROGRAM + _blocks(_instance(103, "Top.usp"), _instance(155, "Outer.umc")),
        "Outer.umc": _blocks(_instance(103, "Inner.usp")),
        "Top.ush": _usl_header("Top", "Lib.usl", "Absent.usl", r"Libs\Far.usl", "Stock.csl", help_file="Top Help.pdf",
                               containers=["Shared"]),
        "Inner.ush": _usl_header("Inner Symbol", "Lib.usl", "Second.usl"),
        "Top.usp": b"source", "Inner.usp": b"source", "Top Help.pdf": b"help", "Shared.clz": b"container",
        "Lib.usl": b"lib", "Second.usl": b"second", "Far.usl": b"elsewhere", "Unlisted.usl": b"unlisted",
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    modules = [tmp_path / name for name in files if name not in {"Room.smw", "Top Help.pdf"}]

    items = dependencies(files["Room.smw"], modules, [], [], tmp_path)

    assert [(item.name, item.module, item.in_manifest) for item in items] == [
        ("Top.ush", "", True), ("Top.usp", "", False), ("Top Help.pdf", "Top.ush", True), ("Lib.usl", "Top.ush", True),
        ("Shared.clz", "Top.ush", True), ("Outer.umc", "", True), ("Inner.ush", "", True), ("Inner.usp", "", False),
        ("Second.usl", "Inner Symbol", True),
    ]


@pytest.mark.parametrize("series", [3, 4])
@pytest.mark.parametrize("manual", [False, True])
def test_a_new_header_carries_the_library_closure_through_an_archive_and_import(tmp_path, series, manual):
    from simplwin_project.archive_import import import_archive
    from simplwin_project.ide_archive import capture, header_user_libraries, inventory_bytes, read_inventory
    from simplwin_project.module_selection import select_modules

    conditional = (f'#IF_SERIES{series}\r\n#USER_LIBRARY "SampleUtil"\r\n#ELSE\r\n#USER_LIBRARY "Missing"\r\n'
                   '#USER_SIMPLSHARP_LIBRARY "Inactive"\r\n#ENDIF\r\n#IF_NOT_DEFINED WIDTH\r\n'
                   '#USER_LIBRARY "Other"\r\n#USER_SIMPLSHARP_LIBRARY "Hidden"\r\n#ENDIF').encode()
    files = {
        "Plus.smw": USL_JOB["Plus.smw"],
        "RelayCue.usp": USL_JOB["RelayCue.usp"].replace(b'#USER_LIBRARY "SampleUtil"', conditional)
                        + b'ANALOG_OUTPUT Count;\r\nPUSH Trigger { Count=One(); }\r\n',
        "SampleUtil.usl": b'#DEFINE_CONSTANT WIDTH 2\r\n#USER_LIBRARY "Numbers"\r\nINTEGER_FUNCTION One() { RETURN(UnitValue()); }\r\n',
        "Numbers.usl": b'INTEGER_FUNCTION UnitValue() { RETURN(1); }\r\n',
        "Other.usl": USL_JOB["Other.usl"],
    }
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    program = tmp_path / "Plus.smw"
    modules, report = select_modules(program, [tmp_path / name for name in files if name != program.name], series=series)
    assert report["mode"] == "referenced"
    assert {p.name for p in modules} == {"RelayCue.usp", "SampleUtil.usl", "Numbers.usl"}
    inputs = read_inventory(inventory_bytes(capture(program, modules, [], [])))
    inputs.require_user_files(series=series)
    items = inputs.items(inputs.source.data, Preferences(), {}, NEW, splus_series=series)
    archive = tmp_path / "Plus.zip"
    archive.write_bytes(project_archive(program.name, "4.1", items, NEW, compiled=False, manual=manual))
    with ZipFile(archive) as z:
        assert set(z.namelist()) == {"Plus.smw", "Plus_Manifest.arcv", "RelayCue.usp", "RelayCue.ush", "SampleUtil.usl", "Numbers.usl"}
        assert header_user_libraries(z.read("RelayCue.ush")) == ["SampleUtil.usl", "Numbers.usl"]
        assert z.read("Numbers.usl") == files["Numbers.usl"]
    with import_archive(archive, {}) as staged:
        restored = [p for p in staged.source.parent.iterdir() if p.suffix.lower() in {".ush", ".usp", ".usl"}]
        selected, _ = select_modules(staged.source, restored, series=series)
        again = capture(staged.source, selected, [], [])
        again.require_user_files(series=series)
        with pytest.raises(ValueError, match=r"omits Missing\.usl"):
            again.require_user_files(series=7 - series)
        assert {i.name for i in again.dependencies} == {"RelayCue.ush", "RelayCue.usp", "SampleUtil.usl", "Numbers.usl"}


def test_a_missing_user_library_is_named_when_the_header_must_be_generated():
    from simpl_compiler.project_build import SPlusHeaderRefusal
    from simplwin_project.ide_archive import user_libraries, with_headers

    source = (b'// #USER_LIBRARY "Commented"\r\n/*\r\n#USER_LIBRARY "Hidden"\r\n*/\r\n#user_library "SampleUtil"\r\n'
              b'#USER_LIBRARY "sampleutil"\r\n#USER_LIBRARY ""\r\n#USER_SIMPLSHARP_LIBRARY "Managed"\r\n')
    assert user_libraries(source) == ["SampleUtil.usl"]
    with pytest.raises(SPlusHeaderRefusal, match=r"RelayCue\.usp .*1701.*SampleUtil\.usl"):
        with_headers([ArchiveFile("RelayCue.usp", source, OLD)], 4, NEW, 0x20)
    kept = [ArchiveFile("RelayCue.ush", USL_JOB["RelayCue.ush"], OLD),
            ArchiveFile("RelayCue.usp", source, OLD, in_manifest=False)]
    assert with_headers(kept, None, NEW, 0x20) == kept


def test_an_edited_source_names_the_private_module_its_locked_inputs_lack():
    from simplwin_project.ide_archive import ArchiveInputs

    inputs = ArchiveInputs(ArchiveFile("Room.smw", PROGRAM, OLD), [], [], None)
    with pytest.raises(ValueError, match=r"outside its locked archive inputs: GenD1\.umc"):
        inputs.for_save("Room.smw", PROGRAM + _blocks(_instance(155, "GenD1.umc")), NEW)
