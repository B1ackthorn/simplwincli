import pytest

from simplwin_project.module_selection import UserModuleSearch, select_modules
from simplwin_project.native_intake import MODULE_AMBIGUOUS, MODULE_LOCATION, MODULE_MISSING, NativeIntakeError


def source(*names: str) -> bytes:
    text = "[\r\nObjTp=Hd\r\n]\r\n"
    for handle, name in enumerate(names, 1):
        code = 103 if name.endswith((".usp", ".ush")) else 155
        text += f"[\r\nObjTp=Sm\r\nH={handle}\r\nSmC={code}\r\nNm={name}\r\n]\r\n"
    return text.encode()


def test_transitive_modules_interfaces_and_managed_library_are_selected(tmp_path):
    program = tmp_path / "Program.smw"
    program.write_bytes(source("Parent.umc"))
    payloads = {
        "Parent.umc": source("Child.umc", "Control.usp"),
        "Child.umc": source("Parent.umc"),
        "Control.usp": b'#USER_SIMPLSHARP_LIBRARY "DeviceLibrary"\r\nDIGITAL_INPUT Trigger;\r\n',
        "Control.ush": b"compiled interface", "DeviceLibrary.clz": b"library",
        "Unrelated.cmc": b"\x00not an indexable module",
        "Unrelated.usp": b'#USER_SIMPLSHARP_LIBRARY "Missing"\r\n',
    }
    for name, data in payloads.items():
        (tmp_path / name).write_bytes(data)
    files = [tmp_path / name for name in payloads]
    selected, report = select_modules(program, files)
    assert [path.name for path in selected] == list(payloads)[:5]
    assert report["mode"] == "referenced"
    assert report["omitted_files"] == 2


@pytest.mark.parametrize("series", [3, 4])
def test_only_active_libraries_are_requested_from_the_user_directory(tmp_path, series):
    user = tmp_path / "user"
    user.mkdir()
    program = tmp_path / "Program.smw"
    program.write_bytes(source("Control.usp"))
    (tmp_path / "Control.usp").write_bytes(
        f'#IF_SERIES{series}\r\n#USER_LIBRARY "Present"\r\n#ELSE\r\n#USER_LIBRARY "Absent"\r\n#ENDIF\r\n'
        '#IF_NOT_DEFINED WIDTH\r\n#USER_LIBRARY "Missing"\r\n#USER_SIMPLSHARP_LIBRARY "Other"\r\n#ENDIF\r\n'.encode()
    )
    (user / "Present.usl").write_bytes(
        f'#DEFINE_CONSTANT WIDTH 4\r\n#IF_SERIES{series}\r\n#USER_SIMPLSHARP_LIBRARY "Managed"\r\n#ELSE\r\n'
        '#USER_SIMPLSHARP_LIBRARY "Unavailable"\r\n#ENDIF\r\n'.encode()
    )
    (tmp_path / "Managed.clz").write_bytes(b"library")
    files = [tmp_path / "Control.usp", tmp_path / "Managed.clz"]
    search = UserModuleSearch(tmp_path, None, user, set())
    targets = []
    selected, report = select_modules(program, files, search=search, series=lambda raw: targets.append(raw) or series)
    assert targets == [program.read_bytes()]
    assert report["mode"] == "referenced"
    assert {p.name for p in selected} == {"Control.usp", "Present.usl", "Managed.clz"}
    with pytest.raises(NativeIntakeError, match=r"Absent\.usl"):
        select_modules(program, files, search=search, series=7 - series)


def test_splus_selection_keeps_each_source_and_header_at_one_origin(tmp_path):
    job = tmp_path / "job"
    user = tmp_path / "user"
    job.mkdir()
    user.mkdir()
    program = job / "Room.smw"
    program.write_bytes(source("Logic.usp"))
    body, header = user / "Logic.usp", user / "Logic.ush"
    body.write_bytes(b"DIGITAL_INPUT Trigger;")
    header.write_bytes(b"header")
    local = job / body.name
    local.write_bytes(b"DIGITAL_INPUT Trigger;\n")

    def choose():
        files = [p for p in job.iterdir() if p != program]
        return set(select_modules(program, files, search=UserModuleSearch(job, None, user, set()))[0])

    assert choose() == {local}
    local.unlink()
    assert choose() == {body, header}
    (job / header.name).write_bytes(header.read_bytes())
    with pytest.raises(NativeIntakeError) as refused:
        choose()
    assert refused.value.code == MODULE_MISSING
    (job / header.name).unlink()
    header.unlink()
    with pytest.raises(NativeIntakeError, match="lacks its interface"):
        choose()


def test_declared_user_libraries_are_selected_without_undeclared_siblings(tmp_path):
    program = tmp_path / "Program.smw"
    program.write_bytes(source("Control.usp"))
    payloads = {
        "Control.usp": b'// #USER_LIBRARY "Commented"\r\n#USER_LIBRARY "Shared"\r\nDIGITAL_INPUT Trigger;\r\n',
        "Control.ush": b"compiled interface",
        "Shared.usl": b'#USER_LIBRARY "Base"\r\nINTEGER_FUNCTION One()\r\n{\r\n    RETURN (1);\r\n}\r\n',
        "Base.usl": b"INTEGER_FUNCTION Two()\r\n{\r\n    RETURN (2);\r\n}\r\n",
        "Commented.usl": b"unused", "Unrelated.usl": b"unused",
    }
    for name, data in payloads.items():
        (tmp_path / name).write_bytes(data)
    files = [tmp_path / name for name in payloads]
    observed = {}
    selected, report = select_modules(program, files, observed=observed)
    assert [path.name for path in selected] == ["Control.usp", "Control.ush", "Shared.usl", "Base.usl"]
    assert report["mode"] == "referenced" and report["omitted_files"] == 2
    assert {tmp_path / "Shared.usl", tmp_path / "Base.usl"} <= observed.keys()


def test_a_declared_user_library_resolves_to_one_copy_or_is_refused_by_name(tmp_path):
    job, user = tmp_path / "job", tmp_path / "user"
    job.mkdir()
    user.mkdir()
    program = job / "Room.smw"
    program.write_bytes(source("Logic.usp"))
    (job / "Logic.usp").write_bytes(b'#USER_LIBRARY "Shared"\r\nDIGITAL_INPUT Trigger;\r\n')
    (job / "Logic.ush").write_bytes(b"header")

    def choose(library_files=()):
        search = UserModuleSearch(job, None, user, set(library_files))
        selected = select_modules(program, [p for p in job.iterdir() if p != program], search=search)[0]
        return {path.relative_to(tmp_path).as_posix() for path in selected}, search.origins

    with pytest.raises(NativeIntakeError, match=r"library Shared\.usl.*Restore") as refused:
        choose()
    assert refused.value.code == MODULE_MISSING
    assert choose({"shared.usl"})[0] == {"job/Logic.usp", "job/Logic.ush"}

    (user / "Shared.usl").write_bytes(b"library\r\n")
    chosen, origins = choose()
    assert chosen == {"job/Logic.usp", "job/Logic.ush", "user/Shared.usl"}
    assert origins[user / "Shared.usl"] == "user-simplplus"
    (job / "Shared.usl").write_bytes(b"library\r\n")
    assert choose()[0] == {"job/Logic.usp", "job/Logic.ush", "job/Shared.usl"}
    (job / "Shared.usl").write_bytes(b"stale library\r\n")
    with pytest.raises(NativeIntakeError, match=r"Shared\.usl differs between the program folder and the configured "
                                                r"SIMPL\+ user directory.*Keep only the copy") as refused:
        choose()
    assert refused.value.code == MODULE_AMBIGUOUS

    (job / "Logic.usp").write_bytes(b'#USER_LIBRARY "Libs\\Shared"\r\n')
    with pytest.raises(NativeIntakeError) as refused:
        choose()
    assert refused.value.code == MODULE_LOCATION


@pytest.mark.parametrize("payload", [None, b"\x00opaque", b'#USER_SIMPLPLUS_LIBRARY "LocalInclude"\r\n'])
def test_uninspectable_closure_preserves_the_entire_folder(tmp_path, payload):
    program = tmp_path / "Program.smw"
    name = "Control.usp" if payload and b"SIMPLPLUS_LIBRARY" in payload else "Parent.umc"
    program.write_bytes(source(name))
    extra = tmp_path / "PossiblyNeeded.usp"
    extra.write_bytes(b"DIGITAL_INPUT Trigger;\r\n")
    files = [extra]
    if payload is not None:
        module = tmp_path / name
        module.write_bytes(payload)
        files.append(module)
    selected, report = select_modules(program, files)
    assert selected == files
    assert report["mode"] == "folder-fallback"
    assert report["fallback_reason"]


def test_candidate_source_determines_which_modules_are_needed(tmp_path):
    original = tmp_path / "Original.smw"
    candidate = tmp_path / "Candidate.smw"
    original.write_bytes(source("Old.umc"))
    candidate.write_bytes(source("New.umc"))
    modules = [tmp_path / name for name in ["Old.umc", "New.umc"]]
    for module in modules:
        module.write_bytes(source())
    selected, report = select_modules(candidate, modules)
    assert selected == [modules[1]]
    assert report["mode"] == "referenced"


def test_header_includes_are_followed_and_stock_codes_are_not_filenames(tmp_path):
    program = tmp_path / "Program.smw"
    program.write_bytes(source("Parent.umc"))
    parent = tmp_path / "Parent.umc"
    child = tmp_path / "Child.umc"
    extra = tmp_path / "Unrelated.umc"
    parent.write_bytes(b"[\r\nObjTp=Hd\r\nIncl=1,2;Child.umc\r\n]\r\n")
    child.write_bytes(source())
    extra.write_bytes(source())
    selected, report = select_modules(program, [parent, child, extra])
    assert selected == [parent, child]
    assert report["mode"] == "referenced"


def test_unnamed_module_instance_preserves_the_folder(tmp_path):
    program = tmp_path / "Program.smw"
    program.write_bytes(b"[\r\nObjTp=Sm\r\nH=1\r\nSmC=155\r\n]\r\n")
    module = tmp_path / "Possible.umc"
    module.write_bytes(source())
    selected, report = select_modules(program, [module])
    assert selected == [module]
    assert report["mode"] == "folder-fallback"


@pytest.mark.parametrize("nested", [False, True])
def test_configured_user_containers_follow_only_user_imports(tmp_path, nested):
    program = tmp_path / "Job.smw"
    program.write_bytes(source("Button.usp"))
    user = tmp_path / "user"
    user.mkdir()
    module = tmp_path / "Button.usp"
    imports = b'#USER_SIMPLSHARP_LIBRARY "Parts"\r\n#CRESTRON_SIMPLSHARP_LIBRARY "Stock"\r\n'
    module.write_bytes(b'#USER_LIBRARY "Utils"\r\n' if nested else imports)
    (user / "Utils.usl").write_bytes(imports)
    (user / "Stock.clz").write_bytes(b"unrelated")
    library = user / "Parts.clz"

    def choose():
        search = UserModuleSearch(tmp_path, None, user, set())
        files = [module, *tmp_path.glob("*.clz")]
        selected, report = select_modules(program, files, search=search)
        assert report["mode"] == "referenced"
        return set(selected), search.origins

    expected = {module, user / "Utils.usl"} if nested else {module}
    assert choose()[0] == expected
    library.write_bytes(b"managed")
    selected, origins = choose()
    assert selected == expected | {library}
    assert origins[library] == "user-simplplus"
    local = tmp_path / "PARTS.clz"
    local.write_bytes(library.read_bytes())
    assert choose()[0] == expected | {local}
    local.write_bytes(b"different")
    with pytest.raises(NativeIntakeError, match=r"Parts\.clz differs between") as refused:
        choose()
    assert refused.value.code == MODULE_AMBIGUOUS


def test_device_logic_and_parameter_file_references_are_preserved(tmp_path):
    program = tmp_path / "Program.smw"
    program.write_bytes(
        source() + b"[\r\nObjTp=Db\r\nH=5\r\nLgF=Device.cmc\r\n]\r\n"
        b"[\r\nObjTp=Sm\r\nH=6\r\nSmC=5\r\nP1=Runtime.clz\r\n]\r\n"
    )
    device = tmp_path / "Device.cmc"
    library = tmp_path / "Runtime.clz"
    unused = tmp_path / "Unused.umc"
    device.write_bytes(source())
    library.write_bytes(b"container")
    unused.write_bytes(source())
    selected, report = select_modules(program, [device, library, unused])
    assert selected == [device, library]
    assert report["mode"] == "referenced"
