from __future__ import annotations

import os
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from simpl_compiler.splus import SPLUS_COMPILER_STAMP
from simpl_compiler.table_route import flatten, splus_storage
from simpl_compiler.table_route import splus_assemblies as assemblies
from simpl_compiler.table_route import splus_reuse as reuse
from simpl_compiler.tests.splus_map_fixture import PROGRAM_DIRECTORY, module_map
from simpl_compiler.table_route.blocks import Block
from simpl_compiler.tests.splus_module_assembly import ENCODING_ASCII, ENCODING_UTF16, UINT16, UINT32, compiled_module, runtime_assembly

INCLUDE = "9.8.7"
NAME = "Mod One.usp"
ASSEMBLY = "Mod_One.dll"
SAVED = b"NONVOLATILE INTEGER saved;\n"
GRID = b"NONVOLATILE INTEGER grid[2][3];\n"
WIDE = b"#ENCODING_UTF16\nNONVOLATILE STRING text[20];\n"
# Sources the rule does not size: a dimension the source alone does not give, and an encoding it does not know.
UNSIZED = b"NONVOLATILE INTEGER grid[ROWS][3];\n"
OTHER = b"#ENCODING_OTHER\nNONVOLATILE STRING text[20];\n"


@pytest.mark.parametrize(
    ("source", "case"),
    [
        ("NONVOLATILE LONG_INTEGER grid[1][1][1];", splus_storage.ARRAY_DIMENSIONS),
        ("NONVOLATILE STRING lines[2][3][10];", splus_storage.ARRAY_DIMENSIONS),
        ("STRUCTURE Item { INTEGER cells[2][2][2]; };\nNONVOLATILE Item one;", splus_storage.ARRAY_DIMENSIONS),
        ("STRUCTURE Item { INTEGER cell; };\nNONVOLATILE Item table[2][2];", splus_storage.ARRAY_DIMENSIONS),
        ("#ENCODING_OTHER\nNONVOLATILE STRING text[20];", splus_storage.STRING_ENCODING),
        ("NONVOLATILE STRING text[20];\n#ENCODING_OTHER", splus_storage.STRING_ENCODING),
        ("#ENCODING_UTF16\n#ENCODING_ASCII\nNONVOLATILE STRING text[20];", splus_storage.STRING_ENCODING),
        ("#ENCODING_OTHER\nSTRUCTURE Item { STRING label[4]; };\n#DEFAULT_NONVOLATILE\nItem one;", splus_storage.STRING_ENCODING),
        ("NONVOLATILE STRING text[0];", splus_storage.STRING_CAPACITY),
        ("NONVOLATILE STRING text;", splus_storage.STRING_CAPACITY),
    ],
)
def test_storage_the_runtime_does_not_size_is_refused_by_name(source: str, case: str):
    with pytest.raises(splus_storage.StorageError) as raised:
        splus_storage.claim(source)
    assert raised.value.case == case


@pytest.mark.parametrize(
    ("source", "figure"),
    [
        # The figures the vendor's compiler allots synthetic modules that store exactly these declarations.
        ("NONVOLATILE INTEGER grid[2][3];", 36),
        ("NONVOLATILE LONG_INTEGER grid[1][4];", 52),
        ("#ENCODING_UTF16\nNONVOLATILE STRING text[10];", 52),
        ("#DEFAULT_NONVOLATILE\nINHERIT STRING wide[10];", 52),
        ("#DEFAULT_NONVOLATILE\nINHERIT STRING wide[10], words[2][8]; STRING plain[4];", 188),
        ("#DEFAULT_NONVOLATILE\nINTEGER first; FILE_INFO sample[3]; INTEGER last;", 8),
        ("#DEFAULT_NONVOLATILE\nFILE_INFO sample;", 0),
        ("#ENCODING_INHERIT_FROM_PARENT\nNONVOLATILE STRING text[10];", 52),
        ("#ENCODING_ASCII\nNONVOLATILE STRING text[10];", 22),
        ("#DEFAULT_NONVOLATILE\nSTRUCTURE Item { INTEGER cells[1][2]; STRING label[4]; };\nItem one;", 36),
        ("#DEFAULT_NONVOLATILE\nSTRUCTURE Item { INTEGER cells[1][2]; STRING label[4]; };\nItem many[1];", 72),
        ("#ENCODING_UTF16\n#DEFAULT_NONVOLATILE\nSTRUCTURE Item { STRING label[4]; INTEGER n; };\nItem one;", 30),
        ("#ENCODING_INHERIT_FROM_PROGRAM\n#DEFAULT_NONVOLATILE\nSTRUCTURE Item { STRING label[4]; INTEGER n; };\nItem one;", 30),
        ("#ENCODING_INHERIT_FROM_PARENT\n#DEFAULT_NONVOLATILE\nSTRUCTURE Item { STRING label[4]; INTEGER n; };\nItem one;", 30),
        ("#ENCODING_UTF16\n#DEFAULT_NONVOLATILE\nSTRING lines[1][4];", 56),
    ],
)
def test_the_source_rule_gives_the_figures_the_vendor_allots(source: str, figure: int):
    assert splus_storage.claim(source) == figure


@pytest.mark.parametrize(
    ("source", "figure"),
    [
        # Memory the module does not store is not sized, whatever its shape or encoding.
        ("INTEGER grid[2][3][4];\nNONVOLATILE INTEGER saved;", 4 + 2),
        ("#ENCODING_OTHER\nSTRING text[20];\nNONVOLATILE INTEGER saved;", 4 + 2),
        ("#ENCODING_ASCII\n#ENCODING_ASCII\nNONVOLATILE STRING text[20];", 4 + 8 + 20),
        ("NONVOLATILE SIGNED_INTEGER grid[1][1];\nNONVOLATILE SIGNED_LONG_INTEGER wide[1][1];", 4 + (8 + 4 * 2) + (8 + 4 * 4)),
        ("#ENCODING_INHERIT_FROM_PROGRAM\nNONVOLATILE STRING lines[2][10];\nNONVOLATILE INTEGER saved;", 4 + 4 + 3 * (8 + 40) + 2),
        ("NONVOLATILE STRING lines[2][10];", 4 + 4 + 3 * (8 + 10)),
    ],
)
def test_the_named_cases_leave_every_other_figure_alone(source: str, figure: int):
    assert splus_storage.claim(source) == figure


def test_a_cause_names_no_text_of_the_source():
    with pytest.raises(splus_storage.StorageError) as raised:
        splus_storage.claim("NONVOLATILE Secret thing;")
    assert raised.value.case == "unknown type" and "Secret" in str(raised.value)


def test_the_finder_sizes_only_the_selected_region(tmp_path):
    (tmp_path / NAME).write_bytes(b'#IF_SERIES4\n#USER_SIMPLSHARP_LIBRARY "Four"\n' + SAVED +
                                  b'#ELSE\n#USER_SIMPLSHARP_LIBRARY "Three"\n' + GRID + b'#ENDIF\n')
    assert flatten.ModuleFinder([tmp_path], series=4).source_facts(NAME) == (6, ("Four",), "", "")
    assert flatten.ModuleFinder([tmp_path], series=3).source_facts(NAME) == (36, ("Three",), "", "")
    (tmp_path / NAME).write_bytes(b"#IF_SERIES4\n")
    facts = flatten.ModuleFinder([tmp_path], series=4).source_facts(NAME)
    assert facts.cause == flatten.SOURCE_REGION_UNRESOLVED and "never closed" in facts.case


def test_the_finder_says_why_a_source_gives_no_figure(tmp_path: Path):
    (tmp_path / "Sized.usp").write_bytes(b'#USER_SIMPLSHARP_LIBRARY "Lib"\n' + SAVED)
    (tmp_path / "Grid.usp").write_bytes(b'#USER_SIMPLSHARP_LIBRARY "Lib"\n' + OTHER)
    (tmp_path / "Folder.usp").mkdir()
    finder = flatten.ModuleFinder([tmp_path])
    assert finder.source_facts("Sized.usp") == (6, ("Lib",), "", "")
    assert finder.source_facts("Grid.usp") == (None, ("Lib",), flatten.STORAGE_UNSUPPORTED, splus_storage.STRING_ENCODING)
    assert finder.source_facts("Folder.usp") == (None, (), flatten.SOURCE_UNREADABLE, "")
    assert finder.source_facts("Absent.usp") == (None, (), flatten.SOURCE_MISSING, "")



def _project(tmp_path: Path, source: bytes | None, output: bytes | None = None, *, newer: int = 0) -> Path:
    """A project directory holding the module source and, with ``output``, a current compiled output of it."""

    project = tmp_path / "project"
    work = project / "SPlsWork"
    work.mkdir(parents=True)
    if source is not None:
        (project / NAME).write_bytes(source)
        os.utime(project / NAME, (1_700_000_000 + newer, 1_700_000_000 + newer))
    if output is not None:
        (work / "Mod_One.cs").touch()
        (work / "Mod One.inf").write_bytes(module_map(SPLUS_COMPILER_STAMP, INCLUDE))
        (work / ASSEMBLY).write_bytes(output)
        os.utime(work / ASSEMBLY, (1_700_000_000, 1_700_000_000))
    return project


def _module(fields: list[tuple], **changes) -> bytes:
    return compiled_module(fields, name="Mod_One", **changes)


def _runtime() -> list[assemblies.RuntimeFile]:
    return [assemblies.RuntimeFile("SplusObjects.dll", runtime_assembly(), 0)]


def _flat(project: Path):
    finder = flatten.ModuleFinder([project])
    facts = finder.source_facts(NAME)
    instance = flatten.Instance(
        "S-1", 1, Block([("Nm", NAME)]), None, None, compiled=True,
        stored=facts.stored, libraries=facts.libraries, storage_cause=facts.cause, storage_case=facts.case,
    )
    return SimpleNamespace(instances=[instance]), finder


def _settle(project: Path, *, supply: bool = True):
    flat, finder = _flat(project)
    outputs = reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY) if supply else None
    refusals = assemblies.settle_storage(flat, finder, _runtime(), {}, outputs)
    return flat, finder, outputs, refusals


@pytest.fixture
def toolchain(monkeypatch):
    """A stand-in translator and compiler; ``made`` is the assembly the compile returns."""

    state = SimpleNamespace(made=b"translated-assembly", compiled=0)

    def compile_it(csharp, name, references):
        state.compiled += 1
        return state.made

    monkeypatch.setattr(assemblies, "translate_module_bytes", lambda source, **_: SimpleNamespace(csharp="class T {}"))
    monkeypatch.setattr(assemblies, "compile_assembly", compile_it)
    return state


def test_a_reused_module_whose_source_states_no_figure_takes_its_outputs(tmp_path: Path, toolchain):
    output = _module([("matrix", UINT16, 3, 4)])
    flat, finder, outputs, refusals = _settle(_project(tmp_path, UNSIZED, output))
    instance = flat.instances[0]
    # Eight bytes ahead of the twelve elements, as the runtime sizes the array the module holds.
    assert refusals == [] and instance.stored == 4 + 8 + 12 * 2
    assert instance.stored_from == sha256(output).hexdigest()
    inputs = assemblies.build_inputs(flat, finder, _runtime(), {}, outputs)
    assert inputs.members[ASSEMBLY] == output and toolchain.compiled == 0
    assert [(item.outcome, item.storage) for item in inputs.decisions] == [(reuse.REUSED, assemblies.STORAGE_OUTPUT)]


def test_a_source_figure_is_left_for_the_shipped_assembly_to_confirm(tmp_path: Path):
    flat, _, _, refusals = _settle(_project(tmp_path, SAVED, _module([("integer", UINT32)])))
    assert refusals == [] and flat.instances[0].stored == 6 and flat.instances[0].stored_from == ""


def test_relink_measures_and_ships_the_new_assembly_once(tmp_path, toolchain, monkeypatch):
    project = _project(tmp_path, UNSIZED, _module([("matrix", UINT16, 5, 5)]))
    flat, finder = _flat(project)
    outputs = reuse.ProjectOutputs(project / "SPlsWork", INCLUDE, PROGRAM_DIRECTORY)
    toolchain.made = _module([("matrix", UINT16, 3, 4)])
    decision = reuse.Decision(NAME, reuse.RELINKED, reuse.LIBRARY_TIME_RELINK, link_source="class T {}", csharp_sha256="first")
    monkeypatch.setattr(reuse, "decide", lambda **kwargs: (None, decision))
    measured = {}
    assert assemblies.settle_storage(flat, finder, _runtime(), {}, outputs, measured) == []
    assert flat.instances[0].stored == 4 + 8 + 12 * 2
    inputs = assemblies.build_inputs(flat, finder, _runtime(), {}, outputs, measured)
    assert inputs.members[ASSEMBLY] == toolchain.made and toolchain.compiled == 1
    assert inputs.decisions[0].storage == assemblies.STORAGE_OUTPUT
    decision = reuse.Decision(NAME, reuse.RELINKED, reuse.LIBRARY_TIME_RELINK, link_source="class Q {}", csharp_sha256="second")
    with pytest.raises(assemblies.SplusRefused) as caught:
        assemblies.build_inputs(flat, finder, _runtime(), {}, outputs, measured)
    assert caught.value.refusals[0].cause == "measured-relink-inputs-differ"


@pytest.mark.parametrize(
    ("source", "output", "newer", "supply", "code", "cause"),
    [
        (UNSIZED, None, 0, True, assemblies.OUTPUT_MISSING, reuse.MAP_MISSING),
        (UNSIZED, _module([("matrix", UINT16, 3, 4)]), 5, True, assemblies.OUTPUT_MISSING, reuse.SOURCE_NEWER),
        (UNSIZED, _module([("matrix", UINT16, 3, 4)]), 0, False, assemblies.OUTPUT_MISSING, reuse.NOT_REQUESTED),
        (OTHER, _module([("string", 3, 20)]), 0, True, assemblies.STORAGE_UNSUPPORTED, "a stored string is neither ASCII nor UTF16"),
        (UNSIZED, _module([("cube", UINT16)]), 0, True, assemblies.STORAGE_UNSUPPORTED, "a stored integer array is neither a vector nor two-dimensional"),
        (None, _module([("integer", UINT16)]), 0, True, assemblies.SOURCE_MISSING, ""),
    ],
    ids=["no-output", "stale-output", "no-output-folder", "encoding", "unsizable-output", "no-source"],
)
def test_a_module_without_a_figure_is_refused_by_its_cause(tmp_path: Path, source, output, newer, supply, code, cause):
    flat, _, _, refusals = _settle(_project(tmp_path, source, output, newer=newer), supply=supply)
    assert [(item.code, item.cause) for item in refusals] == [(code, cause)]
    assert flat.instances[0].stored is None


def test_a_source_that_cannot_be_read_is_refused_as_unreadable(tmp_path: Path):
    project = _project(tmp_path, None)
    (project / NAME).mkdir()
    _, _, _, refusals = _settle(project)
    assert [item.code for item in refusals] == [assemblies.SOURCE_UNREADABLE]


def test_a_module_in_an_encoding_the_source_rule_does_not_know_takes_the_figure_of_its_output(tmp_path: Path):
    # The source rule does not size the declaration; the output's strings are sized as the output builds them.
    flat, _, _, refusals = _settle(_project(tmp_path, OTHER, _module([("string", ENCODING_UTF16, 20)])))
    assert refusals == [] and flat.instances[0].stored == 4 + 8 + 4 * 20


@pytest.mark.parametrize(
    ("source", "fields"),
    [
        (GRID, [("matrix", UINT16, 3, 4)]),
        (WIDE, [("string", ENCODING_UTF16, 20)]),
        (b"#ENCODING_INHERIT_FROM_PROGRAM\nNONVOLATILE STRING text[20];\n", [("string", None, 20)]),
    ],
    ids=["matrix", "wide-string", "inherited-string"],
)
def test_a_matrix_or_a_wide_string_is_sized_alike_by_source_and_output(tmp_path: Path, toolchain, source, fields):
    flat, finder, outputs, refusals = _settle(_project(tmp_path, source, _module(fields)))
    inputs = assemblies.build_inputs(flat, finder, _runtime(), {}, outputs)
    assert refusals == [] and flat.instances[0].stored_from == ""
    assert [(item.outcome, item.storage) for item in inputs.decisions] == [(reuse.REUSED, assemblies.STORAGE_BOTH)]


@pytest.mark.parametrize(
    ("source", "fields"),
    [
        # Twelve elements held as one dimension carry four bytes ahead of them, not eight.
        (GRID, [("integers", UINT16, 12)]),
        # An assembly that builds the string ASCII stores a quarter of what the vendor measures.
        (WIDE, [("string", ENCODING_ASCII, 20)]),
    ],
    ids=["matrix", "wide-string"],
)
def test_an_assembly_that_holds_a_matrix_or_a_wide_string_otherwise_is_refused(tmp_path: Path, toolchain, source, fields):
    toolchain.made = _module(fields)
    flat, finder, _, _ = _settle(_project(tmp_path, source), supply=False)
    with pytest.raises(assemblies.SplusRefused) as raised:
        assemblies.build_inputs(flat, finder, _runtime(), {}, None)
    assert [item.code for item in raised.value.refusals] == [assemblies.STORAGE_DISAGREES]


@pytest.mark.parametrize(
    ("fields", "storage"),
    [([("integer", UINT16)], assemblies.STORAGE_BOTH), (None, assemblies.STORAGE_SOURCE)],
    ids=["read", "not-read"],
)
def test_a_reused_output_must_state_the_figure_the_source_states(tmp_path: Path, toolchain, fields, storage):
    output = _module(fields) if fields is not None else _module([("integer", UINT16)], populate=None)
    flat, finder, outputs, refusals = _settle(_project(tmp_path, SAVED, output))
    inputs = assemblies.build_inputs(flat, finder, _runtime(), {}, outputs)
    assert refusals == [] and [(item.outcome, item.storage) for item in inputs.decisions] == [(reuse.REUSED, storage)]


def test_a_reused_output_that_states_another_figure_is_refused(tmp_path: Path, toolchain):
    flat, finder, outputs, _ = _settle(_project(tmp_path, SAVED, _module([("integer", UINT32)])))
    with pytest.raises(assemblies.SplusRefused) as raised:
        assemblies.build_inputs(flat, finder, _runtime(), {}, outputs)
    assert [item.code for item in raised.value.refusals] == [assemblies.STORAGE_DISAGREES]


@pytest.mark.parametrize(
    ("made", "storage"),
    [(_module([("integer", UINT16)]), assemblies.STORAGE_BOTH), (b"translated-assembly", assemblies.STORAGE_SOURCE)],
    ids=["read", "not-read"],
)
def test_a_translated_module_is_held_against_its_own_assembly(tmp_path: Path, toolchain, made, storage):
    toolchain.made = made
    flat, finder, _, _ = _settle(_project(tmp_path, SAVED), supply=False)
    inputs = assemblies.build_inputs(flat, finder, _runtime(), {}, None)
    assert toolchain.compiled == 1 and [(item.outcome, item.storage) for item in inputs.decisions] == [(reuse.TRANSLATED, storage)]


def test_a_translated_assembly_that_states_another_figure_is_refused(tmp_path: Path, toolchain):
    toolchain.made = _module([("integer", UINT16), ("integer", UINT16)])
    flat, finder, _, _ = _settle(_project(tmp_path, SAVED), supply=False)
    with pytest.raises(assemblies.SplusRefused) as raised:
        assemblies.build_inputs(flat, finder, _runtime(), {}, None)
    assert [item.code for item in raised.value.refusals] == [assemblies.STORAGE_DISAGREES]


def test_a_figure_read_from_an_output_stands_only_while_that_output_ships(tmp_path: Path, toolchain):
    project = _project(tmp_path, UNSIZED, _module([("matrix", UINT16, 3, 4)]))
    flat, finder, outputs, _ = _settle(project)
    # The output is replaced between the image and the assemblies: the build no longer ships what it measured.
    (project / "SPlsWork" / ASSEMBLY).write_bytes(_module([("matrix", UINT16, 5, 5)]))
    os.utime(project / "SPlsWork" / ASSEMBLY, (1_700_000_000, 1_700_000_000))
    with pytest.raises(assemblies.SplusRefused) as raised:
        assemblies.build_inputs(flat, finder, _runtime(), {}, outputs)
    assert [item.code for item in raised.value.refusals] == [assemblies.OUTPUT_MISSING]
