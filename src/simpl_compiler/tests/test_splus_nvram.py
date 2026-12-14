"""Stored memory read from compiled modules as the vendor's utility reads it; every module here is synthetic."""

from __future__ import annotations

import pytest

from simpl_compiler.table_route import splus_nvram
from simpl_compiler.tests.splus_module_assembly import ENCODING_ASCII, ENCODING_UTF16, UINT16, UINT32, compiled_module

SAVED = [("integer", UINT16), ("string", ENCODING_ASCII, 8)]


@pytest.mark.parametrize(
    ("fields", "figure"),
    [
        # Stored data that holds nothing is no stored memory, not four bytes of it.
        ([], 0),
        ([("integer", UINT16)], 4 + 2),
        ([("integer", UINT16), ("integer", UINT32), ("integers", UINT16, 11)], 4 + 2 + 4 + (4 + 11 * 2)),
        ([("integers", UINT32, 0)], 0),
        # A two-dimensional integer array carries eight bytes ahead of its elements, a one-dimensional one four.
        ([("matrix", UINT16, 3, 4)], 4 + (8 + 12 * 2)),
        ([("matrix", UINT32, 2, 2), ("integers", UINT32, 4)], 4 + (8 + 4 * 4) + (4 + 4 * 4)),
        ([("string", ENCODING_ASCII, 50)], 4 + (8 + 50)),
        # A UTF16 string takes four bytes per character of capacity; an inherited encoding is measured as UTF16.
        ([("string", ENCODING_UTF16, 50)], 4 + (8 + 4 * 50)),
        ([("string", None, 50), ("strings", 2, None, 10)], 4 + (8 + 4 * 50) + 4 + 2 * (8 + 4 * 10)),
        ([("structure", [("string", None, 5)])], 4 + (8 + 4 * 5)),
        ([("strings", 3, ENCODING_ASCII, 10)], 4 + 4 + 3 * (8 + 10)),
        # A structure adds its fields where it stands; an array of them adds four and then each element.
        ([("integer", UINT16), ("structure", [("integer", UINT16), ("string", ENCODING_ASCII, 5)])], 4 + 2 + (2 + 8 + 5)),
        ([("structures", 2, [("integer", UINT32), ("integers", UINT16, 2)])], 4 + 4 + 2 * (4 + 4 + 2 * 2)),
        ([("structure", [("structures", 2, [("strings", 2, ENCODING_ASCII, 3)])])], 4 + (4 + 2 * (4 + 2 * (8 + 3)))),
    ],
)
def test_the_figure_is_what_the_runtime_sizes_the_stored_data_to(fields, figure):
    assert splus_nvram.claim(compiled_module(fields)) == figure


def test_a_loop_that_fills_an_array_is_followed():
    fields = [("strings", 5, ENCODING_ASCII, 10)]
    assert splus_nvram.claim(compiled_module(fields, loop=True)) == splus_nvram.claim(compiled_module(fields)) == 4 + 4 + 5 * 18


def test_a_type_ahead_of_the_module_class_that_is_no_object_is_passed_over():
    assert splus_nvram.claim(compiled_module(SAVED, decoy="plain")) == 4 + 2 + 16


@pytest.mark.parametrize("changes", [{"assign": False}, {"volatile": True}], ids=["never-assigned", "built-volatile"])
def test_stored_data_the_utility_reads_as_nothing_is_zero(changes):
    assert splus_nvram.claim(compiled_module(SAVED, **changes)) == 0


@pytest.mark.parametrize(
    ("fields", "changes", "cause"),
    [
        ([("string", 3, 50)], {}, "neither ASCII nor UTF16"),
        ([("strings", 2, 0, 4)], {}, "neither ASCII nor UTF16"),
        ([("string", ENCODING_ASCII, 0)], {}, "no fixed capacity"),
        ([("cube", UINT16)], {}, "neither a vector nor two-dimensional"),
        (SAVED, {"populate": None}, "without fixed offsets"),
        (SAVED, {"populate": False}, "never sized"),
        (SAVED, {"assign": False, "hand_over": "module"}, "could set the stored-data object"),
        (SAVED, {"owner": False}, "without an owning module"),
        (SAVED, {"keep_alive": True}, "hook the runtime calls while sizing"),
        (SAVED, {"subscribe": True}, "subscribes to changes"),
        (SAVED, {"constructor": False}, "lacks the constructor"),
        (SAVED, {"decoy": "object"}, "not built on the runtime's module class"),
        (SAVED, {"indices": [0, 2]}, "indices have a gap"),
        (SAVED, {"indices": [1, 1]}, "two fields carry one structure index"),
        (SAVED, {"hand_over": "data"}, "handed to code this rule does not model"),
    ],
)
def test_what_the_rule_cannot_size_is_refused_with_its_cause(fields, changes, cause):
    with pytest.raises(splus_nvram.OutputStorageError) as raised:
        splus_nvram.claim(compiled_module(fields, **changes))
    assert raised.value.code == splus_nvram.UNSUPPORTED and cause in raised.value.detail


@pytest.mark.parametrize("data", [b"", b"MZ", b"not an assembly at all" * 40])
def test_bytes_that_are_no_assembly_are_unreadable(data):
    with pytest.raises(splus_nvram.OutputStorageError) as raised:
        splus_nvram.claim(data)
    assert raised.value.code == splus_nvram.UNREADABLE


def test_a_fault_in_the_evaluation_leaves_the_output_unread(monkeypatch):
    def fault(_image):
        raise TypeError("internal")

    monkeypatch.setattr(splus_nvram, "_module_class", fault)
    with pytest.raises(splus_nvram.OutputStorageError) as raised:
        splus_nvram.claim(compiled_module(SAVED))
    assert (raised.value.code, raised.value.detail) == (splus_nvram.UNREADABLE, "the output cannot be evaluated: TypeError")


def test_a_truncated_module_is_refused_not_misread():
    whole = compiled_module(SAVED)
    for cut in (len(whole) // 2, len(whole) - 700, len(whole) - 520):
        with pytest.raises(splus_nvram.OutputStorageError):
            splus_nvram.claim(whole[:cut] + bytes(len(whole) - cut))
