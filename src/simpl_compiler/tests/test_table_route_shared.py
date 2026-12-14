"""Work the route shares across pins, definitions and records gives what the per-item form gives."""

import gc
from dataclasses import replace

import pytest

from simpl_compiler.table_route import build as route
from simpl_compiler.table_route import emit, files, flatten, image
from simpl_compiler.table_route.library import parse_library
from simpl_compiler.table_route.methods import MethodError, evaluate, parse_methods
from simpl_compiler.table_route.vocabulary import field_digest
from simpl_compiler.table_route.vocabulary import PHANTOM_CUE, SPACER_CUE

from .table_route_fixtures import _block

LIBRARY = f"""
[BEGIN]
  ObjTp=FSgntr
  RelVrs=9001
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Gate
  Code=901
  Smpl-C=1
  CompilerCode=70
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Lister
  Code=902
  Smpl-C=1
  CompilerCode=71
  DefVal3=1
  InputCue1=in
  InputCue4={PHANTOM_CUE}
  InputCue5=more
  InputCue6={SPACER_CUE}
  InputCue7=last
  InputSigType1=Digital
  InputSigType3=Analog|Serial
  InputSigType5=Serial
  OutputSigType1=Serial
  UsesPhantomOutputs1=True
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Folder
  Code=905
  Smpl-C=7
  AllowChild=Yes
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Call
  Code=906
  Smpl-C=13
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Arguments
  SmplCName=DEFARGS
  Code=907
  Smpl-C=3
[END]
"""

RESERVED = "//__digital_reserved__"
EMPTY_METHODS = b"[General]\nNumMethods=1\n[BEGIN]\n[END]\n"


def _document(*parts: str) -> str:
    return _block(ObjTp="Hd", S0Nd=1, S1Nd=2, SLNd=3) + "".join(parts)


def _signals(names: dict[int, str]) -> str:
    return "".join(_block(ObjTp="Sg", H=handle, Nm=name) for handle, name in names.items())


MODULE = _document(
    _signals({10: "first", 11: "second", 12: "out"}),
    _block(ObjTp="Sm", H=1, SmC=905, Nm="Logic", mC=1, C1=5),
    _block(ObjTp="Sm", H=2, SmC=905, Nm="DefineArguments", PrH=9, mC=1, C1=3),
    _block(ObjTp="Sm", H=3, SmC=907, PrH=2, mI=4, I1=10, I3=11, mO=1, tO=1, O1=12),
    _block(ObjTp="Sm", H=5, SmC=901, PrH=1, n1I=2, mI=2, I1=10, I2=11, n1O=1, mO=1, tO=1, O1=12),
)

PROGRAM = _document(
    _signals({4: "alpha", 5: "beta", 6: "gamma", 8: RESERVED}),
    _block(ObjTp="Sm", H=1, SmC=905, Nm="Logic", mC=4, C1=20, C2=21, C3=22, C4=23),
    _block(ObjTp="Sm", H=20, SmC=901, PrH=1, n1I=3, mI=3, I1=4, I3=8, n1O=1, mO=1, tO=1, O1=5),
    _block(ObjTp="Sm", H=21, SmC=902, PrH=1, n1I=9, mI=9, I1=5, I2=8, I5=6, I07=4, I9="x",
           n1O=2, mO=2, tO=2, O1=8, O2=6),
    _block(ObjTp="Sm", H=22, SmC=902, PrH=1, n1I=9, mI=9, I3=4, n1O=2, mO=2, tO=2, O2=4),
    _block(ObjTp="Sm", H=23, SmC=906, Nm="inner.umc", PrH=1, mI=4, I3=6, I4=5, mO=1, tO=1, O1=5),
)


@pytest.fixture
def program(tmp_path):
    (tmp_path / "inner.umc").write_bytes(MODULE.encode("latin-1"))
    library = parse_library(LIBRARY.encode("latin-1"))
    tables = emit.Tables(*(parse_methods(EMPTY_METHODS) for _ in range(3)))
    document = flatten.document_from_bytes(tmp_path / "prog.smw", PROGRAM.encode("latin-1"))
    flat = flatten.flatten(document, library, flatten.ModuleFinder([tmp_path]))
    return document, library, tables, flat


def _owners(flat):
    return [*flat.instances, *(entry for entry in flat.sequence if isinstance(entry, flatten.SignalPins))]


def test_pin_map_reads_what_each_pin_key_reads(program):
    _, _, _, flat = program
    seen = set()
    for owner in _owners(flat):
        for prefix in ("I", "O"):
            for index in range(-1, 12):
                expected = flatten._read_pin(owner.block, owner.scope, prefix, index)
                assert owner.pin(prefix, index) == expected
                seen.add(expected[0] if expected else None)
    assert {None, "top", "anonymous"} <= seen
    assert any(flatten._is_placeholder(signal) for owner in _owners(flat) for signal in owner._pins["I"].values() if signal)


def test_bulk_entries_and_tails_match_reading_one_pin_at_a_time(program):
    _, library, _, flat = program
    checked = 0
    for instance in flat.instances:
        for prefix in ("I", "O"):
            bulk, single = emit.Pins(instance, prefix), emit.Pins(instance, prefix)
            indices = range(-1, bulk.total + 3)
            expected = [single._entry(index) if 1 <= index <= single.total else (flatten.CONST_LOW, True) for index in indices]
            assert bulk.entries(indices) == expected
            assert [emit.Pins(instance, prefix).entry(index) for index in indices] == expected
            for fixed, kept in ((0, 0), (1, 0), (0, 3)):
                assert emit.Pins(instance, prefix).trimmed(fixed, kept) == _trimmed_one_pin_at_a_time(
                    emit.Pins(instance, prefix), fixed, kept)
            checked += 1
    phantom = next(instance for instance in flat.instances if instance.block.get("H") == "21")
    entries = emit.Pins(phantom, "I").entries(range(1, 10))
    assert entries[3] == (("anonymous", phantom.key, "I", 4), False)
    assert entries[2][0] == flatten.CONST_HIGH
    assert emit.Pins(phantom, "O").entry(1) == (("anonymous", phantom.key, "O", 1), False)
    assert checked == 2 * len(flat.instances)


def _trimmed_one_pin_at_a_time(pins, fixed_outputs, kept_inputs):
    """``Pins.trimmed`` reading each tail pin in turn."""

    out = []
    layout = pins._layout
    bands = layout.kept
    if fixed_outputs:
        fixed = [index for band in bands for index in band if index <= fixed_outputs]
        bands = [fixed, [index for index in bands[0] if index > fixed_outputs], *bands[1:]]
    highest, _ = pins.instance.block.pin_numbers(pins.prefix)
    for indices in bands:
        end = len(indices)
        if layout.only_wired:
            if not highest:
                end = 0
            elif isinstance(indices, range):
                end = sum(1 for index in indices if index <= highest)
        floor = kept_inputs if not out else 0
        if len(indices) < floor:
            indices = range(1, floor + 1)
        while end > floor and pins.entry(indices[end - 1])[1]:
            end -= 1
        out.append(list(indices[:max(end, floor)]))
    if fixed_outputs:
        return [out[0] + out[1], *out[2:]]
    return out


def test_spacer_flags_keep_what_reading_each_cue_keeps():
    definition = flatten.Block([("InputCue2", SPACER_CUE), ("InputCue4", "[~BEGINGROUP~]x"), ("InputCue6", "plain")])
    cues = emit.PinCues(definition, "InputCue")
    connected = {13, 15}.__contains__
    for start, size in ((0, 8), (10, 7), (0, 3), (4, 12)):
        for check in (None, connected):
            expected = [pin for pin in range(start + 1, start + size + 1)
                        if not emit._is_spacer(cues.at(pin - start)) or (check and check(pin))]
            assert cues.kept(start, size, check) == expected


def test_pin_ranks_kept_per_definition_match_each_pin_ranked(program):
    _, _, _, flat = program
    ranks = {}
    for owner in _owners(flat):
        for lists in (None, {"I": 2, "O": 1}):
            if lists is not None and getattr(owner, "definition", None) is None:
                continue
            assert image.pin_entries(owner, lists, ranks) == image.pin_entries(owner, lists)
            assert image.pin_entries(owner, lists, ranks) == [
                (signal, image._pin_rank(owner, prefix, index, lists), prefix == "O", prefix, index)
                for prefix in ("I", "O") for index in owner.block.pin_numbers(prefix)[1]
                if (signal := owner.pin(prefix, index)) is not None and not flatten._is_placeholder(signal)
            ]
    listers = [owner for owner in flat.instances if owner.code == 902]
    assert len(listers) == 2 and listers[0].definition is listers[1].definition
    assert sum(1 for key in ranks if key[0] == id(listers[0].definition)) == 2


def test_signal_table_from_the_image_numbers_matches_looking_each_signal_up(program):
    document, library, tables, flat = program
    built = image.build_image(flat, library, tables)
    assert built.numbered == [
        ([built.numbers[s] for s in item.record.inputs], [built.numbers[s] for s in item.record.outputs])
        for item in built.items
    ]
    assert any(number in (0, 1) for inputs, _ in built.numbered for number in inputs)
    assert files.signal_facts(built, flat, document) == files.signal_facts(replace(built, numbered=[]), flat, document)


def test_numbering_classifies_each_visit_once_and_skips_constants():
    low, high = flatten.CONST_LOW, flatten.CONST_HIGH
    visits = [
        (None, "", [(("top", "a"), 0, False), (low, 3, False), (("phantom", "k", "I", 1), 3, False)]),
        ("S-2", "", [(("anonymous", "S-2", 7), 0, True), (high, 3, False)]),
        (None, "S-2", [(("local", "S-2", "b"), 0, True), (("anonymous", "S-2", 7), 1, False),
                       (("anonymous", "k", "O", 2), 3, False)]),
    ]
    numbers = image.number_signals(visits)
    assert numbers[low] == 0 and numbers[high] == 1
    assert [numbers[s] for s in (("top", "a"), ("phantom", "k", "I", 1), ("anonymous", "S-2", 7),
                                 ("local", "S-2", "b"), ("anonymous", "k", "O", 2))] == [33, 34, 32, 35, 36]


def test_an_expression_leaves_no_reference_cycle():
    gc.collect()
    gc.disable()
    try:
        assert evaluate("(2+3)*Twice(1)/-2", {field_digest("Twice"): lambda value: 2 * value}) == -5
        with pytest.raises(MethodError):
            evaluate("(2+3", {})
        assert gc.collect() == 0
    finally:
        gc.enable()


def test_the_collector_is_paused_for_a_route_build_and_resumed_after_a_refusal(monkeypatch):
    states = []
    table_set = type("Tables", (), {"converter_sig": False})()

    def unreadable(source, data):
        states.append(gc.isenabled())
        if len(states) == 1:
            with pytest.raises(route.TableRouteRefused):
                route.build(None, b"", [], table_set, compiled_on="later", event_sched_bit_mask=None, source_identity="")
            states.append(gc.isenabled())
        raise OSError(source)

    monkeypatch.setattr(route, "document_from_bytes", unreadable)
    monkeypatch.setattr(route, "parse_clock", lambda text: None)
    assert gc.isenabled()
    with pytest.raises(route.TableRouteRefused):
        route.build(None, b"", [], table_set, compiled_on="later", event_sched_bit_mask=None, source_identity="")
    assert states == [False, False, False]
    assert gc.isenabled()
