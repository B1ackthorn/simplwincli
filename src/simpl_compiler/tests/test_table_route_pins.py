from types import SimpleNamespace

from simpl_compiler.table_route.blocks import Block
from simpl_compiler.table_route.emit import PinCues
from simpl_compiler.table_route.flatten import Call, pin_bands
from simpl_compiler.table_route.image import pin_entries
from simpl_compiler.table_route.vocabulary import SPACER_CUE


def test_shared_source_blocks_match_table_framing():
    from smw_parser.parse_smw import RawDocument
    from simpl_compiler.table_route.blocks import blocks_from_bytes, blocks_from_document

    for value in (b"two=three  ", b"one\x85I1=two"):
        source = b"[\r\n  ObjTp =Sm\r\n ;ignored=value\r\nI1=1\r\nI1=" + value + b"\r\n=x\r\n =blank\r\n]\r\n"
        shared = blocks_from_document(RawDocument.parse_bytes(source), source)
        assert [b.pairs for b in shared] == [b.pairs for b in blocks_from_bytes(source)]


def test_table_index_defers_fields_and_preserves_first_values_and_order(monkeypatch):
    from simpl_compiler.table_route import blocks, library

    data = (b" [BEGIN] \r\nCode=1\r\n[\r\nObjTp=Symbol\r\nObjTp=no\r\n Code =7\r\n"
            b" ;ignore=0\r\n Value=first \r\nOther=3\r\nValue=next\r\n]\r\n"
            b"[BEGIN]\nObjTp=Symbol\nCode=9\n[END]\n[BEGIN]\nObjTp=Symbol\nCode=10\n")
    calls = []
    first_values = blocks._first_values

    def indexed(pairs):
        calls.append(pairs)
        return first_values(pairs)

    monkeypatch.setattr(blocks, "_first_values", indexed)
    table = library.parse_library(data)
    assert list(table.symbols) == [7, 9]
    assert not calls
    chosen = table.get(7)
    assert chosen.get("Value") == "first "
    assert list(chosen.keys()) == ["ObjTp", "Code", "Value", "Other"]
    assert len(calls) == 1
    assert chosen.pairs == blocks.blocks_from_bytes(data)[0].pairs


def test_sparse_pin_visits_keep_the_first_field_and_numeric_order():
    block = Block([("I10", "7"), ("I2", "3"), ("I2", "9"), ("I020", "8"), ("O1", "4"), ("I0", "6")])
    call = Call("S-1", block, SimpleNamespace(signal=lambda handle: ("unnamed", "", handle)))
    assert pin_bands(block, "I") == (0, 0, 20)
    assert [(s[-1], side, index) for s, _, _, side, index in pin_entries(call)] == [
        (3, "I", 2), (7, "I", 10), (4, "O", 1)
    ]


def test_pin_cues_inherit_labels_until_the_next_declared_offset():
    definition = Block([("InputCue2", " " + SPACER_CUE.lower()), ("InputCue5", " signal ")])
    cues = PinCues(definition, "InputCue")
    assert [cues.at(i) for i in (1, 2, 4, 5, 6)] == ["", SPACER_CUE, SPACER_CUE, "SIGNAL", "SIGNAL"]
    assert cues.kept(10, 6) == [11, 15, 16]


def test_pin_layout_shares_defaults_without_sharing_instance_signals():
    from functools import cache
    from simpl_compiler.table_route.emit import PinDefinition, PinLayout, Pins
    from simpl_compiler.table_route.flatten import CONST_HIGH
    from simpl_compiler.table_route.vocabulary import PHANTOM_CUE

    definition = Block([("DefVal2", "1")])
    labels = Block([("InputCue3", PHANTOM_CUE)])
    definitions, layouts = cache(PinDefinition), cache(PinLayout)

    def pins(key, wires, cues=labels):
        block = Block([("n1I", "4"), ("mI", "4"), *((f"I{i}", "7") for i in wires)])
        instance = SimpleNamespace(block=block, device=None, definition=definition, labels=cues, key=key,
                                   pin=lambda prefix, index: wires.get(index))
        return Pins(instance, "I", definitions, layouts)

    first, second = pins("first", {1: ("top", "a")}), pins("second", {2: ("top", "b")})
    assert first.entry(2) == (CONST_HIGH, False)
    assert second.entry(2) == (("top", "b"), False)
    assert first.entry(3) == (("anonymous", "first", "I", 3), False)
    assert second.entry(3) == (("anonymous", "second", "I", 3), False)
    assert layouts.cache_info().misses == 1
    first.kept()[0].clear()
    assert second.trimmed() == [[1, 2, 3, 4], [], []]
    assert pins("third", {}, Block([])).trimmed() == [[1, 2], [], []]
