import struct
from dataclasses import replace
from hashlib import sha256

import pytest

from simplwin_artifact.diff import _BinField, _parse_bin
from simplwin_artifact.ir_bindings import IrBindingError, port_ordinals, verify_ir_bindings
from smw_parser.parse_smw import RawBlock, RawDocument
from simplwin_toolchain.ir_inputs import derive_ir_expectation
from simplwin_toolchain.tests.test_ir_inputs import driver, lock_for, resolved, source


def record(kind, fields, inputs=()):
    payload = b"".join(struct.pack("<HH", len(value) + 2, tag) + value for tag, value in fields)
    end = 16 + len(payload)
    return struct.pack("<IiII", end + 4 * len(inputs), kind, end, end) + payload + struct.pack(
        f"<{len(inputs)}I", *inputs,
    )


def number(tag, value, width=4):
    return tag, value.to_bytes(width, "little")


def compiled_ir_bin(*, leading=None, references=(0, 1), inputs=(32, 33), port=1, slot=6):
    return (leading or record(31, [(4, "LeadingREM".encode("utf-16le"))])) + record(
        -203, [(4, f"Slot-{slot:02d}".encode("utf-16le")), number(6, slot),
               number(17, 2), number(22, 9477889), number(36, 1), number(37, 0), number(7, 0)],
    ) + record(
        -202, [(4, f"Port-{port:02d}".encode("utf-16le")), number(15, len(inputs) + 2),
               number(18, 1, 1), number(6, port - 1), number(7, 1), number(1, 65535, 2),
               number(0, 0, 1), number(22, 9471744), *(number(2, value) for value in references)],
        (1, 0, *inputs),
    )


def signal_table(entries=(('Power_On', 32, 0), ('Power_Off', 33, 0))):
    data = b"[LOGOSSIG001.000]"
    for name, address, marker in entries:
        encoded = name.encode("utf-16le")
        data += struct.pack("<H", len(encoded) + 8) + encoded + struct.pack("<IH", address, marker)
    return data


def verify(*, expectation=None, compiled=None, sig=None, commands=None):
    expectation = expectation or resolved().expectation
    return verify_ir_bindings(
        expectation, compiled_bin=compiled if compiled is not None else compiled_ir_bin(),
        signal_table=sig if sig is not None else signal_table(),
        commands=commands if commands is not None else tuple(c.payload for c in expectation.commands),
    )


def test_command_references_and_signals_verify_without_claiming_physical_routing():
    report = verify()
    assert report["verified_commands"] == 2
    assert report["compiled_commands_verified"] is True
    assert report["leaf_addresses_verified"] is True
    assert report["device_routing_verified"] is False
    assert report["physical_emission_verified"] is False


def test_reordered_data_requires_corresponding_compiled_references():
    commands = tuple(c.payload for c in reversed(resolved().expectation.commands))
    with pytest.raises(IrBindingError, match="wrong source command"):
        verify(commands=commands)
    assert verify(commands=commands, compiled=compiled_ir_bin(references=(1, 0)))["verified_commands"] == 2


@pytest.mark.parametrize("mutation", [
    {"references": (1, 0)}, {"references": (0, 0)}, {"references": (0, 2)},
    {"references": (0,)}, {"references": (0, 1, 1)}, {"inputs": (33, 32)},
    {"inputs": (32,)}, {"inputs": (32, 34)}, {"port": 2}, {"slot": 7},
])
def test_wrong_references_signals_and_addresses_refuse(mutation):
    with pytest.raises(IrBindingError):
        verify(compiled=compiled_ir_bin(**mutation))


def test_full_width_runtime_addresses_are_used():
    sig = signal_table((('Power_On', 0x10020, 0), ('Power_Off', 0x10021, 0)))
    assert verify(sig=sig, compiled=compiled_ir_bin(inputs=(0x10020, 0x10021)))["verified_commands"] == 2
    with pytest.raises(IrBindingError, match="identify one compiled port"):
        verify(sig=sig)


@pytest.mark.parametrize("entries", [
    (('Power_On', 32, 0),),
    (('Power_On', 32, 1), ('Power_Off', 33, 0)),
    (('Power_On', 1, 0), ('Power_Off', 33, 0)),
    (('Power_On', 32, 0), ('Power_On', 34, 0), ('Power_Off', 33, 0)),
    (('Power_On', 32, 0), ('Power_Off', 33, 0), ('Alias', 32, 0)),
])
def test_missing_ambiguous_or_wrong_type_signal_tables_refuse(entries):
    with pytest.raises(IrBindingError, match="runtime signal"):
        verify(sig=signal_table(entries))


def expectation_for(src):
    blob = driver("On", "Off")
    return derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})


def test_disconnected_source_pins_are_compacted_without_shifting_command_identity():
    src = source().replace(b"n1I=3", b"n1I=4").replace(b"mI=3", b"mI=4")
    src = src.replace(b"mP=2", b"mP=3").replace(b"I3=101", b"I4=101")
    src = src.replace(b"P2=Off", b"P2=On\nP3=Off")
    expectation = expectation_for(src)
    assert [command.input_pin for command in expectation.commands] == [2, 4]
    assert verify(expectation=expectation)["verified_commands"] == 2


def test_identical_command_payloads_still_require_each_ird_record_to_be_referenced():
    expectation = expectation_for(source().replace(b"P2=Off", b"P2=On"))
    assert verify(expectation=expectation)["verified_commands"] == 2
    with pytest.raises(IrBindingError, match="unused records"):
        verify(expectation=expectation, compiled=compiled_ir_bin(references=(0, 0)))


def test_shared_command_record_must_match_every_source_connection():
    expectation = expectation_for(source().replace(b"P2=Off", b"P2=On"))
    commands = (expectation.commands[0].payload,)
    report = verify(expectation=expectation, commands=commands, compiled=compiled_ir_bin(references=(0, 0)))
    assert report["verified_commands"] == 2
    assert report["ports"][0]["commands"] == 2
    with pytest.raises(IrBindingError, match="wrong source command"):
        verify(commands=commands, compiled=compiled_ir_bin(references=(0, 0)))


def nvx_fixture(*, profile=8409376, count=2, owner_class="16467", slot_class="16379"):
    doc = RawDocument.parse_bytes(source())
    symbols = {block.get("H"): block for block in doc.of_type("Sm")}
    symbols["1"].set("C1", "11")
    symbols["10"].set("PrH", "11")
    symbols["10"].set("SmC", slot_class)
    doc.blocks.append(RawBlock([
        ("ObjTp", "Sm"), ("H", "11"), ("SmC", owner_class), ("PrH", "1"),
        ("mC", "1"), ("C1", "10"),
    ]))
    device = next(block for block in doc.of_type("Dv") if block.get("H") == "31")
    device.set("Ad", "09")
    compiled = record(31, [(4, "LeadingREM".encode("utf-16le"))])
    compiled += record(-12, [(4, "NVX".encode("utf-16le"))])
    compiled += record(-203, [
        (4, "Slot-09".encode("utf-16le")), number(6, 9), number(17, count),
        number(22, profile), number(7, 1),
    ])
    compiled += record(-202, [
        (4, "Port-01".encode("utf-16le")), number(15, 4), number(18, 1, 1),
        number(6, 0), number(7, 2), number(1, 65535, 2), number(0, 0, 1),
        number(22, 9471744), number(2, 0), number(2, 1),
    ], (1, 0, 32, 33))
    return expectation_for(doc.to_bytes()), compiled


def test_nvx_slot_profile_requires_the_evidenced_source_shape():
    expectation, compiled = nvx_fixture()
    report = verify(expectation=expectation, compiled=compiled)
    assert report["ports"][0]["slot_address"] == 9
    assert report["verified_commands"] == 2
    assert report["device_routing_verified"] is False


@pytest.mark.parametrize("changes", [
    {"profile": 9477888}, {"profile": 0}, {"count": 1}, {"count": 3},
    {"owner_class": "999"}, {"slot_class": "999"},
])
def test_nvx_profile_cannot_be_selected_by_output_bytes_alone(changes):
    expectation, compiled = nvx_fixture(**changes)
    with pytest.raises(IrBindingError, match="slot"):
        verify(expectation=expectation, compiled=compiled)


@pytest.mark.parametrize("old,new", [
    (b"SmH=20", b"SmH=99"), (b"Ad=01", b"Ad=02"),
    (b"SmH=10", b"SmH=99"), (b"Ad=06", b"Ad=07"),
    (b"Nm=Power_On", b"Nm=Power_Off"),
    (b"Nm=Power_On", b"Nm=Power_On\nSgTp=2"),
])
def test_source_binding_changes_refuse(old, new):
    with pytest.raises(IrBindingError):
        verify(expectation=expectation_for(source().replace(old, new)))


def test_source_bytes_remain_bound_to_the_ir_lock():
    with pytest.raises(IrBindingError, match="differs from the locked expectation"):
        verify(expectation=replace(resolved().expectation, source=source() + b"\n"))


def mutate_record(index, *, field=None, value=None, duplicate=False, inputs=None):
    records = _parse_bin(compiled_ir_bin())
    rebuilt = []
    for row in records:
        fields = list(row.fields)
        if row.index == index and field is not None:
            at = next(i for i, candidate in enumerate(fields) if candidate.type_id == field)
            if duplicate:
                fields.append(fields[at])
            else:
                fields[at] = _BinField(field, value)
        words = struct.unpack(f"<{len(row.extra2) // 4}I", row.extra2)
        rebuilt.append(record(row.kind, [(f.type_id, f.payload) for f in fields],
                              inputs if row.index == index and inputs is not None else words))
    return b"".join(rebuilt)


@pytest.mark.parametrize("index,tag,value", [
    (2, 7, 0), (2, 7, 2), (1, 7, 1), (2, 15, 5), (2, 22, 0),
])
def test_parent_shape_and_mode_corruption_refuse(index, tag, value):
    with pytest.raises(IrBindingError):
        verify(compiled=mutate_record(index, field=tag, value=value.to_bytes(4, "little")))


def test_unexplained_ports_and_duplicate_fields_refuse():
    compiled = compiled_ir_bin()
    with pytest.raises(IrBindingError):
        verify(compiled=compiled + _parse_bin(compiled)[-1].raw)
    with pytest.raises(IrBindingError):
        verify(compiled=mutate_record(2, field=15, duplicate=True))
    with pytest.raises(IrBindingError):
        verify(compiled=mutate_record(2, inputs=(0, 1, 32, 33)))


def test_leading_build_metadata_does_not_change_binding_comparison():
    a = compiled_ir_bin(leading=record(31, [(4, "LeadingREM".encode("utf-16le")), (3, b"a\x00")]))
    b = compiled_ir_bin(leading=record(31, [(4, "LeadingREM".encode("utf-16le")), (3, b"b\x00")]))
    assert sha256(a).digest() != sha256(b).digest()
    assert verify(compiled=a) == verify(compiled=b)

@pytest.mark.parametrize("width,declared,accepted", [(16, 2, True), (15, 2, False), (16, 1, False)])
def test_extended_port_binds_dword_ordinals_separated_by_metadata(width, declared, accepted):
    ordinary = _parse_bin(compiled_ir_bin())[2]
    prefix = [(f.type_id, f.payload) for f in ordinary.fields[:8]]
    prefix[1] = number(15, 2)
    tail = [number(50, declared), number(48, 1), (49, bytes(width)), number(48, 0), (49, bytes(16))]
    extended, = _parse_bin(record(-319, prefix + tail, (1, 0, 32, 33)))
    if accepted:
        assert port_ordinals(extended) == (1, 0)
    else:
        with pytest.raises(IrBindingError, match="metadata"):
            port_ordinals(extended)


def test_unwired_port_still_requires_its_device_map_and_address():
    src = source().replace(b"I2=100\n", b"").replace(b"I3=101\n", b"")
    exp = expectation_for(src)
    args = dict(compiled_bin=compiled_ir_bin(inputs=(), references=()), commands=(), signal_table=signal_table())
    assert verify_ir_bindings(exp, device_map=struct.pack("<II", 20, 2), **args)["verified_commands"] == 0
    with pytest.raises(IrBindingError, match="device map"):
        verify_ir_bindings(exp, device_map=b"", **args)
