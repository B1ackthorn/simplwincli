#!/usr/bin/env python3

from __future__ import annotations

import struct
from dataclasses import dataclass
from decimal import Decimal
from functools import lru_cache
from pathlib import Path
import re
from typing import Iterable, Mapping, Sequence


from simpl_compiler.codegen.record_relations import (
    resolve_digital_record_relation as _resolve_digital_record_relation,
)


FIELD_TYPE_UTF16_TEXT = 3
FIELD_TYPE_UTF16_NAME = 4
FIELD_TYPE_U32_2 = 2
FIELD_TYPE_U32_5 = 5
FIELD_TYPE_U32_10 = 10
FIELD_TYPE_U32_11 = 11
FIELD_TYPE_U32_12 = 12
FIELD_TYPE_U32_13 = 13
FIELD_TYPE_U32_15 = 15
FIELD_TYPE_U32_43 = 43

RECORD_KIND_LEADING_REM = 31

# SIMPL+ module instance (SmC=103).
RECORD_KIND_SPLUS_MODULE = -48
RECORD_KIND_TRUTH_TABLE = 19
SMC_TO_EXTENT_RECORD_KIND = {446: 213, 447: 214}
EXTENT_RECORD_SMC = frozenset(SMC_TO_EXTENT_RECORD_KIND)

SMC_TO_DIGITAL_RECORD_KIND = {
    1: 0,  # AND
    3: 2,  # OR
    4: 3,  # NOR
    12: 9,  # Set/Reset Latch
    13: 10,  # Toggle
    19: 11,  # Interlock
    20: 18,  # Buffer
    56: 88,  # Serial Buffer
    99: 138,  # Button Presser
    205: 1,  # NOT
}

SMC_TO_TIMED_RECORD_KIND = {
    43: 62,  # Clock Driver
    9: 15,  # One Shot
    11: 16,  # Pulse Stretcher
    16: 27,  # Delay
    21: 29,  # Multiple One Shots
    50: 56,  # Debounce
    74: 61,  # When
    98: 139,  # Stepper
    409: 204,  # Logic Wave Pulse; its hidden signal word needs manual input_words
}

SMC_TO_ANALOG_RECORD_KIND = {
    23: 21,  # Analog Preset
    32: 38,  # Analog Initialize
}

TRUTH_TABLE_SMC = 28
TRUTH_TABLE_CELL_CODE = {"H": 2, "L": 1, "X": 4}

_EXTENT_CUE_COLUMNS = {
    ("I", 1): "InputCue",
    ("I", 2): "InputList2Cue",
    ("I", 3): "InputList3Cue",
    ("O", 1): "OutputCue",
    ("O", 2): "OutputList2Cue",
    ("O", 3): "OutputList3Cue",
}
_EXTENT_UNUSED_CUE = "[~UNUSED~]"

SMW_EXTRACTABLE_TIMED_SMCS = {43, 9, 11, 16, 21, 50, 74, 98, 409}

TIME_OF_DAY_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)s$", re.IGNORECASE)


@dataclass(frozen=True)
class BinField:
    type_id: int
    payload: bytes

    @property
    def field_size(self) -> int:
        """Serialized field size value, including type_id but not size itself."""

        return len(self.payload) + 2

    def encode(self) -> bytes:
        if not 0 <= self.type_id <= 0xFFFF:
            raise ValueError(f"field type out of range: {self.type_id}")
        if self.field_size > 0xFFFF:
            raise ValueError(f"field payload too large: {len(self.payload)} bytes")
        return struct.pack("<HH", self.field_size, self.type_id) + self.payload


@dataclass(frozen=True)
class BinRecord:
    kind: int
    fields: Sequence[BinField]
    extra1: bytes = b""
    extra2: bytes = b""

    def encode(self) -> bytes:
        if not -(2**31) <= self.kind <= 2**31 - 1:
            raise ValueError(f"record kind out of signed i32 range: {self.kind}")

        field_blob = b"".join(field.encode() for field in self.fields)
        field_end_offset = 16 + len(field_blob)
        extra2_offset = field_end_offset + len(self.extra1)
        total_size = extra2_offset + len(self.extra2)
        header = struct.pack(
            "<I i I I",
            total_size,
            self.kind,
            extra2_offset,
            field_end_offset,
        )
        return header + field_blob + self.extra1 + self.extra2


@dataclass(frozen=True)
class LeadingRemMetadata:
    source_file: str
    program_file: str
    system_name: str = "Corpus"
    programmer: str = "Test"
    compiled_on: str = "1/1/2000 12:00 AM"
    compiler_rev: str = "3.03"
    crestron_db: str = "228.35.001.00"
    device_db: str = "200.435.001.00"
    symlib_rev: str = "1234"
    iolib_rev: str = "1234"
    iopcfg_rev: str = "4.1.76"
    source_env: str = "SIMPL Windows v4.3000"
    target_rack: str = "CP4N"
    config_rev: str = "22"
    include4_dat: str = "2.21.184"

    def to_text(self) -> str:
        lines = [
            f"Source File:  {self.source_file}",
            f"Program File: {self.program_file}",
            f"System Name:  {self.system_name}",
            f"Programmer:   {self.programmer}",
            f"Compiled On:  {self.compiled_on}",
            f"Compiler Rev: {self.compiler_rev}",
            f"CrestronDB:   {self.crestron_db}",
            f"DeviceDB:     {self.device_db}",
            f"SYMLIB Rev:   {self.symlib_rev}",
            f"IOLIB Rev:    {self.iolib_rev}",
            f"IOPCFG Rev:   {self.iopcfg_rev}",
            f"Source Env:   {self.source_env}",
            f"Target Rack:  {self.target_rack}",
            f"Config Rev:   {self.config_rev}",
            f"Include4.dat: {self.include4_dat}",
        ]
        return "\r\n".join(lines) + "\r\n"


@dataclass(frozen=True)
class DigitalPrimitive:
    smc: int
    name: str
    input_signums: Sequence[int]
    output_signums: Sequence[int]


@dataclass(frozen=True)
class TimedDigitalPrimitive:
    smc: int
    name: str
    duration_ticks: None | int | Sequence[int]
    input_words: Sequence[int]
    output_signums: Sequence[int]


@dataclass(frozen=True)
class AnalogPrimitive:
    smc: int
    name: str
    parameter_values: Sequence[int]
    input_signums: Sequence[int]
    output_signums: Sequence[int]


@dataclass(frozen=True)
class TruthTablePrimitive:
    name: str
    input_rows: Sequence[bytes]
    output_rows: Sequence[bytes]
    input_signums: Sequence[int]
    output_signums: Sequence[int]


@dataclass(frozen=True)
class ExactDevicePrimitive:
    smc: int
    label: str
    address: int
    parent_index: int
    input_signums: Sequence[int] = ()
    output_signums: Sequence[int] = ()


@dataclass(frozen=True)
class ExactSmc633Primitive:
    """Ethernet Offline Manager record."""

    label: str
    address: int
    parent_index: int
    output_signum: int
    reserved_input_word: int = 0


@dataclass(frozen=True)
class ExactSmc6973Primitive:
    """TS-770 Buttons record."""

    label: str
    address: int
    parent_index: int
    partition_offsets: tuple[int, int, int, int]
    output_signums: tuple[int, int, int, int, int]
    input_signums: tuple[int, ...] = ()


@dataclass(frozen=True)
class ExactSmc6972Primitive:
    """TS-770 parent record."""

    label: str
    address: int
    parent_index: int
    parameter1: int
    partition_offsets: tuple[int, int, int, int]
    output_signums: tuple[int, ...]
    input_words: tuple[int, ...]


@dataclass(frozen=True)
class ExactSmc2942Primitive:
    """Kind-268 record."""

    label: str
    parent_index: int
    parameter1: int
    partition_offsets: tuple[int, int, int, int]
    output_signums: tuple[int, ...]
    input_signums: tuple[int, ...]


@dataclass(frozen=True)
class ExactLateralBasePrimitive:
    device_code: int
    label: str
    address: int
    parent_index: int
    partition_offsets: tuple[int, int, int, int]
    output_signums: tuple[int, ...]
    input_signums: tuple[int, ...]


@dataclass(frozen=True)
class BinProgram:
    metadata: LeadingRemMetadata
    digital_primitives: Sequence[DigitalPrimitive] = ()
    timed_primitives: Sequence[TimedDigitalPrimitive] = ()
    analog_primitives: Sequence[AnalogPrimitive] = ()
    records: Sequence[
        DigitalPrimitive
        | TimedDigitalPrimitive
        | AnalogPrimitive
        | TruthTablePrimitive
        | ExactDevicePrimitive
        | ExactSmc633Primitive
        | ExactSmc6973Primitive
        | ExactSmc6972Primitive
        | ExactSmc2942Primitive
        | ExactLateralBasePrimitive
    ] = ()


def utf16_field(type_id: int, text: str) -> BinField:
    return BinField(type_id=type_id, payload=text.encode("utf-16le"))


def u32_field(type_id: int, value: int) -> BinField:
    return BinField(type_id=type_id, payload=pack_u32_values([value]))


def pack_u32_values(values: Iterable[int]) -> bytes:
    out = bytearray()
    for value in values:
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"u32 value out of range: {value}")
        out += struct.pack("<I", value)
    return bytes(out)


def leading_rem_record(metadata: LeadingRemMetadata) -> BinRecord:
    return BinRecord(
        kind=RECORD_KIND_LEADING_REM,
        fields=(
            utf16_field(FIELD_TYPE_UTF16_NAME, "LeadingREM"),
            u32_field(FIELD_TYPE_U32_15, 1),
            utf16_field(FIELD_TYPE_UTF16_TEXT, metadata.to_text()),
        ),
    )


def digital_primitive_kind(smc: int) -> int:
    try:
        return SMC_TO_DIGITAL_RECORD_KIND[smc]
    except KeyError as exc:
        raise ValueError(f"unsupported simple digital primitive SmC: {smc}") from exc


def digital_primitive_shape_ok(smc: int, n_inputs: int, n_outputs: int) -> bool:
    if smc not in SMC_TO_DIGITAL_RECORD_KIND:
        return False
    if smc == 12:
        return (n_inputs, n_outputs) in {(2, 1), (2, 2)}
    if smc == 99:
        return (n_inputs, n_outputs) in {(1, 1), (1, 6)}
    if smc == 20:
        return (n_inputs, n_outputs) in {
            (2, 1),
            (2, 2),
            (3, 2),
            (4, 3),
            (6, 5),
            (8, 7),
        }
    return n_inputs >= 1 and n_outputs >= 1


def digital_primitive_record(
    *,
    smc: int,
    name: str,
    input_signums: Sequence[int],
    output_signums: Sequence[int],
) -> BinRecord:
    if smc == 12 and (len(input_signums), len(output_signums)) not in {
        (2, 1),
        (2, 2),
    }:
        raise ValueError("SmC=12 Set/Reset Latch shape is outside the evidence contract")
    if smc == 99 and (len(input_signums), len(output_signums)) not in {
        (1, 1),
        (1, 6),
    }:
        raise ValueError("SmC=99 Button Presser shape is outside the evidence contract")
    if smc == 20 and (len(input_signums), len(output_signums)) not in {
        (2, 1),
        (2, 2),
        (3, 2),
        (4, 3),
        (6, 5),
        (8, 7),
    }:
        raise ValueError("SmC=20 Buffer shape is outside the supported shapes")

    return BinRecord(
        kind=digital_primitive_kind(smc),
        fields=(utf16_field(FIELD_TYPE_UTF16_NAME, name),),
        extra1=pack_u32_values(output_signums),
        extra2=pack_u32_values(input_signums),
    )


def timed_primitive_kind(smc: int) -> int:
    try:
        return SMC_TO_TIMED_RECORD_KIND[smc]
    except KeyError as exc:
        raise ValueError(f"unsupported timed digital primitive SmC: {smc}") from exc


def timed_primitive_record(
    *,
    smc: int,
    name: str,
    duration_ticks: None | int | Sequence[int],
    input_words: Sequence[int],
    output_signums: Sequence[int],
) -> BinRecord:
    durations = _duration_sequence(duration_ticks)
    fields = [utf16_field(FIELD_TYPE_UTF16_NAME, name)]
    if durations is not None:
        fields.append(u32_field(FIELD_TYPE_U32_15, len(durations)))
        fields.extend(u32_field(FIELD_TYPE_U32_2, duration) for duration in durations)

    return BinRecord(
        kind=timed_primitive_kind(smc),
        fields=tuple(fields),
        extra1=pack_u32_values(output_signums),
        extra2=pack_u32_values(input_words),
    )


def analog_primitive_kind(smc: int) -> int:
    try:
        return SMC_TO_ANALOG_RECORD_KIND[smc]
    except KeyError as exc:
        raise ValueError(f"unsupported analog primitive SmC: {smc}") from exc


def analog_primitive_record(
    *,
    smc: int,
    name: str,
    parameter_values: Sequence[int],
    input_signums: Sequence[int],
    output_signums: Sequence[int],
) -> BinRecord:
    values = tuple(parameter_values)
    if not values:
        raise ValueError(f"SmC={smc} requires at least one numeric parameter")
    return BinRecord(
        kind=analog_primitive_kind(smc),
        fields=(
            utf16_field(FIELD_TYPE_UTF16_NAME, name),
            u32_field(FIELD_TYPE_U32_15, len(values)),
            *(u32_field(FIELD_TYPE_U32_2, value) for value in values),
        ),
        extra1=pack_u32_values(output_signums),
        extra2=pack_u32_values(input_signums),
    )


@dataclass(frozen=True)
class ExtentPrimitive:
    smc: int
    name: str
    inputs: Mapping[int, int]
    outputs: Mapping[int, int]
    extras: Mapping[str, str]
    parameter: int


def _geometry_catalog() -> Path:
    """The pin-geometry catalog kinds 213/214 need; installs without it refuse those records."""
    try:
        from simpl_compiler.dataset.symbol_library import GEOMETRY_CATALOG
    except ImportError:
        GEOMETRY_CATALOG = None
    if GEOMETRY_CATALOG is None or not GEOMETRY_CATALOG.is_file():
        raise ValueError(
            "kind 213/214 records (SmC 446, 447) need a symbol-library geometry catalog "
            "that this install does not include, so the per-symbol compiler refuses them"
        )
    return GEOMETRY_CATALOG


@lru_cache(maxsize=None)
def _extent_cues(code: int, side: str, which: int) -> frozenset[int]:
    """Catalog positions marked declared but non-emitting."""
    catalog = _geometry_catalog()
    import json

    document = json.loads(catalog.read_text())
    rows = {int(row["Code"]): row for row in document["symbols"] if row.get("Code")}
    row = rows.get(code)
    if row is None:
        raise ValueError(f"kind 213/214 has no geometry for symbol code {code}")
    reference = row.get(_EXTENT_CUE_COLUMNS[(side, which)])
    if not isinstance(reference, dict) or not isinstance(reference.get("a"), int):
        return frozenset()
    cues = document["arrays"][reference["a"]]
    return frozenset(
        index for index, cue in enumerate(cues, start=1) if cue == _EXTENT_UNUSED_CUE
    )


def _extent_side(
    pins: Mapping[int, int],
    extras: Mapping[str, str],
    side: str,
    signums: Mapping[int, int],
    code: int,
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    try:
        first = int(extras[f"n1{side}"])
        second = int(extras.get(f"n2{side}", "0"))
        total = int(extras[f"m{side}"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("kind 213/214 requires complete declared pin extents") from exc
    spans = ((1, first), (first + 1, first + second), (first + second + 1, total))
    result: list[tuple[int, ...]] = []
    for which, (start, end) in enumerate(spans, start=1):
        connected = sorted(pin for pin in pins if start <= pin <= end)
        if not connected:
            result.append(())
            continue
        stop = max(connected)
        unused = _extent_cues(code, side, which)
        result.append(
            tuple(
                pins.get(pin, 0)
                for pin in range(start, stop + 1)
                if pin - start + 1 not in unused
            )
        )
    return tuple(result)  # type: ignore[return-value]


def extent_primitive_record(primitive: ExtentPrimitive, signum_by_handle: Mapping[int, int]) -> BinRecord:
    kind = SMC_TO_EXTENT_RECORD_KIND.get(primitive.smc)
    if kind is None:
        raise ValueError(f"unsupported extent primitive SmC: {primitive.smc}")
    if primitive.smc not in EXTENT_RECORD_SMC:
        raise ValueError(f"unsupported extent primitive SmC: {primitive.smc}")
    code = primitive.smc
    input_lists = _extent_side(primitive.inputs, primitive.extras, "I", primitive.inputs, code)
    output_lists = _extent_side(primitive.outputs, primitive.extras, "O", primitive.outputs, code)
    input_values = tuple(value for values in input_lists for value in values)
    output_values = tuple(value for values in output_lists for value in values)
    fields = (
        utf16_field(FIELD_TYPE_UTF16_NAME, primitive.name),
        u32_field(FIELD_TYPE_U32_15, 1),
        u32_field(FIELD_TYPE_U32_10, len(input_lists[0])),
        u32_field(FIELD_TYPE_U32_11, len(output_lists[0])),
        u32_field(FIELD_TYPE_U32_12, len(input_lists[0]) + len(input_lists[1])),
        u32_field(FIELD_TYPE_U32_13, len(output_lists[0]) + len(output_lists[1])),
        u32_field(FIELD_TYPE_U32_2, primitive.parameter),
    )
    return BinRecord(kind=kind, fields=fields, extra1=pack_u32_values(output_values), extra2=pack_u32_values(input_values))


@dataclass(frozen=True)
class SplusModulePrimitive:
    """Kind -48 record; the label is the instance's child path."""

    label: str
    assembly_filename: str
    # tag10..tag13 are the partition offsets.
    tag10: int
    tag11: int
    tag12: int
    tag13: int
    output_signums: Sequence[int]
    input_signums: Sequence[int]
    # The vendor writes tag 2 before tag 3; mixed-parameter interleaving is unverified.
    int_params: Sequence[int] = ()
    str_params: Sequence[str] = ()
    # The second tag-5 value is zero in the first instance; later records are unverified.
    nvram_offset: int = 0


def splus_module_record(primitive: SplusModulePrimitive) -> BinRecord:
    if not 0 <= primitive.nvram_offset <= 0xFFFFFFFF:
        raise ValueError(f"nvram_offset out of u32 range: {primitive.nvram_offset}")
    param_field_count = len(primitive.int_params) + len(primitive.str_params) + 2
    fields = (
        utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
        u32_field(FIELD_TYPE_U32_15, param_field_count),
        u32_field(FIELD_TYPE_U32_10, primitive.tag10),
        u32_field(FIELD_TYPE_U32_11, primitive.tag11),
        u32_field(FIELD_TYPE_U32_12, primitive.tag12),
        u32_field(FIELD_TYPE_U32_13, primitive.tag13),
        BinField(type_id=FIELD_TYPE_UTF16_TEXT, payload=b""),
        utf16_field(FIELD_TYPE_UTF16_TEXT, primitive.assembly_filename),
        u32_field(FIELD_TYPE_U32_5, primitive.nvram_offset),
        u32_field(FIELD_TYPE_U32_43, 0),
        *(u32_field(FIELD_TYPE_U32_2, value) for value in primitive.int_params),
        *(utf16_field(FIELD_TYPE_UTF16_TEXT, value) for value in primitive.str_params),
    )
    return BinRecord(
        kind=RECORD_KIND_SPLUS_MODULE,
        fields=fields,
        extra1=pack_u32_values(primitive.output_signums),
        extra2=pack_u32_values(primitive.input_signums),
    )


def truth_table_record(primitive: TruthTablePrimitive) -> BinRecord:
    if len(primitive.input_rows) != len(primitive.output_rows):
        raise ValueError("truth-table input/output row counts must match")
    fields = (
        utf16_field(FIELD_TYPE_UTF16_NAME, primitive.name),
        u32_field(FIELD_TYPE_U32_15, 2 * len(primitive.input_rows)),
        *(
            BinField(type_id=FIELD_TYPE_UTF16_TEXT, payload=row)
            for row in (*primitive.input_rows, *primitive.output_rows)
        ),
    )
    return BinRecord(
        kind=RECORD_KIND_TRUTH_TABLE,
        fields=fields,
        extra1=pack_u32_values(primitive.output_signums),
        extra2=pack_u32_values(primitive.input_signums),
    )


def exact_device_record(primitive: ExactDevicePrimitive) -> BinRecord:
    if primitive.smc == 7051:
        if primitive.address != 1 or primitive.parent_index != 0:
            raise ValueError("SmC7051 exact profile address/parent changed")
        if primitive.input_signums or primitive.output_signums:
            raise ValueError("SmC7051 exact profile has no signal arrays")
        return BinRecord(
            kind=-204,
            fields=(
                utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
                u32_field(6, primitive.address),
                u32_field(17, 227),
                u32_field(22, 9477888),
                u32_field(7, primitive.parent_index),
            ),
        )
    if primitive.smc == 7052:
        if primitive.label != "Slot-02" or primitive.address != 2 or primitive.parent_index != 0:
            raise ValueError("SmC7052 exact profile address/parent changed")
        if primitive.input_signums or primitive.output_signums:
            raise ValueError("SmC7052 exact profile has no signal arrays")
        return BinRecord(
            kind=-205,
            fields=(
                utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
                u32_field(6, primitive.address),
                u32_field(17, 229),
                u32_field(22, 9477888),
                u32_field(7, primitive.parent_index),
            ),
        )
    if primitive.smc == 5206:
        if primitive.address not in {224, 225}:
            raise ValueError("SmC5206 exact profile address changed")
        if len(primitive.output_signums) != 4 or len(primitive.input_signums) != 3:
            raise ValueError("SmC5206 exact profile signal extents changed")
        return BinRecord(
            kind=-12,
            fields=(
                utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
                u32_field(6, primitive.address),
                u32_field(10, 3),
                u32_field(11, 3),
                u32_field(12, 3),
                u32_field(13, 4),
                u32_field(24, 65),
                u32_field(23, 65792),
                u32_field(22, 9723682),
                u32_field(36, 2),
                u32_field(37, 1),
                u32_field(7, primitive.parent_index),
            ),
            extra1=pack_u32_values(primitive.output_signums),
            extra2=pack_u32_values(primitive.input_signums),
        )
    raise ValueError(f"unsupported exact device SmC={primitive.smc}")


def exact_smc633_record(primitive: ExactSmc633Primitive) -> BinRecord:
    if (
        primitive.address not in {161, 162, 163}
        or primitive.label != f"IP-ID-{primitive.address:02X}.2"
    ):
        raise ValueError("SmC633 exact profile address label changed")
    if primitive.parent_index <= 0:
        raise ValueError("SmC633 exact profile requires an emitted parent record")
    if primitive.reserved_input_word != 0:
        raise ValueError("SmC633 exact profile reserved input must encode zero")
    return BinRecord(
        kind=156,
        fields=(
            utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
            u32_field(22, 13917696),
            u32_field(7, primitive.parent_index),
        ),
        extra1=pack_u32_values((primitive.output_signum,)),
        extra2=pack_u32_values((0, primitive.reserved_input_word)),
    )


def exact_smc6973_record(primitive: ExactSmc6973Primitive) -> BinRecord:
    if primitive.label != "Slot-01" or primitive.address != 1:
        raise ValueError("SmC6973 exact profile address label changed")
    if primitive.parent_index <= 0:
        raise ValueError("SmC6973 exact profile requires an emitted parent record")
    if primitive.partition_offsets != (0, 5, 0, 5):
        raise ValueError("SmC6973 exact profile partition geometry changed")
    if len(primitive.output_signums) != 5 or primitive.output_signums[2] != 0:
        raise ValueError("SmC6973 exact profile output array changed")
    if primitive.input_signums:
        raise ValueError("SmC6973 exact profile input array changed")
    catalog_words_3_2_1 = (0x00000240, 0x00034140, 0x00145F00)
    capabilities = (
        catalog_words_3_2_1[0],
        catalog_words_3_2_1[1],
        catalog_words_3_2_1[2] | 0x00800000,
    )
    return BinRecord(
        kind=-12,
        fields=(
            utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
            u32_field(6, primitive.address),
            *(
                u32_field(tag, value)
                for tag, value in zip(
                    (10, 11, 12, 13), primitive.partition_offsets, strict=True
                )
            ),
            *(
                u32_field(tag, value)
                for tag, value in zip((24, 23, 22), capabilities, strict=True)
            ),
            u32_field(7, primitive.parent_index),
        ),
        extra1=pack_u32_values(primitive.output_signums),
        extra2=pack_u32_values(primitive.input_signums),
    )


def exact_smc6972_record(primitive: ExactSmc6972Primitive) -> BinRecord:
    if (
        primitive.address not in {161, 162, 163}
        or primitive.label != f"IP-ID-{primitive.address:02X}"
    ):
        raise ValueError("SmC6972 exact profile address label changed")
    if primitive.parent_index <= 0 or primitive.parameter1 != 255:
        raise ValueError("SmC6972 exact profile parent or parameter changed")
    if primitive.partition_offsets != (351, 353, 701, 463):
        raise ValueError("SmC6972 exact profile partition geometry changed")
    if len(primitive.output_signums) != 573 or len(primitive.input_words) != 922:
        raise ValueError("SmC6972 exact profile signal arrays changed")
    return BinRecord(
        kind=-12,
        fields=(
            utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
            u32_field(6, primitive.address),
            *(u32_field(tag, value) for tag, value in zip((10, 11, 12, 13), primitive.partition_offsets, strict=True)),
            u32_field(16, 1),
            u32_field(17, 3),
            u32_field(45, 15),
            u32_field(33, primitive.parameter1),
            u32_field(24, 66),
            u32_field(23, 33702208),
            u32_field(22, 9789202),
            u32_field(36, 3),
            u32_field(37, 9),
            u32_field(7, primitive.parent_index),
        ),
        extra1=pack_u32_values(primitive.output_signums),
        extra2=pack_u32_values(primitive.input_words),
    )


def exact_smc2942_record(primitive: ExactSmc2942Primitive) -> BinRecord:
    if not primitive.label.startswith("IP-ID-") or "." not in primitive.label:
        raise ValueError("SmC2942 exact profile label changed")
    if primitive.parent_index <= 0 or primitive.parameter1 < 0:
        raise ValueError("SmC2942 exact profile parent or parameter changed")
    if any(value < 0 for value in primitive.partition_offsets):
        raise ValueError("SmC2942 exact profile partition geometry changed")
    return BinRecord(
        kind=268,
        fields=(
            utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
            *(u32_field(tag, value) for tag, value in zip((10, 11, 12, 13), primitive.partition_offsets, strict=True)),
            u32_field(44, primitive.parameter1),
            u32_field(24, 584),
            u32_field(23, 213312),
            u32_field(22, 60116480),
            u32_field(7, primitive.parent_index),
        ),
        extra1=pack_u32_values(primitive.output_signums),
        extra2=pack_u32_values(primitive.input_signums),
    )


def exact_lateral_base_record(primitive: ExactLateralBasePrimitive) -> BinRecord:
    from simpl_compiler.exact_lateral_base import (
        BASE_DEVICE_PROFILES,
        compiled_capabilities,
    )

    profiles = {
        profile.device_code: profile for profile in BASE_DEVICE_PROFILES.values()
    }
    profile = profiles.get(primitive.device_code)
    if profile is None:
        raise ValueError("device code is outside the exact lateral base profile")
    if (
        primitive.address != profile.address
        or primitive.label != f"Slot-{profile.address:02d}"
    ):
        raise ValueError("lateral base address relation changed")
    if primitive.parent_index <= 0:
        raise ValueError("lateral base record requires an emitted parent")
    if primitive.partition_offsets != (0, 0, 0, 0):
        raise ValueError("lateral base partition geometry changed")
    expected_input_words = (
        1
        if primitive.device_code == 15315
        else (205 if primitive.device_code == 6422 else 0)
    )
    if primitive.output_signums or len(primitive.input_signums) not in (
        {0, 205} if primitive.device_code == 6422 else {expected_input_words}
    ):
        raise ValueError("lateral base signal array changed")
    capabilities = compiled_capabilities(primitive.device_code)
    return BinRecord(
        kind=-12,
        fields=(
            utf16_field(FIELD_TYPE_UTF16_NAME, primitive.label),
            u32_field(6, primitive.address),
            *(
                u32_field(tag, value)
                for tag, value in zip(
                    (10, 11, 12, 13), primitive.partition_offsets, strict=True
                )
            ),
            *(
                u32_field(tag, value)
                for tag, value in zip((24, 23, 22), capabilities, strict=True)
            ),
            u32_field(7, primitive.parent_index),
        ),
        extra1=pack_u32_values(primitive.output_signums),
        extra2=pack_u32_values(primitive.input_signums),
    )


def encode_bin(records: Iterable[BinRecord]) -> bytes:
    return b"".join(record.encode() for record in records)


def program_records(program: BinProgram) -> tuple[BinRecord, ...]:
    records: list[BinRecord] = [leading_rem_record(program.metadata)]
    source_records: Sequence[
        DigitalPrimitive
        | TimedDigitalPrimitive
        | AnalogPrimitive
        | ExtentPrimitive
        | ExactDevicePrimitive
        | ExactSmc633Primitive
        | ExactSmc6973Primitive
        | ExactSmc6972Primitive
        | ExactSmc2942Primitive
        | ExactLateralBasePrimitive
    ] = (
        program.records
        if program.records
        else (
            *program.digital_primitives,
            *program.timed_primitives,
            *program.analog_primitives,
        )
    )
    for primitive in source_records:
        if isinstance(primitive, DigitalPrimitive):
            records.append(
                digital_primitive_record(
                    smc=primitive.smc,
                    name=primitive.name,
                    input_signums=primitive.input_signums,
                    output_signums=primitive.output_signums,
                )
            )
        elif isinstance(primitive, ExtentPrimitive):
            records.append(extent_primitive_record(primitive, {}))
        elif isinstance(primitive, TimedDigitalPrimitive):
            records.append(
                timed_primitive_record(
                    smc=primitive.smc,
                    name=primitive.name,
                    duration_ticks=primitive.duration_ticks,
                    input_words=primitive.input_words,
                    output_signums=primitive.output_signums,
                )
            )
        elif isinstance(primitive, AnalogPrimitive):
            records.append(
                analog_primitive_record(
                    smc=primitive.smc,
                    name=primitive.name,
                    parameter_values=primitive.parameter_values,
                    input_signums=primitive.input_signums,
                    output_signums=primitive.output_signums,
                )
            )
        elif isinstance(primitive, TruthTablePrimitive):
            records.append(truth_table_record(primitive))
        elif isinstance(primitive, ExactDevicePrimitive):
            records.append(exact_device_record(primitive))
        elif isinstance(primitive, ExactSmc633Primitive):
            records.append(exact_smc633_record(primitive))
        elif isinstance(primitive, ExactSmc6973Primitive):
            records.append(exact_smc6973_record(primitive))
        elif isinstance(primitive, ExactSmc6972Primitive):
            records.append(exact_smc6972_record(primitive))
        elif isinstance(primitive, ExactSmc2942Primitive):
            records.append(exact_smc2942_record(primitive))
        elif isinstance(primitive, ExactLateralBasePrimitive):
            records.append(exact_lateral_base_record(primitive))
        else:
            raise TypeError(f"unsupported program record: {primitive!r}")
    return tuple(records)


def program_bin(program: BinProgram) -> bytes:
    return encode_bin(program_records(program))


def program_from_parsed_smw(
    source: object,
    *,
    smw_path: str | Path,
    sig_path: str | Path | None = None,
    signum_by_handle: Mapping[int, int] | None = None,
    compiled_on: str = "1/1/2000 12:00 AM",
    strict: bool = False,
    source_identity: str | None = None,
    record_symbols: Sequence[object] | None = None,
    record_index_by_handle: Mapping[int, int] | None = None,
) -> BinProgram:
    from smw_parser.sig_parser import parse_sig

    smw = Path(smw_path)
    if sig_path is not None and signum_by_handle is not None:
        raise ValueError("sig_path and signum_by_handle are mutually exclusive")
    sig_doc = parse_sig(sig_path) if sig_path is not None else None
    native_signums = (
        dict(signum_by_handle)
        if signum_by_handle is not None
        else (_allocate_connected_signums(source) if sig_doc is None else None)
    )

    if source_identity is None:
        source_file = str(smw.with_suffix("").resolve())
    else:
        if (
            not source_identity
            or len(source_identity.encode("utf-8")) > 1024
            or any(character in source_identity for character in "\x00\r\n")
        ):
            raise ValueError("source_identity must be a bounded one-line string")
        source_file = source_identity
    metadata = LeadingRemMetadata(
        source_file=source_file,
        program_file=smw.name,
        system_name=str(source.header.get("CltNm", "Corpus") or "Corpus"),
        programmer=str(source.header.get("PgmNm", "Test") or "Test"),
        compiled_on=compiled_on,
        compiler_rev=str(source.header.get("CmVr", "3.03") or "3.03"),
        crestron_db=str(source.header.get("DbVr", "228.35.001.00") or "228.35.001.00"),
        device_db=str(
            source.header.get("DvcDbVr", "200.435.001.00") or "200.435.001.00"
        ),
        symlib_rev=str(source.header.get("SmVr", "1234") or "1234"),
        iolib_rev=str(source.header.get("DvVr", "1234") or "1234"),
        target_rack=_target_rack_name(source),
    )

    primitives: list[
        DigitalPrimitive
        | TimedDigitalPrimitive
        | AnalogPrimitive
        | TruthTablePrimitive
        | ExtentPrimitive
        | ExactDevicePrimitive
        | ExactSmc633Primitive
        | ExactSmc6973Primitive
        | ExactSmc6972Primitive
        | ExactSmc2942Primitive
        | ExactLateralBasePrimitive
    ] = []

    def record_name(symbol: object, record_index: int) -> str:
        extras = getattr(symbol, "extras", {})
        return str(extras.get("_native_record_name", f"S-{record_index}"))

    hidden_signums = _HiddenSignumAllocator(sig_doc, native_signums)
    exact_match = None
    if any(symbol.smc in {5206, 7051} for symbol in source.symbols.values()):
        from simpl_compiler.exact_device_prefix import match_exact_smc7051_prefix

        exact_match = match_exact_smc7051_prefix(source)
        if exact_match.admission is None:
            raise ValueError(
                "exact SmC7051 prefix refused: " + ",".join(exact_match.reasons)
            )
    exact_smc633_match = None
    if any(symbol.smc == 633 for symbol in source.symbols.values()):
        from simpl_compiler.exact_smc633 import match_exact_smc633

        exact_smc633_match = match_exact_smc633(source)
        if exact_smc633_match.admission is None:
            raise ValueError(
                "exact SmC633 refused: " + ",".join(exact_smc633_match.reasons)
            )
    exact_smc6973_match = None
    if any(symbol.smc == 6973 for symbol in source.symbols.values()):
        from simpl_compiler.exact_smc6973 import match_exact_smc6973

        exact_smc6973_match = match_exact_smc6973(source)
        if exact_smc6973_match.admission is None:
            raise ValueError(
                "exact SmC6973 refused: " + ",".join(exact_smc6973_match.reasons)
            )
    exact_smc7052_match = None
    if any(symbol.smc == 7052 for symbol in source.symbols.values()):
        from simpl_compiler.exact_smc7052 import match_exact_smc7052

        exact_smc7052_match = match_exact_smc7052(source)
        if exact_smc7052_match.admission is None:
            raise ValueError(
                "exact SmC7052 refused: " + ",".join(exact_smc7052_match.reasons)
            )
    exact_smc6972_match = None
    if any(symbol.smc == 6972 for symbol in source.symbols.values()):
        from simpl_compiler.exact_smc6972 import match_exact_smc6972

        exact_smc6972_match = match_exact_smc6972(source)
        if exact_smc6972_match.admission is None:
            raise ValueError(
                "exact SmC6972 refused: " + ",".join(exact_smc6972_match.reasons)
            )
    exact_smc2942_match = None
    if any(symbol.smc == 2942 for symbol in source.symbols.values()):
        from simpl_compiler.exact_smc2942 import match_exact_smc2942

        exact_smc2942_match = match_exact_smc2942(source)
        if exact_smc2942_match.admission is None:
            raise ValueError(
                "exact SmC2942 refused: " + ",".join(exact_smc2942_match.reasons)
            )
    from simpl_compiler.exact_lateral_base import match_exact_lateral_base

    exact_lateral_match = match_exact_lateral_base(source)
    if exact_lateral_match.reasons:
        raise ValueError(
            "exact lateral base refused: " + ",".join(exact_lateral_match.reasons)
        )
    if record_symbols is not None:
        source_symbols = tuple(record_symbols)
    elif exact_match is not None and exact_match.admission is not None:
        exact_handles = {
            symbol.handle for symbol in exact_match.admission.record_symbols
        }
        source_symbols = (
            *exact_match.admission.record_symbols,
            *(
                symbol
                for symbol in source.symbols.values()
                if symbol.handle not in exact_handles
            ),
        )
    else:
        source_symbols = tuple(source.symbols.values())
    if (
        record_index_by_handle is None
        and any(symbol.smc == 633 for symbol in source_symbols)
    ):
        raise ValueError("exact SmC633 requires the native record-index map")
    if record_index_by_handle is None and any(
        symbol.smc == 6973 for symbol in source_symbols
    ):
        raise ValueError("exact SmC6973 requires the native record-index map")
    if record_index_by_handle is None and any(
        symbol.smc in {6972, 2942} for symbol in source_symbols
    ):
        raise ValueError("exact retained carrier chain requires the native record-index map")
    exact_lateral_handles = (
        {record.symbol.handle for record in exact_lateral_match.admission.records}
        if exact_lateral_match.admission is not None
        else set()
    )
    if record_index_by_handle is None and any(
        symbol.handle in exact_lateral_handles for symbol in source_symbols
    ):
        raise ValueError("exact lateral base requires the native record-index map")
    effective_record_indices = (
        dict(record_index_by_handle)
        if record_index_by_handle is not None
        else {
            symbol.handle: index
            for index, symbol in enumerate(source_symbols, start=1)
        }
    )
    exact_devices = {}
    if exact_match is not None and exact_match.admission is not None:
        admission = exact_match.admission
        exact_devices = {
            admission.carrier.handle: admission.carrier_device,
            **{
                child.handle: device
                for child, device in zip(
                    admission.children, admission.child_devices, strict=True
                )
            },
        }
    exact_smc633_records = (
        {
            record.symbol.handle: record
            for record in exact_smc633_match.admission.records
        }
        if exact_smc633_match is not None
        and exact_smc633_match.admission is not None
        else {}
    )
    exact_smc6973_records = (
        {
            record.symbol.handle: record
            for record in exact_smc6973_match.admission.records
        }
        if exact_smc6973_match is not None and exact_smc6973_match.admission is not None
        else {}
    )
    exact_smc6972_records = (
        {
            record.symbol.handle: record
            for record in exact_smc6972_match.admission.records
        }
        if exact_smc6972_match is not None and exact_smc6972_match.admission is not None
        else {}
    )
    exact_smc2942_records = (
        {
            record.symbol.handle: record
            for record in exact_smc2942_match.admission.records
        }
        if exact_smc2942_match is not None and exact_smc2942_match.admission is not None
        else {}
    )
    exact_lateral_records = (
        {
            record.symbol.handle: record
            for record in exact_lateral_match.admission.records
        }
        if exact_lateral_match.admission is not None
        else {}
    )

    for symbol in source_symbols:
        if symbol.smc == 7052:
            if (
                exact_smc7052_match is None
                or exact_smc7052_match.admission is None
                or exact_smc7052_match.admission.carrier.handle != symbol.handle
            ):
                raise ValueError("exact SmC7052 symbol is outside the admitted profile")
            primitives.append(ExactDevicePrimitive(7052, "Slot-02", 2, 0))
            continue
        if symbol.smc == 6972:
            record = exact_smc6972_records.get(symbol.handle)
            parent_index = effective_record_indices.get(symbol.parent)
            if record is None or parent_index is None:
                raise ValueError("exact SmC6972 parent record is unavailable")
            output_signums = _handle_signums(
                source,
                sig_doc,
                record.output_handles,
                signum_by_handle=native_signums,
            )
            reserved_handle = symbol.inputs[10]
            reserved_offset = record.input_handles.index(reserved_handle)
            input_handles = list(record.input_handles)
            input_handles[reserved_offset] = 0
            input_words = list(
                _handle_signums(
                    source,
                    sig_doc,
                    input_handles,
                    signum_by_handle=native_signums,
                )
            )
            input_words[reserved_offset] = 1
            primitives.append(
                ExactSmc6972Primitive(
                    record.label,
                    record.address,
                    parent_index,
                    255,
                    (351, 353, 701, 463),
                    output_signums,
                    tuple(input_words),
                )
            )
            continue
        if symbol.smc == 2942:
            record = exact_smc2942_records.get(symbol.handle)
            parent_index = effective_record_indices.get(symbol.parent)
            if record is None or parent_index is None:
                raise ValueError("exact SmC2942 parent record is unavailable")
            primitives.append(
                ExactSmc2942Primitive(
                    record.label,
                    parent_index,
                    record.param1,
                    record.offsets,
                    _handle_signums(
                        source,
                        sig_doc,
                        record.output_handles,
                        signum_by_handle=native_signums,
                    ),
                    _handle_signums(
                        source,
                        sig_doc,
                        record.input_handles,
                        signum_by_handle=native_signums,
                    ),
                )
            )
            continue
        if symbol.handle in exact_lateral_records:
            record = exact_lateral_records[symbol.handle]
            parent_index = effective_record_indices.get(symbol.parent)
            if parent_index is None:
                raise ValueError("exact lateral base parent record is unavailable")
            primitives.append(
                ExactLateralBasePrimitive(
                    device_code=record.device_code,
                    label=record.label,
                    address=record.address,
                    parent_index=parent_index,
                    partition_offsets=record.partition_offsets,
                    output_signums=_handle_signums(
                        source,
                        sig_doc,
                        record.output_handles,
                        signum_by_handle=native_signums,
                    ),
                    input_signums=_handle_signums(
                        source,
                        sig_doc,
                        record.input_handles,
                        signum_by_handle=native_signums,
                    ),
                )
            )
            continue
        if symbol.smc in {5206, 7051}:
            device = exact_devices.get(symbol.handle)
            if device is None:
                raise ValueError("exact device symbol is outside the admitted prefix")
            primitives.append(
                ExactDevicePrimitive(
                    smc=symbol.smc,
                    label=device.label,
                    address=device.address,
                    parent_index=effective_record_indices.get(symbol.parent, 0),
                    input_signums=_pin_signums(
                        source,
                        sig_doc,
                        symbol.inputs,
                        signum_by_handle=native_signums,
                    ),
                    output_signums=_pin_signums(
                        source,
                        sig_doc,
                        symbol.outputs,
                        signum_by_handle=native_signums,
                    ),
                )
            )
            continue
        if symbol.smc == 633:
            record = exact_smc633_records.get(symbol.handle)
            parent_index = effective_record_indices.get(symbol.parent)
            if record is None or parent_index is None:
                raise ValueError("exact SmC633 parent record is unavailable")
            output_signums = _pin_signums(
                source,
                sig_doc,
                symbol.outputs,
                signum_by_handle=native_signums,
            )
            if len(output_signums) != 1:
                raise ValueError("exact SmC633 output role changed")
            primitives.append(
                ExactSmc633Primitive(
                    label=record.label,
                    address=record.address,
                    parent_index=parent_index,
                    output_signum=output_signums[0],
                )
            )
            continue
        if symbol.smc == 6973:
            record = exact_smc6973_records.get(symbol.handle)
            parent_index = effective_record_indices.get(symbol.parent)
            if record is None or parent_index is None:
                raise ValueError("exact SmC6973 parent record is unavailable")
            connected = _pin_signums(
                source,
                sig_doc,
                symbol.outputs,
                signum_by_handle=native_signums,
                pin_order=(1, 2, 4, 5),
            )
            primitives.append(
                ExactSmc6973Primitive(
                    label=record.label,
                    address=record.address,
                    parent_index=parent_index,
                    partition_offsets=(0, len(connected) + 1, 0, len(connected) + 1),
                    output_signums=(
                        connected[0],
                        connected[1],
                        0,
                        connected[2],
                        connected[3],
                    ),
                )
            )
            continue
        if symbol.smc in EXTENT_RECORD_SMC:
            _geometry_catalog()
            if set(symbol.params) != {1}:
                raise ValueError("kind 213/214 requires exactly one literal parameter")
            try:
                parameter = int(symbol.params[1].strip(), 0)
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("kind 213/214 parameter must be an integer literal") from exc
            primitives.append(
                ExtentPrimitive(
                    smc=symbol.smc,
                    name=record_name(symbol, len(primitives) + 1),
                    inputs={
                        pin: signum
                        for pin, signum in zip(
                            symbol.inputs,
                            _pin_signums(source, sig_doc, symbol.inputs, signum_by_handle=native_signums),
                        )
                    },
                    outputs={
                        pin: signum
                        for pin, signum in zip(
                            symbol.outputs,
                            _pin_signums(source, sig_doc, symbol.outputs, signum_by_handle=native_signums),
                        )
                    },
                    extras=symbol.extras,
                    parameter=parameter,
                )
            )
            continue
        if symbol.smc == TRUTH_TABLE_SMC:
            columns = [
                str(symbol.params[index]).split(",")
                for index in sorted(symbol.params)
            ]
            try:
                declared_parameters = int(symbol.extras.get("mP", len(columns)))
            except (TypeError, ValueError) as exc:
                raise ValueError("SmC=28 mP must be an integer") from exc
            if (
                not columns
                or len(columns) != declared_parameters
                or len(symbol.inputs) + len(symbol.outputs) != declared_parameters
                or any(not column for column in columns)
            ):
                raise ValueError("SmC=28 requires non-empty truth-table columns")
            rows = len(columns[0])
            if any(len(column) != rows for column in columns):
                raise ValueError("SmC=28 truth-table columns have inconsistent rows")
            try:
                encoded = [
                    b"".join(
                        struct.pack("<H", TRUTH_TABLE_CELL_CODE[column[row]])
                        for column in columns
                    )
                    for row in range(rows)
                ]
            except KeyError as exc:
                raise ValueError(f"SmC=28 has unsupported cell {exc.args[0]!r}") from exc
            input_count = len(symbol.inputs)
            input_rows = tuple(row[: 2 * input_count] for row in encoded)
            output_rows = tuple(row[2 * input_count :] for row in encoded)
            primitives.append(
                TruthTablePrimitive(
                    name=record_name(symbol, len(primitives) + 1),
                    input_rows=input_rows,
                    output_rows=output_rows,
                    input_signums=_pin_signums(
                        source,
                        sig_doc,
                        symbol.inputs,
                        signum_by_handle=native_signums,
                    ),
                    output_signums=_pin_signums(
                        source,
                        sig_doc,
                        symbol.outputs,
                        signum_by_handle=native_signums,
                    ),
                )
            )
            continue
        if symbol.smc not in SMC_TO_DIGITAL_RECORD_KIND:
            if symbol.smc in SMC_TO_ANALOG_RECORD_KIND:
                record_index = len(primitives) + 1
                primitives.append(
                    AnalogPrimitive(
                        smc=symbol.smc,
                        name=record_name(symbol, record_index),
                        parameter_values=_analog_parameter_values(
                            symbol.smc, symbol.params
                        ),
                        input_signums=_pin_signums(
                            source,
                            sig_doc,
                            symbol.inputs,
                            signum_by_handle=native_signums,
                        ),
                        output_signums=_pin_signums(
                            source,
                            sig_doc,
                            symbol.outputs,
                            signum_by_handle=native_signums,
                        ),
                    )
                )
                continue
            if symbol.smc not in SMW_EXTRACTABLE_TIMED_SMCS:
                if strict and symbol.smc not in {156}:
                    raise ValueError(
                        f"unsupported symbol SmC={symbol.smc} "
                        f"handle={symbol.handle} name={symbol.name!r}"
                    )
                continue
            record_index = len(primitives) + 1
            primitives.append(
                TimedDigitalPrimitive(
                    smc=symbol.smc,
                    name=record_name(symbol, record_index),
                    duration_ticks=_timed_duration_ticks(symbol.smc, symbol.params),
                    input_words=_timed_input_words(
                        symbol.smc,
                        _pin_signum_map(
                            source,
                            sig_doc,
                            symbol.inputs,
                            signum_by_handle=native_signums,
                        ),
                        hidden_signum=(
                            hidden_signums.next() if symbol.smc == 409 else None
                        ),
                    ),
                    output_signums=_pin_signums(
                        source,
                        sig_doc,
                        symbol.outputs,
                        signum_by_handle=native_signums,
                    ),
                )
            )
            continue
        record_index = len(primitives) + 1
        relation = _resolve_digital_record_relation(
            symbol.smc,
            symbol.inputs,
            symbol.outputs,
            symbol.params,
        )
        input_pin_order = (
            relation.input_pin_order
            if relation is not None
            else _digital_input_pin_order(symbol.smc, symbol.inputs)
        )
        output_pin_order = (
            relation.output_pin_order if relation is not None else None
        )
        primitives.append(
            DigitalPrimitive(
                smc=symbol.smc,
                name=record_name(symbol, record_index),
                input_signums=_pin_signums(
                    source,
                    sig_doc,
                    symbol.inputs,
                    signum_by_handle=native_signums,
                    pin_order=input_pin_order,
                ),
                output_signums=_pin_signums(
                    source,
                    sig_doc,
                    symbol.outputs,
                    signum_by_handle=native_signums,
                    pin_order=output_pin_order,
                ),
            )
        )

    return BinProgram(metadata=metadata, records=tuple(primitives))


def parse_duration_ticks(value: str) -> int:
    value = value.strip()
    if not value:
        raise ValueError("missing duration parameter")
    if value.startswith("#"):
        raise ValueError(f"symbolic duration parameters are not supported: {value}")

    lower = value.lower()
    if lower.endswith("t"):
        return int(lower[:-1], 10)
    if lower.endswith("s"):
        time_of_day = TIME_OF_DAY_RE.match(lower)
        if time_of_day is not None:
            hours, minutes, seconds, hundredths = (
                int(part, 10) for part in time_of_day.groups()
            )
            return (((hours * 60) + minutes) * 60 + seconds) * 100 + hundredths
        ticks = Decimal(lower[:-1]) * Decimal(100)
        if ticks != ticks.to_integral_value():
            raise ValueError(f"duration does not resolve to whole ticks: {value}")
        return int(ticks)
    if lower.endswith("d"):
        return int(lower[:-1], 10)
    if lower.endswith("h"):
        return int(lower[:-1], 16)
    return int(lower, 10)


def parse_analog_value(value: str) -> int:
    """Analog probes encode negatives as u32 and scale percentages by 65536 before saturation."""

    value = value.strip()
    if not value:
        raise ValueError("missing analog parameter")
    if value.startswith("#"):
        raise ValueError(f"symbolic analog parameters are not supported: {value}")
    if value.endswith("%"):
        percentage = Decimal(value[:-1])
        if not Decimal(0) <= percentage <= Decimal(100):
            raise ValueError(f"analog percentage out of range: {value}")
        scaled = percentage * Decimal(65536) / Decimal(100)
        return min(0xFFFF, int(scaled.to_integral_value()))
    parsed = parse_duration_ticks(value)
    if not -(2**31) <= parsed <= 0xFFFFFFFF:
        raise ValueError(f"analog parameter out of u32 range: {value}")
    return parsed & 0xFFFFFFFF


def _analog_parameter_values(smc: int, params: dict[int, str]) -> tuple[int, ...]:
    if smc not in SMC_TO_ANALOG_RECORD_KIND:
        raise ValueError(f"unsupported analog primitive SmC: {smc}")
    if not params:
        raise ValueError(f"SmC={smc} requires numeric parameters")
    return tuple(parse_analog_value(params[index]) for index in sorted(params))


def _duration_sequence(
    duration_ticks: None | int | Sequence[int],
) -> tuple[int, ...] | None:
    if duration_ticks is None:
        return None
    if isinstance(duration_ticks, int):
        durations = (duration_ticks,)
    else:
        durations = tuple(duration_ticks)
    if not durations:
        raise ValueError("at least one duration parameter is required")
    for duration in durations:
        if duration < 0:
            raise ValueError(f"duration ticks must be non-negative: {duration}")
    return durations


def _timed_duration_ticks(
    smc: int,
    params: dict[int, str],
) -> None | int | tuple[int, ...]:
    if smc == 43:
        value = params.get(1, "")
        if not value.strip():
            return None
        return parse_duration_ticks(value)
    if smc in {21, 74, 98}:
        if not params:
            raise ValueError(f"SmC={smc} requires duration parameters")
        return tuple(parse_duration_ticks(params[index]) for index in sorted(params))
    return parse_duration_ticks(params.get(1, ""))


def _target_rack_name(source_program: object) -> str:
    devices = getattr(source_program, "devices", {})
    for device in devices.values():
        if getattr(device, "parent", None) == "1":
            return getattr(device, "name", "") or "CP4N"
    for device in devices.values():
        return getattr(device, "name", "") or "CP4N"
    return "CP4N"


def _pin_signums(
    source_program: object,
    sig_doc: object | None,
    pins: dict[int, int],
    *,
    signum_by_handle: Mapping[int, int] | None = None,
    pin_order: Sequence[int] | None = None,
) -> tuple[int, ...]:
    if pins and sig_doc is None and signum_by_handle is None:
        raise ValueError("a .sig or native signum map is required")

    out: list[int] = []
    signals = getattr(source_program, "signals", {})
    by_name = getattr(sig_doc, "by_name", {}) if sig_doc is not None else {}
    ordered_pins = tuple(sorted(pins)) if pin_order is None else tuple(pin_order)
    if set(ordered_pins) != set(pins) or len(ordered_pins) != len(pins):
        raise ValueError("pin_order must contain each connected pin exactly once")
    for pin in ordered_pins:
        signal_handle = pins[pin]
        signal = signals.get(signal_handle)
        if signal is None:
            raise ValueError(f"signal handle not found in .smw: {signal_handle}")
        if getattr(signal, "sig_type", "") not in {"digital", "analog", "serial"}:
            raise ValueError(
                f"unsupported signal on handle {signal_handle}: "
                f"{getattr(signal, 'sig_type', '?')}"
            )
        if signum_by_handle is not None:
            try:
                out.append(int(signum_by_handle[signal_handle]))
            except KeyError as exc:
                raise ValueError(
                    f"signal handle {signal_handle} has no native signum"
                ) from exc
            continue
        signal_name = getattr(signal, "name", "")
        if sig_doc is not None and hasattr(sig_doc, "unique_top_by_name"):
            entry = sig_doc.unique_top_by_name(signal_name)
        elif sig_doc is not None and hasattr(sig_doc, "unique_by_name"):
            entry = sig_doc.unique_by_name(signal_name)
        else:
            entry = by_name.get(signal_name)
        if entry is None:
            raise ValueError(f"signal {signal_name!r} not found in .sig")
        if getattr(entry, "type", "") != getattr(signal, "sig_type", ""):
            raise ValueError(f".sig type mismatch for {entry.name!r}: {entry.type}")
        out.append(int(getattr(entry, "signum")))
    return tuple(out)


def _handle_signums(
    source_program: object,
    sig_doc: object | None,
    handles: Sequence[int],
    *,
    signum_by_handle: Mapping[int, int] | None = None,
) -> tuple[int, ...]:
    connected = tuple(handle for handle in handles if handle)
    if connected and sig_doc is None and signum_by_handle is None:
        raise ValueError("a .sig or native signum map is required")
    signals = getattr(source_program, "signals", {})
    by_name = getattr(sig_doc, "by_name", {}) if sig_doc is not None else {}
    values: list[int] = []
    for handle in handles:
        if handle == 0:
            values.append(0)
            continue
        signal = signals.get(handle)
        if signal is None or getattr(signal, "sig_type", "") not in {
            "digital",
            "analog",
            "serial",
        }:
            raise ValueError(f"signal handle not found or unsupported: {handle}")
        if signum_by_handle is not None:
            try:
                values.append(int(signum_by_handle[handle]))
            except KeyError as exc:
                raise ValueError(
                    f"signal handle {handle} has no native signum"
                ) from exc
            continue
        signal_name = getattr(signal, "name", "")
        if sig_doc is not None and hasattr(sig_doc, "unique_top_by_name"):
            entry = sig_doc.unique_top_by_name(signal_name)
        elif sig_doc is not None and hasattr(sig_doc, "unique_by_name"):
            entry = sig_doc.unique_by_name(signal_name)
        else:
            entry = by_name.get(signal_name)
        if entry is None or getattr(entry, "type", "") != getattr(
            signal, "sig_type", ""
        ):
            raise ValueError(
                f"signal {signal_name!r} is unresolved or has the wrong type"
            )
        values.append(int(getattr(entry, "signum")))
    return tuple(values)


def _digital_input_pin_order(smc: int, pins: dict[int, int]) -> tuple[int, ...]:
    """Latch, Toggle and Interlock serialize inputs in an order distinct from allocation order."""

    ordered = sorted(pins)
    if smc in {12, 13}:
        ordered.reverse()
    elif smc == 19 and tuple(ordered) == (1, 3, 4):
        ordered = [3, 4, 1]
    return tuple(ordered)


def _pin_signum_map(
    source_program: object,
    sig_doc: object | None,
    pins: dict[int, int],
    *,
    signum_by_handle: Mapping[int, int] | None = None,
) -> dict[int, int]:
    return {
        pin: signum
        for pin, signum in zip(
            sorted(pins),
            _pin_signums(
                source_program,
                sig_doc,
                {pin: pins[pin] for pin in sorted(pins)},
                signum_by_handle=signum_by_handle,
            ),
        )
    }


class _HiddenSignumAllocator:
    def __init__(
        self,
        sig_doc: object | None,
        signum_by_handle: Mapping[int, int] | None = None,
    ) -> None:
        self._sig_doc = sig_doc
        self._signum_by_handle = signum_by_handle
        self._next: int | None = None

    def next(self) -> int:
        if self._next is None:
            by_signum = getattr(self._sig_doc, "by_signum", None)
            if by_signum:
                self._next = max(int(signum) for signum in by_signum) + 1
            elif self._signum_by_handle:
                self._next = max(self._signum_by_handle.values()) + 1
            else:
                self._next = 32
        signum = self._next
        self._next += 1
        return signum


def _allocate_connected_signums(source_program: object) -> dict[int, int]:
    """Signums start at 32 and are assigned at first reference, inputs before outputs."""

    signums: dict[int, int] = {}
    next_signum = 32
    connected: set[int] = set()
    for symbol in getattr(source_program, "symbols", {}).values():
        for pins in (symbol.inputs, symbol.outputs):
            for pin in sorted(pins):
                handle = pins[pin]
                connected.add(handle)
                if handle not in signums:
                    signums[handle] = next_signum
                    next_signum += 1
    missing = connected.difference(getattr(source_program, "signals", {}))
    if missing:
        raise ValueError(
            "connected signal handles are missing from .smw: "
            + ", ".join(str(handle) for handle in sorted(missing))
        )
    return signums


def _timed_input_words(
    smc: int,
    pin_signums: dict[int, int],
    *,
    hidden_signum: int | None = None,
) -> tuple[int, ...]:
    if smc == 9:
        return (
            pin_signums.get(1, 0),
            pin_signums.get(2, 1),
            pin_signums.get(3, 0),
        )
    if smc in {43, 11, 16, 50, 74, 98}:
        return tuple(signum for _, signum in sorted(pin_signums.items()))
    if smc == 21:
        # Multiple One Shots: the N-in/N-out form rotates I1 behind I2..IN; the stored form omits I1 and ends in a zero.
        if 1 in pin_signums:
            return tuple(
                pin_signums[pin]
                for pin in (*sorted(pin for pin in pin_signums if pin != 1), 1)
            )
        return tuple(signum for _, signum in sorted(pin_signums.items())) + (0,)
    if smc == 409:
        if hidden_signum is None:
            raise ValueError("Logic Wave Pulse requires a hidden signum")
        if 1 not in pin_signums or 2 not in pin_signums:
            raise ValueError("Logic Wave Pulse extraction currently requires I1 and I2")
        return (
            pin_signums[1],
            pin_signums[2],
            pin_signums.get(3, 0),
            hidden_signum,
        )
    raise ValueError(f"unsupported timed digital primitive SmC: {smc}")
