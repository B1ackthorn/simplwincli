from __future__ import annotations

import json
from pathlib import Path
import struct
import zipfile

from jsonschema import Draft202012Validator
import pytest

from simplwin_artifact import diff as artifact_diff
from simplwin_artifact.diff import ArtifactDiffError, compare_lpz
from simplwin_artifact import managed_assembly as ma


ROOT = Path(__file__).resolve().parents[3]
SCHEMA = ROOT / "src/simplwin_artifact/schemas/artifact-diff-v1.schema.json"

_PE_OFFSET = 0x80
_RAW_OFFSET = 0x400
_SECTION_RVA = 0x2000
_CLI_HEADER_BYTES = 72
_METADATA_VERSION = b"v4.0.30319\x00\x00"
_DEFAULT_MVID = bytes(range(0x10, 0x20))
_OTHER_MVID = bytes(range(0x30, 0x40))
_DEFAULT_FILLER = bytes(range(0x40, 0xC0))


def _pad4(payload: bytes) -> bytes:
    return payload + bytes(-len(payload) % 4)


def _tables_stream(
    *,
    heap_sizes: int,
    valid: int,
    module_rows: int,
    mvid_index: int,
    extra_data: bool,
) -> bytes:
    header = struct.pack(
        "<IBBBBQQ", 0, 2, 0, heap_sizes | (0x40 if extra_data else 0), 0, valid, 0
    )
    row_counts = b"".join(
        struct.pack("<I", module_rows if bit == 0 else 1)
        for bit in range(64)
        if valid >> bit & 1
    )
    rows = struct.pack("<I", 0) if extra_data else b""
    if valid & 1:
        string_index = struct.pack("<I" if heap_sizes & 0x01 else "<H", 1)
        guid = "<I" if heap_sizes & 0x02 else "<H"
        rows += struct.pack("<H", 0) + string_index
        rows += struct.pack(guid, mvid_index) + struct.pack(guid, 0)
        rows += struct.pack(guid, 0)
    return _pad4(header + row_counts + rows)


def build_assembly(
    *,
    module_name: str = "SynthModule.dll",
    linker_major: int = 0,
    timestamp: int = 0x5EF00D01,
    mvid: bytes = _DEFAULT_MVID,
    extra_guid: bytes | None = None,
    mvid_index: int = 1,
    filler: bytes = _DEFAULT_FILLER,
    pe32_plus: bool = False,
    wide_indexes: bool = False,
    extra_data: bool = False,
    cli_directory: bool = True,
    directory_count: int = 16,
    section_count: int = 1,
    metadata_signature: int = 0x424A5342,
    valid_tables: int = 0b101,
    module_rows: int = 1,
    guid_heap: bytes | None = None,
    guid_offset_delta: int = 0,
    stream_names: tuple[str, ...] = ("#~", "#Strings", "#GUID", "#Blob"),
) -> bytes:
    heap_sizes = 0x03 if wide_indexes else 0x00
    heap = guid_heap if guid_heap is not None else mvid + (extra_guid or b"")
    payloads = {
        "#~": _tables_stream(
            heap_sizes=heap_sizes,
            valid=valid_tables,
            module_rows=module_rows,
            mvid_index=mvid_index,
            extra_data=extra_data,
        ),
        "#Strings": _pad4(b"\x00" + module_name.encode() + b"\x00"),
        "#GUID": heap,
        "#Blob": _pad4(b"\x00\x03\x20\x01\x01"),
    }
    headers_bytes = sum(8 + ((len(n) + 4) & ~3) for n in stream_names)
    root_head = (
        struct.pack("<IHHII", metadata_signature, 1, 1, 0, len(_METADATA_VERSION))
        + _METADATA_VERSION
        + struct.pack("<HH", 0, len(stream_names))
    )
    cursor = len(root_head) + headers_bytes
    headers = b""
    body = b""
    for name in stream_names:
        payload = payloads[name]
        declared = cursor + (guid_offset_delta if name == "#GUID" else 0)
        headers += struct.pack("<II", declared, len(payload))
        headers += _pad4(name.encode("ascii") + b"\x00")
        body += payload
        cursor += len(payload)
    metadata = root_head + headers + body

    cli = struct.pack(
        "<IHHIIII",
        _CLI_HEADER_BYTES,
        2,
        5,
        _SECTION_RVA + _CLI_HEADER_BYTES,
        len(metadata),
        0x00000001,
        0,
    ) + bytes(48)
    section = _pad4(cli + metadata) + filler
    raw_size = len(section) + -len(section) % 0x200
    section = section + bytes(raw_size - len(section))

    optional_bytes = 240 if pe32_plus else 224
    directory_offset = 112 if pe32_plus else 96
    count_offset = 108 if pe32_plus else 92
    optional = bytearray(optional_bytes)
    optional[2] = linker_major
    struct.pack_into("<H", optional, 0, 0x20B if pe32_plus else 0x10B)
    struct.pack_into("<I", optional, count_offset, directory_count)
    if cli_directory:
        struct.pack_into(
            "<II",
            optional,
            directory_offset + 14 * 8,
            _SECTION_RVA,
            _CLI_HEADER_BYTES,
        )

    coff = struct.pack(
        "<HHIIIHH", 0x014C, section_count, timestamp, 0, 0, optional_bytes, 0x2102
    )
    headers_blob = bytearray(_RAW_OFFSET)
    headers_blob[0:2] = b"MZ"
    struct.pack_into("<I", headers_blob, 0x3C, _PE_OFFSET)
    headers_blob[_PE_OFFSET : _PE_OFFSET + 4] = b"PE\x00\x00"
    headers_blob[_PE_OFFSET + 4 : _PE_OFFSET + 24] = coff
    start = _PE_OFFSET + 24
    headers_blob[start : start + optional_bytes] = optional
    table = start + optional_bytes
    for index in range(section_count):
        header = struct.pack(
            "<8sIIIIIIHHI",
            b".text",
            len(section),
            _SECTION_RVA + index * 0x2000,
            len(section),
            _RAW_OFFSET + index * len(section),
            0,
            0,
            0,
            0,
            0x60000020,
        )
        base = table + index * 40
        headers_blob[base : base + 40] = header
    return bytes(headers_blob) + section * section_count


def _dos_stub_only() -> bytes:
    stub = bytearray(0x100)
    stub[0:2] = b"MZ"
    struct.pack_into("<I", stub, 0x3C, _PE_OFFSET)
    return bytes(stub)


def _classify(before: bytes, after: bytes) -> dict:
    return ma.compare_managed_assemblies(before, after)


def test_a_synthetic_image_binds_both_fields_where_they_actually_live() -> None:
    data = build_assembly()

    facts = ma.parse_managed_assembly(data)

    assert facts.timestamp == 0x5EF00D01
    assert data[facts.timestamp_offset : facts.timestamp_offset + 4] == struct.pack(
        "<I", 0x5EF00D01
    )
    assert data[facts.mvid_offset : facts.mvid_offset + 16] == _DEFAULT_MVID
    assert facts.mvid_index == 1
    assert facts.guid_heap_bytes == 16
    assert facts.regions == ((facts.timestamp_offset, 4), (facts.mvid_offset, 16))


@pytest.mark.parametrize("pe32_plus", [False, True])
@pytest.mark.parametrize("wide_indexes", [False, True])
@pytest.mark.parametrize("extra_data", [False, True])
def test_timestamp_and_mvid_only_is_the_one_classified_delta(
    pe32_plus: bool, wide_indexes: bool, extra_data: bool
) -> None:
    shape = {
        "pe32_plus": pe32_plus,
        "wide_indexes": wide_indexes,
        "extra_data": extra_data,
    }
    before = build_assembly(timestamp=0x11111111, mvid=_DEFAULT_MVID, **shape)
    after = build_assembly(timestamp=0x22222222, mvid=_OTHER_MVID, **shape)

    report = _classify(before, after)

    assert report["status"] == "classified-rebuild-variance-only"
    assert report["parser"] == "managed-assembly/v1"
    assert report["timestamp_changed"] is True
    assert report["mvid_changed"] is True
    assert report["residual_equal"] is True
    assert report["before_residual_sha256"] == report["after_residual_sha256"]
    assert len(before) == len(after)
    differing = [i for i, (x, y) in enumerate(zip(before, after)) if x != y]
    facts = ma.parse_managed_assembly(before)
    covered = set(range(facts.timestamp_offset, facts.timestamp_offset + 4))
    covered |= set(range(facts.mvid_offset, facts.mvid_offset + 16))
    assert set(differing) <= covered


def test_either_field_alone_is_classified_and_equal_bytes_are_identical() -> None:
    base = build_assembly()
    stamp_only = build_assembly(timestamp=0x33333333)
    mvid_only = build_assembly(mvid=_OTHER_MVID)

    assert _classify(base, base)["status"] == "identical"
    stamp = _classify(base, stamp_only)
    mvid = _classify(base, mvid_only)

    assert stamp["status"] == "classified-rebuild-variance-only"
    assert (stamp["timestamp_changed"], stamp["mvid_changed"]) == (True, False)
    assert mvid["status"] == "classified-rebuild-variance-only"
    assert (mvid["timestamp_changed"], mvid["mvid_changed"]) == (False, True)


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param({"filler": _DEFAULT_FILLER[:-1] + b"\xff"}, id="body-byte"),
        pytest.param({"filler": _DEFAULT_FILLER + bytes(0x200)}, id="body-grown"),
        pytest.param({"section_count": 2}, id="extra-section"),
        pytest.param({"directory_count": 15}, id="fewer-directories"),
    ],
)
def test_any_delta_outside_the_two_fields_refuses(mutation: dict) -> None:
    before = build_assembly()
    after = build_assembly(**mutation)

    try:
        report = _classify(before, after)
    except ma.ManagedAssemblyError:
        return
    assert report["status"] == "different"
    assert report["residual_equal"] is False


def test_a_mixed_delta_still_refuses() -> None:
    before = build_assembly()
    after = build_assembly(
        timestamp=0x44444444,
        mvid=_OTHER_MVID,
        filler=_DEFAULT_FILLER[:-1] + b"\xfe",
    )

    report = _classify(before, after)

    assert report["status"] == "different"
    assert report["timestamp_changed"] is True
    assert report["mvid_changed"] is True
    assert report["residual_equal"] is False


def test_a_second_guid_in_the_heap_is_never_masked() -> None:
    before = build_assembly(extra_guid=bytes(16))
    after = build_assembly(extra_guid=b"\x99" * 16)

    report = _classify(before, after)

    assert report["status"] == "different"
    assert report["mvid_changed"] is False
    assert report["residual_equal"] is False


def test_changing_which_guid_the_module_row_selects_refuses() -> None:
    heap = _DEFAULT_MVID + _OTHER_MVID
    before = build_assembly(guid_heap=heap, mvid_index=1)
    after = build_assembly(guid_heap=heap, mvid_index=2)

    report = _classify(before, after)

    assert report["status"] == "different"
    assert report["layout_equal"] is False
    assert report["mvid_changed"] is True


def test_adding_a_guid_to_the_heap_refuses() -> None:
    before = build_assembly()
    after = build_assembly(extra_guid=b"\x77" * 16)

    report = _classify(before, after)

    assert report["status"] == "different"
    assert report["layout_equal"] is False


@pytest.mark.parametrize(
    "mutation, reason",
    [
        pytest.param({"cli_directory": False}, "native", id="native-image"),
        pytest.param({"metadata_signature": 0x42534A42}, "BSJB", id="bad-signature"),
        pytest.param({"valid_tables": 0b100}, "Module table is absent", id="no-module"),
        pytest.param({"module_rows": 2}, "exactly one row", id="two-module-rows"),
        pytest.param({"mvid_index": 0}, "null #GUID index", id="null-mvid"),
        pytest.param({"mvid_index": 2}, "past the #GUID heap", id="mvid-past-heap"),
        pytest.param({"guid_heap": b"\x01" * 24}, "whole GUID count", id="ragged-heap"),
        pytest.param({"guid_heap": b""}, "whole GUID count", id="empty-heap"),
        pytest.param({"section_count": 0}, "section count", id="no-sections"),
        pytest.param(
            {"stream_names": ("#~", "#Strings", "#Blob")}, "#GUID", id="no-guid-stream"
        ),
        pytest.param(
            {"stream_names": ("#Strings", "#GUID", "#Blob")}, "#~", id="no-table-stream"
        ),
        pytest.param(
            {"stream_names": ("#~", "#GUID", "#GUID", "#Blob")},
            "declared twice",
            id="duplicate-guid-stream",
        ),
        pytest.param({"guid_offset_delta": -16}, "overlap", id="guid-over-strings"),
        pytest.param({"guid_offset_delta": -48}, "overlap", id="guid-over-tables"),
    ],
)
def test_malformed_ambiguous_or_native_input_fails_closed(
    mutation: dict, reason: str
) -> None:
    data = build_assembly(**mutation)

    with pytest.raises(ma.ManagedAssemblyError) as excinfo:
        ma.parse_managed_assembly(data)

    assert reason in str(excinfo.value)


@pytest.mark.parametrize(
    "payload, reason",
    [
        pytest.param(b"", "MZ", id="empty"),
        pytest.param(_dos_stub_only(), "PE signature", id="no-pe-signature"),
        pytest.param(b"MZ" + bytes(200), "overlaps the DOS header", id="null-e-lfanew"),
        pytest.param(build_assembly()[:_RAW_OFFSET], "truncated", id="no-section-data"),
        pytest.param(build_assembly()[:0x100], "truncated", id="headers-truncated"),
    ],
)
def test_non_pe_and_truncated_input_fails_closed(payload: bytes, reason: str) -> None:
    with pytest.raises(ma.ManagedAssemblyError) as excinfo:
        ma.parse_managed_assembly(payload)

    assert reason in str(excinfo.value)


def test_an_oversized_input_is_refused_before_parsing() -> None:
    with pytest.raises(ma.ManagedAssemblyError) as excinfo:
        ma.parse_managed_assembly(b"MZ" + bytes(ma.MAX_ASSEMBLY_BYTES))

    assert "size bound" in str(excinfo.value)


def test_a_refused_parse_reaches_the_entry_report_as_unclassified() -> None:
    before = build_assembly()
    native = build_assembly(cli_directory=False, timestamp=0x55555555)

    report = artifact_diff._compare_entry("Module.dll", before, native)

    assert report["status"] == "unclassified"
    assert report["parser"] is None
    assert "managed assembly" in report["reason"]
    assert "native" in report["reason"]


def test_a_managed_exe_is_classified_the_same_way_as_a_dll() -> None:
    before = build_assembly()
    after = build_assembly(timestamp=0x66666666, mvid=_OTHER_MVID)

    report = artifact_diff._compare_entry("SplusManagerApp.exe", before, after)

    assert report["status"] == "classified-rebuild-variance-only"
    assert report["parser"] == "managed-assembly/v1"


def _write_lpz(path: Path, members: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members:
            info = zipfile.ZipInfo(name, date_time=(2026, 8, 13, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            archive.writestr(info, payload)
    return path


def _members(dll: bytes, *, extra: list[tuple[str, bytes]] | None = None) -> list:
    return [
        ("boot.bt", b"[LG_BOOT_DATA]\r\nProgramName=Synth\r\n"),
        ("Module.dll", dll),
        *(extra or []),
    ]


def test_an_lpz_whose_only_delta_is_managed_identity_is_classified(
    tmp_path: Path,
) -> None:
    before = _write_lpz(tmp_path / "a.lpz", _members(build_assembly()))
    after = _write_lpz(
        tmp_path / "b.lpz",
        _members(build_assembly(timestamp=0x77777777, mvid=_OTHER_MVID)),
    )

    report = compare_lpz(before, after)

    Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8"))).validate(report)
    assert report["status"] == "classified-rebuild-variance-only"
    statuses = {item["name"]: item["status"] for item in report["entries"]["reports"]}
    assert statuses["Module.dll"] == "classified-rebuild-variance-only"
    assert statuses["boot.bt"] == "identical"
    assert (
        "managed assembly CLI Module-table MVID"
        in report["claims"]["classified_rebuild_variance"]
    )


@pytest.mark.parametrize(
    "extra_before, extra_after, expected",
    [
        pytest.param([], [("Added.txt", b"x")], "different", id="member-added"),
        pytest.param([("Gone.txt", b"x")], [], "different", id="member-removed"),
        pytest.param(
            [("Other.txt", b"one")],
            [("Other.txt", b"two")],
            "unclassified",
            id="unparsed-member-changed",
        ),
    ],
)
def test_a_package_delta_beside_the_managed_variance_still_refuses(
    tmp_path: Path,
    extra_before: list,
    extra_after: list,
    expected: str,
) -> None:
    before = _write_lpz(
        tmp_path / "a.lpz", _members(build_assembly(), extra=extra_before)
    )
    after = _write_lpz(
        tmp_path / "b.lpz",
        _members(
            build_assembly(timestamp=0x78787878, mvid=_OTHER_MVID), extra=extra_after
        ),
    )

    report = compare_lpz(before, after)

    assert report["status"] == expected


def test_a_reordered_manifest_refuses(tmp_path: Path) -> None:
    members = _members(build_assembly())
    before = _write_lpz(tmp_path / "a.lpz", members)
    after = _write_lpz(tmp_path / "b.lpz", list(reversed(members)))

    report = compare_lpz(before, after)

    assert report["status"] == "different"
    assert report["entries"]["order_changed"] is True


def test_a_managed_member_body_change_inside_an_lpz_refuses(tmp_path: Path) -> None:
    before = _write_lpz(tmp_path / "a.lpz", _members(build_assembly()))
    after = _write_lpz(
        tmp_path / "b.lpz",
        _members(
            build_assembly(
                timestamp=0x79797979,
                mvid=_OTHER_MVID,
                filler=_DEFAULT_FILLER[:-1] + b"\xab",
            )
        ),
    )

    report = compare_lpz(before, after)

    assert report["status"] == "different"


def test_the_adapter_never_lets_a_parse_failure_escape_as_a_value_error() -> None:
    with pytest.raises(ArtifactDiffError):
        artifact_diff._compare_managed_assembly(build_assembly(), b"MZ" + bytes(64))
