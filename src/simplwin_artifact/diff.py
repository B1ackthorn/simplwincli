from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import unicodedata
from typing import Any, Callable
import zipfile
import zlib

from simplwin_fsio import windows_cannot_store

from .byte_offset import first_difference
from .managed_assembly import (
    MANAGED_SUFFIXES,
    ManagedAssemblyError,
    compare_managed_assemblies,
)


REPORT_SCHEMA = "simplwin.artifact-diff/v1"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024
MAX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 512
MAX_COMPRESSION_RATIO = 200
# DEFLATE cannot exceed 1032:1, so a directory record above it misstates a size.
MAX_DEFLATE_RATIO = 1032
# Real compiler output includes small, highly repetitive members. Bound their total expanded size.
MAX_HIGH_RATIO_EXPANDED = 16 * 1024 * 1024
MAX_ENTRY_NAME_BYTES = 1_024
MAX_BOOT_KEYS = 4_096
MAX_BIN_RECORDS = 100_000
MAX_BIN_FIELDS = 1_000_000
MAX_LEADING_METADATA_KEYS = 256
MAX_SIG_ENTRIES = 250_000
MAX_REPORTED_RECORD_CHANGES = 256
_VOLATILE_BOOT_FIELDS = frozenset(
    {"LG_BOOT_DATA/CompileDateTime", "LG_BOOT_DATA/EventSchedBitMask"}
)
_VOLATILE_LEADING_FIELDS = frozenset({"Compiled On"})
_PATH_LEADING_FIELDS = frozenset({"Source File", "Program File"})
_SIG_HEADER = b"[LOGOSSIG001.000]"
_LOCAL_SIGNATURE = b"PK\x03\x04"
_CENTRAL_SIGNATURE = b"PK\x01\x02"
_EOCD_SIGNATURE = b"PK\x05\x06"
_EOCD_FIXED_SIZE = 22
_CENTRAL_FIXED_SIZE = 46
_LOCAL_FIXED_SIZE = 30
_DATA_DESCRIPTOR_FLAG = 0x0008
_ZIP64_EXTRA_ID = 0x0001
_MAX_SUPPORTED_VERSION_NEEDED = 20


class ArtifactDiffError(ValueError):
    """An input archive is unsafe, malformed, or exceeds a hard bound."""


def _digest(payload: bytes) -> str:
    return sha256(payload).hexdigest()


@dataclass(frozen=True)
class ArchiveEntry:
    name: str
    data: bytes
    date_time: tuple[int, int, int, int, int, int]
    compress_type: int
    external_attr: int
    internal_attr: int
    create_system: int
    create_version: int
    extract_version: int
    volume: int
    flag_bits: int
    crc: int
    compress_size: int
    extra_sha256: str
    comment_sha256: str
    compressed_sha256: str

    @property
    def sha256(self) -> str:
        return _digest(self.data)


@dataclass(frozen=True)
class ArchiveSnapshot:
    sha256: str
    bytes: int
    comment_sha256: str
    entries: tuple[ArchiveEntry, ...]


def _safe_name(name: str) -> str:
    if (
        not name
        or "\x00" in name
        or "\\" in name
        or any(ord(character) < 32 for character in name)
        or len(name.encode("utf-8")) > MAX_ENTRY_NAME_BYTES
    ):
        raise ArtifactDiffError("archive entry name is empty or unsafe")
    path = PurePosixPath(name)
    raw_parts = name.split("/")
    if path.is_absolute() or any(part in {"", ".", ".."} for part in raw_parts):
        raise ArtifactDiffError("archive entry path is absolute or traversing")
    if any(":" in part for part in path.parts):
        raise ArtifactDiffError("archive entry path contains a drive/ADS prefix")
    if any(windows_cannot_store(part) for part in raw_parts):
        raise ArtifactDiffError("archive entry name is empty or unsafe")
    return name


def _read_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    if info.file_size > MAX_ENTRY_BYTES:
        raise ArtifactDiffError("archive entry exceeds the 64 MiB limit")
    chunks: list[bytes] = []
    total = 0
    try:
        with archive.open(info, "r") as stream:
            while True:
                chunk = stream.read(min(1024 * 1024, MAX_ENTRY_BYTES - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ENTRY_BYTES:
                    raise ArtifactDiffError("archive entry exceeded its declared bound")
                chunks.append(chunk)
    except (OSError, RuntimeError, zipfile.BadZipFile, zlib.error) as exc:
        raise ArtifactDiffError(f"archive entry failed integrity validation: {type(exc).__name__}") from exc
    if total != info.file_size:
        raise ArtifactDiffError("archive entry size disagrees with its directory record")
    return b"".join(chunks)


def _reject_zip64_extra(extra: bytes, context: str) -> None:
    """ZIP64 extra records can appear even without ZIP64 sentinel sizes."""

    position = 0
    while position < len(extra):
        if position + 4 > len(extra):
            raise ArtifactDiffError(f"LPZ {context} extra field is truncated")
        extra_id, extra_size = struct.unpack_from("<HH", extra, position)
        if position + 4 + extra_size > len(extra):
            raise ArtifactDiffError(f"LPZ {context} extra field size is malformed")
        if extra_id == _ZIP64_EXTRA_ID:
            raise ArtifactDiffError(
                f"LPZ {context} extra field declares ZIP64 extended information, which is not supported"
            )
        position += 4 + extra_size


def _require_canonical_zip_framing(payload: bytes) -> None:
    """Account for every byte zipfile skips; LPZs use contiguous records without ZIP64 or data descriptors."""

    length = len(payload)
    if length < _EOCD_FIXED_SIZE:
        raise ArtifactDiffError("LPZ is too short to contain an End Of Central Directory record")
    eocd_candidates: list[int] = []
    search_at = max(0, length - (_EOCD_FIXED_SIZE + 0xFFFF))
    while True:
        candidate = payload.find(_EOCD_SIGNATURE, search_at)
        if candidate < 0:
            break
        if candidate + _EOCD_FIXED_SIZE <= length:
            candidate_comment_len = struct.unpack_from(
                "<H", payload, candidate + _EOCD_FIXED_SIZE - 2
            )[0]
            if candidate + _EOCD_FIXED_SIZE + candidate_comment_len == length:
                eocd_candidates.append(candidate)
        search_at = candidate + 1
    if not eocd_candidates:
        raise ArtifactDiffError("LPZ has no End Of Central Directory record")
    if len(eocd_candidates) != 1:
        raise ArtifactDiffError("LPZ has ambiguous End Of Central Directory framing")
    eocd_offset = eocd_candidates[0]
    (
        disk_number,
        cd_start_disk,
        entries_this_disk,
        entries_total,
        cd_size,
        cd_offset,
        comment_len,
    ) = struct.unpack_from("<HHHHIIH", payload, eocd_offset + 4)
    if eocd_offset + _EOCD_FIXED_SIZE + comment_len != length:
        raise ArtifactDiffError(
            "LPZ has trailing bytes after its End Of Central Directory record/comment"
        )
    if disk_number != 0 or cd_start_disk != 0 or entries_this_disk != entries_total:
        raise ArtifactDiffError("LPZ multi-disk/spanned archives are not supported")
    if entries_total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        raise ArtifactDiffError("LPZ ZIP64 framing is not supported")
    if entries_total > MAX_ENTRIES:
        raise ArtifactDiffError("LPZ entry count exceeds the supported bound")
    if cd_offset + cd_size != eocd_offset:
        raise ArtifactDiffError(
            "LPZ central directory does not end exactly where its End Of Central Directory record begins"
        )

    central_records: list[
        tuple[int, bytes, int, int, int, int, int, int, int, int, bytes]
    ] = []
    position = cd_offset
    for _ in range(entries_total):
        if (
            position + _CENTRAL_FIXED_SIZE > eocd_offset
            or payload[position : position + 4] != _CENTRAL_SIGNATURE
        ):
            raise ArtifactDiffError("LPZ central directory record has an invalid signature")
        (
            _version_made_by,
            version_needed,
            flag_bits,
            method,
            mod_time,
            mod_date,
            crc32,
            compressed_size,
            uncompressed_size,
            name_len,
            extra_len,
            comment_len_entry,
            disk_number_start,
            _internal_attr,
            _external_attr,
            local_header_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", payload, position + 4)
        if disk_number_start != 0:
            raise ArtifactDiffError("LPZ central directory record disk-start is not supported")
        if (
            compressed_size == 0xFFFFFFFF
            or uncompressed_size == 0xFFFFFFFF
            or local_header_offset == 0xFFFFFFFF
        ):
            raise ArtifactDiffError("LPZ ZIP64 entry framing is not supported")
        if version_needed > _MAX_SUPPORTED_VERSION_NEEDED:
            raise ArtifactDiffError(
                "LPZ central directory record requires an unsupported ZIP feature version"
            )
        record_end = (
            position
            + _CENTRAL_FIXED_SIZE
            + name_len
            + extra_len
            + comment_len_entry
        )
        if record_end > eocd_offset:
            raise ArtifactDiffError("LPZ central directory record extends past the central directory")
        name = payload[position + _CENTRAL_FIXED_SIZE : position + _CENTRAL_FIXED_SIZE + name_len]
        extra_start = position + _CENTRAL_FIXED_SIZE + name_len
        extra = payload[extra_start : extra_start + extra_len]
        _reject_zip64_extra(extra, "central directory")
        central_records.append(
            (
                local_header_offset,
                name,
                flag_bits,
                method,
                crc32,
                compressed_size,
                uncompressed_size,
                version_needed,
                mod_time,
                mod_date,
                extra,
            )
        )
        position = record_end
    if position != eocd_offset:
        raise ArtifactDiffError("LPZ central directory has trailing or unaccounted bytes")

    offset = 0
    for (
        local_header_offset,
        central_name,
        central_flags,
        central_method,
        central_crc,
        central_compressed_size,
        central_uncompressed_size,
        central_version_needed,
        central_mod_time,
        central_mod_date,
        central_extra,
    ) in central_records:
        if local_header_offset != offset:
            raise ArtifactDiffError(
                "LPZ local file record is not contiguous with the previous record"
            )
        if (
            offset + _LOCAL_FIXED_SIZE > cd_offset
            or payload[offset : offset + 4] != _LOCAL_SIGNATURE
        ):
            raise ArtifactDiffError("LPZ local file header has an invalid signature")
        (
            local_version_needed,
            local_flags,
            local_method,
            local_mod_time,
            local_mod_date,
            local_crc,
            local_compressed_size,
            local_uncompressed_size,
            name_len,
            extra_len,
        ) = struct.unpack_from("<HHHHHIIIHH", payload, offset + 4)
        if local_flags & _DATA_DESCRIPTOR_FLAG or central_flags & _DATA_DESCRIPTOR_FLAG:
            raise ArtifactDiffError(
                "LPZ entry uses an unsupported bit-3 data-descriptor local header"
            )
        if local_version_needed > _MAX_SUPPORTED_VERSION_NEEDED:
            raise ArtifactDiffError(
                "LPZ local file header requires an unsupported ZIP feature version"
            )
        if local_compressed_size == 0xFFFFFFFF or local_uncompressed_size == 0xFFFFFFFF:
            raise ArtifactDiffError("LPZ ZIP64 local entry framing is not supported")
        name_start = offset + _LOCAL_FIXED_SIZE
        if name_start + name_len + extra_len > cd_offset:
            raise ArtifactDiffError("LPZ local file header name/extra fields overrun the archive")
        local_name = payload[name_start : name_start + name_len]
        local_extra = payload[name_start + name_len : name_start + name_len + extra_len]
        _reject_zip64_extra(local_extra, "local file header")
        data_start = name_start + name_len + extra_len
        if (
            local_name != central_name
            or local_flags != central_flags
            or local_method != central_method
            or local_crc != central_crc
            or local_compressed_size != central_compressed_size
            or local_uncompressed_size != central_uncompressed_size
            or local_version_needed != central_version_needed
            or local_mod_time != central_mod_time
            or local_mod_date != central_mod_date
            or local_extra != central_extra
        ):
            raise ArtifactDiffError(
                "LPZ local file header disagrees with its central directory record"
            )
        offset = data_start + local_compressed_size
        if offset > cd_offset:
            raise ArtifactDiffError("LPZ local file entry extends past the central directory")
    if offset != cd_offset:
        raise ArtifactDiffError(
            "LPZ has a gap or overlay between the last local record and the central directory"
        )


def _read_regular(path: str | Path, kind: str, limit: int) -> bytes:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink():
        raise ArtifactDiffError(f"{kind} must be a regular non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(candidate, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ArtifactDiffError(f"{kind} must be a readable regular non-symlink file") from exc
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise ArtifactDiffError(f"{kind} must be a regular non-symlink file")
        if details.st_size > limit:
            raise ArtifactDiffError(f"{kind} exceeds the archive limit")
        payload = bytearray()
        while len(payload) <= limit:
            chunk = os.read(descriptor, min(1024 * 1024, limit + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        if len(payload) > limit:
            raise ArtifactDiffError(f"{kind} exceeds the archive limit")
    finally:
        os.close(descriptor)
    return bytes(payload)


def load_lpz(path: str | Path) -> ArchiveSnapshot:
    """Load one LPZ with traversal, collision, quota, and ZIP-bomb defenses."""

    try:
        return _snapshot(_read_regular(path, "LPZ", MAX_ARCHIVE_BYTES))
    except FileNotFoundError as exc:
        raise ArtifactDiffError("LPZ must be a readable regular non-symlink file") from exc


def _snapshot(immutable_payload: bytes) -> ArchiveSnapshot:
    _require_canonical_zip_framing(immutable_payload)
    try:
        archive = zipfile.ZipFile(BytesIO(immutable_payload), "r")
    except (OSError, zipfile.BadZipFile) as exc:
        raise ArtifactDiffError(f"LPZ is not a valid ZIP archive: {type(exc).__name__}") from exc
    with archive:
        infos = archive.infolist()
        if not infos or len(infos) > MAX_ENTRIES:
            raise ArtifactDiffError("LPZ entry count is empty or exceeds 512")
        total = 0
        high_ratio_total = 0
        identities: set[str] = set()
        entries: list[ArchiveEntry] = []
        for info in infos:
            # On Windows, zipfile rewrites a backslash in `filename` to a slash.
            if "\\" in info.orig_filename.partition("\0")[0]:
                raise ArtifactDiffError("archive entry name is empty or unsafe")
            name = _safe_name(info.filename)
            identity = unicodedata.normalize("NFKC", name).casefold()
            if identity in identities:
                raise ArtifactDiffError("LPZ contains duplicate/colliding entry names")
            identities.add(identity)
            if info.is_dir():
                raise ArtifactDiffError("LPZ directory entries are not supported")
            if info.flag_bits & 0x1:
                raise ArtifactDiffError("encrypted LPZ entries are not supported")
            if info.flag_bits & ~0x0806:
                raise ArtifactDiffError("LPZ entry uses unsupported ZIP flags")
            if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                raise ArtifactDiffError("LPZ entry compression method is unsupported")
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                raise ArtifactDiffError("LPZ symlink entries are not supported")
            total += info.file_size
            if total > MAX_TOTAL_UNCOMPRESSED:
                raise ArtifactDiffError("LPZ exceeds the 256 MiB expanded quota")
            if info.file_size and info.compress_size == 0:
                raise ArtifactDiffError("LPZ entry has an impossible compression ratio")
            if info.compress_size:
                ratio = info.file_size / info.compress_size
                if ratio > MAX_DEFLATE_RATIO:
                    raise ArtifactDiffError("LPZ entry has an impossible compression ratio")
                if ratio > MAX_COMPRESSION_RATIO:
                    high_ratio_total += info.file_size
                    if high_ratio_total > MAX_HIGH_RATIO_EXPANDED:
                        raise ArtifactDiffError(
                            "LPZ high-ratio entries exceed the compression-ratio expansion limit"
                        )
            data = _read_entry(archive, info)
            name_len, extra_len = struct.unpack_from("<HH", immutable_payload, info.header_offset + 26)
            start = info.header_offset + _LOCAL_FIXED_SIZE + name_len + extra_len
            entries.append(
                ArchiveEntry(
                    name,
                    data,
                    info.date_time,
                    info.compress_type,
                    info.external_attr,
                    info.internal_attr,
                    info.create_system,
                    info.create_version,
                    info.extract_version,
                    info.volume,
                    info.flag_bits,
                    info.CRC,
                    info.compress_size,
                    _digest(info.extra),
                    _digest(info.comment),
                    _digest(memoryview(immutable_payload)[start : start + info.compress_size]),
                )
            )
        return ArchiveSnapshot(
            _digest(immutable_payload), len(immutable_payload), _digest(archive.comment), tuple(entries)
        )


def _parse_key_values(data: bytes) -> tuple[dict[str, str], tuple[str, ...]]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ArtifactDiffError("boot.bt is not ASCII") from exc
    section = ""
    values: dict[str, str] = {}
    order: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not raw:
            continue
        if raw.startswith("[") and raw.endswith("]"):
            section = raw[1:-1]
            if not section or len(section.encode("ascii")) > 256:
                raise ArtifactDiffError("boot.bt section name is unsupported")
            continue
        if "=" not in raw:
            raise ArtifactDiffError("boot.bt contains an unclassified non-key line")
        key, value = raw.split("=", 1)
        identity = f"{section}/{key}"
        if identity in values:
            raise ArtifactDiffError("boot.bt contains duplicate keys")
        if not key or len(key.encode("ascii")) > 256 or len(values) >= MAX_BOOT_KEYS:
            raise ArtifactDiffError("boot.bt key count or key shape is unsupported")
        values[identity] = value
        order.append(identity)
    return values, tuple(order)


_SOURCE_KEY = "LG_BOOT_DATA/SourceArchive"


def _boot_layout(data: bytes, changed: set[str], one_sided: set[str]) -> bytes:
    section = ""
    output = bytearray()
    previous_ending = b""
    for line in data.splitlines(keepends=True):
        body = line.rstrip(b"\r\n")
        ending = line[len(body):]
        if body.startswith(b"[") and body.endswith(b"]"):
            section = body[1:-1].decode("ascii")
        key, separator, _ = body.partition(b"=")
        identity = f"{section}/{key.decode('ascii')}"
        if separator and identity in one_sided:
            if identity == _SOURCE_KEY and ending != previous_ending:
                output.extend(line)
            continue
        previous_ending = ending
        if separator and identity in changed:
            line = key + b"=" + line[len(body):]
        output.extend(line)
    return bytes(output)


def _valid_stamp(key: str, value: str | None) -> bool:
    if value is None:
        return False
    if key.endswith("/CompileDateTime"):
        try:
            datetime.strptime(value, "%m/%d/%Y %I:%M %p")
            return True
        except ValueError:
            return False
    return value.isdecimal() and len(value.lstrip("0")) <= 5 and int(value.lstrip("0") or "0") <= 0xFFFF


def _compare_boot(before: bytes, after: bytes, source_name: str | None = None) -> dict[str, Any]:
    left, left_order = _parse_key_values(before)
    right, right_order = _parse_key_values(after)
    one_sided = set(left) ^ set(right)
    changed = {key for key in left.keys() | right.keys() if left.get(key) != right.get(key)}
    fields = {}
    for key in sorted(changed):
        if key in _VOLATILE_BOOT_FIELDS:
            valid = _valid_stamp(key, left.get(key)) and _valid_stamp(key, right.get(key))
            fields[key] = "stamp" if valid else "unclassified"
        elif key == _SOURCE_KEY and source_name and key in one_sided:
            declared = left.get(key, right.get(key))
            fields[key] = "source-archive" if declared == source_name else "content"
        else:
            fields[key] = "content"
    common_order_changed = [k for k in left_order if k in right] != [k for k in right_order if k in left]
    left_layout = _boot_layout(before, changed, one_sided)
    right_layout = _boot_layout(after, changed, one_sided)
    layout_changed = left_layout != right_layout
    if "unclassified" in fields.values() or (layout_changed and not common_order_changed):
        status = "unclassified"
    elif common_order_changed or "content" in fields.values():
        status = "different"
    elif "source-archive" in fields.values():
        status = "source-archive"
    elif fields:
        status = "classified-rebuild-variance-only"
    else:
        status = "identical"
    stable = [key for key, verdict in fields.items() if verdict == "content"]
    return {
        "status": status,
        "parser": "boot-key-values/v1",
        "field_verdicts": fields,
        "serialization_changed": layout_changed,
        **({"layout_difference_offset": first_difference(left_layout, right_layout)} if layout_changed else {}),
        "stable_changed_fields": stable[:MAX_BOOT_KEYS],
        "stable_changed_field_count": len(stable),
        "stable_changed_fields_truncated": len(stable) > MAX_BOOT_KEYS,
        "volatile_changed_fields": [key for key, verdict in fields.items() if verdict == "stamp"],
        "key_order_changed": left_order != right_order,
    }


@dataclass(frozen=True)
class _BinField:
    type_id: int
    payload: bytes


@dataclass(frozen=True)
class _BinRecord:
    index: int
    kind: int
    size: int
    fields: tuple[_BinField, ...]
    extra1: bytes
    extra2: bytes
    raw: bytes

    @property
    def name(self) -> str:
        field = next((item for item in self.fields if item.type_id == 4), None)
        if field is None:
            return ""
        try:
            return field.payload.decode("utf-16le")
        except UnicodeDecodeError as exc:
            raise ArtifactDiffError("BIN record name is invalid UTF-16LE") from exc


def _parse_bin(data: bytes) -> tuple[_BinRecord, ...]:
    records: list[_BinRecord] = []
    field_count = 0
    offset = 0
    while offset < len(data):
        if offset + 16 > len(data):
            raise ArtifactDiffError("BIN has a truncated record envelope")
        size, kind, extra2_offset, field_end_offset = struct.unpack_from(
            "<IiII", data, offset
        )
        if size < 16 or not (16 <= field_end_offset <= extra2_offset <= size):
            raise ArtifactDiffError("BIN record offsets are malformed")
        if offset + size > len(data):
            raise ArtifactDiffError("BIN record extends past EOF")
        fields: list[_BinField] = []
        position = offset + 16
        field_end = offset + field_end_offset
        while position < field_end:
            if position + 4 > field_end:
                raise ArtifactDiffError("BIN field envelope is truncated")
            item_size, type_id = struct.unpack_from("<HH", data, position)
            total_size = item_size + 2
            if item_size < 2 or position + total_size > field_end:
                raise ArtifactDiffError("BIN field size is malformed")
            fields.append(
                _BinField(type_id, data[position + 4 : position + total_size])
            )
            field_count += 1
            if field_count > MAX_BIN_FIELDS:
                raise ArtifactDiffError("BIN field count exceeds the supported bound")
            position += total_size
        raw = data[offset : offset + size]
        records.append(
            _BinRecord(
                len(records),
                kind,
                size,
                tuple(fields),
                data[offset + field_end_offset : offset + extra2_offset],
                data[offset + extra2_offset : offset + size],
                raw,
            )
        )
        if len(records) > MAX_BIN_RECORDS:
            raise ArtifactDiffError("BIN record count exceeds the supported bound")
        offset += size
    if not records:
        raise ArtifactDiffError("BIN contains no records")
    return tuple(records)


def _leading_facts(record: _BinRecord) -> tuple[dict[str, str], bytes, str]:
    if record.kind != 31 or record.name != "LeadingREM":
        raise ArtifactDiffError("BIN first record is not a recognized LeadingREM")
    metadata_fields = [item for item in record.fields if item.type_id == 3]
    if len(metadata_fields) != 1:
        raise ArtifactDiffError("LeadingREM metadata field count is unsupported")
    try:
        text = metadata_fields[0].payload.decode("utf-16le")
    except UnicodeDecodeError as exc:
        raise ArtifactDiffError("LeadingREM metadata is invalid UTF-16LE") from exc
    metadata: dict[str, str] = {}
    for line in text.splitlines():
        if not line:
            continue
        if ":" not in line:
            raise ArtifactDiffError("LeadingREM contains an unclassified metadata line")
        key, value = line.split(":", 1)
        key = key.strip()
        if key in metadata:
            raise ArtifactDiffError("LeadingREM contains duplicate metadata keys")
        if (
            not key
            or len(key.encode("utf-8")) > 256
            or len(metadata) >= MAX_LEADING_METADATA_KEYS
        ):
            raise ArtifactDiffError("LeadingREM metadata count or key shape is unsupported")
        metadata[key] = value.strip()
    structure = {
        "kind": record.kind,
        "size_without_metadata": record.size - len(metadata_fields[0].payload),
        "fields": [
            {"type": field.type_id, "sha256": "<metadata>" if field.type_id == 3 else _digest(field.payload)}
            for field in record.fields
        ],
        "extra1_sha256": _digest(record.extra1),
        "extra2_sha256": _digest(record.extra2),
    }
    return metadata, metadata_fields[0].payload, _digest(repr(structure).encode())


def _normalize_leading_values(payload: bytes, keys: set[str]) -> bytes:
    text = payload.decode("utf-16le")
    output: list[str] = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body) :]
        if ":" not in body:
            output.append(line)
            continue
        colon = body.index(":")
        key = body[:colon].strip()
        if key not in keys:
            output.append(line)
            continue
        value_region = body[colon + 1 :]
        leading = value_region[: len(value_region) - len(value_region.lstrip())]
        trailing = value_region[len(value_region.rstrip()) :]
        output.append(
            body[: colon + 1]
            + leading
            + "<normalized>"
            + trailing
            + ending
        )
    return "".join(output).encode("utf-16le")


def _changed_record_facts(
    left: tuple[_BinRecord, ...], right: tuple[_BinRecord, ...]
) -> tuple[list[dict[str, Any]], int]:
    changes: list[dict[str, Any]] = []
    total = 0
    for index in range(max(len(left), len(right))):
        first = left[index] if index < len(left) else None
        second = right[index] if index < len(right) else None
        if first is not None and second is not None and first.raw == second.raw:
            continue
        total += 1
        if len(changes) >= MAX_REPORTED_RECORD_CHANGES:
            continue
        row: dict[str, Any] = {"index": index}
        for label, record in (("before", first), ("after", second)):
            row[label] = (
                None
                if record is None
                else {
                    "kind": record.kind,
                    "name_sha256": _digest(record.name.encode("utf-8")),
                    "bytes": record.size,
                    "sha256": _digest(record.raw),
                }
            )
        changes.append(row)
    return changes, total


def _compare_header(left: _BinRecord, right: _BinRecord) -> dict[str, Any]:
    left_metadata, left_payload, left_structure = _leading_facts(left)
    right_metadata, right_payload, right_structure = _leading_facts(right)
    metadata_keys = sorted(set(left_metadata) | set(right_metadata))
    changed = [
        key for key in metadata_keys if left_metadata.get(key) != right_metadata.get(key)
    ]
    volatile = [key for key in changed if key in _VOLATILE_LEADING_FIELDS]
    for key in volatile:
        first, second = left_metadata.get(key), right_metadata.get(key)
        if first is None or second is None:
            raise ArtifactDiffError("LeadingREM volatile field presence changed")
        try:
            datetime.strptime(first, "%m/%d/%Y %I:%M %p")
            datetime.strptime(second, "%m/%d/%Y %I:%M %p")
        except ValueError as exc:
            raise ArtifactDiffError("LeadingREM Compiled On is malformed") from exc
    paths = [key for key in changed if key in _PATH_LEADING_FIELDS]
    for key in paths:
        first, second = left_metadata.get(key), right_metadata.get(key)
        if (
            first is None
            or second is None
            or not first
            or not second
            or len(first.encode("utf-8")) > 4096
            or len(second.encode("utf-8")) > 4096
        ):
            raise ArtifactDiffError("LeadingREM path metadata is malformed")
    stable = [
        key
        for key in changed
        if key not in _VOLATILE_LEADING_FIELDS | _PATH_LEADING_FIELDS
    ]
    structure_equal = left_structure == right_structure
    normalized_keys = set(volatile) | set(paths)
    if normalized_keys and not stable and _normalize_leading_values(
        left_payload, normalized_keys
    ) != _normalize_leading_values(right_payload, normalized_keys):
        raise ArtifactDiffError("LeadingREM contains additional unclassified serialization changes")
    if (
        structure_equal
        and not stable
        and not normalized_keys
        and left.raw != right.raw
    ):
        raise ArtifactDiffError("LeadingREM changed outside classified fields")
    if not structure_equal or stable:
        status = "different"
    elif volatile or paths:
        status = "classified-rebuild-variance-only"
    else:
        status = "identical"
    return {
        "header_status": status,
        "leading_structure_equal": structure_equal,
        "stable_metadata_changed_fields": stable,
        "volatile_metadata_changed_fields": volatile,
        "path_metadata_changed_fields": paths,
    }


def _compare_bin(before: bytes, after: bytes) -> dict[str, Any]:
    left = _parse_bin(before)
    right = left if before == after else _parse_bin(after)
    left_core, right_core = before[left[0].size:], after[right[0].size:]
    executable_equal = left_core == right_core
    changed_records, changed_record_count = ([], 0) if executable_equal else _changed_record_facts(left[1:], right[1:])
    try:
        header = _compare_header(left[0], right[0])
    except ArtifactDiffError as exc:
        header = {"header_status": "unclassified", "reason": str(exc)}
    status = header["header_status"]
    if not executable_equal and status != "unclassified":
        status = "different"
    return {
        **header,
        "status": status,
        "parser": "bin-records/v1",
        "core_status": "identical" if executable_equal else "different",
        "executable_core_equal": executable_equal,
        **({} if executable_equal else {"core_difference_offset": first_difference(left_core, right_core)}),
        "before_executable_record_count": len(left) - 1,
        "after_executable_record_count": len(right) - 1,
        "before_executable_sha256": _digest(left_core),
        "after_executable_sha256": _digest(right_core),
        "changed_record_count": changed_record_count,
        "changed_records_truncated": changed_record_count > len(changed_records),
        "changed_records": changed_records,
    }


def _parse_sig(data: bytes) -> tuple[tuple[Any, ...], ...]:
    if not data.startswith(_SIG_HEADER):
        raise ArtifactDiffError("SIG header is unsupported")
    entries: list[tuple[Any, ...]] = []
    offset = len(_SIG_HEADER)
    while offset < len(data):
        if offset + 2 > len(data):
            raise ArtifactDiffError("SIG has a ragged length prefix")
        size = struct.unpack_from("<H", data, offset)[0]
        if size < 8 or offset + size > len(data) or (size - 8) % 2:
            raise ArtifactDiffError("SIG entry length is malformed")
        trailer = offset + size - 6
        try:
            name = data[offset + 2 : trailer].decode("utf-16le")
        except UnicodeDecodeError as exc:
            raise ArtifactDiffError("SIG name is invalid UTF-16LE") from exc
        address_low, address_high, marker = struct.unpack_from("<HHH", data, trailer)
        entries.append((_digest(name.encode("utf-8")), address_low, address_high, marker))
        if len(entries) > MAX_SIG_ENTRIES:
            raise ArtifactDiffError("SIG entry count exceeds the supported bound")
        offset += size
    return tuple(entries)


def _parse_rte(data: bytes) -> tuple[tuple[int, int], int, str]:
    if len(data) < 8 or (len(data) - 8) % 6:
        raise ArtifactDiffError("RTE length is malformed")
    header = struct.unpack_from("<II", data, 0)
    return header, (len(data) - 8) // 6, _digest(data[8:])


def _parse_cdm(data: bytes) -> tuple[int, str]:
    if len(data) % 8:
        raise ArtifactDiffError("CDM length is malformed")
    return len(data) // 8, _digest(data)


def _compare_table(
    before: bytes,
    after: bytes,
    *,
    parser: Callable[[bytes], object],
    parser_name: str,
) -> dict[str, Any]:
    left = parser(before)
    right = parser(after)
    if left == right and before != after:
        raise ArtifactDiffError(f"{parser_name} changed outside its parsed semantics")
    return {
        "status": "identical" if left == right else "different",
        "parser": parser_name,
        "before_sha256": _digest(repr(left).encode()),
        "after_sha256": _digest(repr(right).encode()),
    }


def _compare_managed_assembly(before: bytes, after: bytes, boot_module: str | None = None) -> dict[str, Any]:
    try:
        return compare_managed_assemblies(before, after, boot_module=boot_module)
    except ManagedAssemblyError as exc:
        raise ArtifactDiffError(f"managed assembly: {exc}") from exc


def _compare_entry(
    name: str, before: bytes, after: bytes, *, boot_module: str | None = None, source_name: str | None = None
) -> dict[str, Any]:
    if before == after and not name.casefold().endswith(".bin"):
        return {"name": name, "status": "identical", "parser": "exact-bytes"}
    lower = name.casefold()
    try:
        if lower.endswith(MANAGED_SUFFIXES):
            result = _compare_managed_assembly(before, after, boot_module)
        elif lower == "boot.bt":
            result = _compare_boot(before, after, source_name)
        elif lower.endswith(".bin"):
            result = _compare_bin(before, after)
        elif lower.endswith(".sig"):
            result = _compare_table(before, after, parser=_parse_sig, parser_name="sig-table/v1")
        elif lower.endswith(".rte"):
            result = _compare_table(before, after, parser=_parse_rte, parser_name="rte-table/v1")
        elif lower.endswith(".cdm"):
            result = _compare_table(before, after, parser=_parse_cdm, parser_name="cdm-table/v1")
        elif lower.endswith("_archive.zip"):
            result = _compare_source_archive(before, after)
        else:
            raise ArtifactDiffError("no parser for changed member")
    except ArtifactDiffError as exc:
        result = {
            "status": "unclassified",
            "parser": None,
            "reason": str(exc),
            "before_sha256": _digest(before),
            "after_sha256": _digest(after),
        }
    if before != after:
        result["difference_offset"] = first_difference(before, after)
    elif result["status"] == "unclassified" and "core_status" in result:
        result["status"] = "identical"
    elif result["status"] == "unclassified":
        return {"name": name, "status": "identical", "parser": "exact-bytes"}
    return {"name": name, **result}


def _structure_changes(first: ArchiveEntry, second: ArchiveEntry) -> list[str]:
    fields = [
        key for key in (
            "compress_type", "external_attr", "internal_attr", "create_system", "create_version",
            "extract_version", "volume", "flag_bits", "extra_sha256", "comment_sha256",
        ) if getattr(first, key) != getattr(second, key)
    ]
    if first.data == second.data and first.compressed_sha256 != second.compressed_sha256:
        fields.append("compressed_data")
    return fields


def _compare_source_archive(before: bytes, after: bytes) -> dict[str, Any]:
    first, second = _snapshot(before), _snapshot(after)
    left = {item.name: item for item in first.entries}
    right = {item.name: item for item in second.entries}
    common = sorted(set(left) & set(right))
    changed = [name for name in common if left[name].data != right[name].data]
    stamped = [name for name in common if left[name].date_time != right[name].date_time]
    structural = {}
    for name in common:
        changes = _structure_changes(left[name], right[name])
        if changes:
            structural[name] = changes
    order_changed = list(left) != list(right)
    comment_changed = first.comment_sha256 != second.comment_sha256
    different = (
        set(left) != set(right)
        or bool(changed)
        or order_changed or comment_changed or bool(structural)
    )
    if not different and not stamped:
        raise ArtifactDiffError("source archive changed outside its members and their stamps")
    return {
        "status": "different" if different else "classified-rebuild-variance-only",
        "parser": "source-archive/v1",
        "added_members": sorted(set(right) - set(left)),
        "removed_members": sorted(set(left) - set(right)),
        "changed_members": changed,
        "changed_member_offsets": {name: first_difference(left[name].data, right[name].data) for name in changed},
        "changed_member_fields": structural,
        "order_changed": order_changed,
        "comment_changed": comment_changed,
        "timestamp_changed_members": stamped,
        "before_sha256": _digest(before),
        "after_sha256": _digest(after),
    }


def compare_lpz(before_path: str | Path, after_path: str | Path) -> dict[str, Any]:
    from .verdict import compare_packages

    return compare_packages(before_path, after_path)
