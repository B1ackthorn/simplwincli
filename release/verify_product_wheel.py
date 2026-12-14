#!/usr/bin/env python3

from __future__ import annotations

import argparse
import ast
from contextlib import contextmanager
import json
import os
import re
from pathlib import Path, PurePosixPath
import stat
import struct
from typing import BinaryIO, Iterator
import unicodedata
import zipfile

try:
    from .product_boundary import (
        ALLOWED_PACKAGE_ROOTS,
        ALLOWED_TOP_LEVEL_FILES,
        FORBIDDEN_BINARY_PREFIXES,
        FORBIDDEN_METADATA_SUBSTRINGS,
        FORBIDDEN_NAMES,
        FORBIDDEN_PARTS,
        FORBIDDEN_PATH_LEAK_PATTERN,
        FORBIDDEN_PATHS,
        FORBIDDEN_PRODUCT_REGISTRY_TEXT_MARKERS,
        forbidden_python_markers,
        FORBIDDEN_SUFFIXES,
        MAX_METADATA_BYTES,
        MAX_PYTHON_SOURCE_BYTES,
        MAX_WHEEL_ARCHIVE_BYTES,
        MAX_WHEEL_CENTRAL_DIRECTORY_BYTES,
        MAX_WHEEL_MEMBER_NAME_BYTES,
        MAX_WHEEL_MEMBER_BYTES,
        MAX_WHEEL_MEMBERS,
        MAX_WHEEL_TOTAL_BYTES,
        PRODUCT_CAPABILITY_PROVIDERS,
        REQUIRED_NATIVE_CONTRACTS,
        WINDOWS_RESERVED_BASENAMES,
    )
except ImportError:
    from product_boundary import (
        ALLOWED_PACKAGE_ROOTS,
        ALLOWED_TOP_LEVEL_FILES,
        FORBIDDEN_BINARY_PREFIXES,
        FORBIDDEN_METADATA_SUBSTRINGS,
        FORBIDDEN_NAMES,
        FORBIDDEN_PARTS,
        FORBIDDEN_PATH_LEAK_PATTERN,
        FORBIDDEN_PATHS,
        FORBIDDEN_PRODUCT_REGISTRY_TEXT_MARKERS,
        forbidden_python_markers,
        FORBIDDEN_SUFFIXES,
        MAX_METADATA_BYTES,
        MAX_PYTHON_SOURCE_BYTES,
        MAX_WHEEL_ARCHIVE_BYTES,
        MAX_WHEEL_CENTRAL_DIRECTORY_BYTES,
        MAX_WHEEL_MEMBER_NAME_BYTES,
        MAX_WHEEL_MEMBER_BYTES,
        MAX_WHEEL_MEMBERS,
        MAX_WHEEL_TOTAL_BYTES,
        PRODUCT_CAPABILITY_PROVIDERS,
        REQUIRED_NATIVE_CONTRACTS,
        WINDOWS_RESERVED_BASENAMES,
    )


_EOCD = struct.Struct("<4s4H2LH")


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int]:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)


def _unsafe_component(part: str) -> bool:
    stem = part.split(".", 1)[0].casefold()
    return (
        not part
        or part in {".", ".."}
        or ":" in part
        or part.rstrip(" .") != part
        or any(ord(character) < 32 for character in part)
        or stem in WINDOWS_RESERVED_BASENAMES
    )


@contextmanager
def _stable_wheel_file(path: Path) -> Iterator[tuple[BinaryIO, os.stat_result]]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError("wheel cannot be opened safely") from exc
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("wheel must be a regular non-symlink .whl file")
        if before.st_size > MAX_WHEEL_ARCHIVE_BYTES:
            raise ValueError("wheel exceeds compressed archive byte limit")
        yield source, before
        after = os.fstat(source.fileno())
        if _file_identity(before) != _file_identity(after):
            raise ValueError("wheel changed while being verified")


def _validate_zip_envelope(source: BinaryIO, size: int) -> int:
    """Bound central-directory allocation before `zipfile` parses the wheel."""

    if size < _EOCD.size:
        raise ValueError("wheel ZIP envelope is truncated")
    tail_size = min(size, _EOCD.size + 65_535)
    source.seek(size - tail_size)
    tail = source.read(tail_size)
    offset = tail.rfind(b"PK\x05\x06")
    if offset < 0 or offset + _EOCD.size > len(tail):
        raise ValueError("wheel ZIP end record is absent")
    (
        signature,
        disk_number,
        central_disk,
        disk_entries,
        total_entries,
        central_size,
        central_offset,
        comment_size,
    ) = _EOCD.unpack_from(tail, offset)
    if signature != b"PK\x05\x06" or offset + _EOCD.size + comment_size != len(tail):
        raise ValueError("wheel ZIP end record is inconsistent")
    if disk_number != 0 or central_disk != 0 or disk_entries != total_entries:
        raise ValueError("multi-disk wheel ZIP is not allowed")
    if total_entries == 0xFFFF or central_size == 0xFFFFFFFF or central_offset == 0xFFFFFFFF:
        raise ValueError("ZIP64 wheel envelope is not allowed")
    if total_entries > MAX_WHEEL_MEMBERS:
        raise ValueError("wheel exceeds member limit before archive parsing")
    if central_size > MAX_WHEEL_CENTRAL_DIRECTORY_BYTES:
        raise ValueError("wheel central directory exceeds byte limit")
    absolute_eocd = size - tail_size + offset
    if central_offset + central_size != absolute_eocd:
        raise ValueError("wheel ZIP contains a prefix, gap, or inconsistent directory")
    source.seek(0)
    if source.read(4) != b"PK\x03\x04":
        raise ValueError("wheel ZIP does not begin with a local file header")
    source.seek(0)
    return total_entries


@contextmanager
def _validated_archive(path: Path) -> Iterator[zipfile.ZipFile]:
    with _stable_wheel_file(path) as (source, metadata):
        expected_entries = _validate_zip_envelope(source, metadata.st_size)
        try:
            archive = zipfile.ZipFile(source)
        except (
            zipfile.BadZipFile,
            UnicodeDecodeError,
            struct.error,
            OverflowError,
            OSError,
            EOFError,
        ) as exc:
            raise ValueError("wheel ZIP framing is invalid") from exc
        with archive:
            if len(archive.infolist()) != expected_entries:
                raise ValueError("wheel ZIP entry count disagrees with its end record")
            yield archive


def _read_member(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    maximum: int,
    findings: list[str],
) -> bytes | None:
    if info.file_size > maximum:
        findings.append(f"wheel member exceeds bounded read limit: {info.filename}")
        return None
    try:
        # The central directory can understate expanded size; a sentinel byte bounds the read.
        with archive.open(info, "r") as source:
            data = source.read(maximum + 1)
    except (EOFError, NotImplementedError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
        findings.append(f"wheel member cannot be read: {info.filename}: {type(exc).__name__}")
        return None
    if len(data) > maximum:
        findings.append(f"wheel member exceeds bounded read limit: {info.filename}")
        return None
    return data


_TABLE_NAMES = {
    "device_cues.json", "symlib.tio", "symlib2.tio", "iodev.tio",
    "logosins.cfg", "logosouts.cfg", "logosparm.cfg", "rlcpparm.cfg",
}
_DATASET_KEYS = (
    {"source_release", "generation_columns", "symbol_count", "symbols"},
    {"source_release", "block_counts", "arrays", "blocks"},
    {"generated_from", "vocabulary", "cross_file", "methods"},
)
_KEY = re.compile(rb"""["']([a-z_]+)["']\s*:""")
_TABLE_PROVENANCE = re.compile(
    rb"""["'](?:_cresdb|_device_db|_libver)["']\s*:\s*["'][^"']+["']"""
    rb"""|["'](?:schema|schema_version)["']\s*:\s*["'](?:simplwin\.(?:symbol-library|device-library|device-name-index)/v[0-9]+|crestron-param-elab-index/[0-9]+)["']"""
    rb"""|["']derived_from["']\s*:\s*["']crestron-database-text-definitions["']""",
    re.I,
)
_CUE_LIST = re.compile(rb"""["'](digital|analog|serial)(?:_out)?["']\s*:\s*\[""", re.I)
_CUE_VALUE = re.compile(rb"""["'](?:digital|analog|serial)(?:_out)?["']\s*:\s*\[\s*["'][^"']""", re.I)
_TABLE_BLOCK = re.compile(rb"\[BEGIN\]\s+(?:[^\r\n]*\r?\n\s*)?ObjTp=(?:Symbol|IoDevice|FSgntr)\b", re.I)


def _vendor_table(data: bytes) -> bool:
    # Serialized tables can be nested in source strings and non-JSON resources.
    text = data.replace(b"\x00", b"").replace(b'\\"', b'"').replace(b"\\'", b"'")
    if _TABLE_PROVENANCE.search(text) or _TABLE_BLOCK.search(text):
        return True
    if _CUE_VALUE.search(text) and len({m.lower() for m in _CUE_LIST.findall(text)}) == 3:
        return True
    if b"source_release" in text or b"generated_from" in text:
        keys = {key.decode("ascii") for key in _KEY.findall(text)}
        return any(shape <= keys for shape in _DATASET_KEYS)
    return False


def _embedded_table(source: bytes) -> bool:
    try:
        tree = ast.parse(source)
    except (ValueError, SyntaxError, RecursionError):
        return _vendor_table(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            value = node.value
            if _vendor_table(value.encode("utf-8", "surrogatepass") if isinstance(value, str) else value):
                return True
        if isinstance(node, ast.Dict):
            try:
                value = ast.literal_eval(node)
            except (ValueError, TypeError, RecursionError):
                continue
            if _vendor_table(repr(value).encode("utf-8", "backslashreplace")):
                return True
    return False


def verify(path: Path) -> dict[str, object]:
    if path.is_symlink() or not path.is_file() or path.suffix != ".whl":
        raise ValueError("wheel must be a regular non-symlink .whl file")
    findings: list[str] = []
    product_registry: dict[str, object] | None = None
    product_registry_raw: bytes | None = None
    metadata_text: str | None = None
    with _validated_archive(path) as archive:
        infos = archive.infolist()
        names = [info.filename for info in infos]
        if len(infos) > MAX_WHEEL_MEMBERS:
            findings.append(f"wheel exceeds member limit ({len(infos)} > {MAX_WHEEL_MEMBERS})")
        total_bytes = sum(info.file_size for info in infos)
        if total_bytes > MAX_WHEEL_TOTAL_BYTES:
            findings.append(
                f"wheel exceeds uncompressed byte limit ({total_bytes} > {MAX_WHEEL_TOTAL_BYTES})"
            )
        if any(info.file_size > MAX_WHEEL_MEMBER_BYTES for info in infos):
            findings.append("wheel contains an oversized member")
        if any(
            len(info.filename.encode("utf-8", "surrogatepass"))
            > MAX_WHEEL_MEMBER_NAME_BYTES
            for info in infos
        ):
            findings.append("wheel contains an oversized member name")
        if len(names) != len(set(names)):
            findings.append("duplicate wheel member names")
        normalized_names = [unicodedata.normalize("NFC", name).casefold() for name in names]
        if len(normalized_names) != len(set(normalized_names)):
            findings.append("case/Unicode-colliding wheel member names")

        dist_info_roots = {
            PurePosixPath(name).parts[0]
            for name in names
            if PurePosixPath(name).parts
            and PurePosixPath(name).parts[0].casefold().endswith(".dist-info")
        }
        if len(dist_info_roots) != 1:
            findings.append("wheel must contain exactly one dist-info root")
        elif not next(iter(dist_info_roots)).casefold().startswith("simplwincli-"):
            findings.append("wheel dist-info root does not belong to simplwincli")

        metadata_members = [
            info
            for info in infos
            if PurePosixPath(info.filename).name == "METADATA"
            and PurePosixPath(info.filename).parts
            and PurePosixPath(info.filename).parts[0] in dist_info_roots
        ]
        if len(metadata_members) > 1:
            findings.append(
                "multiple dist-info METADATA members present "
                "(a second clean copy could mask a forbidden one): "
                f"{sorted(info.filename for info in metadata_members)}"
            )
        elif metadata_members:
            data = _read_member(
                archive,
                metadata_members[0],
                maximum=MAX_METADATA_BYTES,
                findings=findings,
            )
            if data is not None:
                metadata_text = data.decode("utf-8", "replace")
        for missing in sorted(REQUIRED_NATIVE_CONTRACTS - set(names)):
            findings.append(f"required native contract is absent: {missing}")
        for info in infos:
            raw_name = info.filename
            member = PurePosixPath(raw_name)
            canonical_name = member.as_posix() + ("/" if info.is_dir() else "")
            if (
                not raw_name
                or "\\" in raw_name
                or "\x00" in raw_name
                or member.is_absolute()
                or raw_name != canonical_name
                or any(_unsafe_component(part) for part in member.parts)
            ):
                findings.append(f"unsafe member path: {raw_name}")
                continue
            root = member.parts[0]
            if not (
                root in ALLOWED_PACKAGE_ROOTS
                or raw_name in ALLOWED_TOP_LEVEL_FILES
                or root in dist_info_roots
            ):
                findings.append(f"unexpected top-level product member: {raw_name}")
            unix_mode = info.external_attr >> 16
            member_type = stat.S_IFMT(unix_mode)
            if info.is_dir() and member_type not in {0, stat.S_IFDIR}:
                findings.append(f"unexpected wheel member type: {raw_name}")
            elif not info.is_dir() and member_type not in {0, stat.S_IFREG}:
                findings.append(f"unexpected wheel member type: {raw_name}")
            if info.flag_bits & 0x1:
                findings.append(f"encrypted wheel member is not allowed: {raw_name}")
            if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                findings.append(f"unexpected wheel compression method: {raw_name}")
            folded_parts = {part.casefold() for part in member.parts}
            if folded_parts & FORBIDDEN_PARTS:
                findings.append(f"oracle/test package present: {raw_name}")
            if member.name.casefold() in FORBIDDEN_NAMES:
                findings.append(f"oracle transport present: {raw_name}")
            if member.as_posix().casefold() in FORBIDDEN_PATHS:
                findings.append(f"quarantined reference-assisted module present: {raw_name}")
            if member.name.casefold().startswith("test_"):
                findings.append(f"test module present: {raw_name}")
            if member.name.casefold().endswith(FORBIDDEN_SUFFIXES):
                findings.append(f"proprietary executable/package payload present: {raw_name}")
            if info.is_dir() or total_bytes > MAX_WHEEL_TOTAL_BYTES:
                continue
            is_registry = raw_name == "simplwin_controller/data/product_registry.json"
            is_readme = member.name.casefold() == "readme.md"
            is_python = member.suffix.casefold() == ".py"
            maximum = MAX_WHEEL_MEMBER_BYTES
            if is_python:
                maximum = min(maximum, MAX_PYTHON_SOURCE_BYTES)
            elif is_registry or is_readme:
                maximum = min(maximum, MAX_METADATA_BYTES)
            data = _read_member(archive, info, maximum=maximum, findings=findings)
            if data is None:
                continue
            known_table = member.name.casefold() in _TABLE_NAMES
            if known_table or (_vendor_table(data) and (not is_python or _embedded_table(data))):
                findings.append(f"vendor-derived table present: {raw_name}")
            if data.startswith(FORBIDDEN_BINARY_PREFIXES):
                findings.append(f"renamed executable/archive payload present: {raw_name}")
            if is_readme:
                folded_readme = data.decode("utf-8", "replace").casefold()
                for substring in FORBIDDEN_METADATA_SUBSTRINGS:
                    if substring in folded_readme:
                        findings.append(f"wheel METADATA/README advertises forbidden text: {substring!r}")
            if is_registry:
                product_registry_raw = data
                try:
                    value = json.loads(data)
                except (json.JSONDecodeError, RecursionError, UnicodeDecodeError):
                    findings.append("packaged product registry is invalid JSON")
                else:
                    if isinstance(value, dict):
                        product_registry = value
                    else:
                        findings.append("packaged product registry must be an object")
            if is_python:
                for marker in forbidden_python_markers(raw_name, data):
                    findings.append(
                        f"forbidden implementation marker {marker!r} present in shipped product source: {raw_name}"
                    )
                if FORBIDDEN_PATH_LEAK_PATTERN.search(data):
                    findings.append(f"baked owner/host filesystem path present in shipped product source: {raw_name}")
    if product_registry_raw is not None:
        folded_registry = product_registry_raw.lower()
        for marker in FORBIDDEN_PRODUCT_REGISTRY_TEXT_MARKERS:
            if marker.lower() in folded_registry:
                findings.append(
                    f"forbidden marker {marker!r} present in serialized product registry"
                )
    if product_registry is None:
        findings.append("packaged product registry is absent")
    else:
        if product_registry.get("profile") != "product-native":
            findings.append("packaged registry is not product-native")
        capabilities = product_registry.get("capabilities")
        surfaces = product_registry.get("surfaces")
        if not isinstance(capabilities, list) or any(
            not isinstance(item, dict)
            or item.get("provider") not in PRODUCT_CAPABILITY_PROVIDERS
            for item in capabilities
        ):
            findings.append("packaged registry contains a non-portable capability")
        if not isinstance(surfaces, list) or any(
            isinstance(item, dict) and item.get("kind") == "worker-operation"
            for item in surfaces
        ):
            findings.append("packaged registry contains a worker operation")
        if isinstance(capabilities, list) and any(
            isinstance(item, dict) and item.get("id") == "home.driver.build.dll"
            for item in capabilities
        ):
            findings.append(
                "packaged registry advertises the maintainer-only "
                "home.driver.build.dll capability"
            )
        if isinstance(capabilities, list) and any(
            isinstance(item, dict) and item.get("product_plane") != "native-product"
            for item in capabilities
        ):
            findings.append(
                "packaged registry contains a capability without "
                "product_plane=native-product"
            )
    if metadata_text is None:
        findings.append("wheel METADATA is absent")
    else:
        folded = metadata_text.casefold()
        for substring in FORBIDDEN_METADATA_SUBSTRINGS:
            if substring in folded:
                findings.append(f"wheel METADATA/README advertises forbidden text: {substring!r}")
    report: dict[str, object] = {
        "schema_version": "simplwin.product-wheel-verification/v1",
        "wheel": path.name,
        "success": not findings,
        "findings": findings,
    }
    if findings:
        raise ValueError(json.dumps(report, sort_keys=True))
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.wheel), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
