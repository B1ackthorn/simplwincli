from contextlib import ExitStack
from functools import partial
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re

from smw_parser.bounded_io import read_bounded
from stat import S_ISLNK
import zipfile

from .native_intake import (
    HOST_SUFFIXES, IMPORT_ARCHIVE_MISMATCH, IMPORT_ARCHIVE_UNREADABLE,
    IMPORT_HOST_CONFLICT, IMPORT_NO_SHIPPED, IMPORT_NO_VERSION_FILE, IMPORT_RUNTIME_FILES_MISSING,
    MAX_RUNTIME_FILES, NativeIntakeError, _archive_copy, include_archive_index, shipped_names,
)
from simpl_compiler.table_route import splus_reuse

MAX_INCLUDE_BYTES = 256 * 1024 * 1024


def _host_pins(manifest, archive):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, "host manifest repeats a key")
            result[key] = value
        return result

    profile = json.loads(read_bounded(Path(manifest), maximum=1024 * 1024), object_pairs_hook=unique)
    with archive.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    if (not isinstance(profile, dict) or profile.get("include_sha256") != digest
            or not isinstance(profile.get("files"), dict) or not profile["files"]):
        raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, "host manifest must pin this include archive and its compile references")
    pins = {}
    for name, pin in profile["files"].items():
        key = name.casefold()
        value = pin.get("sha256") if isinstance(pin, dict) else pin
        if (key in pins or not key.endswith(HOST_SUFFIXES) or not isinstance(value, str)
                or not re.fullmatch("[0-9a-f]{64}", value)):
            raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, f"invalid host manifest pin for {name}")
        pins[key] = value
    return pins, profile.get("version_sha256")


def _copy_readers(stack, roots, index):
    copies = {}
    for root in roots:
        path = Path(root)
        if not path.is_symlink() and path.is_dir():
            for file in path.iterdir():
                key = file.name.casefold()
                if key in index and not file.is_symlink() and file.is_file():
                    copies.setdefault(key, []).append((file.stat().st_size, partial(read_bounded, file, maximum=MAX_INCLUDE_BYTES)))
        elif not path.is_symlink() and path.is_file() and path.suffix.casefold() == ".lpz" and path.stat().st_size <= MAX_INCLUDE_BYTES:
            bundle = stack.enter_context(zipfile.ZipFile(path))
            for entry in bundle.infolist():
                key = entry.filename.casefold()
                if key in index and not (entry.flag_bits & 1 or S_ISLNK(entry.external_attr >> 16)):
                    copies.setdefault(key, []).append((entry.file_size, partial(bundle.read, entry)))
        else:
            raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, "expected an installation extraction directory or a compiled LPZ")
    return copies


def stage_runtime(path: Path, destination: Path, extractions, password: bytes | None, manifest=None, supply=None) -> dict:
    """Accept SDK copies of encrypted archive members only when they match the archive directory."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_INCLUDE_BYTES:
        raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, "expected a bounded, regular include archive")
    pins, version_pin = _host_pins(manifest, path) if manifest is not None else ({}, None)
    index = include_archive_index(path)
    with ExitStack() as stack:
        archive = stack.enter_context(zipfile.ZipFile(path))
        copies = _copy_readers(stack, extractions, index)
        infos = {i.filename.casefold(): i for i in archive.infolist() if i.filename.casefold() in index}
        version = [k for k in infos if splus_reuse.version_identity(k) == splus_reuse.PINNED_VERSION.file]
        if len(version) != 1:
            raise NativeIntakeError(IMPORT_NO_VERSION_FILE, "include archive lacks a unique version file")
        sdk = None
        if supply is not None and password is None and any(i.flag_bits & 1 for i in infos.values()):
            sdk = supply(index)
            for key, found in sdk.copies.items():
                copies.setdefault(key, []).extend(found)

        def read(key, *, required=True):
            info = infos[key]
            if S_ISLNK(info.external_attr >> 16) or info.file_size > MAX_INCLUDE_BYTES:
                raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, f"invalid include member {info.filename}")
            if not info.flag_bits & 1 or password is not None:
                try:
                    return archive.read(info, pwd=password)
                except (RuntimeError, ValueError, zipfile.BadZipFile, NotImplementedError) as exc:
                    raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, f"cannot read include member {info.filename}") from exc
            chosen = None
            for size, read_copy in copies.get(key, ()):
                if size == info.file_size:
                    data = read_copy()
                    if _archive_copy(index, key, data):
                        if chosen is not None and chosen != data:
                            raise NativeIntakeError(IMPORT_HOST_CONFLICT, f"conflicting archive copies of {info.filename}")
                        chosen = data
            if chosen is None and required:
                raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH,
                                        f"encrypted include member {info.filename} needs its verified installed extraction or archive password file")
            return chosen

        version_key = version[0]
        version_data = read(version_key, required=sdk is None)
        if sdk is not None:
            from simpl_compiler.native import SPLUS_RUNTIME_BLOCK

            absent = [infos[version_key].filename] if version_data is None else []
            absent += [name for name in SPLUS_RUNTIME_BLOCK
                       if name.casefold() not in infos or read(name.casefold(), required=False) is None]
            if absent:
                raise NativeIntakeError(
                    IMPORT_RUNTIME_FILES_MISSING,
                    f"no public source carries {', '.join(absent)}; supply the SPlsWork folder SIMPL Windows writes beside a "
                    "compiled program with a SIMPL+ module (--extraction PROGRAM_FOLDER/SPlsWork) or a compiled program "
                    "(.lpz) that carries them (--program PROGRAM.lpz)")
        shipped = [name.casefold() for name in shipped_names(version_data)]
        if not shipped:
            raise NativeIntakeError(IMPORT_NO_SHIPPED, "include archive version file lists no shipped files")
        if version_pin is not None and sha256(version_data).hexdigest() != version_pin:
            raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, "host manifest version file differs from the include archive")
        required = {version_key, *shipped, *pins}
        hosts = {k for k in infos if k.endswith(HOST_SUFFIXES)}
        keys = sorted(required | hosts)
        missing = sorted(set(keys) - infos.keys())
        if missing:
            raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, f"include archive lacks {', '.join(missing)}")
        if len(keys) > MAX_RUNTIME_FILES or sum(infos[k].file_size for k in keys) > MAX_INCLUDE_BYTES:
            raise NativeIntakeError(IMPORT_ARCHIVE_UNREADABLE, "runtime selection exceeds include archive limits")
        for key in keys:
            data = version_data if key == version_key else read(key, required=(manifest is None and sdk is None) or key in required)
            if data is None:
                continue
            if key in pins and sha256(data).hexdigest() != pins[key]:
                raise NativeIntakeError(IMPORT_ARCHIVE_MISMATCH, f"host manifest digest differs for {infos[key].filename}")
            (destination / infos[key].filename).write_bytes(data)
    return {"release": sdk.release if sdk else None, "sdk_packages": sdk.sources if sdk else []}
