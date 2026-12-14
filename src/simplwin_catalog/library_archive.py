from __future__ import annotations

from hashlib import sha256
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile
from typing import BinaryIO
import zipfile
import zlib

from simplwin_fsio import windows_cannot_store

from .library import LibraryError, check_import_deadline

CHUNK = 1024 * 1024
RATIO_FLOOR_BYTES = 1024 * 1024
MAX_RATIO = 100
_REGULAR_OR_DIRECTORY = (0, 0o100000, 0o040000)
_BLOCK = tarfile.BLOCKSIZE
_END_BLOCK = bytes(_BLOCK)


def library_archive_format(path: Path) -> str | None:
    if path.suffix.casefold() == ".zip":
        return "zip"
    if path.name.casefold().endswith((".tar.gz", ".tgz")):
        return "tar.gz"
    return None


def _implausible(expanded: int, compressed: int) -> bool:
    return expanded >= RATIO_FLOOR_BYTES and expanded > MAX_RATIO * max(compressed, 1)


class _MemberChecks:
    def __init__(self, max_members: int, max_expanded: int, max_member: int):
        self.max_members = max_members
        self.max_expanded = max_expanded
        self.max_member = max_member
        self.count = self.expanded = 0
        self.files: set[str] = set()
        self.folders: dict[str, PurePosixPath] = {}

    def check(self, name: str, directory: bool, size: int) -> PurePosixPath:
        self.count += 1
        if self.count > self.max_members:
            raise LibraryError("library archive exceeds its member-count limit")
        member = PurePosixPath(name)
        if (not name or (not directory and not member.name) or member.is_absolute() or ".." in member.parts
                or "\\" in name or ":" in name or any(ord(c) < 32 for c in name)
                or any(windows_cannot_store(part) for part in member.parts)):
            raise LibraryError("library archive has an unsafe member")
        if size < 0 or (directory and size != 0):
            raise LibraryError("library archive member has an invalid size")
        if size > self.max_member:
            raise LibraryError(f"library archive member exceeds its byte limit: {member.name}")
        self.expanded += size
        if self.expanded > self.max_expanded:
            raise LibraryError("library archive exceeds its expanded byte limit")
        folders = member.parents if not directory else (member, *member.parents)
        for folder in folders:
            folded = folder.as_posix().casefold()
            if folded in self.files:
                raise LibraryError("library archive has a file and a folder with the same name")
            if self.folders.setdefault(folded, folder) != folder:
                raise LibraryError("library archive has case-colliding members")
        if not directory:
            folded = member.as_posix().casefold()
            if folded in self.folders:
                raise LibraryError("library archive has a file and a folder with the same name")
            if folded in self.files:
                raise LibraryError("library archive has case-colliding members")
            self.files.add(folded)
        return member


def _write_member(root: Path, member: PurePosixPath, size: int, stream: BinaryIO, deadline: float | None) -> None:
    check_import_deadline(deadline)
    target = root.joinpath(*member.parts)
    if root not in target.parents:
        raise LibraryError("library archive has an unsafe member")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as out:
        while size:
            check_import_deadline(deadline)
            chunk = stream.read(min(CHUNK, size))
            if not chunk:
                raise LibraryError("library archive member is truncated")
            out.write(chunk)
            size -= len(chunk)


def _extract_zip(handle: BinaryIO, root: Path, checks: _MemberChecks, deadline: float | None) -> str:
    digest = sha256()
    while chunk := handle.read(CHUNK):
        check_import_deadline(deadline)
        digest.update(chunk)
    handle.seek(0)
    with zipfile.ZipFile(handle) as zipped:
        files = []
        compressed = 0
        for item in zipped.infolist():
            mode = (item.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise LibraryError("library archive contains a symlink")
            if mode not in _REGULAR_OR_DIRECTORY:
                raise LibraryError("library archive contains a special file member")
            member = checks.check(item.orig_filename, item.is_dir(), item.file_size)
            if item.is_dir():
                continue
            if item.flag_bits & 0x1:
                raise LibraryError(f"library archive contains an encrypted member: {member.name}")
            if _implausible(item.file_size, item.compress_size):
                raise LibraryError(f"library archive member has an implausible compression ratio: {member.name}")
            compressed += item.compress_size
            files.append((item, member))
        if _implausible(checks.expanded, compressed):
            raise LibraryError("library archive has an implausible compression ratio")
        for item, member in files:
            with zipped.open(item) as stream:
                _write_member(root, member, item.file_size, stream, deadline)
                if stream.read(1):
                    raise LibraryError("library archive expands beyond its declared size")
    return digest.hexdigest()


class _TarStream:
    """Snapshot one gzip stream so extraction uses the exact tar bytes checked during preflight."""

    def __init__(self, source: BinaryIO, snapshot: BinaryIO, deadline: float | None):
        self.source = source
        self.snapshot = snapshot
        self.deadline = deadline
        self.digest = sha256()
        self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.compressed = 0

    def read(self, size: int) -> bytearray:
        offset = self.snapshot.tell()
        data = bytearray()
        while len(data) < size and not self.decoder.eof:
            check_import_deadline(self.deadline)
            block = self.decoder.unconsumed_tail
            if not block:
                block = self.source.read(64 * 1024)
                if not block:
                    raise LibraryError("library archive has a truncated gzip stream")
                self.digest.update(block)
            ratio_limit = max(RATIO_FLOOR_BYTES - 1, MAX_RATIO * (self.compressed + len(block)))
            room = ratio_limit - offset - len(data)
            chunk = self.decoder.decompress(block, min(size - len(data), room + 1))
            if self.decoder.unused_data or (self.decoder.eof and self.source.read(1)):
                raise LibraryError("library archive has data after its gzip stream")
            self.compressed += len(block) - len(self.decoder.unconsumed_tail)
            data.extend(chunk)
            if _implausible(offset + len(data), self.compressed):
                raise LibraryError("library archive has an implausible compression ratio")
        self.snapshot.write(data)
        return data


def _extract_tar(handle: BinaryIO, root: Path, checks: _MemberChecks, deadline: float | None) -> str:
    with tempfile.TemporaryFile(dir=root.parent) as snapshot:
        stream = _TarStream(handle, snapshot, deadline)
        files = []
        while True:
            header = stream.read(_BLOCK)
            if header == _END_BLOCK:
                break
            # Higher-level tar readers apply extension records before exposing the next member.
            item = tarfile.TarInfo.frombuf(bytes(header), "utf-8", "strict")
            if item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
                raise LibraryError("library archive contains an unsupported tar member type")
            member = checks.check(item.name, item.isdir(), item.size)
            if item.isdir():
                continue
            files.append((snapshot.tell(), member, item.size))
            remaining = item.size + (-item.size % _BLOCK)
            while remaining:
                size = min(CHUNK, remaining)
                if len(stream.read(size)) != size:
                    raise LibraryError("library archive has a truncated tar member")
                remaining -= size

        if stream.read(_BLOCK) != _END_BLOCK:
            raise LibraryError("library archive has an invalid tar end marker")
        # Writers may pad the final tar record with zero blocks.
        padding = stream.read(tarfile.RECORDSIZE + 1)
        if len(padding) > tarfile.RECORDSIZE or len(padding) % _BLOCK or any(padding):
            raise LibraryError("library archive has invalid tar padding")
        for offset, member, size in files:
            snapshot.seek(offset)
            _write_member(root, member, size, snapshot, deadline)
        return stream.digest.hexdigest()


def extract_library_archive(
    archive: str | Path, destination: Path, *, max_members: int, max_expanded: int, max_member: int,
    deadline: float | None = None,
) -> str:
    """Validate the archive before creating members in the private destination and return its SHA-256."""

    source = Path(archive).expanduser().absolute()
    kind = library_archive_format(source)
    if source.is_symlink() or not source.is_file() or kind is None:
        raise LibraryError("library archive must be a regular non-symlink .zip, .tar.gz or .tgz file")
    checks = _MemberChecks(max_members, max_expanded, max_member)
    try:
        with source.open("rb") as handle:
            extract = _extract_zip if kind == "zip" else _extract_tar
            return extract(handle, destination.resolve(), checks, deadline)
    except (zipfile.BadZipFile, tarfile.TarError, UnicodeError, NotImplementedError, zlib.error, EOFError) as exc:
        if kind == "zip":
            shutil.rmtree(destination, ignore_errors=True)
        raise LibraryError(f"library archive is not a readable {kind}: {exc}") from exc
