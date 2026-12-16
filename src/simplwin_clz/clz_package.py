from __future__ import annotations

from contextlib import ExitStack, contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import unicodedata
import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any, BinaryIO, Iterator, Mapping, Sequence
from xml.sax.saxutils import escape

from simpl_compiler.confined_input import (
    ConfinedFile, ConfinedInputLimitError, ConfinementError, confined_directory,
    confined_regular_file_identity, read_confined_regular_file,
)
from simplwin_fsio import canonical_directory, publish_new, sync_dir, sync_file

from .errors import ClzError, ERROR_SCHEMA as ERROR_SCHEMA, REFUSAL_INVALID as REFUSAL_INVALID
from .assembly_safety import AssemblyInput, analyze_assembly_set

DEPENDENCY_SEPARATOR = b"\xfc"
BOM = "﻿"
RESULT_SCHEMA = "simplwin.clz-package-result/v1"
PROVIDER_ID = "simplwin.clz.cleanroom/v1"

REFUSAL_CONFINEMENT = "CLZ-INPUT-CONFINEMENT"
REFUSAL_INPUT = "CLZ-INPUT-UNAVAILABLE"
REFUSAL_MEMBER = "CLZ-MEMBER-NAME"
REFUSAL_COLLISION = "CLZ-MEMBER-COLLISION"
REFUSAL_ASSEMBLY_IDENTITY = "CLZ-ASSEMBLY-IDENTITY"
REFUSAL_OUTPUT_EXISTS = "CLZ-OUTPUT-EXISTS"
REFUSAL_REPLACEMENT_UNSUPPORTED = "CLZ-REPLACEMENT-UNSUPPORTED"
REFUSAL_VERIFY = "CLZ-PACKAGE-VERIFY"
REFUSAL_PUBLISH = "CLZ-PUBLISH"

_WINDOWS = os.name == "nt"
MAX_INPUT_MEMBERS = 128
MAX_INPUT_BYTES = 256 * 1024 * 1024
_LIBRARY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class Dependency:
    filename: str
    payload: bytes

    @property
    def digest(self) -> str:
        # The vendor manifest records MD5 digests.
        return hashlib.md5(self.payload).hexdigest()


@dataclass(frozen=True)
class ClzRequest:
    name: str
    assembly: bytes
    minimum_firmware: str
    version: str = "0.0.0.0"
    compiler_rev: str = ""
    documentation: bytes | None = None
    resources: Mapping[str, bytes] = field(default_factory=dict)
    dependencies: Sequence[Dependency] = ()
    series: int | None = None

    @property
    def assembly_filename(self) -> str:
        return f"{self.name}.dll"

    @property
    def assembly_digest(self) -> str:
        return hashlib.md5(self.assembly).hexdigest()


@dataclass(frozen=True)
class ClzFileRequest:
    name: str
    input_root: str | Path
    assembly: str
    output: str | Path
    minimum_firmware: str
    version: str = "0.0.0.0"
    compiler_rev: str = ""
    documentation: str | None = None
    dependencies: Mapping[str, str] = field(default_factory=dict)
    resources: Mapping[str, str] = field(default_factory=dict)
    replace_sha256: str | None = None
    series: int | None = None


def _program_info(request: ClzRequest) -> str:
    optional = ""
    if request.compiler_rev:
        optional = (
            "  <OptionalInfo>\n"
            f"    <CompilerRev>{escape(request.compiler_rev)}</CompilerRev>\n"
            "  </OptionalInfo>\n"
        )
    return (
        "<ProgramInfo>\n"
        "  <RequiredInfo>\n"
        f"    <FriendlyName>{escape(request.name)}</FriendlyName>\n"
        f"    <SystemName>{escape(request.name)}</SystemName>\n"
        f"    <EntryPoint>{escape(request.name)}</EntryPoint>\n"
        f"    <MinFirmwareVersion>{escape(request.minimum_firmware)}</MinFirmwareVersion>\n"
        "    <ProgramTool>SIMPL# Plugin</ProgramTool>\n"
        "    <DesignToolId>5</DesignToolId>\n"
        "    <ProgramToolId>5</ProgramToolId>\n"
        "    <ArchiveName />\n"
        "  </RequiredInfo>\n"
        f"{optional}"
        "</ProgramInfo>\n"
    )


def _manifest_info(request: ClzRequest) -> bytes:
    lines = [
        f"MainAssembly={request.assembly_filename}:{request.assembly_digest}",
        f"MainAssemblyMinFirmwareVersion={request.minimum_firmware}",
    ]
    if request.documentation is not None:
        lines.append(
            f"MainAssemblyResource={request.name}.xml:"
            f"{hashlib.md5(request.documentation).hexdigest()}"
        )
    for filename, payload in sorted(
        request.resources.items(), key=lambda item: (item[0].casefold(), item[0])
    ):
        lines.append(
            f"MainAssemblyResource={filename}:{hashlib.md5(payload).hexdigest()}"
        )
    head = (BOM + "\n".join(lines) + "\n").encode("utf-8")

    blocks = []
    for dependency in sorted(
        request.dependencies, key=lambda item: (item.filename.casefold(), item.filename)
    ):
        blocks.append(
            (
                f"DependencySource={dependency.filename}:{dependency.digest}\n"
                f"DependencyPath={request.name}.clz:{dependency.filename}\n"
                f"DependencyMainAssembly={dependency.filename}:{dependency.digest}\n"
            ).encode("utf-8")
        )
    if not blocks:
        return head
    return head + DEPENDENCY_SEPARATOR + DEPENDENCY_SEPARATOR.join(blocks)


def _manifest_ser(request: ClzRequest) -> bytes:
    document = {
        "$id": "1",
        "Name": f"{request.name}.clz",
        "MainAssembly": {
            "$id": "2",
            "Filename": request.assembly_filename,
            "Version": request.version,
            "MinimumFirmware": request.minimum_firmware,
            "Hash": request.assembly_digest,
            "Source": request.name,
        },
        "Dependencies": [
            {
                "$id": str(index),
                "Filename": dependency.filename,
                "Hash": dependency.digest,
                "Source": f"{request.name}.clz",
            }
            for index, dependency in enumerate(
                sorted(
                    request.dependencies,
                    key=lambda item: (item.filename.casefold(), item.filename),
                ),
                start=3,
            )
        ],
    }
    raw = json.dumps(document, separators=(",", ":")).encode("utf-8")
    out = BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as compressed:
        compressed.write(raw)
    return out.getvalue()


def build_clz(request: ClzRequest) -> bytes:
    _validate_library_metadata(request)
    if not request.assembly:
        raise ClzError("a library needs its assembly")
    members: dict[str, bytes] = {
        request.assembly_filename: request.assembly,
        f"{request.name}.config": _program_info(request).encode("utf-8"),
        "manifest.info": _manifest_info(request),
        "manifest.ser": _manifest_ser(request),
    }
    if request.documentation is not None:
        members[f"{request.name}.xml"] = request.documentation
    roles = {name.casefold(): name for name in members}
    for filename, payload in request.resources.items():
        normalized = _member_name(filename)
        collision = roles.get(normalized.casefold())
        if collision is not None:
            raise ClzError(
                f"resource member collides case-insensitively: {normalized!r} and {collision!r}",
                code=REFUSAL_COLLISION,
            )
        roles[normalized.casefold()] = normalized
        members[normalized] = payload
    for dependency in request.dependencies:
        normalized = _member_name(dependency.filename)
        if not normalized.casefold().endswith((".dll", ".exe")):
            raise ClzError(
                f"dependency member must end in .dll or .exe: {normalized!r}",
                code=REFUSAL_MEMBER,
            )
        collision = roles.get(normalized.casefold())
        if collision is not None:
            raise ClzError(
                f"dependency collides with a member: {normalized!r} and {collision!r}",
                code=REFUSAL_COLLISION,
            )
        roles[normalized.casefold()] = normalized
        members[normalized] = dependency.payload

    assemblies = {
        name: data for name, data in members.items()
        if name.casefold().endswith((".dll", ".exe"))
    }
    safety = analyze_assembly_set(AssemblyInput(name, data) for name, data in assemblies.items())
    if not safety.safe:
        document = safety.to_dict()
        if safety.errors:
            detail = str(safety.errors[0]["detail"])
        else:
            detail = (
                f"{len(safety.collisions)} type-name collision group(s), "
                f"{len(safety.hierarchical_static_fields)} hierarchical static field(s)"
            )
        raise ClzError(
            f"{safety.refusal_code}: assembly-set preflight refused packaging: {detail}",
            code=safety.refusal_code,
            safety_result=document,
        )
    for assembly in safety.assemblies:
        filename = str(assembly["file"])
        identity = str(assembly["name"])
        if Path(filename).stem.casefold() != identity.casefold():
            raise ClzError(
                f"assembly member {filename!r} does not match its managed identity",
                code=REFUSAL_ASSEMBLY_IDENTITY,
                safety_result=safety.to_dict(),
            )

    if request.series == 3:
        from simpl_compiler.splus_managed import FRAMEWORK_MISMATCH, series3_library_problem

        if problem := series3_library_problem(assemblies):
            member, code, detail = problem
            raise ClzError(
                f"{request.name}.clz ({member}): {detail}",
                code="CLZ-FRAMEWORK-MISMATCH" if code == FRAMEWORK_MISMATCH else "CLZ-LIBRARY-SIGNATURE",
            )

    out = BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for filename in sorted(members):
            info = zipfile.ZipInfo(filename, date_time=(2000, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, members[filename])
    return out.getvalue()


def package_clz_files(request: ClzFileRequest) -> dict[str, Any]:
    _validate_file_request(request)
    specifications: list[tuple[str, str, str]] = [
        ("main_assembly", f"{request.name}.dll", request.assembly)
    ]
    if request.documentation is not None:
        specifications.append(
            ("documentation", f"{request.name}.xml", request.documentation)
        )
    specifications.extend(
        ("dependency", _member_name(member), source)
        for member, source in request.dependencies.items()
    )
    specifications.extend(
        ("resource", _member_name(member), source)
        for member, source in request.resources.items()
    )
    if len(specifications) > MAX_INPUT_MEMBERS:
        raise ClzError(
            f"package request exceeds {MAX_INPUT_MEMBERS} input members",
            code=REFUSAL_INVALID,
        )
    _refuse_member_collisions(request.name, specifications)

    loaded: list[dict[str, Any]] = []
    bindings: list[tuple[str, tuple[int, int]]] = []
    total = 0
    source_keys: dict[str, str] = {}
    root = Path(request.input_root).expanduser().absolute()
    with _bound_directory(root, code=REFUSAL_CONFINEMENT) as directory:
        for role, member, source in specifications:
            relative, item = _read_confined(root, directory, source, MAX_INPUT_BYTES - total)
            payload = item.payload
            total += len(payload)
            source_key = relative.casefold()
            if source_key in source_keys:
                raise ClzError(
                    f"one source cannot bind multiple members: {relative!r}",
                    code=REFUSAL_INVALID,
                )
            source_keys[source_key] = member
            bindings.append((relative, item.identity))
            loaded.append(
                {
                    "role": role,
                    "member": member,
                    "source": relative,
                    "payload": payload,
                    "bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "md5": hashlib.md5(payload).hexdigest(),
                }
            )
        for relative, identity in bindings:
            if confined_regular_file_identity(directory, relative) != identity:
                raise ClzError("an input pathname changed before validation completed", code=REFUSAL_INPUT)
        _assert_directory_path(root, directory, code=REFUSAL_CONFINEMENT)

    by_role = {
        item["role"]: item
        for item in loaded
        if item["role"] in {"main_assembly", "documentation"}
    }
    dependencies = tuple(
        Dependency(str(item["member"]), bytes(item["payload"]))
        for item in loaded
        if item["role"] == "dependency"
    )
    resources = {
        str(item["member"]): bytes(item["payload"])
        for item in loaded
        if item["role"] == "resource"
    }
    low_level = ClzRequest(
        name=request.name,
        assembly=bytes(by_role["main_assembly"]["payload"]),
        minimum_firmware=request.minimum_firmware,
        version=request.version,
        compiler_rev=request.compiler_rev,
        documentation=(
            bytes(by_role["documentation"]["payload"])
            if "documentation" in by_role
            else None
        ),
        resources=resources,
        dependencies=dependencies,
        series=request.series,
    )
    blob = build_clz(low_level)
    problems = verify_clz(blob)
    if problems:
        raise ClzError(
            "emitted archive failed self-verification: " + "; ".join(problems),
            code=REFUSAL_VERIFY,
        )
    safety = analyze_assembly_set(
        AssemblyInput(str(item["member"]), bytes(item["payload"]))
        for item in loaded
        if str(item["member"]).casefold().endswith((".dll", ".exe"))
    )
    if not safety.safe:
        raise AssertionError("build_clz accepted an assembly set that safety refused")

    identities = sorted(
        [
            {key: value for key, value in item.items() if key != "payload"}
            for item in loaded
        ],
        key=lambda item: (
            str(item["role"]),
            str(item["member"]).casefold(),
            str(item["member"]),
        ),
    )
    request_document = {
        "provider": PROVIDER_ID,
        "name": request.name,
        "minimum_firmware": request.minimum_firmware,
        "version": request.version,
        "compiler_rev": request.compiler_rev,
        "inputs": identities,
    }
    if request.series is not None:
        request_document["series"] = request.series
    request_sha256 = hashlib.sha256(
        json.dumps(
            request_document,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    package_sha256 = hashlib.sha256(blob).hexdigest()
    publication = _publish_atomic(
        Path(request.output), blob, replace_sha256=request.replace_sha256
    )
    archive_members = _archive_identities(blob)
    return {
        "schema_version": RESULT_SCHEMA,
        "success": True,
        "provider": {
            "id": PROVIDER_ID,
            "capability_id": "module.package.simplsharp.clz",
            "implementation": "simplwin_clz.clz_package:package_clz_files",
            "workflow": "package_explicit_assemblies",
            "compiles_csharp": False,
            "proves_spluscc_consumption": False,
        },
        "request_sha256": request_sha256,
        **({"series": request.series} if request.series is not None else {}),
        "package_sha256": package_sha256,
        "package_bytes": len(blob),
        "output": str(Path(request.output).expanduser().absolute()),
        "publication": publication,
        "inputs": identities,
        "members": archive_members,
        "safety": safety.to_dict(),
        "verification": {"success": True, "problems": []},
    }


def _validate_library_metadata(request: ClzRequest) -> None:
    if request.series is not None and (type(request.series) is not int or request.series not in (3, 4)):
        raise ClzError("series must be 3 or 4")
    if not isinstance(request.name, str) or not _LIBRARY_NAME.fullmatch(request.name):
        raise ClzError(
            "library name must be a bounded filename-safe identifier",
            code=REFUSAL_INVALID,
        )
    for label, value, maximum in (
        ("minimum_firmware", request.minimum_firmware, 128),
        ("version", request.version, 128),
        ("compiler_rev", request.compiler_rev, 256),
    ):
        if (
            not isinstance(value, str)
            or (label != "compiler_rev" and not value)
            or len(value.encode("utf-8")) > maximum
            or any(character in value for character in "\x00\r\n")
        ):
            raise ClzError(f"{label} must be a bounded single-line string")


def _member_name(value: str) -> str:
    if not isinstance(value, str) or unicodedata.normalize("NFC", value) != value:
        raise ClzError("archive member names must be NFC strings", code=REFUSAL_MEMBER)
    path = PurePosixPath(value)
    if (
        not value
        or len(value.encode("utf-8")) > 255
        or "\\" in value
        or ":" in value
        or any(character in value for character in "\x00\r\n")
        or path.is_absolute()
        or len(path.parts) != 1
        or path.name in {".", ".."}
    ):
        raise ClzError(
            f"invalid path-free archive member name: {value!r}", code=REFUSAL_MEMBER
        )
    return value


def _validate_file_request(request: ClzFileRequest) -> None:
    _validate_library_metadata(
        ClzRequest(
            request.name,
            b"placeholder",
            request.minimum_firmware,
            request.version,
            request.compiler_rev,
            series=request.series,
        )
    )
    if request.replace_sha256 is not None and not _SHA256.fullmatch(
        request.replace_sha256
    ):
        raise ClzError("replace_sha256 must be one lowercase SHA-256 digest")
    if request.replace_sha256 is not None:
        raise ClzError(
            "existing-output replacement has no portable atomic compare-and-swap contract",
            code=REFUSAL_REPLACEMENT_UNSUPPORTED,
        )
    if not isinstance(request.dependencies, Mapping) or not isinstance(
        request.resources, Mapping
    ):
        raise ClzError("dependencies and resources must be member-to-source mappings")
    for member in request.dependencies:
        normalized = _member_name(member)
        if not normalized.casefold().endswith((".dll", ".exe")):
            raise ClzError(
                f"dependency member must end in .dll or .exe: {member!r}",
                code=REFUSAL_MEMBER,
            )


@contextmanager
def _bound_directory(path: Path, *, code: str) -> Iterator[int]:
    with ExitStack() as stack:
        try:
            directory = stack.enter_context(confined_directory(path))
        except OSError as exc:
            raise ClzError("cannot bind a stable non-symlink directory", code=code) from exc
        _assert_directory_path(path, directory, code=code)
        yield directory


def _assert_directory_path(path: Path, descriptor: int, *, code: str) -> None:
    try:
        if os.path.samestat(path.lstat(), os.fstat(descriptor)):
            return
    except OSError as exc:
        raise ClzError("directory pathname changed during operation", code=code) from exc
    raise ClzError("directory pathname changed during operation", code=code)


def _read_confined(root: Path, directory: int, raw: str, maximum: int) -> tuple[str, ConfinedFile]:
    if not isinstance(raw, str) or "\\" in raw or ":" in raw or any(ord(c) < 32 for c in raw):
        raise ClzError("input paths must be POSIX-relative paths", code=REFUSAL_CONFINEMENT)
    path = PurePosixPath(raw)
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ClzError("input path escapes the root or lacks a filename", code=REFUSAL_CONFINEMENT)
    relative = path.as_posix()
    try:
        current = root
        for part in path.parts:
            current /= part
            if current.is_symlink() or current.is_junction():
                raise ClzError(f"input path crosses a link: {relative!r}", code=REFUSAL_CONFINEMENT)
        item = read_confined_regular_file(directory, relative, maximum=maximum)
    except ConfinedInputLimitError as exc:
        raise ClzError("package inputs exceed the byte limit", code=REFUSAL_INPUT) from exc
    except ConfinementError as exc:
        raise ClzError(str(exc), code=REFUSAL_CONFINEMENT) from exc
    except OSError as exc:
        raise ClzError(f"cannot read input {relative!r}", code=REFUSAL_INPUT) from exc
    if item is None:
        raise ClzError(f"input is unavailable or changed: {relative!r}", code=REFUSAL_INPUT)
    return relative, item


def _refuse_member_collisions(
    name: str, specifications: Sequence[tuple[str, str, str]]
) -> None:
    generated = [f"{name}.config", "manifest.info", "manifest.ser"]
    seen = {item.casefold(): item for item in generated}
    for _role, member, _source in specifications:
        normalized = _member_name(member)
        previous = seen.get(normalized.casefold())
        if previous is not None:
            raise ClzError(
                f"archive members collide case-insensitively: {previous!r} and {normalized!r}",
                code=REFUSAL_COLLISION,
            )
        seen[normalized.casefold()] = normalized


def _archive_identities(blob: bytes) -> list[dict[str, Any]]:
    with zipfile.ZipFile(BytesIO(blob)) as archive:
        return [
            {
                "name": info.filename,
                "bytes": info.file_size,
                "sha256": hashlib.sha256(archive.read(info)).hexdigest(),
                "md5": hashlib.md5(archive.read(info)).hexdigest(),
            }
            for info in archive.infolist()
        ]


def _windows_fd(path: Path, access: int, share: int, disposition: int, flags: int, mode: int) -> int:
    import _winapi
    import msvcrt

    handle = _winapi.CreateFile(str(path), access, share, 0, disposition, flags, 0)
    try:
        return msvcrt.open_osfhandle(handle, os.O_BINARY | mode)
    except BaseException:
        _winapi.CloseHandle(handle)
        raise


def _pin_windows_path(path: Path, stack: ExitStack) -> None:
    # Deny delete sharing to pin the path, but allow write sharing because rename opens the parent for write.
    traverse_and_read_attributes, share_read_write = 0xA0, 3
    open_existing, backup_and_open_reparse = 3, 0x02200000
    for parent in (*reversed(path.parents), path):
        fd = _windows_fd(parent, traverse_and_read_attributes, share_read_write, open_existing,
                         backup_and_open_reparse, os.O_RDONLY)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError("output parent changed while pinning its path")


def _stage_file(base: Path, filename: str, dir_fd: int | None) -> tuple[Path, BinaryIO]:
    for _ in range(16):
        path = base / f".{filename}.{secrets.token_hex(16)}.tmp"
        try:
            if _WINDOWS:
                # Keep the staged file open across rename with FILE_SHARE_DELETE.
                read_write, share_read_delete, create_new = 0xC0000000, 5, 1
                fd = _windows_fd(path, read_write, share_read_delete, create_new, 0, os.O_RDWR)
            else:
                fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dir_fd)
            return path, os.fdopen(fd, "w+b")
        except FileExistsError:
            continue
    raise ClzError("cannot allocate a unique temporary output", code=REFUSAL_PUBLISH)


def _publish_atomic(
    path: Path, blob: bytes, *, replace_sha256: str | None
) -> dict[str, Any]:
    output = path.expanduser().absolute()
    if output.suffix.casefold() != ".clz":
        raise ClzError("output must end in .clz", code=REFUSAL_INVALID)
    if replace_sha256 is not None:
        raise ClzError(
            "existing-output replacement has no portable atomic compare-and-swap contract",
            code=REFUSAL_REPLACEMENT_UNSUPPORTED,
        )
    try:
        with ExitStack() as stack:
            directory = stack.enter_context(_bound_directory(output.parent, code=REFUSAL_PUBLISH))
            parent = canonical_directory(output.parent)
            if _WINDOWS:
                _pin_windows_path(parent, stack)
                _assert_directory_path(parent, directory, code=REFUSAL_PUBLISH)
                base, dir_fd = parent, None
            else:
                base, dir_fd = Path(), directory
            destination = base / output.name
            try:
                os.stat(destination, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ClzError("output already exists", code=REFUSAL_OUTPUT_EXISTS)
            temporary, stream = _stage_file(base, output.name, dir_fd)
            stack.enter_context(stream)
            staged = os.fstat(stream.fileno())
            publishing = False
            try:
                stream.write(blob)
                stream.flush()
                sync_file(stream.fileno())
                stream.seek(0)
                written = stream.read(len(blob) + 1)
                if written != blob or verify_clz(written):
                    raise ClzError("temporary output failed content verification", code=REFUSAL_VERIFY)
                if not os.path.samestat(staged, os.stat(temporary, dir_fd=dir_fd, follow_symlinks=False)):
                    raise ClzError("temporary output identity changed", code=REFUSAL_PUBLISH)
                _assert_directory_path(output.parent, directory, code=REFUSAL_PUBLISH)
                publishing = True
                try:
                    publish_new(temporary, destination, dir_fd=dir_fd)
                except FileExistsError as exc:
                    publishing = False
                    raise ClzError("output already exists", code=REFUSAL_OUTPUT_EXISTS) from exc
                if not os.path.samestat(staged, os.stat(destination, dir_fd=dir_fd, follow_symlinks=False)):
                    raise ClzError("published output identity changed", code=REFUSAL_PUBLISH)
                _assert_directory_path(output.parent, directory, code=REFUSAL_PUBLISH)
                if dir_fd is not None:
                    sync_dir(dir_fd)
            except BaseException:
                for name in (temporary, destination) if publishing else (temporary,):
                    try:
                        if os.path.samestat(staged, os.stat(name, dir_fd=dir_fd, follow_symlinks=False)):
                            os.unlink(name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                raise
    except ClzError:
        raise
    except (OSError, RuntimeError) as exc:
        raise ClzError("atomic publication failed", code=REFUSAL_PUBLISH) from exc
    return {
        "mode": "created",
        "atomic": True,
        "exclusive": True,
        "previous_sha256": None,
        "replacement_expected_sha256": None,
    }


def read_manifest_ser(blob: bytes) -> dict:
    return json.loads(gzip.decompress(blob).decode("utf-8"))


def verify_clz(blob: bytes) -> list[str]:
    problems: list[str] = []
    try:
        archive_context = zipfile.ZipFile(BytesIO(blob))
    except (OSError, zipfile.BadZipFile) as exc:
        return [f"invalid ZIP archive: {exc}"]
    with archive_context as archive:
        listed = archive.namelist()
        names = set(listed)
        if len(listed) != len(names):
            problems.append("archive carries duplicate member names")
        folded: dict[str, str] = {}
        for name in listed:
            previous = folded.get(name.casefold())
            if previous is not None and previous != name:
                problems.append(
                    f"archive members collide case-insensitively: {previous} and {name}"
                )
            folded[name.casefold()] = name
            try:
                _member_name(name)
            except ClzError:
                problems.append(f"archive carries an invalid member name: {name}")
        if "manifest.info" not in names:
            return ["archive carries no manifest.info"]
        text = archive.read("manifest.info").decode("utf-8-sig", "replace")
        bound: set[str] = set()
        for line in text.replace("\xfc", "\n").splitlines():
            key, _, value = line.partition("=")
            if key.strip() not in {
                "MainAssembly",
                "MainAssemblyResource",
                "DependencySource",
                "DependencyMainAssembly",
            }:
                continue
            filename, _, digest = value.strip().rpartition(":")
            if not filename or filename not in names:
                problems.append(f"{key.strip()} names a missing member: {filename}")
                continue
            bound.add(filename)
            actual = hashlib.md5(archive.read(filename)).hexdigest()
            if actual != digest:
                problems.append(
                    f"{filename} hashes to {actual}, manifest says {digest}"
                )
        payload_members = {
            name
            for name in names
            if name not in {"manifest.info", "manifest.ser"}
            and not name.casefold().endswith(".config")
        }
        for name in sorted(payload_members - bound):
            problems.append(f"archive member is not bound by manifest.info: {name}")
        if "manifest.ser" not in names:
            problems.append("archive carries no manifest.ser")
            return problems
        try:
            serialized = read_manifest_ser(archive.read("manifest.ser"))
            main = serialized["MainAssembly"]
            dependencies = serialized.get("Dependencies", [])
        except (KeyError, TypeError, ValueError, OSError, gzip.BadGzipFile) as exc:
            problems.append(f"manifest.ser is invalid: {exc}")
            return problems
        rows = [
            (main, "MainAssembly"),
            *[(item, "Dependency") for item in dependencies],
        ]
        for row, label in rows:
            if not isinstance(row, dict):
                problems.append(f"manifest.ser {label} row is not an object")
                continue
            filename = row.get("Filename")
            digest = row.get("Hash")
            if not isinstance(filename, str) or filename not in names:
                problems.append(
                    f"manifest.ser {label} names a missing member: {filename}"
                )
                continue
            actual = hashlib.md5(archive.read(filename)).hexdigest()
            if actual != digest:
                problems.append(
                    f"manifest.ser {filename} hash is {digest}, actual is {actual}"
                )
    return problems
