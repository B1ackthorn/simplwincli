from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import sys
from typing import Mapping
import zipfile
from io import BytesIO
from xml.sax.saxutils import escape

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from simpl_compiler.confined_input import read_confined_regular_file
from simplwin_fsio import canonical_directory, write_atomic


CARRIAGE_SCHEMA = "simplwin.simplsharp-cpz-carriage/v1"
PACKAGE_PROFILE_SCHEMA = "simplwin.simplsharp-cpz-profile/v1"
PACKAGE_PROFILE_REFERENCE_SCHEMA = "simplwin.simplsharp-cpz-profile/v2"
PROGRAM_INFO_NAME = "ProgramInfo.config"
MAX_PACKAGE_PROFILE_BYTES = 128 * 1024
MAX_CARRIAGE_MEMBERS = 64
COMPILE_REFERENCE_NAMES = frozenset({"SimplSharpPro.exe", "SimplSharpHelperInterface.dll"})

_IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,191}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class CpzError(ValueError):
    pass


@dataclass(frozen=True)
class CpzRequest:
    name: str
    assembly: bytes
    pdb: bytes
    version: str
    compiled_on: str
    sdk_version: str
    carriage: Mapping[str, bytes]
    target_framework: str = "v4.7.2"


@dataclass(frozen=True)
class CpzCarriageMember:
    filename: str
    asset_id: str
    version: str
    sha256: str


@dataclass(frozen=True)
class CpzPackageProfile:
    schema_version: str
    target_profile: str
    program_version: str
    compiled_on: str
    sdk_version: str
    members: tuple[CpzCarriageMember, ...]
    compile_references: tuple[CpzCarriageMember, ...] = ()


def _member_name(value: str) -> str:
    path = PurePosixPath(value)
    if (
        not value
        or len(value.encode("utf-8")) > 255
        or ":" in value
        or "\\" in value
        or any(character in value for character in "\x00\r\n")
        or path.is_absolute()
        or path.name != value
        or len(path.parts) != 1
        or path.name in {".", ".."}
    ):
        raise CpzError(f"invalid CPZ member name: {value!r}")
    return value


def _program_info(request: CpzRequest) -> bytes:
    values = {
        "name": escape(request.name),
        "friendly": escape(request.name[:20]),
        "version": escape(request.version),
        "compiled_on": escape(request.compiled_on),
        "sdk_version": escape(request.sdk_version),
        "target_framework": escape(request.target_framework),
    }
    return (
        "<ProgramInfo>\n"
        "  <RequiredInfo>\n"
        f"    <FriendlyName>{values['friendly']}</FriendlyName>\n"
        f"    <SystemName>{values['name']}</SystemName>\n"
        f"    <EntryPoint>{values['name']}</EntryPoint>\n"
        "    <DesignToolId>6</DesignToolId>\n"
        "    <ProgramToolId>6</ProgramToolId>\n"
        f"    <TargetFramework>{values['target_framework']}</TargetFramework>\n"
        "  </RequiredInfo>\n"
        "  <OptionalInfo>\n"
        f"    <CompiledOn>{values['compiled_on']}</CompiledOn>\n"
        f"    <CompilerRev>{values['version']}</CompilerRev>\n"
        "  </OptionalInfo>\n"
        "  <Plugin>\n"
        f"    <Include4.dat>{values['sdk_version']}</Include4.dat>\n"
        "  </Plugin>\n"
        "</ProgramInfo>\n"
    ).encode("utf-8")


def build_cpz(request: CpzRequest) -> bytes:
    _member_name(request.name)
    if not request.assembly.startswith(b"MZ"):
        raise CpzError("main assembly is not a PE image")
    if not request.pdb.startswith(b"BSJB"):
        raise CpzError("program PDB is not portable PDB metadata")
    try:
        datetime.fromisoformat(request.compiled_on)
    except ValueError as exc:
        raise CpzError("compiled_on must be an ISO-8601 timestamp") from exc

    members = {
        f"{request.name}.dll": request.assembly,
        f"{request.name}.pdb": request.pdb,
        PROGRAM_INFO_NAME: _program_info(request),
    }
    for raw_name, payload in request.carriage.items():
        name = _member_name(raw_name)
        if name in members:
            raise CpzError(f"external carriage collides with generated member: {name}")
        if not payload:
            raise CpzError(f"external carriage member is empty: {name}")
        members[name] = payload

    out = BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(members):
            info = zipfile.ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, members[name])
    return out.getvalue()


def load_carriage(
    manifest_path: str | Path, root: str | Path
) -> tuple[str, dict[str, bytes]]:
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema_version") != CARRIAGE_SCHEMA
    ):
        raise CpzError("unsupported CPZ carriage manifest")
    sdk_version = manifest.get("sdk_version")
    rows = manifest.get("members")
    if (
        not isinstance(sdk_version, str)
        or not sdk_version
        or not isinstance(rows, list)
    ):
        raise CpzError("malformed CPZ carriage manifest")
    try:
        base = canonical_directory(Path(root))
    except (OSError, RuntimeError) as exc:
        raise CpzError("CPZ carriage root must be a real directory") from exc

    carriage: dict[str, bytes] = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"filename", "sha256"}:
            raise CpzError("malformed CPZ carriage member")
        name = _member_name(row["filename"])
        expected = row["sha256"]
        if name in carriage:
            raise CpzError(f"duplicate CPZ carriage member: {name}")
        item = read_confined_regular_file(base, name, maximum=sys.maxsize)
        if item is None:
            raise CpzError(f"CPZ carriage member is unavailable: {name}")
        payload = item.payload
        actual = sha256(payload).hexdigest()
        if actual != expected:
            raise CpzError(f"CPZ carriage digest mismatch: {name}")
        carriage[name] = payload
    if not carriage:
        raise CpzError("CPZ carriage manifest is empty")
    return sdk_version, carriage


def parse_package_profile(payload: bytes) -> CpzPackageProfile:
    if not payload or len(payload) > MAX_PACKAGE_PROFILE_BYTES:
        raise CpzError("CPZ package profile is empty or exceeds the size limit")
    try:
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise CpzError("CPZ package profile is invalid JSON") from exc
    schema_version = value.get("schema_version") if isinstance(value, dict) else None
    expected = {
        "schema_version",
        "target_profile",
        "program_version",
        "compiled_on",
        "sdk_version",
        "members",
    }
    if schema_version == PACKAGE_PROFILE_REFERENCE_SCHEMA:
        expected.add("compile_references")
    if not isinstance(value, dict) or set(value) != expected:
        raise CpzError("CPZ package profile keys disagree")
    if schema_version not in {PACKAGE_PROFILE_SCHEMA, PACKAGE_PROFILE_REFERENCE_SCHEMA}:
        raise CpzError("unsupported CPZ package profile")
    target_profile = value.get("target_profile")
    program_version = value.get("program_version")
    compiled_on = value.get("compiled_on")
    sdk_version = value.get("sdk_version")
    rows = value.get("members")
    if (
        not isinstance(target_profile, str)
        or not _IDENTIFIER.fullmatch(target_profile)
        or "//" in target_profile
        or target_profile.endswith("/")
        or "/../" in f"/{target_profile}/"
    ):
        raise CpzError("CPZ package target_profile is invalid")
    if (
        not isinstance(program_version, str)
        or not program_version
        or len(program_version) > 128
        or any(character in program_version for character in "\x00\r\n")
    ):
        raise CpzError("CPZ package program_version is invalid")
    if not isinstance(compiled_on, str):
        raise CpzError("CPZ package compiled_on is invalid")
    try:
        compiled = datetime.fromisoformat(compiled_on)
    except ValueError as exc:
        raise CpzError("CPZ package compiled_on must be an ISO-8601 timestamp") from exc
    if compiled.utcoffset() is None:
        raise CpzError("CPZ package compiled_on must carry a UTC offset")
    if (
        not isinstance(sdk_version, str)
        or not sdk_version
        or len(sdk_version) > 128
        or any(character in sdk_version for character in "\x00\r\n")
    ):
        raise CpzError("CPZ package sdk_version is invalid")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_CARRIAGE_MEMBERS:
        raise CpzError("CPZ package members must be a bounded non-empty array")

    members: list[CpzCarriageMember] = []
    filenames: set[str] = set()
    identities: set[tuple[str, str]] = set()
    member_keys = {"filename", "asset_id", "version", "sha256"}
    for row in rows:
        if not isinstance(row, dict) or set(row) != member_keys:
            raise CpzError("CPZ package member keys disagree")
        raw_filename = row.get("filename")
        asset_id = row.get("asset_id")
        version = row.get("version")
        digest = row.get("sha256")
        if not isinstance(raw_filename, str):
            raise CpzError("CPZ package member filename is invalid")
        filename = _member_name(raw_filename)
        if (
            not isinstance(asset_id, str)
            or not _IDENTIFIER.fullmatch(asset_id)
            or "//" in asset_id
            or asset_id.endswith("/")
            or "/../" in f"/{asset_id}/"
        ):
            raise CpzError("CPZ package member asset_id is invalid")
        if not isinstance(version, str) or not _VERSION.fullmatch(version):
            raise CpzError("CPZ package member version is invalid")
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise CpzError("CPZ package member sha256 is invalid")
        identity = (asset_id, version)
        if filename in filenames or identity in identities:
            raise CpzError("CPZ package member filenames and assets must be unique")
        filenames.add(filename)
        identities.add(identity)
        members.append(CpzCarriageMember(filename, asset_id, version, digest))
    compile_references: tuple[CpzCarriageMember, ...] = ()
    if schema_version == PACKAGE_PROFILE_REFERENCE_SCHEMA:
        raw_references = value.get("compile_references")
        if not isinstance(raw_references, list) or not 1 <= len(raw_references) <= 8:
            raise CpzError("CPZ package compile_references must be bounded and non-empty")
        reference_rows: list[CpzCarriageMember] = []
        member_by_filename = {item.filename: item for item in members}
        reference_names: set[str] = set()
        for row in raw_references:
            if not isinstance(row, dict) or set(row) != member_keys:
                raise CpzError("CPZ package compile reference keys disagree")
            raw_filename = row.get("filename")
            if not isinstance(raw_filename, str):
                raise CpzError("CPZ package compile reference filename is invalid")
            filename = _member_name(raw_filename)
            member = member_by_filename.get(filename)
            if member is None or row != {
                "filename": member.filename,
                "asset_id": member.asset_id,
                "version": member.version,
                "sha256": member.sha256,
            }:
                raise CpzError(
                    "CPZ package compile reference must exactly identify a carriage member"
                )
            if filename in reference_names:
                raise CpzError("CPZ package compile reference filenames must be unique")
            reference_names.add(filename)
            reference_rows.append(member)
        if reference_names != COMPILE_REFERENCE_NAMES:
            raise CpzError(
                "CPZ package v2 requires the bounded SIMPL# Pro compile reference set"
            )
        compile_references = tuple(reference_rows)
    return CpzPackageProfile(
        str(schema_version),
        target_profile,
        program_version,
        compiled_on,
        sdk_version,
        tuple(members),
        compile_references,
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise CpzError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a deterministic SIMPL# Pro CPZ")
    parser.add_argument("--name", required=True)
    parser.add_argument("--assembly", required=True)
    parser.add_argument("--pdb", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--compiled-on", required=True)
    parser.add_argument("--carriage-manifest", required=True)
    parser.add_argument("--carriage-root", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)

    output = Path(args.output)
    output = canonical_directory(output.parent) / output.name
    if output.exists() or output.is_symlink():
        raise CpzError("output already exists")
    sdk_version, carriage = load_carriage(args.carriage_manifest, args.carriage_root)
    blob = build_cpz(
        CpzRequest(
            name=args.name,
            assembly=Path(args.assembly).read_bytes(),
            pdb=Path(args.pdb).read_bytes(),
            version=args.version,
            compiled_on=args.compiled_on,
            sdk_version=sdk_version,
            carriage=carriage,
        )
    )
    try:
        write_atomic(output, blob, mode=0o666, expect_new=True)
    except FileExistsError as exc:
        raise CpzError("output already exists") from exc
    print(
        json.dumps(
            {
                "archive": output.name,
                "bytes": len(blob),
                "members": len(carriage) + 3,
                "sha256": sha256(blob).hexdigest(),
                "sdk_version": sdk_version,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
