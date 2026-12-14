from __future__ import annotations

from datetime import datetime
from hashlib import sha256
from io import BytesIO
import json
from pathlib import PurePosixPath
import re
from typing import Mapping
import xml.etree.ElementTree as ET
import zipfile
import zlib

from simplwin_clz.assembly_safety import AssemblyInput, read_assembly_declarations, read_manifest_resources

from .layout import HomeNames, home_names


HOME_PACKAGE_SCHEMA = "simplwin.home-package/v1"
DAT_GENERATION = ("locked-existing-carriage", "generated-from-locked-source")
MAX_MEMBERS = 16
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_PACKAGE_BYTES = 128 * 1024 * 1024
_TRANSLATION = re.compile(r"\^([A-Za-z][A-Za-z0-9_.-]{0,127})")
_BINDING = re.compile(r"\{([A-Za-z][A-Za-z0-9_.-]{0,127})\}")
_COMMAND = re.compile(r"command:([A-Za-z][A-Za-z0-9_.-]{0,127})")


class HomePackageError(ValueError):
    pass


def safe_member_name(value: str) -> str:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > 255:
        raise HomePackageError("package member name is invalid")
    if "\\" in value or any(ord(ch) < 32 for ch in value):
        raise HomePackageError("package member name contains unsafe characters")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in value.split("/")):
        raise HomePackageError("package member name must be a plain relative POSIX path")
    return value


def _json(data: bytes, label: str) -> dict:
    if len(data) > 2 * 1024 * 1024:
        raise HomePackageError(f"{label} exceeds the size limit")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise HomePackageError(f"{label} has duplicate key {key}")
            result[key] = value
        return result
    try:
        document = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise HomePackageError(f"{label} is invalid JSON") from exc
    if not isinstance(document, dict):
        raise HomePackageError(f"{label} must be an object")
    return document


def _validate_structure(members: Mapping[str, bytes], names: HomeNames) -> tuple[tuple[int, ...], dict, str]:
    if tuple(members) != names.members:
        raise HomePackageError("package member names or order disagree with the Home profile")
    if len(members) > MAX_MEMBERS or sum(len(value) for value in members.values()) > MAX_PACKAGE_BYTES:
        raise HomePackageError("package exceeds bounded size")
    for name, payload in members.items():
        safe_member_name(name)
        if not isinstance(payload, bytes) or not payload or len(payload) > MAX_MEMBER_BYTES:
            raise HomePackageError(f"package member is empty or oversized: {name}")
    declarations = {}
    for name in (names.driver_dll, *names.assemblies):
        parsed, errors = read_assembly_declarations((AssemblyInput(PurePosixPath(name).name, members[name]),))
        if errors or len(parsed) != 1 or parsed[0].assembly["name"] != PurePosixPath(name).stem:
            raise HomePackageError(f"managed package member has invalid identity: {name}")
        declarations[name] = parsed[0]
    metadata = _json(members[names.driver_dat], "locked .dat")
    if metadata.get("assemblyFileName") != names.driver_dll or not isinstance(metadata.get("extensionDeviceData"), dict) or metadata["extensionDeviceData"].get("isExtensionDevice") is not True:
        raise HomePackageError("locked .dat does not describe the Home extension")
    version = metadata.get("driverVersion")
    if not isinstance(version, str) or declarations[names.driver_dll].assembly["version"] != version:
        raise HomePackageError("locked .dat version disagrees with compiled driver assembly")
    class_name = metadata.get("className")
    if not isinstance(class_name, str) or class_name not in {item["full_name"] for item in declarations[names.driver_dll].types}:
        raise HomePackageError("locked .dat className is absent from compiled driver")
    api = embedded_driver_metadata(members[names.driver_dll], names).get("CrestronSerialDeviceApi")
    general = api.get("GeneralInformation") if isinstance(api, dict) else None
    if not isinstance(general, dict) or general.get("DriverVersion") != version or general.get("Guid") != metadata.get("driverId"):
        raise HomePackageError("embedded driver metadata disagrees with the packed .dat identity")
    date = metadata.get("driverVersionDate")
    try:
        parsed = datetime.strptime(date, "%Y-%m-%d %H:%M:%S.%f")
    except (TypeError, ValueError) as exc:
        raise HomePackageError("locked .dat has an invalid driverVersionDate") from exc
    if not 1980 <= parsed.year <= 2107:
        raise HomePackageError("locked .dat date is outside ZIP range")
    ui_data = members[f"uidefinitions/{names.driver}.xml"]
    try:
        ui = ET.fromstring(ui_data)
        ui_text = ui_data.decode("utf-8-sig")
    except (ET.ParseError, UnicodeError) as exc:
        raise HomePackageError("UI definition is invalid XML") from exc
    if ui.tag.rsplit("}", 1)[-1] != "uidefinition":
        raise HomePackageError("UI definition has the wrong root")
    translations = _json(members["translations/en-US.json"], "translations")
    if any(not isinstance(translations.get(key), str) or not translations[key] for key in _TRANSLATION.findall(ui_text)):
        raise HomePackageError("UI translation is absent or empty")
    stamp = parsed.year, parsed.month, parsed.day, parsed.hour, parsed.minute, parsed.second
    return stamp, metadata, ui_text


def embedded_driver_resource(driver: bytes, names: HomeNames | None = None) -> bytes:
    names = names or home_names()
    parsed, errors = read_manifest_resources((AssemblyInput(names.driver_dll, driver),))
    if errors or len(parsed) != 1:
        raise HomePackageError("compiled driver manifest resources are unreadable")
    candidates = [(name, payload) for name, payload in parsed[0].resources if name.casefold().endswith(".json")]
    if [name for name, _ in candidates] != [names.embedded_resource]:
        raise HomePackageError(f"compiled driver must embed exactly one {names.embedded_resource} driver-data resource")
    return candidates[0][1]


def embedded_driver_metadata(driver: bytes, names: HomeNames | None = None) -> dict:
    return _json(embedded_driver_resource(driver, names), "embedded driver metadata")


def validate_home_members(members: Mapping[str, bytes], source_text: str, names: HomeNames | None = None) -> tuple[int, ...]:
    stamp, _, ui_text = _validate_structure(members, names or home_names())
    for key in set(_BINDING.findall(ui_text)) | set(_COMMAND.findall(ui_text)):
        if f'"{key}"' not in source_text:
            raise HomePackageError(f"UI binding or command is absent from locked source: {key}")
    return stamp


def inspect_home_pkg(data: bytes, layout: HomeNames | None = None) -> tuple[dict[str, bytes], dict]:
    if not isinstance(data, bytes) or not data or len(data) > MAX_PACKAGE_BYTES:
        raise HomePackageError("package is empty or exceeds bounded size")
    if not data.startswith(b"PK\x03\x04") or data[-22:-18] != b"PK\x05\x06":
        raise HomePackageError("package is not one plain ZIP archive without prefix or comment")
    layout = layout or home_names()
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            infos = archive.infolist()
            names = tuple(info.filename for info in infos)
            if names != layout.members or len(set(names)) != len(names):
                raise HomePackageError("package member names or order disagree with the Home profile")
            if sum(info.file_size for info in infos) > MAX_PACKAGE_BYTES:
                raise HomePackageError("package exceeds bounded size")
            members = {}
            for info in infos:
                if info.flag_bits & 0x1 or info.compress_type != zipfile.ZIP_DEFLATED:
                    raise HomePackageError(f"package member is encrypted or not deflated: {info.filename}")
                if info.file_size > MAX_MEMBER_BYTES or info.is_dir():
                    raise HomePackageError(f"package member is oversized or a directory: {info.filename}")
                with archive.open(info) as stream:
                    payload = stream.read(info.file_size + 1)
                if len(payload) != info.file_size:
                    raise HomePackageError(f"package member size disagrees with its header: {info.filename}")
                members[info.filename] = payload
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, NotImplementedError, OSError, zlib.error) as exc:
        raise HomePackageError("package is not a readable ZIP archive") from exc
    stamp, metadata, _ = _validate_structure(members, layout)
    for info in infos:
        if info.date_time != stamp or info.create_system != 3 or info.external_attr >> 16 != 0o100644:
            raise HomePackageError(f"package member metadata is not the deterministic profile: {info.filename}")
    return members, metadata


def build_home_pkg(members: Mapping[str, bytes], source_text: str, *, dat_generation: str = "locked-existing-carriage", layout: HomeNames | None = None) -> tuple[bytes, dict]:
    if dat_generation not in DAT_GENERATION:
        raise HomePackageError(f"unsupported .dat provenance: {dat_generation!r}")
    stamp = validate_home_members(members, source_text, layout)
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, payload in members.items():
            info = zipfile.ZipInfo(name, date_time=stamp)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    data = output.getvalue()
    if len(data) > MAX_PACKAGE_BYTES:
        raise HomePackageError("package exceeds bounded size")
    with zipfile.ZipFile(BytesIO(data)) as archive:
        if archive.testzip() is not None or tuple(archive.namelist()) != tuple(members):
            raise HomePackageError("written package failed archive verification")
        for name, expected in members.items():
            if archive.read(name) != expected:
                raise HomePackageError(f"written package member changed: {name}")
            info = archive.getinfo(name)
            if info.date_time != stamp or info.create_system != 3 or info.external_attr >> 16 != 0o100644:
                raise HomePackageError(f"written package member metadata changed: {name}")
    receipt = {
        "schema_version": HOME_PACKAGE_SCHEMA,
        "sha256": sha256(data).hexdigest(),
        "bytes": len(data),
        "member_hashes": {name: sha256(payload).hexdigest() for name, payload in members.items()},
        "dat_generation": dat_generation,
    }
    return data, receipt
