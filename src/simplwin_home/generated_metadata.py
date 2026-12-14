from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
import re
from typing import Any, Mapping, Sequence

HOME_METADATA_SCHEMA = "simplwin.home-generated-metadata/v1"
MAX_METADATA_BYTES = 256 * 1024
MAX_LIST_ITEMS = 32
MAX_TEXT_BYTES = 4096

# Match ManifestUtil's DatFileRootObject member order so the packaged DAT is byte-comparable.
DAT_FIELD_ORDER = (
    "manufacturer", "driverId", "power", "deviceIcon", "deviceType", "deviceTypeId",
    "sdkVersion", "driverVersion", "supportedSeries", "description", "supportedModels",
    "inputs", "features", "baseModel", "communication", "driverVersionDate",
    "userAttributes", "configuration", "connections", "modelFiles", "multiPowerOff",
    "mediaServiceProviders", "artworkMode", "videoConfigurations", "zoneList",
    "audioVideoSwitcher", "extensionDeviceData", "licenseRequired", "developer",
    "developerContact", "dependencyGroup", "driverSchemaVersion", "supportedPlatforms",
    "assemblyFileName", "className", "additionalDeviceCategories",
    "requiredMinimumComponentVersions", "chRequiredMinimumComponentVersions",
)

UNPOPULATED_FIELDS = (
    "power", "deviceIcon", "inputs", "features", "configuration", "connections",
    "modelFiles", "multiPowerOff", "mediaServiceProviders", "artworkMode",
    "videoConfigurations", "zoneList", "audioVideoSwitcher", "developer",
    "additionalDeviceCategories", "requiredMinimumComponentVersions",
    "chRequiredMinimumComponentVersions",
)

# CommunicationType 5 uses the vendor's cloud transport with sentinel values in the other fields.
SUPPORTED_COMMUNICATION = {
    "CommunicationType": 5, "Protocol": -1, "Baud": -1, "Parity": -1, "HwHandshake": -1,
    "SwHandshake": -1, "DataBits": 0, "StopBits": -1, "Port": 80,
    "EnableAutoPolling": True, "EnableAutoReconnect": False, "TimeBetweenCommands": 250,
    "ResponseTimeout": 3000, "WaitForResponse": False, "IpProtocol": 0,
    "IsUserAdjustable": False, "IsSecure": False, "UserAdjustableProperties": [],
    "DeviceId": 0, "Authentication": {"Type": "None", "Required": False},
}
DERIVED_COMMUNICATION = {
    "adjustableProperties": [], "adjustable": False, "type": "Cloud", "secure": False,
    "authentication": {"type": "None", "required": False},
}

GENERAL_FIELDS = {
    "DeviceType", "Manufacturer", "BaseModel", "VersionDate", "DriverVersion",
    "SdkVersion", "Description", "Guid", "DependencyGroup", "Developer",
    "ExtensionDeviceData", "SupportedSeries", "SupportedModels",
}
DEVELOPER_FIELDS = {"Name", "Contact", "Phone", "Email", "Address", "Website"}
EXTENSION_FIELDS = {"IsExtensionDevice", "IsMediaDevice", "IsMediaSource"}

SUPPORTED_DRIVER_BASE_TYPES = ("Crestron.RAD.DeviceTypes.ExtensionDevice.AExtensionDevice",)
SUPPORTED_ATTRIBUTE_NAMESPACES = ("System.Runtime.CompilerServices", "System.Runtime.Versioning", "System.Reflection", "System.Diagnostics")

SUPPORTED_DEVICE_TYPE_IDS = ("Unknown",)
SUPPORTED_DRIVER_SCHEMA_VERSIONS = ("1.0",)
SUPPORTED_PLATFORMS = ("3-Series", "4-Series")
PIN_FIELDS = ("device_type_id", "license_required", "driver_schema_version", "supported_platforms", "driver_class")

_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_VERSION = re.compile(r"[0-9]{1,5}(\.[0-9]{1,5}){3}\Z")
_SDK_VERSION = re.compile(r"[0-9]{1,5}(\.[0-9]{1,5}){1,3}\Z")
_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}(\.[A-Za-z_][A-Za-z0-9_]{0,127}){0,15}\Z")
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S.%f"


class HomeMetadataError(ValueError):
    pass


@dataclass(frozen=True)
class HomeSourceMetadata:
    general: dict[str, Any]
    communication: dict[str, Any]
    user_attributes: list[Any]


def _require(condition: object, message: str) -> None:
    if not condition:
        raise HomeMetadataError(message)


def _text(value: object, label: str, *, allow_empty: bool = False) -> str:
    _require(isinstance(value, str), f"Home source metadata field is not text: {label}")
    assert isinstance(value, str)
    _require(len(value.encode("utf-8")) <= MAX_TEXT_BYTES, f"Home source metadata field is oversized: {label}")
    _require(not any(ord(character) < 32 for character in value), f"Home source metadata field has control characters: {label}")
    _require(allow_empty or value != "", f"Home source metadata field is empty: {label}")
    return value


def _text_list(value: object, label: str) -> list[str]:
    _require(isinstance(value, list) and 1 <= len(value) <= MAX_LIST_ITEMS, f"Home source metadata list is empty or oversized: {label}")
    assert isinstance(value, list)
    items = [_text(item, f"{label} item") for item in value]
    _require(len(set(items)) == len(items), f"Home source metadata list repeats an entry: {label}")
    return items


def _unique_pairs(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        _require(key not in result, f"Home source metadata repeats key: {key}")
        result[key] = value
    return result


def validate_home_source_metadata(raw: bytes) -> HomeSourceMetadata:
    _require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_METADATA_BYTES, "Home source metadata is empty or oversized")
    try:
        document = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise HomeMetadataError("Home source metadata is invalid JSON") from exc
    _require(isinstance(document, dict) and set(document) == {"CrestronSerialDeviceApi"}, "Home metadata uses an unsupported API shape")
    api_root = document["CrestronSerialDeviceApi"]
    _require(isinstance(api_root, dict) and set(api_root) == {"DeviceSupport", "DeviceSupport2", "GeneralInformation", "Api", "UserAttributes", "Dependencies"}, "Home metadata uses an unsupported API shape")
    _require(api_root["DeviceSupport"] == {} and api_root["DeviceSupport2"] == [], "Home metadata declares device support this slice does not derive")
    _require(api_root["UserAttributes"] == [], "Home metadata declares user attributes this slice does not derive")
    _require(api_root["Dependencies"] == [""], "Home metadata declares dependencies this slice does not derive")
    general = api_root["GeneralInformation"]
    _require(isinstance(general, dict) and set(general) == GENERAL_FIELDS, "Home GeneralInformation has unsupported fields")
    _require(isinstance(api_root["Api"], dict) and set(api_root["Api"]) == {"Communication"}, "Home Api metadata has unsupported fields")
    communication = api_root["Api"]["Communication"]
    _require(communication == SUPPORTED_COMMUNICATION, "Home communication metadata is outside supported profile")
    extension = general["ExtensionDeviceData"]
    _require(isinstance(extension, dict) and set(extension) == EXTENSION_FIELDS, "Home extension device data has unsupported fields")
    _require(all(isinstance(value, bool) for value in extension.values()), "Home extension device flags are not boolean")
    _require(extension["IsExtensionDevice"] is True, "Home metadata does not describe an extension device")
    developer = general["Developer"]
    _require(isinstance(developer, dict) and set(developer) == DEVELOPER_FIELDS, "Home developer metadata is unsupported")
    _require(_text(developer["Name"], "Developer.Name") == _text(general["Manufacturer"], "Manufacturer"), "Home developer name differs from the manufacturer and is not representable")
    _require(_text(developer["Address"], "Developer.Address", allow_empty=True) == "", "Home developer address is not representable in generated metadata")
    for field in ("Contact", "Phone", "Email", "Website"):
        _text(developer[field], f"Developer.{field}", allow_empty=True)
    _require(_GUID.fullmatch(_text(general["Guid"], "Guid")), "Home driver GUID is not a lowercase canonical GUID")
    _require(_VERSION.fullmatch(_text(general["DriverVersion"], "DriverVersion")), "Home driver version is not a four-part version")
    _require(_SDK_VERSION.fullmatch(_text(general["SdkVersion"], "SdkVersion")), "Home SDK version is malformed")
    _text(general["Description"], "Description")
    _text(general["DeviceType"], "DeviceType")
    _text(general["BaseModel"], "BaseModel")
    _require(_text(general["DependencyGroup"], "DependencyGroup", allow_empty=True) == "", "Home dependency group is not representable in generated metadata")
    _text_list(general["SupportedSeries"], "SupportedSeries")
    _text_list(general["SupportedModels"], "SupportedModels")
    date = _text(general["VersionDate"], "VersionDate")
    try:
        parsed = datetime.strptime(date, _DATE_FORMAT)
    except ValueError as exc:
        raise HomeMetadataError("Home version date is not the supported 'yyyy-MM-dd HH:mm:ss.fff' form") from exc
    _require(1980 <= parsed.year <= 2107, "Home version date is outside the packaging range")
    _require(parsed.strftime(_DATE_FORMAT)[:-3] == date, "Home version date is not written with millisecond precision")
    return HomeSourceMetadata(dict(general), dict(communication), list(api_root["UserAttributes"]))


def _pins(profile_pins: Mapping[str, Any]) -> dict[str, Any]:
    _require(isinstance(profile_pins, Mapping) and set(profile_pins) == set(PIN_FIELDS), "generated metadata pins are absent or unsupported")
    device_type_id = profile_pins["device_type_id"]
    _require(device_type_id in SUPPORTED_DEVICE_TYPE_IDS, f"generated metadata device type id is unsupported: {device_type_id!r}")
    schema_version = profile_pins["driver_schema_version"]
    _require(schema_version in SUPPORTED_DRIVER_SCHEMA_VERSIONS, f"generated metadata driver schema version is unsupported: {schema_version!r}")
    _require(profile_pins["license_required"] is False, "generated metadata cannot state a licensed driver")
    platforms = profile_pins["supported_platforms"]
    _require(isinstance(platforms, list) and 1 <= len(platforms) <= len(SUPPORTED_PLATFORMS), "generated metadata supported platforms are absent or oversized")
    _require(all(isinstance(item, str) and item in SUPPORTED_PLATFORMS for item in platforms) and len(set(platforms)) == len(platforms), "generated metadata names an unsupported platform")
    driver_class = profile_pins["driver_class"]
    _require(isinstance(driver_class, str) and _CLASS.fullmatch(driver_class), "generated metadata driver class is malformed")
    return {
        "device_type_id": device_type_id,
        "license_required": False,
        "driver_schema_version": schema_version,
        "supported_platforms": list(platforms),
        "driver_class": driver_class,
    }


def _rows(value: object, label: str) -> list[Mapping[str, Any]]:
    _require(isinstance(value, (list, tuple)), f"compiled driver {label} are not a sequence of rows")
    assert isinstance(value, (list, tuple))
    _require(all(isinstance(item, Mapping) for item in value), f"compiled driver {label} contain a malformed row")
    return list(value)


def _check_attributes(attributes: object) -> tuple[str, ...]:
    declared = sorted({str(item.get("attribute_type")) for item in _rows(attributes, "attribute rows")})
    unsupported = [name for name in declared if not any(name.startswith(f"{space}.") for space in SUPPORTED_ATTRIBUTE_NAMESPACES)]
    _require(not unsupported, f"freshly compiled driver declares programming or driver metadata attributes this slice cannot represent: {', '.join(unsupported)}")
    return tuple(declared)


def _driver_identity(pins: Mapping[str, Any], assembly_name: str, assembly: Mapping[str, Any], types: object, bases: object) -> tuple[str, str, str, str]:
    _require(isinstance(assembly, Mapping) and assembly.get("name") == assembly_name, "compiled driver assembly identity disagrees with the Home profile")
    version = assembly.get("version")
    _require(isinstance(version, str) and _VERSION.fullmatch(version), "compiled driver assembly version is malformed")
    candidates = [item for item in _rows(types, "type rows") if item.get("full_name") == pins["driver_class"]]
    _require(len(candidates) == 1, f"pinned driver class is absent or ambiguous in the compiled driver: {pins['driver_class']}")
    declared = candidates[0]
    _require(declared.get("kind") == "class" and declared.get("visibility") == "public" and not declared.get("nested"), "pinned driver class is not a public top-level class in the compiled driver")
    declared_bases = [item for item in _rows(bases, "base type rows") if item.get("full_name") == pins["driver_class"]]
    _require(len(declared_bases) == 1, f"pinned driver class has no single declared base type: {pins['driver_class']}")
    base = declared_bases[0].get("base_type")
    _require(base in SUPPORTED_DRIVER_BASE_TYPES, f"pinned class is not a supported extension-driver type: {pins['driver_class']} extends {base!r}")
    return f"{assembly_name}.dll", pins["driver_class"], str(version), str(base)


def generate_home_dat(source_metadata: bytes, *, assembly_name: str, assembly: Mapping[str, Any], types: object, bases: object, attributes: object, pins: Mapping[str, Any]) -> tuple[bytes, dict[str, Any]]:
    metadata = validate_home_source_metadata(source_metadata)
    pinned = _pins(pins)
    general = metadata.general
    assembly_file_name, class_name, assembly_version, base_type = _driver_identity(pinned, assembly_name, assembly, types, bases)
    declared_attributes = _check_attributes(attributes)
    _require(general["DriverVersion"] == assembly_version, "locked source driver version disagrees with the freshly compiled driver assembly")
    developer = general["Developer"]
    document: dict[str, Any] = {
        "manufacturer": general["Manufacturer"],
        "driverId": general["Guid"],
        "deviceType": general["DeviceType"],
        "deviceTypeId": pinned["device_type_id"],
        "sdkVersion": general["SdkVersion"],
        "driverVersion": general["DriverVersion"],
        "supportedSeries": list(general["SupportedSeries"]),
        "description": general["Description"],
        "supportedModels": list(general["SupportedModels"]),
        "baseModel": general["BaseModel"],
        "communication": dict(DERIVED_COMMUNICATION),
        "driverVersionDate": general["VersionDate"],
        "userAttributes": list(metadata.user_attributes),
        "extensionDeviceData": {key[0].lower() + key[1:]: value for key, value in general["ExtensionDeviceData"].items()},
        "licenseRequired": pinned["license_required"],
        "developerContact": {
            "company": None,
            "contact": developer["Contact"] or None,
            "email": developer["Email"] or None,
            "website": developer["Website"] or None,
            "phoneNumber": developer["Phone"] or None,
        },
        "dependencyGroup": general["DependencyGroup"],
        "driverSchemaVersion": pinned["driver_schema_version"],
        "supportedPlatforms": list(pinned["supported_platforms"]),
        "assemblyFileName": assembly_file_name,
        "className": class_name,
    }
    document.update({field: None for field in UNPOPULATED_FIELDS})
    missing = set(DAT_FIELD_ORDER) - set(document)
    _require(not missing, f"generated metadata is incomplete: {sorted(missing)}")
    _require(set(document) == set(DAT_FIELD_ORDER), f"generated metadata emitted an unknown field: {sorted(set(document) - set(DAT_FIELD_ORDER))}")
    ordered = {field: document[field] for field in DAT_FIELD_ORDER}
    data = json.dumps(ordered, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    receipt = {
        "schema_version": HOME_METADATA_SCHEMA,
        "generated": True,
        "encoding": "utf-8 compact json, vendor DatFileRootObject member order, no BOM",
        "provenance": {
            **{field: "locked-source-metadata" for field in ("manufacturer", "driverId", "deviceType", "sdkVersion", "driverVersion", "supportedSeries", "description", "supportedModels", "baseModel", "communication", "driverVersionDate", "userAttributes", "extensionDeviceData", "developerContact", "dependencyGroup")},
            **{field: "compiled-driver-assembly" for field in ("assemblyFileName", "className")},
            **{field: "locked-profile-pin" for field in ("deviceTypeId", "licenseRequired", "driverSchemaVersion", "supportedPlatforms")},
            **{field: "unpopulated-in-locked-source" for field in UNPOPULATED_FIELDS},
        },
        "pins": pinned,
        "driver_assembly": {"name": assembly_name, "version": assembly_version, "class_name": class_name, "base_type": base_type, "declared_attributes": list(declared_attributes)},
        "bytes": len(data),
    }
    _require(set(receipt["provenance"]) == set(DAT_FIELD_ORDER), "generated metadata provenance does not cover every field")
    return data, receipt
