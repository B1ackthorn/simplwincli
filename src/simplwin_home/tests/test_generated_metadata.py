from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from typing import Any

import pytest

from simplwin_home.generated_metadata import (
    DAT_FIELD_ORDER,
    HomeMetadataError,
    generate_home_dat,
    validate_home_source_metadata,
)
from simplwin_home.package import HomePackageError, build_home_pkg

PINS = {
    "device_type_id": "Unknown",
    "license_required": False,
    "driver_schema_version": "1.0",
    "supported_platforms": ["4-Series"],
    "driver_class": "HomeDriver.HomeDriverMain",
}


def _source() -> dict[str, Any]:
    return {
        "CrestronSerialDeviceApi": {
            "DeviceSupport": {},
            "DeviceSupport2": [],
            "GeneralInformation": {
                "DeviceType": "Utility",
                "Manufacturer": "Example Manufacturer",
                "BaseModel": "Example Remote Support",
                "VersionDate": "2026-09-08 00:00:00.000",
                "DriverVersion": "0.5.0.0",
                "SdkVersion": "6.0.0",
                "Description": "Example Manufacturer remote-support tunnel",
                "Guid": "53bd9b56-d1d1-4935-b8c0-f80e7db50926",
                "DependencyGroup": "",
                "Developer": {
                    "Name": "Example Manufacturer",
                    "Contact": "Example Support",
                    "Phone": "",
                    "Email": "support@example.com",
                    "Address": "",
                    "Website": "https://www.example.com",
                },
                "ExtensionDeviceData": {
                    "IsExtensionDevice": True,
                    "IsMediaDevice": False,
                    "IsMediaSource": False,
                },
                "SupportedSeries": ["Example Remote Support"],
                "SupportedModels": ["Example Remote Support"],
            },
            "Api": {
                "Communication": {
                    "CommunicationType": 5, "Protocol": -1, "Baud": -1, "Parity": -1,
                    "HwHandshake": -1, "SwHandshake": -1, "DataBits": 0, "StopBits": -1,
                    "Port": 80, "EnableAutoPolling": True, "EnableAutoReconnect": False,
                    "TimeBetweenCommands": 250, "ResponseTimeout": 3000,
                    "WaitForResponse": False, "IpProtocol": 0, "IsUserAdjustable": False,
                    "Authentication": {"Type": "None", "Required": False},
                    "IsSecure": False, "UserAdjustableProperties": [], "DeviceId": 0,
                }
            },
            "UserAttributes": [],
            "Dependencies": [""],
        }
    }


BASE = "Crestron.RAD.DeviceTypes.ExtensionDevice.AExtensionDevice"
ATTRIBUTES = [
    {"attribute_type": "System.Reflection.AssemblyTitleAttribute", "parent": "Assembly", "declaring_type": None},
    {"attribute_type": "System.Runtime.Versioning.TargetFrameworkAttribute", "parent": "Assembly", "declaring_type": None},
]


def _types(full_name: str = "HomeDriver.HomeDriverMain", **overrides: Any) -> list[dict[str, Any]]:
    declared = {"full_name": full_name, "kind": "class", "visibility": "public", "nested": False}
    declared.update(overrides)
    return [{"full_name": "HomeDriver.Internal.Bridge", "kind": "class", "visibility": "private", "nested": False}, declared]


def _bases(full_name: str = "HomeDriver.HomeDriverMain", base_type: str | None = BASE) -> list[dict[str, Any]]:
    return [
        {"full_name": "HomeDriver.Internal.Bridge", "base_type": "System.Object", "base_assembly": "mscorlib"},
        {"full_name": full_name, "base_type": base_type, "base_assembly": "RADCommon"},
    ]


DEFAULT = object()


def _generate(source: dict[str, Any] | None = None, *, version: str = "0.5.0.0", types: Any = DEFAULT, bases: Any = DEFAULT, attributes: Any = DEFAULT, pins: Any = DEFAULT) -> tuple[bytes, dict[str, Any]]:
    return generate_home_dat(
        json.dumps(source if source is not None else _source()).encode("utf-8"),
        assembly_name="HomeDriver",
        assembly={"name": "HomeDriver", "version": version},
        types=_types() if types is DEFAULT else types,
        bases=_bases() if bases is DEFAULT else bases,
        attributes=ATTRIBUTES if attributes is DEFAULT else attributes,
        pins=PINS if pins is DEFAULT else pins,
    )


def test_generated_dat_matches_field_by_field_expectation() -> None:
    data, receipt = _generate()
    expected = {
        "manufacturer": "Example Manufacturer",
        "driverId": "53bd9b56-d1d1-4935-b8c0-f80e7db50926",
        "power": None,
        "deviceIcon": None,
        "deviceType": "Utility",
        "deviceTypeId": "Unknown",
        "sdkVersion": "6.0.0",
        "driverVersion": "0.5.0.0",
        "supportedSeries": ["Example Remote Support"],
        "description": "Example Manufacturer remote-support tunnel",
        "supportedModels": ["Example Remote Support"],
        "inputs": None,
        "features": None,
        "baseModel": "Example Remote Support",
        "communication": {
            "adjustableProperties": [], "adjustable": False, "type": "Cloud",
            "secure": False, "authentication": {"type": "None", "required": False},
        },
        "driverVersionDate": "2026-09-08 00:00:00.000",
        "userAttributes": [],
        "configuration": None,
        "connections": None,
        "modelFiles": None,
        "multiPowerOff": None,
        "mediaServiceProviders": None,
        "artworkMode": None,
        "videoConfigurations": None,
        "zoneList": None,
        "audioVideoSwitcher": None,
        "extensionDeviceData": {"isExtensionDevice": True, "isMediaDevice": False, "isMediaSource": False},
        "licenseRequired": False,
        "developer": None,
        "developerContact": {
            "company": None, "contact": "Example Support",
            "email": "support@example.com",
            "website": "https://www.example.com", "phoneNumber": None,
        },
        "dependencyGroup": "",
        "driverSchemaVersion": "1.0",
        "supportedPlatforms": ["4-Series"],
        "assemblyFileName": "HomeDriver.dll",
        "className": "HomeDriver.HomeDriverMain",
        "additionalDeviceCategories": None,
        "requiredMinimumComponentVersions": None,
        "chRequiredMinimumComponentVersions": None,
    }
    document = json.loads(data)
    assert list(document) == list(DAT_FIELD_ORDER)
    assert document == expected
    assert data == json.dumps(expected, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert set(receipt["provenance"]) == set(DAT_FIELD_ORDER)


def test_generation_is_deterministic_across_repeated_derivations() -> None:
    first, first_receipt = _generate()
    second, second_receipt = _generate()
    assert first == second
    assert first_receipt == second_receipt


def test_driver_version_change_produces_fresh_metadata() -> None:
    baseline, _ = _generate()
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["DriverVersion"] = "0.6.0.0"
    changed, receipt = _generate(source, version="0.6.0.0")
    assert changed != baseline
    assert json.loads(changed)["driverVersion"] == "0.6.0.0"
    assert receipt["driver_assembly"]["version"] == "0.6.0.0"


def test_driver_identity_change_produces_fresh_metadata() -> None:
    baseline, _ = _generate()
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["Guid"] = "11111111-2222-3333-4444-555555555555"
    changed, _ = _generate(source)
    assert changed != baseline
    assert json.loads(changed)["driverId"] == "11111111-2222-3333-4444-555555555555"


def test_driver_class_change_produces_fresh_metadata() -> None:
    baseline, _ = _generate()
    pins = dict(PINS, driver_class="HomeDriver.ReflectionDriver")
    changed, _ = _generate(types=_types("HomeDriver.ReflectionDriver"), bases=_bases("HomeDriver.ReflectionDriver"), pins=pins)
    assert changed != baseline
    assert json.loads(changed)["className"] == "HomeDriver.ReflectionDriver"


def test_developer_change_produces_fresh_metadata() -> None:
    baseline, _ = _generate()
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["Developer"]["Phone"] = "555-0100"
    changed, _ = _generate(source)
    assert changed != baseline
    assert json.loads(changed)["developerContact"]["phoneNumber"] == "555-0100"


def test_pinned_class_must_be_a_supported_extension_driver_type() -> None:
    with pytest.raises(HomeMetadataError, match="not a supported extension-driver type"):
        _generate(bases=_bases(base_type="System.Object"))
    with pytest.raises(HomeMetadataError, match="not a supported extension-driver type"):
        _generate(bases=_bases(base_type=None))
    with pytest.raises(HomeMetadataError, match="no single declared base type"):
        _generate(bases=_bases("HomeDriver.Other"))


def test_unsupported_compiled_driver_attributes_refuse_by_name() -> None:
    programming = ATTRIBUTES + [{"attribute_type": "Crestron.SimplSharp.SimplPlusAttribute", "parent": "TypeDef", "declaring_type": "HomeDriver.HomeDriverMain"}]
    with pytest.raises(HomeMetadataError, match="Crestron.SimplSharp.SimplPlusAttribute"):
        _generate(attributes=programming)
    driver_metadata = ATTRIBUTES + [{"attribute_type": "Crestron.RAD.Common.Attributes.DriverPropertyAttribute", "parent": "MethodDef", "declaring_type": "HomeDriver.HomeDriverMain"}]
    with pytest.raises(HomeMetadataError, match="DriverPropertyAttribute"):
        _generate(attributes=driver_metadata)
    receipt = _generate()[1]
    assert receipt["driver_assembly"]["base_type"] == BASE
    assert receipt["driver_assembly"]["declared_attributes"] == sorted(item["attribute_type"] for item in ATTRIBUTES)


@pytest.mark.parametrize("rows", ["not-a-sequence", [None], [["full_name"]], [{"full_name": 5}], 7])
def test_malformed_declaration_rows_fail_as_home_errors(rows: Any) -> None:
    for keyword in ("types", "bases", "attributes"):
        with pytest.raises(HomeMetadataError):
            _generate(**{keyword: rows})


@pytest.mark.parametrize("platforms", [[{}], [[]], [{}, "4-Series"], ["4-Series", "4-Series"]])
def test_unhashable_or_repeated_platform_pins_fail_as_home_errors(platforms: Any) -> None:
    with pytest.raises(HomeMetadataError, match="unsupported platform"):
        _generate(pins=dict(PINS, supported_platforms=platforms))


@pytest.mark.parametrize("pins", ["text", 5, None, ["driver_class"], {"device_type_id": {"a": 1}, "license_required": False, "driver_schema_version": "1.0", "supported_platforms": ["4-Series"], "driver_class": "X"}, {"device_type_id": "Unknown", "license_required": False, "driver_schema_version": "1.0", "supported_platforms": "4-Series", "driver_class": "X"}, {"device_type_id": "Unknown", "license_required": False, "driver_schema_version": "1.0", "supported_platforms": ["4-Series"], "driver_class": 5}])
def test_malformed_pins_fail_as_home_errors(pins: Any) -> None:
    with pytest.raises(HomeMetadataError):
        _generate(pins=pins)


@pytest.mark.parametrize("raw", [b"[]", b'"text"', b"null", b'{"CrestronSerialDeviceApi": []}', b'{"CrestronSerialDeviceApi": {"DeviceSupport": {}, "DeviceSupport2": [], "GeneralInformation": 5, "Api": {}, "UserAttributes": [], "Dependencies": [""]}}', b"\xff\xfe not json"])
def test_malformed_source_json_fails_as_home_errors(raw: bytes) -> None:
    with pytest.raises(HomeMetadataError):
        validate_home_source_metadata(raw)


def test_malformed_scalar_source_values_fail_as_home_errors() -> None:
    for field, value in (("Manufacturer", 5), ("SupportedSeries", "Series"), ("SupportedModels", [5]), ("ExtensionDeviceData", []), ("Developer", "Developer"), ("VersionDate", 20260908), ("Guid", None)):
        source = _source()
        source["CrestronSerialDeviceApi"]["GeneralInformation"][field] = value
        with pytest.raises(HomeMetadataError):
            _generate(source)


def test_source_driver_version_must_match_the_compiled_assembly() -> None:
    with pytest.raises(HomeMetadataError, match="freshly compiled driver assembly"):
        _generate(version="0.6.0.0")


def test_pinned_driver_class_must_be_a_public_top_level_class_in_the_compiled_driver() -> None:
    with pytest.raises(HomeMetadataError, match="absent or ambiguous"):
        _generate(types=_types("HomeDriver.OtherDriver"))
    with pytest.raises(HomeMetadataError, match="public top-level class"):
        _generate(types=_types(visibility="private"))
    with pytest.raises(HomeMetadataError, match="public top-level class"):
        _generate(types=_types(nested=True))
    with pytest.raises(HomeMetadataError, match="absent or ambiguous"):
        _generate(types=_types() + _types())


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (("DeviceSupport", {"Power": {}}), "device support"),
        (("DeviceSupport2", [{"Model": "X"}]), "device support"),
        (("UserAttributes", [{"Name": "Token"}]), "user attributes"),
        (("Dependencies", ["SomeDependency"]), "dependencies"),
    ],
)
def test_unsupported_api_sections_refuse_by_name(mutation: tuple[str, Any], message: str) -> None:
    source = _source()
    source["CrestronSerialDeviceApi"][mutation[0]] = mutation[1]
    with pytest.raises(HomeMetadataError, match=message):
        _generate(source)


def test_unsupported_communication_profile_refuses() -> None:
    source = _source()
    source["CrestronSerialDeviceApi"]["Api"]["Communication"]["CommunicationType"] = 3
    with pytest.raises(HomeMetadataError, match="communication metadata is outside supported profile"):
        _generate(source)


def test_unrepresentable_developer_and_dependency_group_refuse() -> None:
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["Developer"]["Name"] = "Someone Else"
    with pytest.raises(HomeMetadataError, match="developer name differs from the manufacturer"):
        _generate(source)
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["Developer"]["Address"] = "1 Main St"
    with pytest.raises(HomeMetadataError, match="developer address is not representable"):
        _generate(source)
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["DependencyGroup"] = "shared-singleton"
    with pytest.raises(HomeMetadataError, match="dependency group is not representable"):
        _generate(source)


def test_non_extension_driver_refuses() -> None:
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["ExtensionDeviceData"]["IsExtensionDevice"] = False
    with pytest.raises(HomeMetadataError, match="does not describe an extension device"):
        _generate(source)


def test_unknown_general_information_field_refuses() -> None:
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["LicenseRequired"] = True
    with pytest.raises(HomeMetadataError, match="GeneralInformation has unsupported fields"):
        _generate(source)


def test_malformed_version_date_refuses() -> None:
    source = _source()
    source["CrestronSerialDeviceApi"]["GeneralInformation"]["VersionDate"] = "2026-09-08T00:00:00Z"
    with pytest.raises(HomeMetadataError, match="version date is not the supported"):
        _generate(source)


def test_pins_outside_the_supported_set_refuse() -> None:
    with pytest.raises(HomeMetadataError, match="device type id is unsupported"):
        _generate(pins=dict(PINS, device_type_id="FlatPanelDisplay"))
    with pytest.raises(HomeMetadataError, match="driver schema version is unsupported"):
        _generate(pins=dict(PINS, driver_schema_version="2.0"))
    with pytest.raises(HomeMetadataError, match="cannot state a licensed driver"):
        _generate(pins=dict(PINS, license_required=True))
    with pytest.raises(HomeMetadataError, match="unsupported platform"):
        _generate(pins=dict(PINS, supported_platforms=["5-Series"]))
    with pytest.raises(HomeMetadataError, match="pins are absent or unsupported"):
        _generate(pins={key: value for key, value in PINS.items() if key != "driver_class"})
    with pytest.raises(HomeMetadataError, match="pins are absent or unsupported"):
        _generate(pins=dict(PINS, deviceTypeId="Unknown"))


def test_duplicate_source_keys_and_oversized_input_refuse() -> None:
    raw = b'{"CrestronSerialDeviceApi": {}, "CrestronSerialDeviceApi": {}}'
    with pytest.raises(HomeMetadataError, match="repeats key"):
        validate_home_source_metadata(raw)
    with pytest.raises(HomeMetadataError, match="empty or oversized"):
        validate_home_source_metadata(b"")


def test_package_receipt_records_generated_provenance_and_refuses_unknown_values() -> None:
    with pytest.raises(HomePackageError, match="unsupported .dat provenance"):
        build_home_pkg({}, "", dat_generation="borrowed-from-a-previous-package")


def _result_validator(jsonschema: Any, schemas: Path, result_schema: dict[str, Any]) -> Any:
    from referencing import Registry, Resource

    generated = json.loads((schemas / "home-generated-metadata-v1.schema.json").read_text())
    registry = Registry().with_resource(generated["$id"], Resource.from_contents(generated))
    return jsonschema.validators.validator_for(result_schema)(result_schema, registry=registry)


def test_historical_v1_receipts_stay_valid_and_generated_receipts_need_provenance() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schemas = Path(__file__).resolve().parents[1] / "schemas"
    result_schema = json.loads((schemas / "home-project-result-v1.schema.json").read_text())
    validator = _result_validator(jsonschema, schemas, result_schema)
    historical = json.loads((Path(__file__).resolve().parent / "data" / "home-result-v1-carriage.json").read_text())
    validator.validate(historical)
    assert "generated_metadata" not in historical
    assert "remaining_gates" in historical
    validator.validate({key: value for key, value in historical.items() if key != "remaining_gates"})

    _, receipt = _generate()
    generated = deepcopy(historical)
    generated["package"]["dat_generation"] = "generated-from-locked-source"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(generated)
    generated["generated_metadata"] = receipt
    validator.validate(generated)
    generated["generated_metadata"]["provenance"].pop("className")
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(generated)
    carriage = deepcopy(historical)
    carriage["generated_metadata"] = receipt
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(carriage)


def test_receipt_matches_the_published_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(__file__).resolve().parents[1] / "schemas" / "home-generated-metadata-v1.schema.json").read_text())
    _, receipt = _generate()
    jsonschema.validate(receipt, schema)
    broken = deepcopy(receipt)
    broken["provenance"].pop("className")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(broken, schema)
