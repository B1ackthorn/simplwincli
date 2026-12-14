from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

import pytest

from simplwin_clz.tests.managed_assembly import TypeFixture, managed_assembly
from simplwin_home.project_build import LockedHomeBuildError, _check_embedded_metadata, _check_metadata


def _metadata_fixture(tmp_path: Path) -> tuple[dict, dict, dict]:
    general = {
        "DeviceType": "Utility", "Manufacturer": "Example", "BaseModel": "Driver",
        "VersionDate": "2026-09-08 00:00:00.000", "DriverVersion": "1.0.0.0",
        "SdkVersion": "6.0.0", "Description": "Extension",
        "Guid": "53bd9b56-d1d1-4935-b8c0-f80e7db50926", "DependencyGroup": "",
        "Developer": {
            "Name": "Example", "Contact": "Support", "Phone": "", "Email": "support@example.com",
            "Address": "", "Website": "https://example.com",
        },
        "ExtensionDeviceData": {
            "IsExtensionDevice": True, "IsMediaDevice": False, "IsMediaSource": False,
        },
        "SupportedSeries": ["Example"], "SupportedModels": ["Driver"],
    }
    communication = {
        "CommunicationType": 5, "Protocol": -1, "Baud": -1, "Parity": -1,
        "HwHandshake": -1, "SwHandshake": -1, "DataBits": 0, "StopBits": -1,
        "Port": 80, "EnableAutoPolling": True, "EnableAutoReconnect": False,
        "TimeBetweenCommands": 250, "ResponseTimeout": 3000, "WaitForResponse": False,
        "IpProtocol": 0, "IsUserAdjustable": False, "Authentication": {"Type": "None", "Required": False},
        "IsSecure": False, "UserAdjustableProperties": [], "DeviceId": 0,
    }
    source = {
        "CrestronSerialDeviceApi": {
            "DeviceSupport": {}, "DeviceSupport2": [], "GeneralInformation": general,
            "Api": {"Communication": communication}, "UserAttributes": [], "Dependencies": [""],
        }
    }
    (tmp_path / "metadata.json").write_text(json.dumps(source))
    dat = {
        "driverId": general["Guid"], "manufacturer": general["Manufacturer"],
        "baseModel": general["BaseModel"], "driverVersion": general["DriverVersion"],
        "sdkVersion": general["SdkVersion"], "description": general["Description"],
        "deviceType": general["DeviceType"], "driverVersionDate": general["VersionDate"],
        "dependencyGroup": "", "supportedSeries": ["Example"], "supportedModels": ["Driver"],
        "extensionDeviceData": {
            "isExtensionDevice": True, "isMediaDevice": False, "isMediaSource": False,
        },
        "developer": None,
        "developerContact": {
            "company": None, "contact": "Support", "phoneNumber": None,
            "email": "support@example.com", "website": "https://example.com",
        },
        "communication": {
            "type": "Cloud", "secure": False, "adjustable": False,
            "adjustableProperties": [], "authentication": {"type": "None", "required": False},
        },
        "userAttributes": [], "assemblyFileName": "HomeDriver.dll",
    }
    return {"metadata_file": "metadata.json"}, source, dat


def test_locked_dat_phone_number_must_match_source(tmp_path: Path) -> None:
    profile, _, dat = _metadata_fixture(tmp_path)
    _check_metadata(profile, tmp_path, {"HomeDriver.dat": json.dumps(dat).encode()})
    dat["developerContact"]["phoneNumber"] = "555-0100"
    with pytest.raises(LockedHomeBuildError, match="developer contact diverges: Phone"):
        _check_metadata(profile, tmp_path, {"HomeDriver.dat": json.dumps(dat).encode()})


def test_locked_dat_rejects_unrepresented_developer_company(tmp_path: Path) -> None:
    profile, _, dat = _metadata_fixture(tmp_path)
    dat["developerContact"]["company"] = "stale company"
    with pytest.raises(LockedHomeBuildError, match="developer contact"):
        _check_metadata(profile, tmp_path, {"HomeDriver.dat": json.dumps(dat).encode()})


def test_embedded_driver_metadata_must_match_locked_source_byte_for_byte(tmp_path: Path) -> None:
    locked = b'{"CrestronSerialDeviceApi": {"GeneralInformation": {}}}'
    (tmp_path / "metadata.json").write_bytes(locked)
    profile = {"metadata_file": "metadata.json"}
    driver = managed_assembly(
        "HomeDriver", (TypeFixture("HomeDriver", "HomeDriverMain"),),
        resources=(("HomeDriver.HomeDriver.json", locked),),
    )
    receipt = _check_embedded_metadata(profile, tmp_path, {"HomeDriver.dll": driver})
    assert receipt == {"resource": "HomeDriver.HomeDriver.json", "source": "metadata.json", "sha256": sha256(locked).hexdigest(), "bytes": len(locked)}

    drifted = managed_assembly(
        "HomeDriver", (TypeFixture("HomeDriver", "HomeDriverMain"),),
        resources=(("HomeDriver.HomeDriver.json", locked + b" "),),
    )
    with pytest.raises(LockedHomeBuildError, match="diverges from the locked metadata source"):
        _check_embedded_metadata(profile, tmp_path, {"HomeDriver.dll": drifted})


def test_embedded_driver_metadata_requires_the_resource(tmp_path: Path) -> None:
    (tmp_path / "metadata.json").write_bytes(b"{}")
    profile = {"metadata_file": "metadata.json"}
    driver = managed_assembly("HomeDriver", (TypeFixture("HomeDriver", "HomeDriverMain"),))
    with pytest.raises(LockedHomeBuildError, match="driver-data resource"):
        _check_embedded_metadata(profile, tmp_path, {"HomeDriver.dll": driver})
