from __future__ import annotations

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

from simplwin_clz.tests.managed_assembly import TypeFixture, managed_assembly
from simplwin_home.layout import HomeNames, home_names
from simplwin_home.package import HomePackageError, build_home_pkg, safe_member_name
from simplwin_home.project_build import LockedHomeBuildError, _publish_exclusive


def fixture_members(names: HomeNames | None = None) -> dict[str, bytes]:
    names = names or home_names()
    metadata = {
        "assemblyFileName": names.driver_dll,
        "className": f"{names.driver}.{names.driver}Main",
        "driverId": "53bd9b56-d1d1-4935-b8c0-f80e7db50926",
        "driverVersion": "1.0.0.0",
        "driverVersionDate": "2026-09-08 00:00:00.000",
        "extensionDeviceData": {"isExtensionDevice": True},
    }
    embedded = json.dumps({
        "CrestronSerialDeviceApi": {
            "GeneralInformation": {"DriverVersion": metadata["driverVersion"], "Guid": metadata["driverId"]},
        }
    }).encode()
    members = {}
    for name in names.members:
        if name == names.driver_dat:
            members[name] = json.dumps(metadata).encode()
        elif name == f"uidefinitions/{names.driver}.xml":
            members[name] = b'<uidefinition><tile status="{status}"/><layout title="^Title"><button action="command:Restart"/></layout></uidefinition>'
        elif name == "translations/en-US.json":
            members[name] = b'{"Title":"Home"}'
        elif name == names.driver_dll:
            members[name] = managed_assembly(
                names.driver,
                (TypeFixture(names.driver, f"{names.driver}Main"),),
                resources=((names.embedded_resource, embedded),),
            )
        else:
            stem = Path(name).stem
            members[name] = managed_assembly(stem, (TypeFixture("Test", "Member"),))
    return members


class HomePackageTests(unittest.TestCase):
    def test_deterministic_archive_and_member_order(self) -> None:
        members = fixture_members()
        source = 'const string Status = "status"; const string Command = "Restart";'
        first, receipt = build_home_pkg(members, source)
        second, _ = build_home_pkg(members, source)
        self.assertEqual(first, second)
        self.assertEqual(receipt["sha256"], sha256(first).hexdigest())
        self.assertEqual(receipt["dat_generation"], "locked-existing-carriage")
        with zipfile.ZipFile(BytesIO(first)) as archive:
            self.assertEqual(tuple(archive.namelist()), home_names().members)
            self.assertEqual(archive.read("HomeDriver.dll"), members["HomeDriver.dll"])

    def test_refuses_unmanaged_or_wrong_assembly(self) -> None:
        members = fixture_members()
        members["HomeDriver.dll"] = b"MZ" + b"fake managed output"
        with self.assertRaisesRegex(HomePackageError, "invalid identity"):
            build_home_pkg(members, '"status" "Restart"')
        members = fixture_members()
        members["HomeDriver.dll"] = managed_assembly("Other", (TypeFixture("HomeDriver", "HomeDriverMain"),))
        with self.assertRaisesRegex(HomePackageError, "invalid identity"):
            build_home_pkg(members, '"status" "Restart"')

    def test_refuses_dat_or_ui_drift(self) -> None:
        members = fixture_members()
        data = json.loads(members["HomeDriver.dat"])
        data["driverVersion"] = "2.0.0.0"
        members["HomeDriver.dat"] = json.dumps(data).encode()
        with self.assertRaisesRegex(HomePackageError, "version disagrees"):
            build_home_pkg(members, '"status" "Restart"')
        members = fixture_members()
        members["translations/en-US.json"] = b"{}"
        with self.assertRaisesRegex(HomePackageError, "translation"):
            build_home_pkg(members, '"status" "Restart"')

    def test_refuses_missing_embedded_driver_resource(self) -> None:
        members = fixture_members()
        members["HomeDriver.dll"] = managed_assembly("HomeDriver", (TypeFixture("HomeDriver", "HomeDriverMain"),))
        with self.assertRaisesRegex(HomePackageError, "driver-data resource"):
            build_home_pkg(members, '"status" "Restart"')

    def test_refuses_ambiguous_embedded_json_resources(self) -> None:
        members = fixture_members()
        metadata = json.loads(members["HomeDriver.dat"])
        embedded = json.dumps({"CrestronSerialDeviceApi": {"GeneralInformation": {"DriverVersion": metadata["driverVersion"], "Guid": metadata["driverId"]}}}).encode()
        members["HomeDriver.dll"] = managed_assembly(
            "HomeDriver",
            (TypeFixture("HomeDriver", "HomeDriverMain"),),
            resources=(("HomeDriver.HomeDriver.json", embedded), ("HomeDriver.Other.json", embedded)),
        )
        with self.assertRaisesRegex(HomePackageError, "exactly one"):
            build_home_pkg(members, '"status" "Restart"')

    def test_refuses_unsafe_package_paths(self) -> None:
        for name in ("../escape", "/root/file", "core\\bad.dll", "core//bad.dll"):
            with self.assertRaises(HomePackageError):
                safe_member_name(name)

    def test_publication_is_exclusive_even_after_precheck(self) -> None:
        with TemporaryDirectory() as raw:
            root = Path(raw)
            staging = root / "staging"
            staging.mkdir()
            (staging / "artifact").write_bytes(b"new")
            destination = root / "result"
            destination.mkdir()
            with self.assertRaisesRegex(LockedHomeBuildError, "appeared"):
                _publish_exclusive(staging, destination)
            self.assertTrue(staging.exists())
            self.assertEqual(list(destination.iterdir()), [])
