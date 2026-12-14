from hashlib import sha256
import json
import zipfile

import pytest

from simplwin_artifact.ir_preservation import (
    IrPreservationError,
    compare_ir_preservation,
    ir_inventory,
    require_ir_preservation,
)


def ir_members(count=2, *, extra_bytes=0):
    row = bytes((3 + extra_bytes, 1, 99)) + b"x" * extra_bytes
    record = (len(row) + 1).to_bytes(2, "little") + b"\x00" + row
    return {
        "Program.ird": record * count,
        "boot.bt": (
            f"[LG_BOOT_DATA]\nNumIRData={count}\nIRResourceName=Program.ird\n"
            "[LG_MANIFEST_INFO]\nNumFilesInManifest=2\n"
            "ManifestEntry1=boot.bt\nManifestEntry2=Program.ird\n"
        ).encode(),
    }


def archive(path, members=None):
    with zipfile.ZipFile(path, "w") as output:
        for name, payload in (members or {"boot.bt": b"[LG_BOOT_DATA]\nNumIRData=0\n"}).items():
            output.writestr(name, payload)
    return path


@pytest.mark.parametrize("before_count,after_count", [(0, 0), (0, 2), (2, 2), (2, 3)])
def test_unchanged_or_growing_inventory_is_accepted(tmp_path, before_count, after_count):
    before = archive(tmp_path / "before.lpz", ir_members(before_count) if before_count else None)
    after = archive(tmp_path / "after.lpz", ir_members(after_count) if after_count else None)
    report = require_ir_preservation(after, before)
    assert report["passed"] is True
    assert report["incumbent"]["num_ir_data"] == before_count
    assert report["candidate"]["num_ir_data"] == after_count
    assert report["candidate"]["package_sha256"] == sha256(after.read_bytes()).hexdigest()
    assert report["claims"] == {"command_content_preserved": False, "routing_verified": False}
    assert str(tmp_path) not in json.dumps(report)


@pytest.mark.parametrize(
    "candidate,checks",
    [
        (None, (False, False)),
        (ir_members(1, extra_bytes=20), (False, True)),
        (ir_members(2), (True, False)),
    ],
)
def test_missing_or_smaller_ir_refuses_without_modifying_archives(tmp_path, candidate, checks):
    before = archive(tmp_path / "before.lpz", ir_members(2, extra_bytes=4))
    after = archive(tmp_path / "after.lpz", candidate)
    original = (before.read_bytes(), after.read_bytes())
    with pytest.raises(IrPreservationError, match="IR-PRESERVATION-REGRESSION") as caught:
        require_ir_preservation(after, before)
    report = caught.value.report
    assert report["passed"] is False
    assert tuple(report["checks"].values()) == checks
    assert (before.read_bytes(), after.read_bytes()) == original
    assert compare_ir_preservation(after, before) == report


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.pop("Program.ird"),
        lambda m: m.update({"Other.ird": m["Program.ird"]}),
        lambda m: m.update({"Program.ird": b"unsupported"}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumIRData=2", b"NumIRData=1")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumIRData=2", b"NumIRData=-1")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumIRData=2", b"NumIRData=65536")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumIRData=2", b"NumIRData=0")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumIRData=2", b"NumIRData=2\nNumIRData=2")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumIRData", b"numirdata")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumIRData=2\n", b"")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"IRResourceName=Program.ird", b"IRResourceName=Other.ird")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"NumFilesInManifest=2", b"NumFilesInManifest=1")}),
        lambda m: m.update({"boot.bt": m["boot.bt"].replace(b"ManifestEntry2=Program.ird", b"ManifestEntry2=Other.ird")}),
        lambda m: m.update({"boot.bt": b"[LG_BOOT_DATA]\n" + b"x" * (1024 * 1024)}),
        lambda m: m.pop("boot.bt"),
    ],
)
@pytest.mark.parametrize("invalid_side", ["candidate", "incumbent"])
def test_inconsistent_ir_inventory_refuses_on_either_side(tmp_path, mutate, invalid_side):
    invalid = ir_members()
    mutate(invalid)
    before = archive(tmp_path / "before.lpz", invalid if invalid_side == "incumbent" else ir_members())
    after = archive(tmp_path / "after.lpz", invalid if invalid_side == "candidate" else ir_members())
    with pytest.raises(IrPreservationError, match=f"{invalid_side} IR inventory is invalid"):
        require_ir_preservation(after, before)


def test_empty_ir_resource_name_with_zero_commands_is_supported(tmp_path):
    path = archive(tmp_path / "empty.lpz", {"boot.bt": b"[LG_BOOT_DATA]\nNumIRData=0\nIRResourceName=\n"})
    assert ir_inventory(path)["ird_bytes"] == 0


def test_same_size_changed_commands_do_not_claim_content_preservation(tmp_path):
    before = archive(tmp_path / "before.lpz", ir_members(extra_bytes=4))
    changed = ir_members(extra_bytes=4)
    changed["Program.ird"] = changed["Program.ird"].replace(b"xxxx", b"yyyy")
    after = archive(tmp_path / "after.lpz", changed)
    report = require_ir_preservation(after, before)
    assert report["passed"] is True
    assert report["candidate"]["ird_sha256"] != report["incumbent"]["ird_sha256"]
    assert report["claims"]["command_content_preserved"] is False


def test_inventory_and_framing_accept_opaque_encoding(tmp_path):
    from simplwin_artifact.ir_completeness import parse_ird_records

    members = ir_members()
    members["Program.ird"] = members["Program.ird"].replace(b"\x03\x01\x63", b"\x03\x01\xfe")
    path = archive(tmp_path / "opaque.lpz", members)
    assert require_ir_preservation(path, path)["candidate"]["num_ir_data"] == 2
    assert parse_ird_records(members["Program.ird"])[0][2] == 0xfe
