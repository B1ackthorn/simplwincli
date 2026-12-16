from __future__ import annotations

import json
import os
import zipfile
from io import BytesIO
from pathlib import Path
import struct

import pytest
from jsonschema import Draft202012Validator

from simpl_compiler import confined_input
import simplwin_clz.clz_package as package_module
from simplwin_clz.clz_package import (
    ClzError,
    ClzFileRequest,
    ClzRequest,
    Dependency,
    REFUSAL_COLLISION,
    REFUSAL_CONFINEMENT,
    REFUSAL_ASSEMBLY_IDENTITY,
    REFUSAL_INPUT,
    REFUSAL_OUTPUT_EXISTS,
    REFUSAL_PUBLISH,
    REFUSAL_REPLACEMENT_UNSUPPORTED,
    build_clz,
    package_clz_files,
    read_manifest_ser,
    verify_clz,
)
from simplwin_clz.tests.managed_assembly import (
    FieldFixture,
    TypeFixture,
    TypeTarget,
    managed_assembly,
)
from simpl_compiler.tests.owner_inputs import owner_input

VENDOR = owner_input("simplsharp-library")
SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"


def _request(**over):
    base = dict(
        name="DemoLib",
        assembly=managed_assembly("DemoLib", (TypeFixture("Demo", "DemoEntry"),)),
        minimum_firmware="1.007.0017",
        version="1.0.0.0",
        documentation=b"<doc/>",
        dependencies=(
            Dependency(
                "Helper.dll",
                managed_assembly("Helper", (TypeFixture("Helper", "HelperValue"),)),
            ),
        ),
    )
    base.update(over)
    return ClzRequest(**base)


@pytest.mark.parametrize("series", [0, 2, 5, 3.0, True, "3"])
def test_invalid_series_is_refused_before_opening_files(tmp_path, series):
    request = _file_request(tmp_path, input_root=tmp_path / "missing", series=series)
    with pytest.raises(ClzError, match="series must be 3 or 4"):
        package_clz_files(request)
    assert not Path(request.output).exists()


def test_target_is_bound_to_the_request_without_changing_the_archive(tmp_path):
    plain = package_clz_files(_file_request(tmp_path))
    targeted = package_clz_files(_file_request(tmp_path, output=tmp_path / "other.clz", series=4))
    assert "series" not in plain
    assert targeted["series"] == 4
    assert plain["package_sha256"] == targeted["package_sha256"]
    assert plain["request_sha256"] != targeted["request_sha256"]


@pytest.mark.parametrize("role", ["dependencies", "resources"])
def test_series_three_checks_each_managed_member_before_packaging(tmp_path, monkeypatch, role):
    from simpl_compiler import splus_managed

    members = {"dependencies": {}, "resources": {}}
    members[role] = {"Helper.dll": "Helper.dll"}
    request = _file_request(tmp_path, series=3, **members)
    main = managed_assembly("DemoLib", (), compact=True)
    helper = managed_assembly("Helper", (), compact=True)
    (Path(request.input_root) / "DemoLib.dll").write_bytes(main)
    (Path(request.input_root) / "Helper.dll").write_bytes(helper)
    monkeypatch.setattr(splus_managed, "has_authenticode_certificate", lambda data: data == main)
    with pytest.raises(ClzError) as error:
        package_clz_files(request)
    assert error.value.code == "CLZ-LIBRARY-SIGNATURE"
    assert "Helper.dll" in str(error.value)
    assert not Path(request.output).exists()

    monkeypatch.setattr(splus_managed, "has_authenticode_certificate", lambda data: True)
    assert package_clz_files(request)["series"] == 3
    with zipfile.ZipFile(request.output) as archive:
        assert archive.read("DemoLib.dll") == main and archive.read("Helper.dll") == helper


def test_the_archive_carries_the_members_the_format_requires():
    with zipfile.ZipFile(BytesIO(build_clz(_request()))) as archive:
        assert set(archive.namelist()) == {
            "DemoLib.dll",
            "DemoLib.xml",
            "DemoLib.config",
            "manifest.info",
            "manifest.ser",
            "Helper.dll",
        }


def test_what_we_emit_agrees_with_its_own_manifest():
    assert verify_clz(build_clz(_request())) == []


def test_manifest_ser_is_gzip_json_not_an_opaque_serialization():
    document = read_manifest_ser(
        zipfile.ZipFile(BytesIO(build_clz(_request()))).read("manifest.ser")
    )
    assert document["Name"] == "DemoLib.clz"
    assert document["MainAssembly"]["Filename"] == "DemoLib.dll"
    assert document["MainAssembly"]["MinimumFirmware"] == "1.007.0017"


def test_dependency_blocks_use_the_single_byte_separator():
    raw = zipfile.ZipFile(BytesIO(build_clz(_request()))).read("manifest.info")
    assert b"\xfc" in raw
    assert b"DependencySource=Helper.dll:" in raw
    assert b"DependencyPath=DemoLib.clz:Helper.dll" in raw


def test_a_non_pe_assembly_is_refused():
    with pytest.raises(ClzError, match="not a PE image"):
        build_clz(_request(assembly=b"not an assembly"))


def test_a_dependency_colliding_with_a_member_is_refused():
    with pytest.raises(ClzError, match="collides"):
        build_clz(_request(dependencies=(Dependency("DemoLib.dll", b"MZ\x00"),)))


def test_unsafe_assembly_set_is_refused_before_zip_creation(monkeypatch):
    main = managed_assembly(
        "DemoLib",
        (
            TypeFixture("Main", "Clash"),
            TypeFixture(
                "Main",
                "Holder",
                fields=(FieldFixture("Risk", TypeTarget("Main.Deep", "Target")),),
            ),
            TypeFixture("Main.Deep", "Target"),
        ),
    )
    helper = managed_assembly("Helper", (TypeFixture("Other", "cLASH"),))

    def unexpected_zip(*_args, **_kwargs):
        raise AssertionError("unsafe bytes reached ZIP construction")

    monkeypatch.setattr(package_module.zipfile, "ZipFile", unexpected_zip)
    with pytest.raises(ClzError) as excinfo:
        build_clz(
            _request(
                assembly=main,
                dependencies=(Dependency("Helper.dll", helper),),
            )
        )

    assert excinfo.value.code == "SPLUS-ASSEMBLY-UNSAFE"
    result = excinfo.value.safety_result
    assert result is not None
    assert len(result["collisions"]) == 1
    assert len(result["hierarchical_static_fields"]) == 1


def test_malformed_dependency_fails_closed_with_typed_package_reason():
    with pytest.raises(ClzError) as excinfo:
        build_clz(
            _request(dependencies=(Dependency("Native.dll", b"MZ" + b"\0" * 80),))
        )

    assert excinfo.value.code == "SPLUS-ASSEMBLY-METADATA"
    assert excinfo.value.safety_result["errors"][0]["assembly"] == "Native.dll"


def test_short_optional_header_fails_with_typed_package_reason():
    pe = 0x80
    assembly = bytearray(pe + 24)
    assembly[:2] = b"MZ"
    struct.pack_into("<I", assembly, 0x3C, pe)
    assembly[pe : pe + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", assembly, pe + 4, 0x14C, 0, 0, 0, 0, 0, 0x2102)

    with pytest.raises(ClzError) as excinfo:
        build_clz(_request(assembly=bytes(assembly)))

    assert excinfo.value.code == "SPLUS-ASSEMBLY-METADATA"
    assert excinfo.value.safety_result["errors"][0]["code"] == "malformed_metadata"


def test_managed_resource_cannot_bypass_the_exact_package_set():
    resource = managed_assembly(
        "Resource", (TypeFixture("Resource.Deep", "UnsafeResource"),)
    )
    main = managed_assembly(
        "DemoLib",
        (
            TypeFixture(
                "Main",
                "Holder",
                fields=(
                    FieldFixture(
                        "Risk",
                        TypeTarget("Resource.Deep", "UnsafeResource", "Resource"),
                    ),
                ),
            ),
        ),
    )

    with pytest.raises(ClzError) as excinfo:
        build_clz(_request(assembly=main, resources={"Resource.dll": resource}))

    assert excinfo.value.code == "SPLUS-ASSEMBLY-UNSAFE"
    assert {item["file"] for item in excinfo.value.safety_result["assemblies"]} == {
        "DemoLib.dll",
        "Helper.dll",
        "Resource.dll",
    }


def _file_request(tmp_path: Path, **over) -> ClzFileRequest:
    inputs = tmp_path / "inputs"
    inputs.mkdir(exist_ok=True)
    defaults = {
        "DemoLib.dll": managed_assembly("DemoLib", (TypeFixture("Demo", "Entry"),)),
        "Helper.dll": managed_assembly("Helper", (TypeFixture("Helper", "Value"),)),
        "DemoLib.xml": b"<doc />",
        "data.bin": b"resource",
    }
    for filename, payload in defaults.items():
        path = inputs / filename
        if not path.exists():
            path.write_bytes(payload)
    values = {
        "name": "DemoLib",
        "input_root": inputs,
        "assembly": "DemoLib.dll",
        "documentation": "DemoLib.xml",
        "dependencies": {"Helper.dll": "Helper.dll"},
        "resources": {"data.bin": "data.bin"},
        "minimum_firmware": "1.007.0017",
        "version": "1.2.3.4",
        "output": tmp_path / "DemoLib.clz",
    }
    values.update(over)
    return ClzFileRequest(**values)


def test_file_workflow_is_deterministic_content_bound_and_self_verifying(
    tmp_path: Path,
) -> None:
    first = package_clz_files(_file_request(tmp_path))
    first_blob = (tmp_path / "DemoLib.clz").read_bytes()
    second_output = tmp_path / "again.clz"
    second = package_clz_files(_file_request(tmp_path, output=second_output))

    assert second_output.read_bytes() == first_blob
    assert first["request_sha256"] == second["request_sha256"]
    assert first["package_sha256"] == second["package_sha256"]
    assert first["verification"] == {"success": True, "problems": []}
    assert first["safety"]["safe"] is True
    assert first["provider"]["compiles_csharp"] is False
    assert first["provider"]["proves_spluscc_consumption"] is False
    assert first["publication"] == {
        "mode": "created",
        "atomic": True,
        "exclusive": True,
        "previous_sha256": None,
        "replacement_expected_sha256": None,
    }
    assert {item["role"] for item in first["inputs"]} == {
        "main_assembly",
        "documentation",
        "dependency",
        "resource",
    }
    manifest = zipfile.ZipFile(BytesIO(first_blob)).read("manifest.info")
    assert b"MainAssemblyResource=DemoLib.xml:" in manifest
    assert b"MainAssemblyResource=data.bin:" in manifest


def test_member_paths_and_casefold_collisions_refuse_without_output(
    tmp_path: Path,
) -> None:
    output = tmp_path / "DemoLib.clz"
    with pytest.raises(ClzError) as collision:
        package_clz_files(
            _file_request(
                tmp_path,
                resources={"helper.DLL": "data.bin"},
            )
        )
    assert collision.value.code == REFUSAL_COLLISION
    assert not output.exists()

    with pytest.raises(ClzError) as traversal:
        package_clz_files(_file_request(tmp_path, assembly="../outside.dll"))
    assert traversal.value.code == REFUSAL_CONFINEMENT
    assert not output.exists()


def test_input_root_file_and_directory_symlinks_refuse_without_output(
    tmp_path: Path,
) -> None:
    request = _file_request(tmp_path)
    inputs = tmp_path / "inputs"
    outside = tmp_path / "outside.dll"
    outside.write_bytes((inputs / "DemoLib.dll").read_bytes())
    (inputs / "DemoLib.dll").unlink()
    (inputs / "DemoLib.dll").symlink_to(outside)

    with pytest.raises(ClzError) as file_link:
        package_clz_files(request)
    assert file_link.value.code == REFUSAL_CONFINEMENT

    (inputs / "DemoLib.dll").unlink()
    nested = inputs / "nested"
    nested.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ClzError) as directory_link:
        package_clz_files(
            _file_request(tmp_path, assembly="nested/outside.dll")
        )
    assert directory_link.value.code == REFUSAL_CONFINEMENT

    root_link = tmp_path / "input-link"
    root_link.symlink_to(inputs, target_is_directory=True)
    with pytest.raises(ClzError) as linked_root:
        package_clz_files(
            _file_request(tmp_path, input_root=root_link, assembly="Helper.dll")
        )
    assert linked_root.value.code == REFUSAL_CONFINEMENT
    assert not (tmp_path / "DemoLib.clz").exists()


def test_unsafe_file_workflow_never_publishes(tmp_path: Path) -> None:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "Main.dll").write_bytes(
        managed_assembly("Main", (TypeFixture("One", "Collision"),))
    )
    (inputs / "Helper.dll").write_bytes(
        managed_assembly("Helper", (TypeFixture("Two", "cOLLISION"),))
    )
    output = tmp_path / "unsafe.clz"

    with pytest.raises(ClzError) as excinfo:
        package_clz_files(
            ClzFileRequest(
                name="Main",
                input_root=inputs,
                assembly="Main.dll",
                dependencies={"Helper.dll": "Helper.dll"},
                minimum_firmware="1.0",
                output=output,
            )
        )

    assert excinfo.value.code == "SPLUS-ASSEMBLY-UNSAFE"
    assert excinfo.value.to_dict()["safety"]["safe"] is False
    assert not output.exists()
    assert list(tmp_path.glob(".unsafe.clz.*.tmp")) == []


def test_dependency_filename_cannot_rebind_a_different_assembly_identity(
    tmp_path: Path,
) -> None:
    (tmp_path / "inputs").mkdir()
    (tmp_path / "inputs" / "Main.dll").write_bytes(
        managed_assembly("Main", (TypeFixture("Main", "Entry"),))
    )
    (tmp_path / "inputs" / "Alias.dll").write_bytes(
        managed_assembly("Actual", (TypeFixture("Actual", "Value"),))
    )
    output = tmp_path / "Main.clz"

    with pytest.raises(ClzError) as excinfo:
        package_clz_files(
            ClzFileRequest(
                name="Main",
                input_root=tmp_path / "inputs",
                assembly="Main.dll",
                dependencies={"Alias.dll": "Alias.dll"},
                minimum_firmware="1.0",
                output=output,
            )
        )

    assert excinfo.value.code == REFUSAL_ASSEMBLY_IDENTITY
    assert not output.exists()


def test_existing_output_and_all_replacement_requests_refuse_without_change(
    tmp_path: Path,
) -> None:
    first = package_clz_files(_file_request(tmp_path))
    output = tmp_path / "DemoLib.clz"
    original = output.read_bytes()
    (tmp_path / "inputs" / "data.bin").write_bytes(b"changed")

    with pytest.raises(ClzError) as exists:
        package_clz_files(_file_request(tmp_path))
    assert exists.value.code == REFUSAL_OUTPUT_EXISTS
    assert output.read_bytes() == original

    with pytest.raises(ClzError) as unsupported:
        package_clz_files(_file_request(tmp_path, replace_sha256="0" * 64))
    assert unsupported.value.code == REFUSAL_REPLACEMENT_UNSUPPORTED
    assert output.read_bytes() == original

    with pytest.raises(ClzError) as matching:
        package_clz_files(
            _file_request(tmp_path, replace_sha256=first["package_sha256"])
        )
    assert matching.value.code == REFUSAL_REPLACEMENT_UNSUPPORTED
    assert output.read_bytes() == original

    with pytest.raises(ClzError) as missing:
        package_clz_files(
            _file_request(
                tmp_path,
                output=tmp_path / "missing.clz",
                replace_sha256=first["package_sha256"],
            )
        )
    assert missing.value.code == REFUSAL_REPLACEMENT_UNSUPPORTED
    assert not (tmp_path / "missing.clz").exists()


def test_replacement_refusal_precedes_input_reads_and_retains_previous_output(
    tmp_path: Path,
) -> None:
    first = package_clz_files(_file_request(tmp_path))
    output = tmp_path / "DemoLib.clz"
    original = output.read_bytes()
    (tmp_path / "inputs" / "DemoLib.dll").write_bytes(
        managed_assembly("DemoLib", (TypeFixture("One", "Collision"),))
    )
    (tmp_path / "inputs" / "Helper.dll").write_bytes(
        managed_assembly("Helper", (TypeFixture("Two", "cOLLISION"),))
    )

    with pytest.raises(ClzError) as excinfo:
        package_clz_files(
            _file_request(tmp_path, replace_sha256=first["package_sha256"])
        )

    assert excinfo.value.code == REFUSAL_REPLACEMENT_UNSUPPORTED
    assert output.read_bytes() == original
    assert list(tmp_path.glob(".DemoLib.clz.*.tmp")) == []


@pytest.mark.skipif(os.name == "nt", reason="the Windows read handle denies delete sharing")
def test_transient_input_swap_reads_opened_bytes_then_refuses_path_drift(
    monkeypatch, tmp_path: Path
) -> None:
    request = _file_request(tmp_path)
    victim = tmp_path / "inputs" / "DemoLib.dll"
    parked = tmp_path / "inputs" / "DemoLib.parked"
    outside = tmp_path / "outside.dll"
    original = victim.read_bytes()
    escaped = managed_assembly("DemoLib", (TypeFixture("Escaped", "Entry"),))
    outside.write_bytes(escaped)
    real_read = os.read
    fired = False
    observed: bytes | None = None

    def swapped_read(descriptor: int, count: int) -> bytes:
        nonlocal fired, observed
        if fired:
            return real_read(descriptor, count)
        fired = True
        victim.rename(parked)
        victim.symlink_to(outside)
        try:
            observed = real_read(descriptor, count)
            return observed
        finally:
            victim.unlink()
            parked.rename(victim)
            os.utime(victim, ns=(1, 1))

    monkeypatch.setattr(confined_input.os, "read", swapped_read)
    with pytest.raises(ClzError) as excinfo:
        package_clz_files(request)

    assert excinfo.value.code == REFUSAL_INPUT
    assert observed == original
    assert observed != escaped
    assert not (tmp_path / "DemoLib.clz").exists()


@pytest.mark.skipif(os.name == "nt", reason="the Windows read handle denies delete sharing")
def test_persistent_input_path_swap_refuses_without_output(
    monkeypatch, tmp_path: Path
) -> None:
    request = _file_request(tmp_path)
    victim = tmp_path / "inputs" / "DemoLib.dll"
    parked = tmp_path / "inputs" / "DemoLib.parked"
    outside = tmp_path / "outside.dll"
    outside.write_bytes(
        managed_assembly("DemoLib", (TypeFixture("Escaped", "Entry"),))
    )
    real_read = os.read
    fired = False

    def swapped_read(descriptor: int, count: int) -> bytes:
        nonlocal fired
        if not fired:
            fired = True
            victim.rename(parked)
            victim.symlink_to(outside)
        return real_read(descriptor, count)

    monkeypatch.setattr(confined_input.os, "read", swapped_read)
    with pytest.raises(ClzError) as excinfo:
        package_clz_files(request)

    assert excinfo.value.code == REFUSAL_INPUT
    assert not (tmp_path / "DemoLib.clz").exists()
    assert list(tmp_path.glob(".DemoLib.clz.*.tmp")) == []


def test_create_race_preserves_concurrent_output_and_cleans_temporary(
    monkeypatch, tmp_path: Path
) -> None:
    request = _file_request(tmp_path)
    output = tmp_path / "DemoLib.clz"
    real_publish = package_module.publish_new

    def raced_publish(source, destination, *, dir_fd):
        output.write_bytes(b"concurrent-output")
        real_publish(source, destination, dir_fd=dir_fd)

    monkeypatch.setattr(package_module, "publish_new", raced_publish)
    with pytest.raises(ClzError) as excinfo:
        package_clz_files(request)

    assert excinfo.value.code == REFUSAL_OUTPUT_EXISTS
    assert output.read_bytes() == b"concurrent-output"
    assert list(tmp_path.glob(".DemoLib.clz.*.tmp")) == []


def test_post_create_race_never_deletes_the_concurrent_writers_output(
    monkeypatch, tmp_path: Path
) -> None:
    request = _file_request(tmp_path)
    output = tmp_path / "DemoLib.clz"
    real_publish = package_module.publish_new

    def raced_publish(source, destination, *, dir_fd):
        real_publish(source, destination, dir_fd=dir_fd)
        output.rename(tmp_path / "previous.clz")
        output.write_bytes(b"concurrent-replacement")

    monkeypatch.setattr(package_module, "publish_new", raced_publish)
    with pytest.raises(ClzError) as excinfo:
        package_clz_files(request)

    assert excinfo.value.code == REFUSAL_PUBLISH
    assert output.read_bytes() == b"concurrent-replacement"
    assert list(tmp_path.glob(".DemoLib.clz.*.tmp")) == []


def test_output_parent_swap_cannot_redirect_temporary_or_publication(
    monkeypatch, tmp_path: Path
) -> None:
    inputs = tmp_path / "inputs"
    output_parent = tmp_path / "output"
    parked = tmp_path / "output-parked"
    outside = tmp_path / "outside"
    inputs.mkdir()
    output_parent.mkdir()
    outside.mkdir()
    (inputs / "DemoLib.dll").write_bytes(
        managed_assembly("DemoLib", (TypeFixture("Demo", "Entry"),))
    )
    request = ClzFileRequest(
        name="DemoLib",
        input_root=inputs,
        assembly="DemoLib.dll",
        minimum_firmware="1.0",
        output=output_parent / "DemoLib.clz",
    )
    real_token = package_module.secrets.token_hex
    fired = False

    def swapped_parent(size: int) -> str:
        nonlocal fired
        if not fired:
            fired = True
            output_parent.rename(parked)
            output_parent.symlink_to(outside, target_is_directory=True)
        return real_token(size)

    monkeypatch.setattr(package_module.secrets, "token_hex", swapped_parent)
    with pytest.raises(ClzError) as excinfo:
        package_clz_files(request)

    assert excinfo.value.code == REFUSAL_PUBLISH
    assert list((output_parent if os.name == "nt" else parked).iterdir()) == []
    assert list(outside.iterdir()) == []


def test_package_uses_real_parent_beneath_an_aliased_ancestor(tmp_path):
    job = tmp_path / "work" / "job"
    job.mkdir(parents=True)
    alias = tmp_path / "alias"
    alias.symlink_to(job.parent, target_is_directory=True)
    package_clz_files(_file_request(alias / "job"))
    assert verify_clz((job / "DemoLib.clz").read_bytes()) == []
    with pytest.raises(ClzError) as refused:
        package_clz_files(_file_request(job, output=alias / "blocked.clz"))
    assert refused.value.code == REFUSAL_PUBLISH
    assert not (job.parent / "blocked.clz").exists()


def test_relative_source_spellings_keep_the_same_request_and_package(tmp_path):
    from dataclasses import replace

    request = _file_request(tmp_path)
    original = package_clz_files(request)
    second = package_clz_files(replace(request, assembly="./DemoLib.dll", output=tmp_path / "again.clz"))
    assert second["request_sha256"] == original["request_sha256"]
    assert second["package_sha256"] == original["package_sha256"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX file publication links and unlinks")
def test_failed_staging_unlink_rolls_back_the_owned_names(tmp_path, monkeypatch):
    request = _file_request(tmp_path)
    output = Path(request.output)
    unlink = os.unlink
    failed = False

    def fail_once(path, **options):
        nonlocal failed
        if not failed and output.exists() and Path(path).suffix == ".tmp":
            failed = True
            raise OSError("unlink interrupted")
        return unlink(path, **options)

    monkeypatch.setattr(os, "unlink", fail_once)
    with pytest.raises(ClzError) as refused:
        package_clz_files(request)
    assert failed and refused.value.code == REFUSAL_PUBLISH
    assert not output.exists()
    assert not list(tmp_path.glob(".*.tmp"))


def test_all_member_bindings_are_rechecked_before_packaging(tmp_path, monkeypatch):
    request = _file_request(tmp_path)
    original_read = package_module.read_confined_regular_file
    assembly = tmp_path / "inputs" / request.assembly

    def read(directory, relative, **limits):
        item = original_read(directory, relative, **limits)
        if relative == "data.bin":
            assembly.rename(assembly.with_suffix(".old"))
            assembly.write_bytes(b"new binding")
        return item

    monkeypatch.setattr(package_module, "read_confined_regular_file", read)
    with pytest.raises(ClzError) as refused:
        package_clz_files(request)
    assert refused.value.code == REFUSAL_INPUT
    assert not Path(request.output).exists()


def test_zip_creator_platform_does_not_change_clz_bytes(monkeypatch):
    import sys

    monkeypatch.setattr(sys, "platform", "linux")
    expected = build_clz(_request())
    monkeypatch.setattr(sys, "platform", "win32")
    assert build_clz(_request()) == expected


@pytest.mark.skipif(os.name == "nt", reason="emulates Windows handles with POSIX descriptors")
def test_windows_handles_confine_members_and_pin_the_publication_path(tmp_path, monkeypatch):
    import sys
    from types import SimpleNamespace
    from simpl_compiler import _windows_confined as win

    request = _file_request(tmp_path, assembly="nested/DemoLib.dll")
    root = Path(request.input_root)
    (root / "nested").mkdir()
    (root / "DemoLib.dll").rename(root / request.assembly)
    guards = []
    opened = []
    refused = False

    def create_file(name, access, share, security, disposition, flags, template):
        if disposition == 1:
            assert (access, share, flags) == (0xC0000000, 5, 0)
            assert guards[-1] == tmp_path
            return os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        assert (access, disposition, flags) == (0xA0, 3, 0x02200000)
        assert share in (3, 7)
        if share == 3:
            guards.append(Path(name))
        return os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW)

    def relative(directory, parts):
        assert os.path.samestat(os.fstat(directory), root.stat())
        opened.append(parts)
        if refused and parts[0] == "nested":
            raise OSError("reparse point")
        return os.open("/".join(parts), os.O_RDONLY, dir_fd=directory)

    def fstat(fd):
        info = os.fstat(fd)
        return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino, st_mode=info.st_mode,
                               st_file_attributes=0)

    windows_os = SimpleNamespace(**{**vars(os), "O_BINARY": 0, "fstat": fstat})
    monkeypatch.setattr(package_module, "_WINDOWS", True)
    monkeypatch.setattr(confined_input, "_WINDOWS", True)
    monkeypatch.setattr(package_module, "os", windows_os)
    monkeypatch.setattr(win, "os", windows_os)
    monkeypatch.setattr(win, "open_relative", relative)
    monkeypatch.setitem(sys.modules, "_winapi", SimpleNamespace(
        CreateFile=create_file, CloseHandle=os.close, OPEN_EXISTING=3))
    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(open_osfhandle=lambda handle, mode: handle))
    package_clz_files(request)
    assert guards == [*reversed(tmp_path.parents), tmp_path]
    assert ("nested", "DemoLib.dll") in opened
    output = Path(request.output)
    assert verify_clz(output.read_bytes()) == []
    output.unlink()
    refused = True
    with pytest.raises(ClzError):
        package_clz_files(request)
    assert not output.exists()


def test_package_contract_schemas_validate_success_and_refusal(tmp_path: Path) -> None:
    schemas = {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in SCHEMAS.glob("clz-package-*-v1.schema.json")
    }
    assert set(schemas) == {
        "clz-package-request-v1.schema.json",
        "clz-package-result-v1.schema.json",
        "clz-package-error-v1.schema.json",
    }
    for schema in schemas.values():
        Draft202012Validator.check_schema(schema)

    result = package_clz_files(_file_request(tmp_path, series=4))
    Draft202012Validator(schemas["clz-package-result-v1.schema.json"]).validate(result)
    error = ClzError("collision", code=REFUSAL_COLLISION).to_dict()
    Draft202012Validator(schemas["clz-package-error-v1.schema.json"]).validate(error)
    for code in ("CLZ-FRAMEWORK-MISMATCH", "CLZ-LIBRARY-SIGNATURE"):
        Draft202012Validator(schemas["clz-package-error-v1.schema.json"]).validate({**error, "refusal_code": code})


@pytest.mark.skipif(not VENDOR.is_file(), reason="Supply BiampTesiraLib3.clz (docs/FIRST-RUN.md#optional-test-inputs)")
def test_a_vendor_library_parses_and_its_xml_resource_verifies():
    """Reading a real .clz proves the format; its assembly hashes do not match."""

    problems = verify_clz(VENDOR.read_bytes())
    assert not any("missing member" in problem for problem in problems)
    assert not any(problem.startswith("BiampTesiraLib3.xml") for problem in problems)
    assert any(problem.startswith("BiampTesiraLib3.dll") for problem in problems)


@pytest.mark.skipif(not VENDOR.is_file(), reason="Supply BiampTesiraLib3.clz (docs/FIRST-RUN.md#optional-test-inputs)")
def test_a_vendor_manifest_ser_decodes_with_the_same_reader():
    with zipfile.ZipFile(VENDOR) as archive:
        document = read_manifest_ser(archive.read("manifest.ser"))
    assert document["Name"] == "BiampTesiraLib3.clz"
    assert document["MainAssembly"]["Hash"]


@pytest.mark.skipif(not VENDOR.is_file(), reason="Supply BiampTesiraLib3.clz (docs/FIRST-RUN.md#optional-test-inputs)")
def test_embedded_signatures_in_the_reference_library():
    from simpl_compiler.splus_managed import series3_library_problem

    with zipfile.ZipFile(VENDOR) as archive:
        assemblies = {name: archive.read(name) for name in archive.namelist() if name.lower().endswith(".dll")}
    assert len(assemblies) > 1
    assert series3_library_problem(assemblies) is None
