from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import zipfile
from io import BytesIO

import pytest

from simplwin_clz.cpz_package import (
    CARRIAGE_SCHEMA,
    PACKAGE_PROFILE_SCHEMA,
    PACKAGE_PROFILE_REFERENCE_SCHEMA,
    CpzError,
    CpzRequest,
    build_cpz,
    load_carriage,
    parse_package_profile,
)


def _request(**overrides):
    values = {
        "name": "NativeProbe",
        "assembly": b"MZ" + b"\0" * 32,
        "pdb": b"BSJB" + b"\0" * 32,
        "version": "1.0.0.0",
        "compiled_on": "2026-08-11T12:00:00-06:00",
        "sdk_version": "2.21.157",
        "carriage": {"SimplSharpData.dat": b"licensed-external-payload"},
    }
    values.update(overrides)
    return CpzRequest(**values)


def test_cpz_has_exact_program_and_external_carriage_members():
    with zipfile.ZipFile(BytesIO(build_cpz(_request()))) as archive:
        assert set(archive.namelist()) == {
            "NativeProbe.dll",
            "NativeProbe.pdb",
            "ProgramInfo.config",
            "SimplSharpData.dat",
        }
        info = archive.read("ProgramInfo.config").decode()
        assert "<EntryPoint>NativeProbe</EntryPoint>" in info
        assert "<ProgramToolId>6</ProgramToolId>" in info
        assert "<TargetFramework>v4.7.2</TargetFramework>" in info
        assert "<Include4.dat>2.21.157</Include4.dat>" in info


def test_cpz_is_byte_deterministic(monkeypatch):
    import sys

    monkeypatch.setattr(sys, "platform", "linux")
    expected = build_cpz(_request())
    monkeypatch.setattr(sys, "platform", "win32")
    assert build_cpz(_request()) == expected


def test_external_carriage_is_content_pinned(tmp_path: Path):
    payload = b"MZlicensed"
    (tmp_path / "Runtime.dll").write_bytes(payload)
    manifest = tmp_path / "carriage.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": CARRIAGE_SCHEMA,
                "sdk_version": "2.21.157",
                "members": [
                    {"filename": "Runtime.dll", "sha256": sha256(payload).hexdigest()}
                ],
            }
        )
    )

    version, carriage = load_carriage(manifest, tmp_path)
    assert version == "2.21.157"
    assert carriage == {"Runtime.dll": payload}

    linked = tmp_path / "linked"
    linked.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(CpzError, match="real directory"):
        load_carriage(manifest, linked)
    (tmp_path / "Runtime.dll").rename(tmp_path / "real.dll")
    (tmp_path / "Runtime.dll").symlink_to(tmp_path / "real.dll")
    with pytest.raises(CpzError, match="unavailable"):
        load_carriage(manifest, tmp_path)
    (tmp_path / "Runtime.dll").unlink()
    (tmp_path / "Runtime.dll").write_bytes(payload + b"drift")
    with pytest.raises(CpzError, match="digest mismatch"):
        load_carriage(manifest, tmp_path)


@pytest.mark.parametrize("name", ["../escape.dll", "/absolute.dll", "dir/member.dll", "C:member.dll"])
def test_cpz_rejects_non_flat_member_names(name: str):
    with pytest.raises(CpzError, match="member name"):
        build_cpz(_request(carriage={name: b"payload"}))


def test_cpz_rejects_invalid_program_artifacts():
    with pytest.raises(CpzError, match="PE image"):
        build_cpz(_request(assembly=b"not PE"))
    with pytest.raises(CpzError, match="portable PDB"):
        build_cpz(_request(pdb=b"not PDB"))


def test_product_package_profile_binds_named_asset_identity():
    digest = sha256(b"runtime").hexdigest()
    profile = parse_package_profile(
        json.dumps(
            {
                "schema_version": PACKAGE_PROFILE_SCHEMA,
                "target_profile": "cleanroom/simplsharp/wave7-minimal-v1",
                "program_version": "1.0.0.0",
                "compiled_on": "2026-08-11T12:00:00-06:00",
                "sdk_version": "2.21.157",
                "members": [
                    {
                        "filename": "Runtime.dat",
                        "asset_id": "licensed/simplsharp/cpz/runtime",
                        "version": "2.21.157",
                        "sha256": digest,
                    }
                ],
            }
        ).encode()
    )

    assert profile.target_profile == "cleanroom/simplsharp/wave7-minimal-v1"
    assert profile.members[0].filename == "Runtime.dat"
    assert profile.members[0].sha256 == digest


def test_product_package_profile_rejects_ambiguous_or_unbounded_identity():
    member = {
        "filename": "Runtime.dat",
        "asset_id": "licensed/simplsharp/cpz/runtime",
        "version": "2.21.157",
        "sha256": "0" * 64,
    }
    value = {
        "schema_version": PACKAGE_PROFILE_SCHEMA,
        "target_profile": "cleanroom/simplsharp/wave7-minimal-v1",
        "program_version": "1.0.0.0",
        "compiled_on": "2026-08-11T12:00:00",
        "sdk_version": "2.21.157",
        "members": [member, dict(member)],
    }

    with pytest.raises(CpzError, match="UTC offset"):
        parse_package_profile(json.dumps(value).encode())
    value["compiled_on"] = "2026-08-11T12:00:00-06:00"
    with pytest.raises(CpzError, match="must be unique"):
        parse_package_profile(json.dumps(value).encode())


def test_product_package_v2_binds_compile_references_to_carriage_members():
    members = [
        {
            "filename": filename,
            "asset_id": f"licensed/simplsharp/cpz/{index}",
            "version": "2.21.157",
            "sha256": str(index) * 64,
        }
        for index, filename in enumerate(
            ("SimplSharpPro.exe", "SimplSharpHelperInterface.dll"), start=1
        )
    ]
    profile = parse_package_profile(
        json.dumps(
            {
                "schema_version": PACKAGE_PROFILE_REFERENCE_SCHEMA,
                "target_profile": "cleanroom/simplsharp/wave7-minimal-v1",
                "program_version": "1.0.0.0",
                "compiled_on": "2026-08-11T12:00:00-06:00",
                "sdk_version": "2.21.157",
                "members": members,
                "compile_references": list(reversed(members)),
            }
        ).encode()
    )

    assert {item.filename for item in profile.compile_references} == {
        "SimplSharpPro.exe",
        "SimplSharpHelperInterface.dll",
    }


def test_product_package_v2_rejects_unbound_compile_reference():
    member = {
        "filename": "SimplSharpPro.exe",
        "asset_id": "licensed/simplsharp/cpz/pro",
        "version": "2.21.157",
        "sha256": "1" * 64,
    }
    value = {
        "schema_version": PACKAGE_PROFILE_REFERENCE_SCHEMA,
        "target_profile": "cleanroom/simplsharp/wave7-minimal-v1",
        "program_version": "1.0.0.0",
        "compiled_on": "2026-08-11T12:00:00-06:00",
        "sdk_version": "2.21.157",
        "members": [member],
        "compile_references": [
            member,
            {
                "filename": "SimplSharpHelperInterface.dll",
                "asset_id": "licensed/simplsharp/cpz/helper",
                "version": "2.21.157",
                "sha256": "2" * 64,
            },
        ],
    }

    with pytest.raises(CpzError, match="exactly identify a carriage member"):
        parse_package_profile(json.dumps(value).encode())

def test_cli_preserves_output_that_appears_during_build(tmp_path, monkeypatch):
    from simplwin_clz import cpz_package

    output = tmp_path / "test.cpz"
    assembly, pdb = tmp_path / "test.dll", tmp_path / "test.pdb"
    request = _request()
    assembly.write_bytes(request.assembly)
    pdb.write_bytes(request.pdb)
    original = cpz_package.build_cpz

    def build(request):
        output.write_bytes(b"existing")
        return original(request)

    monkeypatch.setattr(cpz_package, "build_cpz", build)
    monkeypatch.setattr(cpz_package, "load_carriage", lambda *_: (request.sdk_version, request.carriage))
    with pytest.raises(CpzError, match="already exists"):
        cpz_package.main(["--name", request.name, "--assembly", str(assembly), "--pdb", str(pdb),
                          "--version", request.version, "--compiled-on", request.compiled_on,
                          "--carriage-manifest", "manifest.json", "--carriage-root", str(tmp_path),
                          "--output", str(output)])
    assert output.read_bytes() == b"existing"
