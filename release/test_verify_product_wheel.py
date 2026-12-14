from __future__ import annotations

from fnmatch import fnmatchcase
from io import BytesIO
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import tomllib
import zipfile

import pytest

from release import verify_product_wheel
from release.verify_product_wheel import _read_member, verify


REQUIRED_CONTRACTS = {
    "simplwin_artifact/diff.py": b"# diff\n",
    "simplwin_artifact/schemas/artifact-diff-v1.schema.json": b"{}",
    "simplwin_catalog/change.py": b"# module change\n",
    "simplwin_catalog/schemas/module-change-v1.schema.json": b"{}",
    "simplwin_authoring/upgrade.py": b"# module upgrade\n",
    "simplwin_authoring/schemas/module-upgrade-request-v1.schema.json": b"{}",
    "simplwin_authoring/schemas/module-upgrade-result-v1.schema.json": b"{}",
    "simplwin_authoring/schemas/module-upgrade-evidence-v1.schema.json": b"{}",
    "simplwin_controller/corpus.py": b"# corpus\n",
    "simplwin_controller/resume.py": b"# recorded resume context\n",
    "simplwin_controller/schemas/program-corpus-v1.schema.json": b"{}",
    "simplwin_transaction/swap.py": b"# offline swap plan\n",
    "simplwin_transaction/schemas/processor-swap-v1.schema.json": b"{}",
    "simpl_uploader/_truth_table.py": b"# truth table\n",
    "simpl_uploader/build_deploy.py": b"# native fresh-build deploy\n",
    "simpl_uploader/transaction.py": b"# transaction\n",
    "simpl_uploader/schemas/build-deploy-result-v1.schema.json": b"{}",
    "simpl_uploader/schemas/digital-truth-table-scenario-v1.schema.json": b"{}",
    "simpl_uploader/schemas/digital-truth-table-scenario-result-v1.schema.json": b"{}",
    "simpl_uploader/schemas/target-policy-v1.schema.json": b"{}",
    "simpl_uploader/schemas/transaction-result-v1.schema.json": b"{}",
    "smw_parser/semantic_ir.py": b"# semantic ir\n",
    "smw_parser/schemas/semantic-program-v1.schema.json": b"{}",
}


def _valid_registry() -> dict:
    return {
        "profile": "product-native",
        "capabilities": [
            {
                "id": "program.parse",
                "provider": "portable",
                "product_plane": "native-product",
            }
        ],
        "surfaces": [{"id": "python-cli:program.parse", "kind": "python-cli"}],
    }


def _write_wheel(
    path: Path,
    *,
    entries: dict[str, bytes] | None = None,
    controller_source: bytes = b"# clean controller\n",
    registry: dict | None | object = ...,
    metadata: bytes | None = b"Metadata-Version: 2.1\nName: simplwincli\n",
) -> Path:
    payload = dict(REQUIRED_CONTRACTS)
    payload["simplwin_controller/controller.py"] = controller_source
    if registry is ...:
        registry = _valid_registry()
    if registry is not None:
        payload["simplwin_controller/data/product_registry.json"] = json.dumps(
            registry
        ).encode("utf-8")
    if metadata is not None:
        payload["simplwincli-0.1.0.dist-info/METADATA"] = metadata
    if entries:
        payload.update(entries)
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in payload.items():
            archive.writestr(name, data)
    wheel = path / "simplwincli-0.1.0-py3-none-any.whl"
    wheel.write_bytes(buffer.getvalue())
    return wheel


@pytest.mark.parametrize(("name", "payload"), [
    ("smw_parser/device_cues.json", b"{}"),
    ("simplwin_catalog/data/renamed.bin", b'{"wrapped":{"_cresdb":"synthetic","symbols":{}}}'),
    ("simplwin_catalog/data/anonymous.dat",
     b'{"42":{"serial":[],"digital":["invented pin"],"analog":[],"params":{}}}'),
    ("smw_parser/embedded.py", b"ROWS = {'42': {'analog': [], 'serial': [], 'digital': ['synthetic']}}"),
    ("simpl_compiler/catalogs/other.json", b'{"payload":{"schema_version":"simplwin.symbol-library/v1"}}'),
    ("simpl_compiler/catalogs/renamed", b'{"generated_from":[],"methods":[],"cross_file":{},"vocabulary":{}}'),
    ("simpl_compiler/resources.txt", b'[BEGIN]\nObjTp=Symbol\nName=Invented\n[END]'),
])
def test_seeded_vendor_tables_are_refused(tmp_path, name, payload):
    with pytest.raises(ValueError, match="vendor-derived table"):
        verify(_write_wheel(tmp_path, entries={name: payload}))


def test_valid_synthetic_wheel_passes(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path)
    report = verify(wheel)
    assert report["success"] is True


def test_wheel_verifier_never_uses_unbounded_zipfile_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = _write_wheel(tmp_path)

    def _boom(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("ZipFile.read() must not allocate an entire member")

    monkeypatch.setattr(zipfile.ZipFile, "read", _boom)
    assert verify(wheel)["success"] is True


def test_member_stream_read_rejects_data_beyond_advertised_size() -> None:
    class _ForgedArchive:
        def open(self, info: object, mode: str):
            assert mode == "r"
            return BytesIO(b"12345")

    findings: list[str] = []
    info = SimpleNamespace(filename="smw_parser/forged.py", file_size=1)
    assert _read_member(_ForgedArchive(), info, maximum=4, findings=findings) is None  # type: ignore[arg-type]
    assert findings == [
        "wheel member exceeds bounded read limit: smw_parser/forged.py"
    ]


def test_archive_byte_limit_is_enforced_before_zip_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = _write_wheel(tmp_path)
    monkeypatch.setattr(verify_product_wheel, "MAX_WHEEL_ARCHIVE_BYTES", 10)
    with pytest.raises(ValueError, match="compressed archive byte limit"):
        verify(wheel)


def test_member_count_is_bounded_before_zipfile_allocates_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wheel = _write_wheel(tmp_path)
    monkeypatch.setattr(verify_product_wheel, "MAX_WHEEL_MEMBERS", 1)

    def _boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("ZipFile must not parse an over-limit central directory")

    monkeypatch.setattr(zipfile.ZipFile, "__init__", _boom)
    with pytest.raises(ValueError, match="member limit before archive parsing"):
        verify(wheel)


def test_zip_prefix_is_rejected_before_member_inspection(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path)
    wheel.write_bytes(b"prefix" + wheel.read_bytes())
    with pytest.raises(ValueError, match="prefix, gap, or inconsistent directory"):
        verify(wheel)


@pytest.mark.parametrize(
    "extra_name",
    [
        "simplwin_oracle/registry.py",
        "simplwin_oracle/clz_legacy/build_adapter.py",
        "simplwin_oracle/home_legacy/build.py",
        "simplwin_oracle/smw_legacy/compile_smw.py",
        "simplwin_oracle/smw_legacy/compile_smw.ps1",
        "simplwin_worker/worker.py",
        "simplwin_agent/agent.py",
        "simplwin_ide/compile_adapter.py",
    ],
)
def test_forbidden_oracle_package_rejected(tmp_path: Path, extra_name: str) -> None:
    wheel = _write_wheel(tmp_path, entries={extra_name: b"# oracle\n"})
    with pytest.raises(ValueError, match="oracle/test package present"):
        verify(wheel)


@pytest.mark.parametrize(
    "extra_name",
    [
        "simplwin_clz/build_adapter.py",
        "simplwin_clz/native_packager.py",
        "somewhere/build_adapter.py",
    ],
)
def test_forbidden_name_rejected(tmp_path: Path, extra_name: str) -> None:
    wheel = _write_wheel(tmp_path, entries={extra_name: b"# legacy\n"})
    with pytest.raises(ValueError, match="oracle transport present"):
        verify(wheel)


@pytest.mark.parametrize(
    "extra_name",
    [
        "simplwin_clz/contract.py",
        "simplwin_clz/schemas/request-v1.schema.json",
        "simplwin_clz/schemas/result-v1.schema.json",
    ],
)
def test_stale_build_lib_leakage_of_moved_clz_files_rejected(
    tmp_path: Path, extra_name: str
) -> None:
    wheel = _write_wheel(tmp_path, entries={extra_name: b"stale-leak"})
    with pytest.raises(ValueError, match="quarantined reference-assisted module present"):
        verify(wheel)


def test_stale_build_lib_leakage_of_moved_home_build_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path, entries={"simplwin_home/build.py": b"stale-leak"})
    with pytest.raises(ValueError, match="quarantined reference-assisted module present"):
        verify(wheel)


@pytest.mark.parametrize(
    "extra_name",
    [
        "smw_parser/compile_smw.py",
        "smw_parser/compile_smw.ps1",
    ],
)
def test_stale_smw_parser_compile_bridge_leak_rejected(
    tmp_path: Path, extra_name: str
) -> None:
    wheel = _write_wheel(tmp_path, entries={extra_name: b"stale-leak"})
    with pytest.raises(ValueError, match="quarantined reference-assisted module present"):
        verify(wheel)


def test_smw_legacy_part_rejected_outside_simplwin_oracle(tmp_path: Path) -> None:
    wheel = _write_wheel(
        tmp_path, entries={"somewhere/smw_legacy/compile_smw.py": b"# oracle\n"}
    )
    with pytest.raises(ValueError, match="oracle/test package present"):
        verify(wheel)


def test_test_module_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path, entries={"simplwin_clz/test_something.py": b"# t\n"})
    with pytest.raises(ValueError, match="test module present"):
        verify(wheel)


def test_native_vendor_executable_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path, entries={"simplwin_clz/vendor.dll": b"MZ"})
    with pytest.raises(ValueError, match="executable/package payload present"):
        verify(wheel)


@pytest.mark.parametrize(
    "suffix",
    (".clz", ".cpz", ".lpz", ".nupkg", ".pkg", ".so", ".pyd", ".whl"),
)
def test_compiled_or_package_payload_rejected(tmp_path: Path, suffix: str) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={f"simplwin_assets/payload{suffix}": b"opaque"},
    )
    with pytest.raises(ValueError, match="executable/package payload present"):
        verify(wheel)


def test_renamed_executable_magic_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={"simplwin_assets/looks-like-data.txt": b"MZ" + b"\0" * 30},
    )
    with pytest.raises(ValueError, match="renamed executable/archive payload"):
        verify(wheel)


def test_vendor_dll_renamed_into_toolchain_package_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={
            "simplwin_toolchain/S3_SPlsCplr.dll": b"MZ" + b"\0" * 62 + b"vendor bytes"
        },
    )
    with pytest.raises(ValueError, match="renamed executable/archive payload"):
        verify(wheel)


def test_baked_owner_path_in_toolchain_source_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={
            "simplwin_toolchain/build.py": (
                b'DEFAULT_INSTALL_ROOT = "/home/operator/Crestron/SimplWindows"\n'
            )
        },
    )
    with pytest.raises(ValueError, match="baked owner/host filesystem path"):
        verify(wheel)


def test_unsafe_member_path_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path, entries={"../escape.py": b"# x\n"})
    with pytest.raises(ValueError, match="unsafe member path"):
        verify(wheel)


@pytest.mark.parametrize(
    "name",
    (
        "smw_parser//hidden.py",
        "./smw_parser/hidden.py",
        "smw_parser/CON.py",
        "smw_parser/trailing. ",
    ),
)
def test_noncanonical_or_cross_platform_unsafe_member_path_rejected(
    tmp_path: Path, name: str
) -> None:
    wheel = _write_wheel(tmp_path, entries={name: b"# hidden\n"})
    with pytest.raises(ValueError, match="unsafe member path"):
        verify(wheel)


def test_missing_required_contract_rejected(tmp_path: Path) -> None:
    payload = dict(REQUIRED_CONTRACTS)
    del payload["smw_parser/semantic_ir.py"]
    payload["simplwin_controller/controller.py"] = b"# clean controller\n"
    payload["simplwin_controller/data/product_registry.json"] = json.dumps(
        _valid_registry()
    ).encode("utf-8")
    payload["simplwincli-0.1.0.dist-info/METADATA"] = b"Metadata-Version: 2.1\n"
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in payload.items():
            archive.writestr(name, data)
    wheel = tmp_path / "simplwincli-0.1.0-py3-none-any.whl"
    wheel.write_bytes(buffer.getvalue())
    with pytest.raises(ValueError, match="required native contract is absent"):
        verify(wheel)


def test_absent_product_registry_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path, registry=None)
    with pytest.raises(ValueError, match="packaged product registry is absent"):
        verify(wheel)


def test_non_product_native_profile_rejected(tmp_path: Path) -> None:
    registry = _valid_registry()
    registry["profile"] = "maintainer-oracle"
    wheel = _write_wheel(tmp_path, registry=registry)
    with pytest.raises(ValueError, match="packaged registry is not product-native"):
        verify(wheel)


def test_non_portable_capability_rejected(tmp_path: Path) -> None:
    registry = _valid_registry()
    registry["capabilities"][0]["provider"] = "windows-headless"
    wheel = _write_wheel(tmp_path, registry=registry)
    with pytest.raises(ValueError, match="non-portable capability"):
        verify(wheel)


def test_ide_capability_accepted(tmp_path: Path) -> None:
    registry = _valid_registry()
    registry["capabilities"][0]["provider"] = "ide"
    wheel = _write_wheel(tmp_path, registry=registry)
    report = verify(wheel)
    assert report["success"] is True


def test_worker_operation_surface_rejected(tmp_path: Path) -> None:
    registry = _valid_registry()
    registry["surfaces"].append({"id": "worker-operation:clz.build", "kind": "worker-operation"})
    wheel = _write_wheel(tmp_path, registry=registry)
    with pytest.raises(ValueError, match="packaged registry contains a worker operation"):
        verify(wheel)


def test_home_driver_build_dll_capability_rejected(tmp_path: Path) -> None:
    registry = _valid_registry()
    registry["capabilities"].append(
        {
            "id": "home.driver.build.dll",
            "provider": "portable",
            "product_plane": "native-product",
        }
    )
    wheel = _write_wheel(tmp_path, registry=registry)
    with pytest.raises(ValueError, match="home.driver.build.dll"):
        verify(wheel)


def test_non_native_product_plane_rejected(tmp_path: Path) -> None:
    registry = _valid_registry()
    registry["capabilities"][0]["product_plane"] = "maintainer-only"
    wheel = _write_wheel(tmp_path, registry=registry)
    with pytest.raises(ValueError, match="product_plane=native-product"):
        verify(wheel)


def test_missing_metadata_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path, metadata=None)
    with pytest.raises(ValueError, match="wheel METADATA is absent"):
        verify(wheel)


@pytest.mark.parametrize(
    "text",
    [
        b"home.driver.build.dll is a supported build route\n",
        b"Built against Crestron.SimplSharp.SDK\n",
        b"Run simplwin home build-dll to produce a driver\n",
    ],
)
def test_metadata_advertisement_rejected(tmp_path: Path, text: bytes) -> None:
    wheel = _write_wheel(tmp_path, metadata=b"Metadata-Version: 2.1\n" + text)
    with pytest.raises(ValueError, match="advertises forbidden text"):
        verify(wheel)


def test_multiple_metadata_members_rejected(tmp_path: Path) -> None:
    payload = dict(REQUIRED_CONTRACTS)
    payload["simplwin_controller/controller.py"] = b"# clean controller\n"
    payload["simplwin_controller/data/product_registry.json"] = json.dumps(
        _valid_registry()
    ).encode("utf-8")
    payload["simplwincli-0.1.0.dist-info/METADATA"] = (
        b"Metadata-Version: 2.1\nBuilt against Crestron.SimplSharp.SDK\n"
    )
    payload["simplwincli-0.1.0.dist-info/other/METADATA"] = b"Metadata-Version: 2.1\n"
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in payload.items():
            archive.writestr(name, data)
    wheel = tmp_path / "simplwincli-0.1.0-py3-none-any.whl"
    wheel.write_bytes(buffer.getvalue())
    with pytest.raises(ValueError, match="multiple dist-info METADATA members"):
        verify(wheel)


@pytest.mark.parametrize(
    "marker",
    [
        b"ClzBuildRequest",
        b"Crestron.SimplSharp.SDK",
        b"native_packager",
        b"build_home_dll",
        b"simplwin_oracle",
    ],
)
def test_forbidden_product_implementation_marker_rejected(
    tmp_path: Path, marker: bytes
) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={"simplwin_clz/dormant.py": b"# dormant\nTOKEN = " + marker + b"\n"},
    )
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        verify(wheel)


def test_forbidden_python_marker_matching_is_case_insensitive(tmp_path: Path) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={"simplwin_clz/dormant.py": b'TOOL = "PowerShell.EXE"\n'},
    )
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        verify(wheel)


@pytest.mark.parametrize(
    "marker",
    [
        b"powershell.exe",
        b"cmd.exe",
        b"smpwin.exe",
    ],
)
def test_forbidden_smw_parser_implementation_marker_rejected(
    tmp_path: Path, marker: bytes
) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={"smw_parser/dormant.py": b"# dormant\nTOKEN = " + marker + b"\n"},
    )
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        verify(wheel)


@pytest.mark.parametrize(
    "marker",
    [
        "simplwin_oracle",
        "native_packager",
        "reference-assisted",
        "home.driver.build.dll",
        "clz_legacy",
        "home_legacy",
        "smw_legacy",
    ],
)
def test_forbidden_registry_text_marker_rejected(tmp_path: Path, marker: str) -> None:
    registry = _valid_registry()
    registry["capabilities"][0]["description"] = f"mentions {marker} in prose"
    wheel = _write_wheel(tmp_path, registry=registry)
    with pytest.raises(ValueError, match="forbidden marker"):
        verify(wheel)


@pytest.mark.parametrize(
    "marker",
    [
        b"WorkerTransport",
        b"maintainer-oracle",
        b"clz_legacy",
        b"home_legacy",
        b"build_home_driver_dll",
    ],
)
def test_dormant_oracle_dispatch_marker_rejected(tmp_path: Path, marker: bytes) -> None:
    wheel = _write_wheel(
        tmp_path, controller_source=b"# controller\nTOKEN = " + marker + b"\n"
    )
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        verify(wheel)


def test_duplicate_member_names_rejected(tmp_path: Path) -> None:
    payload = dict(REQUIRED_CONTRACTS)
    payload["simplwin_controller/controller.py"] = b"# clean controller\n"
    payload["simplwin_controller/data/product_registry.json"] = json.dumps(
        _valid_registry()
    ).encode("utf-8")
    payload["simplwincli-0.1.0.dist-info/METADATA"] = b"Metadata-Version: 2.1\n"
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in payload.items():
            archive.writestr(name, data)
        with pytest.warns(UserWarning, match=r"Duplicate name: 'smw_parser/semantic_ir\.py'"):
            archive.writestr("smw_parser/semantic_ir.py", b"# duplicate\n")
    wheel = tmp_path / "simplwincli-0.1.0-py3-none-any.whl"
    wheel.write_bytes(buffer.getvalue())
    with pytest.raises(ValueError, match="duplicate wheel member names"):
        verify(wheel)


@pytest.mark.parametrize(
    "root",
    ("simplwin_home_legacy", "smw_parser_legacy", "simplwin_controller_oracle"),
)
def test_prefix_sibling_package_cannot_enter_product(tmp_path: Path, root: str) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={f"{root}/__init__.py": b"# planted sibling\n"},
    )
    with pytest.raises(ValueError, match="unexpected top-level product member"):
        verify(wheel)


def test_packaging_patterns_match_only_exact_or_dotted_packages() -> None:
    root = Path(__file__).resolve().parents[1]
    value = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = value["tool"]["setuptools"]["packages"]["find"]["include"]
    for package in (
        "simplwin_assets",
        "simplwin_artifact",
        "simplwin_authoring",
        "simplwin_catalog",
        "simplwin_home",
        "simplwin_project",
        "simplwin_controller",
        "simplwin_clz",
        "simpl_compiler",
        "simpl_uploader",
        "smw_parser",
    ):
        assert package in patterns
        assert f"{package}.*" in patterns
        assert not any(fnmatchcase(f"{package}_legacy", pattern) for pattern in patterns)


@pytest.mark.parametrize(
    "root",
    (
        "simplwin_assets",
        "simplwin_artifact",
        "simplwin_authoring",
        "simplwin_catalog",
        "simplwin_home",
        "simplwin_project",
        "simplwin_controller",
        "simplwin_clz",
        "simpl_compiler",
        "simpl_uploader",
        "smw_parser",
    ),
)
def test_every_shipped_python_package_is_marker_scanned(
    tmp_path: Path, root: str
) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={f"{root}/planted.py": b"TOKEN = b'smpwin.exe'\n"},
    )
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        verify(wheel)


def test_symlink_member_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path)
    link = zipfile.ZipInfo("simplwin_assets/link.py")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(wheel, "a") as archive:
        archive.writestr(link, "target.py")
    with pytest.raises(ValueError, match="unexpected wheel member type"):
        verify(wheel)


def test_case_colliding_member_rejected(tmp_path: Path) -> None:
    wheel = _write_wheel(
        tmp_path,
        entries={"SMW_PARSER/semantic_ir.py": b"# planted collision\n"},
    )
    with pytest.raises(ValueError, match="case/Unicode-colliding"):
        verify(wheel)


def test_python_source_read_is_bounded(tmp_path: Path) -> None:
    from release.product_boundary import MAX_PYTHON_SOURCE_BYTES

    wheel = _write_wheel(
        tmp_path,
        entries={"simplwin_assets/oversized.py": b"x" * (MAX_PYTHON_SOURCE_BYTES + 1)},
    )
    with pytest.raises(ValueError, match="bounded read limit"):
        verify(wheel)


def test_malformed_utf8_filename_wrapped_as_verifier_error(tmp_path: Path) -> None:
    wheel = _write_wheel(tmp_path)
    data = wheel.read_bytes()

    target_name = b"smw_parser/semantic_ir.py"
    utf8_flag = 0x0800

    local_idx = data.find(target_name)
    assert local_idx >= 30
    header_idx = local_idx - 30
    assert data[header_idx : header_idx + 4] == b"PK\x03\x04"
    flags_offset = header_idx + 6
    flags = int.from_bytes(data[flags_offset : flags_offset + 2], "little")
    data = (
        data[:flags_offset]
        + (flags | utf8_flag).to_bytes(2, "little")
        + data[flags_offset + 2 :]
    )
    data = data[:local_idx] + b"\xff" + data[local_idx + 1 :]

    central_idx = data.find(target_name, local_idx + 1)
    assert central_idx >= 46
    header_idx = central_idx - 46
    assert data[header_idx : header_idx + 4] == b"PK\x01\x02"
    flags_offset = header_idx + 8
    flags = int.from_bytes(data[flags_offset : flags_offset + 2], "little")
    data = (
        data[:flags_offset]
        + (flags | utf8_flag).to_bytes(2, "little")
        + data[flags_offset + 2 :]
    )
    data = data[:central_idx] + b"\xff" + data[central_idx + 1 :]

    wheel.write_bytes(data)

    with pytest.raises(ValueError, match="^wheel ZIP framing is invalid$") as exc_info:
        verify(wheel)

    exc = exc_info.value
    assert not isinstance(exc, UnicodeDecodeError)
    assert str(exc) == "wheel ZIP framing is invalid"
