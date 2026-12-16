from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys

from simpl_compiler.product_cli import main
from simplwin_clz.assembly_safety import RESULT_SCHEMA
from simplwin_clz.header_preview import DIFF_SCHEMA, PREVIEW_SCHEMA
from simplwin_clz.tests.managed_assembly import TypeFixture, managed_assembly


def test_build_imports_only_the_table_route_and_preserves_package_exports():
    subprocess.run([sys.executable, "-c", """
import sys
from simpl_compiler import dataset, product_cli
import simplwin_clz
assert not {"simpl_compiler.native", "simpl_compiler.ir_selection", "simpl_compiler.dataset.snapshot_validation",
            "simplwin_clz.clz_package", "simplwin_clz.project_build"} & sys.modules.keys()
from simpl_compiler.dataset.snapshot_validation import ReleaseProfile
from simplwin_clz.clz_package import ClzError
from simplwin_clz.project_build import compile_locked_simplsharp_project
assert dataset.ReleaseProfile is ReleaseProfile
assert product_cli.ClzError is simplwin_clz.ClzError is ClzError
assert simplwin_clz.compile_locked_simplsharp_project is compile_locked_simplsharp_project
"""], check=True)


def _write(path: Path, assembly: str, *types: TypeFixture) -> Path:
    path.write_bytes(managed_assembly(assembly, types))
    return path


def test_simplsharp_safety_cli_returns_typed_safe_result(
    tmp_path: Path, capsys
) -> None:
    main_assembly = _write(tmp_path / "Main.dll", "Main", TypeFixture("Main", "Entry"))
    helper = _write(tmp_path / "Helper.dll", "Helper", TypeFixture("Helper", "Value"))

    code = main(
        [
            "simplsharp-safety",
            "--assembly",
            str(main_assembly),
            "--assembly",
            str(helper),
        ]
    )

    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema_version"] == RESULT_SCHEMA
    assert result["safe"] is True
    assert [item["file"] for item in result["assemblies"]] == [
        "Helper.dll",
        "Main.dll",
    ]


def test_simplsharp_safety_cli_returns_typed_unsafe_result_on_stderr(
    tmp_path: Path, capsys
) -> None:
    first = _write(tmp_path / "First.dll", "First", TypeFixture("One", "Collision"))
    second = _write(tmp_path / "Second.dll", "Second", TypeFixture("Two", "cOLLISION"))

    code = main(
        [
            "simplsharp-safety",
            "--assembly",
            str(first),
            "--assembly",
            str(second),
        ]
    )

    assert code == 3
    streams = capsys.readouterr()
    assert streams.out == ""
    result = json.loads(streams.err)
    assert result["schema_version"] == RESULT_SCHEMA
    assert result["safe"] is False
    assert result["refusal_code"] == "SPLUS-ASSEMBLY-UNSAFE"
    assert len(result["collisions"]) == 1


def test_simplsharp_safety_cli_returns_typed_malformed_result_without_traceback(
    tmp_path: Path, capsys
) -> None:
    pe = 0x80
    assembly = bytearray(pe + 24)
    assembly[:2] = b"MZ"
    struct.pack_into("<I", assembly, 0x3C, pe)
    assembly[pe : pe + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", assembly, pe + 4, 0x14C, 0, 0, 0, 0, 0, 0x2102)
    path = tmp_path / "Short.dll"
    path.write_bytes(assembly)

    code = main(["simplsharp-safety", "--assembly", str(path)])

    assert code == 3
    streams = capsys.readouterr()
    assert streams.out == ""
    assert "Traceback" not in streams.err
    result = json.loads(streams.err)
    assert result["schema_version"] == RESULT_SCHEMA
    assert result["refusal_code"] == "SPLUS-ASSEMBLY-METADATA"
    assert result["errors"][0]["code"] == "malformed_metadata"


def test_simplsharp_clz_cli_returns_typed_result(tmp_path: Path, capsys) -> None:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    _write(inputs / "Main.dll", "Main", TypeFixture("Main", "Entry"))
    _write(inputs / "Helper.dll", "Helper", TypeFixture("Helper", "Value"))
    (inputs / "Main.xml").write_text("<doc />", encoding="utf-8")
    output = tmp_path / "Main.clz"

    code = main(
        [
            "simplsharp-clz",
            "--name",
            "Main",
            "--input-root",
            str(inputs),
            "--assembly",
            "Main.dll",
            "--documentation",
            "Main.xml",
            "--dependency",
            "Helper.dll=Helper.dll",
            "--minimum-firmware",
            "1.0",
            "--output",
            str(output),
        ]
    )

    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema_version"] == "simplwin.clz-package-result/v1"
    assert report["success"] is True
    assert report["output"] == str(output)
    assert output.is_file()


def test_clz_series_three_refuses_unsigned_compact_dll_before_publication(tmp_path, capsys):
    (tmp_path / "Main.dll").write_bytes(managed_assembly("Main", (), compact=True))
    output = tmp_path / "Main.clz"
    args = ["simplsharp-clz", "--name", "Main", "--input-root", str(tmp_path), "--assembly",
            "Main.dll", "--minimum-firmware", "1.0", "--output", str(output), "--series"]
    assert main([*args, "3"]) == 3
    error = json.loads(capsys.readouterr().err)
    assert error["refusal_code"] == "CLZ-LIBRARY-SIGNATURE"
    assert "Main.clz" in error["detail"] and "Main.dll" in error["detail"]
    assert not output.exists()

    assert main([*args, "4"]) == 0
    assert json.loads(capsys.readouterr().out)["series"] == 4
    assert output.exists()


def test_simplsharp_clz_cli_has_shared_typed_refusal_and_no_traceback(
    tmp_path: Path, capsys
) -> None:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    _write(inputs / "Main.dll", "Main", TypeFixture("One", "Collision"))
    _write(inputs / "Helper.dll", "Helper", TypeFixture("Two", "cOLLISION"))
    output = tmp_path / "Main.clz"

    code = main(
        [
            "simplsharp-clz",
            "--name",
            "Main",
            "--input-root",
            str(inputs),
            "--assembly",
            "Main.dll",
            "--dependency",
            "Helper.dll=Helper.dll",
            "--minimum-firmware",
            "1.0",
            "--output",
            str(output),
        ]
    )

    assert code == 3
    streams = capsys.readouterr()
    assert streams.out == ""
    assert "Traceback" not in streams.err
    error = json.loads(streams.err)
    assert error["schema_version"] == "simplwin.clz-package-error/v1"
    assert error["refusal_code"] == "SPLUS-ASSEMBLY-UNSAFE"
    assert not output.exists()


def test_simplsharp_clz_cli_returns_typed_replacement_refusal(
    tmp_path: Path, capsys
) -> None:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    output = tmp_path / "Main.clz"
    output.write_bytes(b"existing")

    code = main(
        [
            "simplsharp-clz",
            "--name",
            "Main",
            "--input-root",
            str(inputs),
            "--assembly",
            "Main.dll",
            "--minimum-firmware",
            "1.0",
            "--output",
            str(output),
            "--replace-sha256",
            "0" * 64,
        ]
    )

    assert code == 3
    streams = capsys.readouterr()
    assert streams.out == ""
    error = json.loads(streams.err)
    assert error["refusal_code"] == "CLZ-REPLACEMENT-UNSUPPORTED"
    assert output.read_bytes() == b"existing"


def test_simplsharp_header_preview_cli_emits_a_labelled_emulated_header(
    tmp_path: Path, capsys
) -> None:
    main_assembly = _write(tmp_path / "Main.dll", "Main", TypeFixture("Main", "Entry"))
    helper = _write(tmp_path / "Helper.dll", "Helper", TypeFixture("Helper", "Value"))

    code = main(
        [
            "simplsharp-header-preview",
            "--assembly",
            str(main_assembly),
            "--assembly",
            str(helper),
        ]
    )

    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["schema_version"] == PREVIEW_SCHEMA
    assert result["success"] is True
    assert result["emulation"]["kind"] == "emulated"
    assert "not vendor SPlusCC output" in result["header"]
    assert "class Entry;" in result["header"]
    assert result["findings"] == []


def test_simplsharp_header_preview_cli_exits_three_on_a_hazardous_set(
    tmp_path: Path, capsys
) -> None:
    first = _write(tmp_path / "First.dll", "First", TypeFixture("One", "Collision"))
    second = _write(tmp_path / "Second.dll", "Second", TypeFixture("Two", "cOLLISION"))

    code = main(
        [
            "simplsharp-header-preview",
            "--assembly",
            str(first),
            "--assembly",
            str(second),
        ]
    )

    assert code == 3
    streams = capsys.readouterr()
    assert streams.out == ""
    result = json.loads(streams.err)
    # The preview still renders in full: explaining the refusal is the point.
    assert result["success"] is True
    assert result["safety"]["would_refuse_packaging"] is True
    assert [item["rule"] for item in result["findings"]] == ["type_name_collision"]


def test_simplsharp_header_preview_cli_refuses_a_malformed_input_whole(
    tmp_path: Path, capsys
) -> None:
    path = tmp_path / "Broken.dll"
    path.write_bytes(b"MZ" + b"\0" * 64)

    code = main(["simplsharp-header-preview", "--assembly", str(path)])

    assert code == 3
    result = json.loads(capsys.readouterr().err)
    assert result["success"] is False
    assert result["refusal_code"] == "SPLUS-HEADER-METADATA"
    assert "header" not in result


def test_simplsharp_header_diff_cli_reports_an_upgrade_regression(
    tmp_path: Path, capsys
) -> None:
    main_assembly = _write(tmp_path / "Main.dll", "Main", TypeFixture("Main", "Entry"))
    baseline = _write(
        tmp_path / "Helper.dll", "Helper", TypeFixture("Helper", "Value")
    )
    upgrade = _write(
        tmp_path / "Helper2.dll", "Helper", TypeFixture("Helper", "Entry")
    )

    code = main(
        [
            "simplsharp-header-diff",
            "--baseline-assembly",
            str(main_assembly),
            "--baseline-assembly",
            str(baseline),
            "--upgrade-assembly",
            str(main_assembly),
            "--upgrade-assembly",
            str(upgrade),
        ]
    )

    assert code == 3
    result = json.loads(capsys.readouterr().err)
    assert result["schema_version"] == DIFF_SCHEMA
    assert result["success"] is True
    assert result["upgrade_verdict"] == "safety-regression"
    assert result["finding_diff"]["counts"]["introduced"] == 1
