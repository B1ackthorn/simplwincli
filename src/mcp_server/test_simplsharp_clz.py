from __future__ import annotations

from unittest.mock import MagicMock

import pytest


pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server


def test_simplsharp_clz_tool_routes_confined_explicit_members(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    (programs / "Main.dll").write_bytes(b"main")
    (programs / "Helper.dll").write_bytes(b"helper")
    (programs / "Main.xml").write_bytes(b"docs")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    report = {
        "schema_version": "simplwin.clz-package-result/v1",
        "success": True,
    }
    outcome = MagicMock(success=True, data=report)
    execute = MagicMock(return_value=outcome)
    monkeypatch.setattr(server.controller, "execute", execute)

    assert (
        server.package_simplsharp_clz(
            "Main",
            "Main.dll",
            "Main.clz",
            "1.0",
            documentation="Main.xml",
            dependencies={"Helper.dll": "Helper.dll"},
        )
        == report
    )
    capability, payload = execute.call_args.args
    assert capability == "module.package.simplsharp.clz"
    assert payload == {
        "name": "Main",
        "input_root": str(programs),
        "assembly": "Main.dll",
        "documentation": "Main.xml",
        "dependencies": {"Helper.dll": "Helper.dll"},
        "resources": {},
        "minimum_firmware": "1.0",
        "version": "0.0.0.0",
        "compiler_rev": "",
        "output": str(outputs / "Main.clz"),
        "replace_sha256": None,
    }


def test_simplsharp_clz_tool_checks_the_selected_processor(monkeypatch, tmp_path):
    from simplwin_clz.tests.managed_assembly import managed_assembly

    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    (programs / "Main.dll").write_bytes(managed_assembly("Main", (), compact=True))
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    result = server.package_simplsharp_clz("Main", "Main.dll", "Main.clz", "1.0", series=3)
    assert result["refusal_code"] == "CLZ-LIBRARY-SIGNATURE"
    assert not (outputs / "Main.clz").exists()


def test_simplsharp_clz_tool_refuses_program_root_escape_before_controller(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    outside = tmp_path / "outside.dll"
    outside.write_bytes(b"outside")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="escapes programs root"):
        server.package_simplsharp_clz("Main", str(outside), "Main.clz", "1.0")

    execute.assert_not_called()
    assert list(outputs.iterdir()) == []


def test_simplsharp_clz_tool_returns_shared_typed_replacement_refusal(
    monkeypatch, tmp_path
) -> None:
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    (programs / "Main.dll").write_bytes(b"not-read")
    output = outputs / "Main.clz"
    output.write_bytes(b"existing")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)

    report = server.package_simplsharp_clz(
        "Main",
        "Main.dll",
        "Main.clz",
        "1.0",
        replace_sha256="0" * 64,
    )

    assert report["schema_version"] == "simplwin.clz-package-error/v1"
    assert report["refusal_code"] == "CLZ-REPLACEMENT-UNSUPPORTED"
    assert output.read_bytes() == b"existing"
