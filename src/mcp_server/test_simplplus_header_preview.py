from __future__ import annotations

from unittest.mock import MagicMock

import pytest


pytest.importorskip("fastmcp")

import mcp_server.simpl_mcp as server


def _roots(monkeypatch, tmp_path):
    programs = tmp_path / "programs"
    programs.mkdir()
    (programs / "Main.dll").write_bytes(b"main")
    (programs / "Helper.dll").write_bytes(b"helper")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    return programs


def test_header_preview_tool_routes_a_confined_explicit_set(
    monkeypatch, tmp_path
) -> None:
    programs = _roots(monkeypatch, tmp_path)
    report = {
        "schema_version": "simplwin.simplplus-header-preview/v1",
        "success": True,
    }
    execute = MagicMock(return_value=MagicMock(success=True, data=report))
    monkeypatch.setattr(server.controller, "execute", execute)

    assert server.preview_simplplus_headers(["Main.dll", "Helper.dll"]) == report
    capability, payload = execute.call_args.args
    assert capability == "module.preview.simplplus.headers"
    assert payload == {
        "assemblies": [str(programs / "Main.dll"), str(programs / "Helper.dll")]
    }


def test_header_diff_tool_routes_both_confined_sets(monkeypatch, tmp_path) -> None:
    programs = _roots(monkeypatch, tmp_path)
    report = {"schema_version": "simplwin.simplplus-header-diff/v1", "success": True}
    execute = MagicMock(return_value=MagicMock(success=True, data=report))
    monkeypatch.setattr(server.controller, "execute", execute)

    assert (
        server.diff_simplplus_headers(["Main.dll"], ["Helper.dll"]) == report
    )
    capability, payload = execute.call_args.args
    assert capability == "module.diff.simplplus.headers"
    assert payload == {
        "baseline": [str(programs / "Main.dll")],
        "upgrade": [str(programs / "Helper.dll")],
    }


def test_header_preview_tool_refuses_a_programs_root_escape_before_the_controller(
    monkeypatch, tmp_path
) -> None:
    _roots(monkeypatch, tmp_path)
    outside = tmp_path / "outside.dll"
    outside.write_bytes(b"outside")
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="escapes programs root"):
        server.preview_simplplus_headers([str(outside)])
    with pytest.raises(ValueError, match="escapes programs root"):
        server.diff_simplplus_headers(["Main.dll"], [str(outside)])

    execute.assert_not_called()


def test_header_preview_tool_bounds_the_set_before_the_controller(
    monkeypatch, tmp_path
) -> None:
    _roots(monkeypatch, tmp_path)
    execute = MagicMock()
    monkeypatch.setattr(server.controller, "execute", execute)

    with pytest.raises(ValueError, match="at least one assembly"):
        server.preview_simplplus_headers([])
    with pytest.raises(ValueError, match="at most 64 assemblies"):
        server.preview_simplplus_headers(["Main.dll"] * 65)
    (tmp_path / "programs" / "notes.txt").write_bytes(b"notes")
    with pytest.raises(ValueError, match="expected one of"):
        server.preview_simplplus_headers(["Main.dll", "notes.txt"])

    execute.assert_not_called()


def test_header_preview_tool_surfaces_a_typed_refusal_report(
    monkeypatch, tmp_path
) -> None:
    _roots(monkeypatch, tmp_path)
    report = {
        "schema_version": "simplwin.simplplus-header-preview/v1",
        "success": False,
        "refusal_code": "SPLUS-HEADER-METADATA",
    }
    execute = MagicMock(
        return_value=MagicMock(
            success=False, result_kind="SPLUS-HEADER-METADATA", data=report, reason=""
        )
    )
    monkeypatch.setattr(server.controller, "execute", execute)

    assert server.preview_simplplus_headers(["Main.dll"]) == report
