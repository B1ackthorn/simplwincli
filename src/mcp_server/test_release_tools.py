from __future__ import annotations

import os
import asyncio
import base64
import hashlib

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client
from fastmcp.exceptions import ToolError

import mcp_server.simpl_mcp as server


def _call(tool: str, arguments: dict) -> dict:
    async def run() -> dict:
        async with Client(server.mcp) as client:
            result = await client.call_tool_mcp(tool, arguments)
            if result.isError:
                raise ToolError(str(result.content))
            assert len(result.model_dump_json().encode()) <= 24 * 1024
            return result.structuredContent

    return asyncio.run(run())


def test_release_identity_matches_initialize_version() -> None:
    async def run():
        async with Client(server.mcp) as client:
            info = client.initialize_result.serverInfo
            identity = (await client.call_tool("server_release_identity", {})).structured_content
            return info, identity

    info, identity = asyncio.run(run())
    assert identity == server.SOURCE_IDENTITY
    assert info.version == (identity["source_sha"] or "unknown")


@pytest.fixture
def outputs(tmp_path, monkeypatch):
    root = tmp_path / "outputs"
    (root / "bundle").mkdir(parents=True)
    monkeypatch.setattr(server, "OUTPUT_ROOT", root)
    return root


def test_read_output_artifact_returns_exact_bytes(outputs) -> None:
    payload = b"[\r\nObjTp=Hd\r\n]\r\n"
    (outputs / "bundle" / "edited.smw").write_bytes(payload)
    result = _call("read_output_artifact", {"path": "bundle/edited.smw"})
    assert base64.b64decode(result["content_base64"]) == payload
    assert result["sha256"] == hashlib.sha256(payload).hexdigest()
    assert result["size"] == len(payload)


@pytest.mark.parametrize("path", ["../escape.smw", "bundle", "notes.py", "missing.smw"])
def test_read_output_artifact_refuses_outside_dirs_and_unknown_types(outputs, path) -> None:
    (outputs.parent / "escape.smw").write_bytes(b"x")
    (outputs / "notes.py").write_bytes(b"x")
    with pytest.raises(ToolError):
        _call("read_output_artifact", {"path": path})


def test_read_output_artifact_refuses_oversized_files(outputs, monkeypatch) -> None:
    monkeypatch.setattr(server, "OUTPUT_ARTIFACT_MAX_BYTES", 4)
    (outputs / "big.smw").write_bytes(b"12345")
    with pytest.raises(ToolError, match="limit"):
        _call("read_output_artifact", {"path": "big.smw"})


def test_artifact_pages_refuse_content_drift_and_allow_empty_files(outputs) -> None:
    artifact = outputs / "edited.smw"
    artifact.write_bytes(b"0123456789")
    first = _call("read_output_artifact", {"path": "edited.smw", "length": 3})
    artifact.write_bytes(b"012345678X")
    with pytest.raises(ToolError, match="changed"):
        _call("read_output_artifact", {"path": "edited.smw", "offset": 3, "expected_sha256": first["sha256"]})
    artifact.write_bytes(b"")
    empty = _call("read_output_artifact", {"path": "edited.smw"})
    assert empty["size"] == empty["length"] == 0 and empty["next_offset"] is None


@pytest.mark.parametrize("unit", [
    pytest.param('q"\\', id="quotes", marks=pytest.mark.skipif(
        os.name == "nt", reason="a Windows filename cannot hold a quote or a backslash")),
    pytest.param("ø", id="non-ascii"),
])
def test_artifact_wire_bound_includes_long_escaped_paths(outputs, unit) -> None:
    depth = 5
    leaf = "test.smw"
    path_max, name_max = 260, 255
    if os.name == "posix":
        path_max = os.pathconf(outputs, "PC_PATH_MAX")
        name_max = os.pathconf(outputs, "PC_NAME_MAX")
    # Leave room for the absolute root, separators, leaf and terminating NUL.
    relative_limit = 1024
    if path_max > 0:
        relative_limit = min(relative_limit, path_max - len(os.fsencode(outputs.resolve())) - 2)
    per_part = (relative_limit - len(leaf)) // depth - 1
    if name_max > 0:
        per_part = min(name_max, per_part)
    part = unit * (per_part // len(unit.encode()))
    assert part
    path = "/".join([part] * depth + [leaf])
    artifact = outputs / path
    artifact.parent.mkdir(parents=True)
    artifact.write_bytes(b"x" * 20000)
    page = _call("read_output_artifact", {"path": path})
    assert 0 < page["length"] < server.OUTPUT_ARTIFACT_CHUNK_BYTES
    assert page["next_offset"] == page["length"]


@pytest.mark.parametrize("extra", [
    {"offset": -1}, {"offset": True}, {"offset": "0"}, {"offset": 1.5},
    {"length": 0}, {"length": True}, {"length": "10"}, {"length": 8193},
    {"expected_sha256": "bad"}, {"expected_sha256": 1}, {"offset": 1},
    {"offset": 9, "expected_sha256": hashlib.sha256(b"1234").hexdigest()},
])
def test_artifact_page_validation_runs_through_mcp(outputs, extra) -> None:
    (outputs / "test.smw").write_bytes(b"1234")
    with pytest.raises(ToolError):
        _call("read_output_artifact", {"path": "test.smw", **extra})


def test_artifact_pages_cannot_read_another_output_namespace(outputs) -> None:
    from mcp_server.test_program_discovery import bind, unbind

    (outputs / "other").mkdir()
    (outputs / "other/secret.smw").write_bytes(b"private")
    (outputs / "agent").mkdir()
    (outputs / "agent/link.smw").symlink_to(outputs / "other/secret.smw")
    _, token = bind(operations=["read", "edit-build"])
    try:
        for path in ("../other/secret.smw", "link.smw", str(outputs / "other/secret.smw")):
            with pytest.raises(ValueError):
                server.read_output_artifact(path)
    finally:
        unbind(token)


def test_a_missing_artifact_is_named_with_the_file_that_is_there(outputs) -> None:
    (outputs / "bundle" / "artifacts").mkdir()
    (outputs / "bundle" / "artifacts" / "Program.sig").write_bytes(b"sig")
    with pytest.raises(ValueError) as raised:
        server.read_output_artifact("bundle/Program.sig")
    assert str(raised.value) == (
        "no file bundle/Program.sig in your output folder; bundle/artifacts/Program.sig is there"
    )
    with pytest.raises(ValueError, match="^no file bundle/artifacts/Other.sig in your output folder$"):
        server.read_output_artifact("bundle/artifacts/Other.sig")
    with pytest.raises(ValueError, match="regular file under output root"):
        server.read_output_artifact("bundle")
