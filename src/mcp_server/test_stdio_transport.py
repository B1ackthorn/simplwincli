from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("fastmcp")

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server import simpl_mcp as server


@pytest.mark.parametrize("transport", ["stdio", "sse", "streamable-http"])
def test_transport_startup_preserves_access_and_uses_matching_arguments(
    monkeypatch: pytest.MonkeyPatch, transport: str,
) -> None:
    calls = []
    monkeypatch.setenv("MCP_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("MCP_BIND_PORT", "8769")
    monkeypatch.setenv("MCP_TRANSPORT", transport)
    monkeypatch.setattr(server, "_install_access", lambda host: calls.append(("access", host)) or "local-only")
    monkeypatch.setattr(server, "_discovery_identity", lambda: SimpleNamespace(posture=lambda: {}))
    monkeypatch.setattr(server.mcp, "run", lambda **kwargs: calls.append(("run", kwargs)))

    server._run_server()

    expected = {"transport": transport}
    if transport != "stdio":
        expected.update(host="127.0.0.1", port=8769)
        (guard,) = calls[-1][1].pop("middleware")
        assert guard.cls.__name__ == "HostOriginGuardMiddleware" and guard.kwargs["mode"] == "auto"
    assert calls == [("access", "127.0.0.1"), ("run", expected)]


def test_stdio_does_not_bypass_access_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")

    def refuse(host: str) -> None:
        raise ValueError("access refused")

    def unexpected(**kwargs) -> None:
        pytest.fail("server started after access refusal")

    monkeypatch.setattr(server, "_install_access", refuse)
    monkeypatch.setattr(server.mcp, "run", unexpected)
    with pytest.raises(ValueError, match="access refused"):
        server._run_server()


def test_real_stdio_initialization_and_tool_call(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    programs = tmp_path / "programs"
    programs.mkdir()
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_bytes(b"")
    environment = {
        name: value for name, value in os.environ.items()
        if not name.startswith(("SIMPL_", "SIMPLWIN_", "MCP_"))
    }
    environment.update(
        PYTHONPATH=os.pathsep.join((str(root / "src"), *sys.path)),
        SIMPL_PROGRAMS_ROOT=str(programs),
        SIMPLWIN_ASSET_STORE=str(tmp_path / "unused-assets"),
        SIMPLWIN_OUTPUT_ROOT=str(tmp_path / "outputs"),
        SIMPL_KNOWN_HOSTS=str(known_hosts),
        SIMPL_BENCH_ALLOWLIST="",
        MCP_BIND_HOST="127.0.0.1",
        MCP_TRANSPORT="stdio",
    )
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.simpl_mcp"],
        env=environment,
        cwd=str(root),
    )

    async def exchange() -> None:
        async with stdio_client(parameters) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                initialized = await session.initialize()
                assert initialized.capabilities.tools is not None
                listed = await session.list_tools()
                assert "list_programs" in {tool.name for tool in listed.tools}
                result = await session.call_tool("list_programs", {})
                assert not result.isError

    asyncio.run(asyncio.wait_for(exchange(), timeout=30))


def test_real_stdio_bounded_module_discovery_stays_under_wire_limit(tmp_path: Path) -> None:
    from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
    from simplwin_project import ProjectLock, ResolvedSnapshot

    root = Path(__file__).resolve().parents[2]
    programs = tmp_path / "programs"
    programs.mkdir()
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_bytes(b"")
    store_root = tmp_path / "assets"
    store = AssetStore(store_root, create=True)
    module = tmp_path / "Large.cmc"
    cues = "".join(f"InputCue{index}='Input {index}'\r\n" for index in range(1, 181))
    module.write_bytes(
        (
            "Sgntr=CresMacro\r\nName=Large\r\n"
            + cues
            + "OutputCue1='Done'\r\n[\r\nObjTp=Sm\r\nH=1\r\n]\r\n"
        ).encode("latin-1")
    )
    descriptor = store.import_file(
        module,
        asset_id="test/modules/large",
        version="1.0",
        kind="stock-module",
        logical_path="modules/Large.cmc",
        source_uri="https://example.invalid/catalog",
        license_class="organization-licensed",
        distribution="full-mirror",
        compatibility={"runtime": "/owner/private/toolchain-root"},
        metadata={"source_relative_path": "Large.cmc"},
    )
    reference = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
    oversize_module = tmp_path / "Oversize.cmc"
    oversize_module.write_bytes(
        (
            "Sgntr=CresMacro\r\nName=Oversize\r\n"
            f"InputCue1='{'x' * 9000}'\r\nInputCue2='Kept'\r\n"
            f"ParameterCue1='{'y' * 9000}'\r\nParameterCue2='Kept Param'\r\n"
            "[\r\nObjTp=Sm\r\nH=2\r\n]\r\n"
        ).encode("latin-1")
    )
    oversize_descriptor = store.import_file(
        oversize_module,
        asset_id="test/modules/oversize",
        version="1.0",
        kind="stock-module",
        logical_path="modules/Oversize.cmc",
        source_uri="https://example.invalid/catalog",
        license_class="organization-licensed",
        distribution="full-mirror",
        metadata={"source_relative_path": "Oversize.cmc"},
    )
    oversize_reference = AssetRef(
        oversize_descriptor.asset_id,
        oversize_descriptor.version,
        oversize_descriptor.sha256,
    )
    compiled_tail = tmp_path / "CompiledTail.cmc"
    compiled_tail.write_bytes(
        b"Name=CompiledTail\r\nSgntr=CresMacro\r\nInputCue1='aaaa'\r\n"
        b"[\r\nObjTp=Sm\r\nH=3\r\n]\r\n\x00InputCue1='"
        + b"x" * 9000
        + b"'\r\n"
    )
    compiled_descriptor = store.import_file(
        compiled_tail,
        asset_id="test/modules/compiled-tail",
        version="1.0",
        kind="stock-module",
        logical_path="modules/CompiledTail.cmc",
        source_uri="https://example.invalid/catalog",
        license_class="organization-licensed",
        distribution="full-mirror",
        metadata={"source_relative_path": "CompiledTail.cmc"},
    )
    compiled_reference = AssetRef(
        compiled_descriptor.asset_id,
        compiled_descriptor.version,
        compiled_descriptor.sha256,
    )
    snapshot = AssetSnapshot(
        "test/modules",
        "1",
        (reference, oversize_reference, compiled_reference),
        state="validated",
    )
    snapshot_sha256 = store.create_snapshot(snapshot)
    lock = ProjectLock(
        project_id="test/stdio-discovery",
        project_sha256="1" * 64,
        target_profile="test/profile",
        snapshots=(ResolvedSnapshot("official", "test/modules", "1", snapshot_sha256),),
        assets=(reference, oversize_reference, compiled_reference),
        overrides={},
    )
    (programs / "simplwin.lock.json").write_bytes(canonical_json(lock.to_dict()))
    wrong_snapshot = lock.to_dict()
    wrong_snapshot["snapshots"][0]["sha256"] = "0" * 64
    (programs / "wrong-sha.lock.json").write_bytes(canonical_json(wrong_snapshot))
    missing_assets = lock.to_dict()
    missing_assets["assets"] = []
    (programs / "missing-assets.lock.json").write_bytes(canonical_json(missing_assets))
    signal_blocks = "".join(
        f"[\nObjTp=Sg\nH={1000 + index}\nNm=Signal {index}\nSgTp=2\n]\n"
        for index in range(1, 181)
    )
    bindings = "\n".join(f"I{index}={1000 + index}" for index in range(1, 181))
    (programs / "Fixture.smw").write_bytes(
        (
            "[\nObjTp=Hd\nPrNm=Fixture\n]\n"
            + signal_blocks
            + "[\nObjTp=Sm\nH=391\nNm=Large.umc\nSmC=155\nPrH=4\n"
            + bindings
            + "\nP1=42\n]\n"
        ).encode("latin-1")
    )
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("SIMPL_", "SIMPLWIN_", "MCP_"))
    }
    environment.update(
        PYTHONPATH=os.pathsep.join((str(root / "src"), *sys.path)),
        SIMPL_PROGRAMS_ROOT=str(programs),
        SIMPLWIN_ASSET_STORE=str(store_root),
        SIMPLWIN_OUTPUT_ROOT=str(tmp_path / "outputs"),
        SIMPL_KNOWN_HOSTS=str(known_hosts),
        SIMPL_BENCH_ALLOWLIST="",
        MCP_BIND_HOST="127.0.0.1",
        MCP_TRANSPORT="stdio",
    )
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.simpl_mcp"],
        env=environment,
        cwd=str(root),
    )

    async def exchange() -> None:
        async with stdio_client(parameters) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                listed = await session.list_tools()
                tools = {tool.name: tool for tool in listed.tools}
                names = set(tools)
                assert {
                    "catalog_modules_page",
                    "catalog_module_page",
                    "program_inspection_page",
                    "module_upgrade_request_schema",
                } <= names
                modules_description = tools["catalog_modules_page"].description or ""
                assert "case-insensitive substring" in modules_description
                assert "editorial interface" in modules_description
                assert "names are not searched" in modules_description
                module_description = tools["catalog_module_page"].description or ""
                for section in (
                    "summary",
                    "input_pins",
                    "output_pins",
                    "parameters",
                    "issues",
                    "dependencies",
                    "descriptor_policy",
                ):
                    assert section in module_description
                program_description = tools["program_inspection_page"].description or ""
                assert "`module_instances` needs an exact `module_filename`" in program_description
                assert "lists the UMC instances of that" in program_description
                assert "need `symbol_handle`" in program_description
                assert "`collection_complete` is true" in program_description
                calls = (
                    ("module_upgrade_request_schema", {}),
                    (
                        "catalog_modules_page",
                        {"project_lock": "simplwin.lock.json", "limit": 1},
                    ),
                    (
                        "catalog_module_page",
                        {
                            "project_lock": "simplwin.lock.json",
                            "module_name": "Large.cmc",
                            "section": "input_pins",
                            "limit": 100,
                        },
                    ),
                    (
                        "program_inspection_page",
                        {
                            "program": "Fixture.smw",
                            "section": "module_instances",
                            "module_filename": "Large.umc",
                        },
                    ),
                    (
                        "program_inspection_page",
                        {
                            "program": "Fixture.smw",
                            "section": "inputs",
                            "symbol_handle": 391,
                            "limit": 100,
                        },
                    ),
                )
                for name, arguments in calls:
                    result = await session.call_tool(name, arguments)
                    assert not result.isError
                    assert len(result.model_dump_json().encode("utf-8")) <= 24 * 1024
                    structured = result.structuredContent
                    assert isinstance(structured, dict)
                    if name.endswith("_page"):
                        assert len(
                            json.dumps(
                                structured,
                                sort_keys=True,
                                separators=(",", ":"),
                                ensure_ascii=False,
                            ).encode("utf-8")
                        ) <= 8 * 1024
                policy = await session.call_tool(
                    "catalog_module_page",
                    {
                        "project_lock": "simplwin.lock.json",
                        "module_name": "Large.cmc",
                        "section": "descriptor_policy",
                    },
                )
                assert not policy.isError
                assert "/owner/private" not in policy.model_dump_json()

                legacy_tail = await session.call_tool(
                    "catalog_resolve_module",
                    {
                        "project_lock": "simplwin.lock.json",
                        "module_name": "CompiledTail.cmc",
                    },
                )
                bounded_tail = await session.call_tool(
                    "catalog_module_page",
                    {
                        "project_lock": "simplwin.lock.json",
                        "module_name": "CompiledTail.cmc",
                        "section": "input_pins",
                    },
                )
                assert not legacy_tail.isError
                assert not bounded_tail.isError
                assert len(legacy_tail.model_dump_json().encode("utf-8")) <= 24 * 1024
                assert len(bounded_tail.model_dump_json().encode("utf-8")) <= 24 * 1024
                assert legacy_tail.structuredContent["interface"]["ordered_pins"][
                    "inputs"
                ] == [
                    {"index": 1, "cue": "aaaa", "signal_type": "digital"}
                ]
                assert bounded_tail.structuredContent["items"] == [
                    {"index": 1, "cue": "aaaa", "signal_type": "digital"}
                ]

                def assert_safe_refusal(result) -> str:
                    wire = result.model_dump_json()
                    assert result.isError
                    assert len(wire.encode("utf-8")) <= 24 * 1024
                    assert str(tmp_path) not in wire
                    assert str(store_root) not in wire
                    return wire

                for name, arguments in (
                    (
                        "catalog_modules_page",
                        {"project_lock": "simplwin.lock.json", "limit": True},
                    ),
                    (
                        "program_inspection_page",
                        {
                            "program": "Fixture.smw",
                            "section": "inputs",
                            "symbol_handle": True,
                        },
                    ),
                ):
                    refused = await session.call_tool(name, arguments)
                    assert_safe_refusal(refused)

                for section in ("input_pins", "parameters"):
                    refused = await session.call_tool(
                        "catalog_module_page",
                        {
                            "project_lock": "simplwin.lock.json",
                            "module_name": "Oversize.cmc",
                            "section": section,
                        },
                    )
                    wire = assert_safe_refusal(refused)
                    assert f"item-too-large: section={section} index=1" in wire
                    assert "x" * 9000 not in wire
                    assert "y" * 9000 not in wire

                for lock_name in (
                    "wrong-sha.lock.json",
                    "missing-assets.lock.json",
                ):
                    for name, arguments in (
                        (
                            "catalog_modules_page",
                            {"project_lock": lock_name},
                        ),
                        (
                            "catalog_module_page",
                            {
                                "project_lock": lock_name,
                                "module_name": "Large.cmc",
                            },
                        ),
                    ):
                        assert_safe_refusal(await session.call_tool(name, arguments))

                long_name = "a" * 30_000 + ".json"
                for name, arguments in (
                    ("catalog_modules_page", {"project_lock": long_name}),
                    ("program_inspection_page", {"program": long_name}),
                ):
                    wire = assert_safe_refusal(await session.call_tool(name, arguments))
                    assert long_name not in wire

                unavailable = tmp_path / "unavailable-assets"
                store_root.rename(unavailable)
                assert_safe_refusal(
                    await session.call_tool(
                        "catalog_modules_page",
                        {"project_lock": "simplwin.lock.json"},
                    )
                )

    asyncio.run(asyncio.wait_for(exchange(), timeout=45))
