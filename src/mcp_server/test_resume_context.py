from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client, FastMCP
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from simplwin_fsio import write_atomic
from mcp_server import simpl_mcp as server
from mcp_server.access import binding, grant, identity
from mcp_server.access.binding import AccessGuard
from mcp_server.access.catalog import READ, TOOL_CLASSES
from mcp_server.access.service import AccessConfig, AccessService
from simplwin_controller.discovery import canonical_size
from simplwin_controller.resume import MAX_CANONICAL_BYTES
from simplwin_controller.tests.test_resume_context import receipt_document, write_receipt, write_source


AUDIENCE = "resume-context-test"
ROOT = Path(__file__).resolve().parents[2]
MAX_TRANSPORT_BYTES = 20 * 1024


def mint(service, *, corpus=("Allowed",), namespace="reader"):
    return service.store.mint(
        grant=grant.build_grant(
            subject=namespace,
            audience=AUDIENCE,
            operations=["read"],
            corpus=list(corpus),
            targets=[],
            output_namespace=namespace,
        ),
        label="fixture",
        created_by="fixture",
        ttl_days=1,
        now=datetime.now(timezone.utc),
    )


@pytest.fixture
def configured(tmp_path, monkeypatch):
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    source = write_source(programs / "Allowed" / "Main.smw")
    write_source(programs / "Foreign" / "Other.smw")
    receipt = write_receipt(outputs / "reader" / "trial" / "attestation.json", receipt_document(source))
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs)
    key = identity.IdentityKey.from_secret(
        key_id="fixture", generation=1, secret=sha256(b"resume-context-fixture").digest()
    )
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", identity.DeploymentIdentity(identity.DURABLE, 1, (key,), 1))
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY_MUST_BE_DURABLE", True)
    service = AccessService(AccessConfig(
        store_path=tmp_path / "tokens.json", audience=AUDIENCE,
        audit_path=tmp_path / "audit.jsonl", default_slot=1,
    ))
    token = mint(service)
    holder = {"credential": token.token}
    monkeypatch.setattr(binding, "read_credential", lambda: (holder["credential"], "in-memory"))
    app = FastMCP("resume-context-test")
    app.tool()(server.discover_programs)
    app.tool()(server.program_resume_context)
    app.add_middleware(server._ResumeContextInputGuard())
    app.add_middleware(AccessGuard(service))
    return app, holder, service, source, receipt


def _payload(result):
    assert not result.isError
    assert result.structuredContent is not None
    assert json.loads(result.content[0].text) == result.structuredContent
    assert canonical_size(result.structuredContent) <= MAX_CANONICAL_BYTES
    assert len(result.model_dump_json().encode("utf-8")) <= MAX_TRANSPORT_BYTES
    return result.structuredContent


async def _handle(client):
    result = await client.call_tool_mcp("discover_programs", {"query": "Main"})
    assert not result.isError
    return result.structuredContent["programs"][0]["handle"]


def test_authenticated_fresh_client_gets_bounded_readonly_context(configured):
    app, _holder, _service, source, receipt = configured

    async def exchange():
        async with Client(app) as client:
            listed = await client.list_tools()
            assert "program_resume_context" in {tool.name for tool in listed}
            handle = await _handle(client)
        async with Client(app) as fresh:
            result = await fresh.call_tool_mcp("program_resume_context", {
                "program": handle, "receipt": "trial/attestation.json",
            })
            report = _payload(result)
            assert report["program"] == handle
            assert report["selected_source"]["sha256"] == sha256(source.read_bytes()).hexdigest()
            assert report["recorded"]["receipt_sha256"] == sha256(receipt.read_bytes()).hexdigest()
            assert report["current_state"]["active_operation_owner"]["status"] == "unknown"
            assert str(source.parent) not in result.model_dump_json()
            assert "sentinel" not in result.model_dump_json()
    assert TOOL_CLASSES["program_resume_context"].operation == READ
    asyncio.run(exchange())


def test_no_receipt_does_not_create_an_output_namespace(configured):
    app, holder, service, _source, _receipt = configured
    holder["credential"] = mint(service, namespace="new-reader").token

    async def exchange():
        async with Client(app) as client:
            handle = await _handle(client)
            report = _payload(await client.call_tool_mcp("program_resume_context", {"program": handle}))
            assert report["recorded"] is None
            absent = await client.call_tool_mcp("program_resume_context", {
                "program": handle, "receipt": "trial/attestation.json",
            })
            assert absent.isError
    asyncio.run(exchange())
    assert not (server.OUTPUT_ROOT / "new-reader").exists()


@pytest.mark.parametrize("arguments", (
    {"program": {"password": "credential-sentinel"}},
    {"program": "x" * 1025 + "/private/path-sentinel"},
    {"program": "Allowed/Main.smw", "receipt": {"secret": "credential-sentinel"}},
    {"program": "Allowed/Main.smw", "receipt": "x" * 1025 + "/private/path-sentinel"},
    {"program": "Allowed/Main.smw", "receipt": "../foreign/path-sentinel.json"},
    {"program": "Allowed/Main.smw", "receipt": "/private/path-sentinel.json"},
    {"program": "Foreign/Other.smw"},
    {"program": "Allowed/Main.smw", "extra": {"secret": "credential-sentinel"}},
    {"credential-sentinel": "private-path-sentinel"},
))
def test_malformed_or_foreign_references_refuse_before_controller(configured, monkeypatch, arguments):
    app, _holder, _service, source, _receipt = configured
    calls = []
    monkeypatch.setattr(server.controller, "execute", lambda *args, **kwargs: calls.append(args))

    async def exchange():
        async with Client(app) as client:
            result = await client.call_tool_mcp("program_resume_context", arguments)
            assert result.isError
            wire = result.model_dump_json()
            assert "sentinel" not in wire
            assert str(source.parent) not in wire
            assert len(wire.encode("utf-8")) <= MAX_TRANSPORT_BYTES
    asyncio.run(exchange())
    assert calls == []


def test_foreign_principal_cannot_reuse_an_authorized_handle(configured):
    app, holder, service, _source, _receipt = configured

    async def exchange():
        async with Client(app) as client:
            handle = await _handle(client)
            holder["credential"] = mint(service, corpus=("Foreign",), namespace="foreign").token
            result = await client.call_tool_mcp("program_resume_context", {"program": handle})
            assert result.isError
            assert "Main.smw" not in result.model_dump_json()
    asyncio.run(exchange())


@pytest.mark.parametrize("link_kind", ("file", "directory", "namespace"))
def test_receipt_symlinks_cannot_cross_output_namespaces(configured, link_kind):
    app, _holder, _service, source, receipt = configured
    foreign = write_receipt(server.OUTPUT_ROOT / "foreign" / "receipt.json", receipt_document(source))
    namespace = receipt.parents[1]
    if link_kind == "file":
        (namespace / "linked.json").symlink_to(foreign)
        reference = "linked.json"
    elif link_kind == "directory":
        (namespace / "linked").symlink_to(foreign.parent, target_is_directory=True)
        reference = "linked/receipt.json"
    else:
        _app, holder, service, _source, _receipt = configured
        (server.OUTPUT_ROOT / "linked-reader").symlink_to(foreign.parent, target_is_directory=True)
        holder["credential"] = mint(service, namespace="linked-reader").token
        reference = "receipt.json"

    async def exchange():
        async with Client(app) as client:
            result = await client.call_tool_mcp("program_resume_context", {
                "program": await _handle(client), "receipt": reference,
            })
            assert result.isError
            assert str(foreign) not in result.model_dump_json()
    asyncio.run(exchange())


def test_served_identity_refusals_and_large_freeform_receipt_are_safe(configured):
    app, _holder, _service, source, receipt = configured

    async def exchange():
        async with Client(app) as client:
            handle = await _handle(client)
            arguments = {"program": handle, "receipt": "trial/attestation.json"}
            document = receipt_document(source)
            document["instructions"] = "/private/path-sentinel Bearer credential-sentinel " * 20000
            write_receipt(receipt, document)
            result = await client.call_tool_mcp("program_resume_context", arguments)
            _payload(result)
            assert "sentinel" not in result.model_dump_json()
            document["inputs"]["source_sha256"] = "0" * 64
            write_receipt(receipt, document)
            result = await client.call_tool_mcp("program_resume_context", arguments)
            assert result.isError
            assert "resume-source-identity-mismatch" in result.model_dump_json()
            assert "sentinel" not in result.model_dump_json()
            receipt.write_text('{"error":"/private/path-sentinel"}', encoding="utf-8")
            result = await client.call_tool_mcp("program_resume_context", arguments)
            assert result.isError
            assert "resume-receipt-invalid" in result.model_dump_json()
            assert "sentinel" not in result.model_dump_json()
    asyncio.run(exchange())


def test_authenticated_context_survives_actual_mcp_process_restart(configured, tmp_path):
    _app, holder, _service, source, _receipt = configured
    identity_path = tmp_path / "discovery-identity.json"
    write_atomic(identity_path, json.dumps({
        "schema_version": identity.IDENTITY_SCHEMA,
        "generation": 1,
        "active": "fixture",
        "keys": {"fixture": {
            "status": "active", "generation": 1,
            "secret_base64": base64.urlsafe_b64encode(sha256(b"resume-context-fixture").digest()).decode().rstrip("="),
        }},
    }).encode())
    environment = {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL", "TZ") if key in os.environ}
    environment.update(
        PYTHONPATH=os.pathsep.join((str(ROOT / "src"), *sys.path)),
        SIMPL_PROGRAMS_ROOT=str(server.PROGRAMS_ROOT),
        SIMPLWIN_OUTPUT_ROOT=str(server.OUTPUT_ROOT),
        SIMPLWIN_ASSET_STORE=str(tmp_path / "unused-assets"),
        SIMPL_BENCH_ALLOWLIST="",
        SIMPLWIN_MCP_ACCESS_MODE="authenticated",
        SIMPLWIN_MCP_ACCESS_TOKENS=str(tmp_path / "tokens.json"),
        SIMPLWIN_MCP_ACCESS_AUDIENCE=AUDIENCE,
        SIMPLWIN_MCP_ACCESS_AUDIT=str(tmp_path / "process-audit.jsonl"),
        SIMPLWIN_MCP_DISCOVERY_IDENTITY=str(identity_path),
        SIMPLWIN_MCP_DISCOVERY_MIN_GENERATION="1",
        MCP_BIND_HOST="127.0.0.1",
        MCP_TRANSPORT="stdio",
        RESUME_TEST_TOKEN=holder["credential"],
    )
    # Stdio has no HTTP headers; only its credential reader is replaced with fixture material.
    bootstrap = (
        "import os; from mcp_server.access import binding; "
        "binding.read_credential = lambda: (os.environ['RESUME_TEST_TOKEN'], 'stdio-fixture'); "
        "from mcp_server import simpl_mcp; simpl_mcp._run_server()"
    )
    parameters = StdioServerParameters(
        command=sys.executable, args=["-c", bootstrap], env=environment, cwd=str(ROOT),
    )

    async def exchange(handle=None):
        async with stdio_client(parameters) as (reader, writer):
            async with ClientSession(reader, writer) as client:
                await client.initialize()
                if handle is None:
                    found = await client.call_tool("discover_programs", {"query": "Main"})
                    handle = found.structuredContent["programs"][0]["handle"]
                result = await client.call_tool("program_resume_context", {
                    "program": handle, "receipt": "trial/attestation.json",
                })
                report = _payload(result)
                assert str(source) not in result.model_dump_json()
                return handle, report

    async def restarted():
        handle, first = await exchange()
        reused, second = await exchange(handle)
        assert reused == handle
        assert second == first
    asyncio.run(asyncio.wait_for(restarted(), timeout=45))
