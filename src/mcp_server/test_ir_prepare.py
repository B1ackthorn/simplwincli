import asyncio
from datetime import datetime, timezone
from hashlib import sha256

import pytest

pytest.importorskip("fastmcp")
from fastmcp import Client, FastMCP

from mcp_server import simpl_mcp as server
from mcp_server.access import AccessConfig, AccessService, EDIT_BUILD, READ, binding
from mcp_server.access.binding import AccessGuard
from mcp_server.access.catalog import TOOL_CLASSES
from mcp_server.access.context import bind, unbind
from mcp_server.access.grant import build_grant
from mcp_server.access.tokens import Principal
from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_toolchain import cli
from simplwin_toolchain.ir_inputs import IrAssetLock
from simplwin_toolchain.tests.test_ir_inputs import driver, source


@pytest.fixture
def configured(tmp_path, monkeypatch):
    programs, vendor = tmp_path / "programs", tmp_path / "vendor"
    (programs / "allowed").mkdir(parents=True)
    (programs / "allowed/Program.smw").write_bytes(source())
    (vendor / "stock").mkdir(parents=True)
    (vendor / "stock/DEVICE.IR").write_bytes(driver("On", "Off"))
    (vendor / "prefix").mkdir()
    (vendor / "identity.json").write_text("{}")
    (vendor / "launcher.exe").write_bytes(b"fixture")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "VENDOR_TOOLCHAIN_ROOT", vendor)
    monkeypatch.setattr(server, "OUTPUT_ROOT", tmp_path / "outputs")
    monkeypatch.setattr(server, "controller", SimplWinController(ControllerConfig(repo_root=server._ROOT)))
    service = AccessService(AccessConfig(
        store_path=tmp_path / "tokens.json", audience="ir-prepare-test",
        audit_path=tmp_path / "audit.jsonl", default_slot=1,
    ))

    def grant(namespace="builder", operations=(READ, EDIT_BUILD), corpus=("allowed",)):
        return build_grant(
            subject=namespace, audience="ir-prepare-test", corpus=list(corpus),
            operations=list(operations), targets=[], output_namespace=namespace,
        )

    def mint(**kwargs):
        return service.store.mint(
            grant=grant(**kwargs), label="fixture", created_by="fixture",
            ttl_days=1, now=datetime.now(timezone.utc),
        ).token

    holder = {"token": mint()}
    monkeypatch.setattr(binding, "read_credential", lambda: (holder["token"], "in-memory"))
    app = FastMCP("ir-prepare-test")
    app.tool()(server.prepare_ir_inputs)
    app.add_middleware(server._BuildReviewInputGuard())
    app.add_middleware(AccessGuard(service))
    args = {
        "program_smw": "allowed/Program.smw", "output_name": "ir.lock.json",
        "authorize_write": True, "ir_stock_search_roots": ["stock"],
    }
    return app, args, holder, mint, grant


def call(app, arguments):
    async def run():
        async with Client(app) as client:
            return await client.call_tool_mcp("prepare_ir_inputs", arguments)
    return asyncio.run(run())


def test_mcp_cli_lock_bytes_match_and_the_lock_feeds_native_routes(configured, tmp_path, capsys):
    app, args, _, _, grant = configured
    result = call(app, args)
    assert not result.isError, result
    report = result.structuredContent
    assert report["success"] is True
    assert report["lock_path"] == "ir.lock.json"
    assert len(result.model_dump_json().encode()) < 8192
    assert str(tmp_path) not in result.model_dump_json()
    assert TOOL_CLASSES["prepare_ir_inputs"].operation == EDIT_BUILD
    output = server.OUTPUT_ROOT / "builder/ir.lock.json"
    other = tmp_path / "cli.lock.json"
    assert cli.main([
        "ir-lock", str(server.PROGRAMS_ROOT / "allowed/Program.smw"),
        "--stock-root", str(server.VENDOR_TOOLCHAIN_ROOT / "stock"), "--output", str(other),
    ]) == 0
    capsys.readouterr()
    assert output.read_bytes() == other.read_bytes()
    assert report["file_sha256"] == sha256(output.read_bytes()).hexdigest()

    def resolve_payload(lock):
        return {"ir_lock": server._safe_ir_lock_path(lock),
                "ir_stock_search_roots": server._safe_toolchain_roots(["stock"])}

    _, token = bind(Principal("fixture", grant(), "2099-01-01T00:00:00Z"))
    try:
        payload = resolve_payload("ir.lock.json")
        assert IrAssetLock.from_path(payload["ir_lock"]).digest == report["lock_sha256"]
    finally:
        unbind(token)
    _, token = bind(Principal("other", grant(namespace="other"), "2099-01-01T00:00:00Z"))
    try:
        with pytest.raises((ValueError, FileNotFoundError)):
            resolve_payload(str(output))
    finally:
        unbind(token)


@pytest.mark.parametrize("grant_change", [{"operations": (READ,)}, {"corpus": ("elsewhere",)}])
def test_readonly_or_wrong_corpus_grants_cannot_prepare(configured, grant_change):
    app, args, holder, mint, _ = configured
    holder["token"] = mint(**grant_change)
    assert call(app, args).isError
    assert not list(server.OUTPUT_ROOT.rglob("*.json"))


def test_missing_driver_names_the_refusal_without_host_paths(configured):
    app, args, _, _, _ = configured
    (server.VENDOR_TOOLCHAIN_ROOT / "stock/DEVICE.IR").unlink()
    result = call(app, args)
    assert not result.isError
    assert result.structuredContent["reason_code"] == "VL-IR-INPUT-NOT-FOUND"
    assert "Device.ir" in result.structuredContent["detail"]
    assert str(server.VENDOR_TOOLCHAIN_ROOT) not in result.model_dump_json()
    assert not list(server.OUTPUT_ROOT.rglob("*.json"))


@pytest.mark.parametrize("change", [
    {"authorize_write": False}, {"authorize_write": "true"},
    {"program_smw": "../secret.smw"}, {"output_name": "../secret.json"},
    {"ir_stock_archive": "/secret.zip"}, {"ir_stock_search_roots": ["../secret"]},
    {"ir_stock_search_roots": "secret"}, {"ir_stock_search_roots": ["secret"] * 33},
    {"ir_user_search_roots": [True]}, {"ir_project_search_roots": {"secret": 1}},
    {"secret": "hidden"},
])
def test_invalid_requests_leave_no_output_and_do_not_echo_values(configured, change):
    app, args, _, _, _ = configured
    result = call(app, {**args, **change})
    assert result.isError
    assert "secret" not in result.model_dump_json()
    assert "hidden" not in result.model_dump_json()
    assert not list(server.OUTPUT_ROOT.rglob("*.json"))


def test_existing_lock_is_never_overwritten(configured):
    app, args, _, _, _ = configured
    assert not call(app, args).isError
    path = server.OUTPUT_ROOT / "builder/ir.lock.json"
    original = path.read_bytes()
    assert call(app, args).isError
    assert path.read_bytes() == original


def test_competing_owner_and_prepared_lock_names_require_an_explicit_path(configured):
    app, args, _, _, grant = configured
    assert not call(app, args).isError
    output = server.OUTPUT_ROOT / "builder/ir.lock.json"
    owner = server.VENDOR_TOOLCHAIN_ROOT / "ir.lock.json"
    owner.write_bytes(output.read_bytes())
    _, token = bind(Principal("fixture", grant(), "2099-01-01T00:00:00Z"))
    try:
        with pytest.raises(ValueError, match="ambiguous"):
            server._safe_ir_lock_path("ir.lock.json")
        assert server._safe_ir_lock_path(str(output)) == output
        assert server._safe_ir_lock_path(str(owner)) == owner
    finally:
        unbind(token)
