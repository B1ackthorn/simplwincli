from __future__ import annotations

import socket
import asyncio
import base64
import json
import os
import stat as stat_module
import tempfile
import threading
from pathlib import Path

import pytest

from simplwin_controller.site_profile import SiteProfile
from mcp_server.access import errors, sandbox
from mcp_server.access.errors import AccessContractError, AccessDenied
from mcp_server.access.service import (
    AccessConfig,
    AccessService,
    Credential,
    credential_from_headers,
    resolve_access,
)

AUDIENCE = "simplwin-mcp-sandbox-test"


def sandbox_env(tmp_path, **overrides):
    profile = tmp_path / "site.json"
    profile.write_text(json.dumps({"schema_version": "simplwin.site-profile/v1", "mcp_authorization": "Bearer Demo"}))
    env = {
        "SIMPLWIN_SITE_PROFILE": str(profile),
        "SIMPLWIN_MCP_ACCESS_MODE": "authenticated",
        "SIMPLWIN_MCP_ACCESS_TOKENS": str(tmp_path / "grants.json"),
        "SIMPLWIN_MCP_ACCESS_AUDIENCE": AUDIENCE,
        "SIMPLWIN_MCP_ACCESS_AUDIT": str(tmp_path / "audit.jsonl"),
        "SIMPLWIN_MCP_ACCESS_SANDBOX": "1",
        "SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS": "Site/PublicDemo",
    }
    env.update(overrides)
    return env


def sandbox_service(tmp_path, **overrides) -> AccessService:
    config = resolve_access(sandbox_env(tmp_path, **overrides), bind_host="0.0.0.0")
    return AccessService(config)


def test_shared_login_is_required_and_cannot_shadow_store_tokens(tmp_path):
    for authorization in (None, "Bearer swm_example", "Basic " + base64.b64encode(b"demo:password").decode()):
        config = AccessConfig(tmp_path / "grants", AUDIENCE, tmp_path / "audit", 1,
                              sandbox_corpus=("*",), sandbox_profile=SiteProfile(mcp_authorization=authorization))
        with pytest.raises(AccessContractError, match="dedicated shared login"):
            AccessService(config)


def test_basic_profile_login_and_custom_namespace(tmp_path):
    profile = SiteProfile(mcp_authorization="Basic " + base64.b64encode(b"Demo:").decode(), sandbox_namespace="example")
    config = AccessConfig(tmp_path / "grants", AUDIENCE, tmp_path / "audit", 1, sandbox_corpus=("*",),
                          sandbox_profile=profile)
    service = AccessService(config)
    caller = service.authenticate("Demo")
    assert service.authenticate(Credential("basic", username="Demo", password="")) is caller
    assert caller.grant.output_namespace == "example"
    assert caller.subject == caller.handle == "example-public"


def test_sandbox_flag_without_corpus_is_refused(tmp_path):
    with pytest.raises(AccessContractError, match=sandbox.ENV_SANDBOX_CORPUS):
        resolve_access(
            sandbox_env(tmp_path, SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS=""),
            bind_host="0.0.0.0",
        )


def test_sandbox_corpus_without_the_flag_is_refused(tmp_path):
    with pytest.raises(AccessContractError, match=sandbox.ENV_SANDBOX):
        resolve_access(
            sandbox_env(tmp_path, SIMPLWIN_MCP_ACCESS_SANDBOX=""),
            bind_host="0.0.0.0",
        )


def test_sandbox_alongside_declared_local_only_is_refused(tmp_path):
    with pytest.raises(AccessContractError):
        resolve_access(
            {
                "SIMPLWIN_MCP_ACCESS_MODE": "local-only",
                "SIMPLWIN_MCP_ACCESS_SANDBOX": "1",
                "SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS": "Site/PublicDemo",
            },
            bind_host="0.0.0.0",
        )


def test_sandbox_is_off_by_default_even_in_authenticated_mode(tmp_path):
    config = resolve_access(
        {
            "SIMPLWIN_MCP_ACCESS_MODE": "authenticated",
            "SIMPLWIN_MCP_ACCESS_TOKENS": str(tmp_path / "grants.json"),
            "SIMPLWIN_MCP_ACCESS_AUDIENCE": AUDIENCE,
            "SIMPLWIN_MCP_ACCESS_AUDIT": str(tmp_path / "audit.jsonl"),
        },
        bind_host="0.0.0.0",
    )
    assert config.sandbox_corpus is None
    service = AccessService(config)
    assert service.sandbox is None
    with pytest.raises(AccessDenied) as raised:
        service.authenticate("Demo")
    assert raised.value.reason == errors.MALFORMED_CREDENTIAL


def test_sandbox_corpus_is_parsed_as_a_bounded_comma_separated_list(tmp_path):
    config = resolve_access(
        sandbox_env(tmp_path, SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS=" Site/A , Site/B ,Site/A"),
        bind_host="0.0.0.0",
    )
    assert config.sandbox_corpus == ("Site/A", "Site/B", "Site/A")
    with pytest.raises(AccessContractError, match="distinct"):
        AccessService(config)


def test_a_bad_sandbox_corpus_fails_startup_not_the_first_request(tmp_path):
    config = resolve_access(
        sandbox_env(tmp_path, SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS="not a valid corpus entry!!"),
        bind_host="0.0.0.0",
    )
    with pytest.raises(AccessContractError):
        AccessService(config)


def test_sandbox_bearer_succeeds(tmp_path):
    service = sandbox_service(tmp_path)
    principal = service.authenticate("Demo")
    assert principal is service.sandbox
    assert principal.subject == "sandbox-public"
    assert principal.handle == "sandbox-public"


def test_sandbox_basic_with_empty_password_succeeds(tmp_path):
    service = sandbox_service(tmp_path)
    principal = service.authenticate(Credential(scheme="basic", username="Demo", password=""))
    assert principal is service.sandbox


def test_sandbox_basic_header_round_trips_through_credential_from_headers(tmp_path):
    encoded = base64.b64encode(b"Demo:").decode("ascii")
    credential = credential_from_headers({"Authorization": f"Basic {encoded}"})
    assert credential.scheme == "basic"
    assert credential.username == "Demo"
    assert credential.password == ""
    service = sandbox_service(tmp_path)
    assert service.authenticate(credential) is service.sandbox


@pytest.mark.parametrize(
    "credential",
    [
        None,
        "demo",
        "Demos",
        " Demo",
        "Dëmo",  # non-ASCII: must refuse, not raise
    ],
)
def test_wrong_or_missing_bearer_is_refused_not_sandbox(tmp_path, credential):
    service = sandbox_service(tmp_path)
    with pytest.raises(AccessDenied):
        service.authenticate(credential)


@pytest.mark.parametrize(
    "username,password",
    [
        ("demo", ""),
        ("Demo", "x"),  # nonempty password: never Demo, falls to the real store
        ("Dëmo", ""),  # non-ASCII: must refuse, not raise
        (None, None),
    ],
)
def test_wrong_or_missing_basic_login_is_refused_not_sandbox(tmp_path, username, password):
    service = sandbox_service(tmp_path)
    with pytest.raises(AccessDenied):
        service.authenticate(Credential(scheme="basic", username=username, password=password))


def test_a_real_basic_login_named_sandbox_is_unaffected_by_the_sandbox_identity(tmp_path):
    from mcp_server.access import grant as grant_mod

    service = sandbox_service(tmp_path, SIMPLWIN_MCP_ACCESS_BASIC=str(tmp_path / "basic.json"))
    real_grant = grant_mod.build_grant(
        subject="real-agent",
        audience=AUDIENCE,
        operations=["read"],
        corpus=["Site/Real"],
        output_namespace="real-agent",
    )
    minted = service.store.mint(
        grant=real_grant, label="t", created_by="test", ttl_days=7
    )
    service.basic.set_user("Demo", "example-password", handle=minted.handle, created_by="op")
    principal = service.authenticate(Credential(scheme="basic", username="Demo", password="example-password"))
    assert principal is not service.sandbox
    assert principal.subject == "real-agent"


def test_sandbox_grant_has_no_bench_live_and_no_targets(tmp_path):
    service = sandbox_service(tmp_path)
    grant = service.sandbox.grant
    assert grant.operations == frozenset({"read", "edit-build"})
    assert "bench-live" not in grant.operations
    assert grant.targets == ()


def test_sandbox_output_namespace_is_fixed(tmp_path):
    assert sandbox_service(tmp_path).sandbox.grant.output_namespace == "sandbox"


def test_sandbox_corpus_is_exactly_the_configured_bound(tmp_path):
    service = sandbox_service(tmp_path, SIMPLWIN_MCP_ACCESS_SANDBOX_CORPUS="Site/A,Site/B")
    grant = service.sandbox.grant
    assert grant.permits_corpus("Site/A/x.smw")
    assert grant.permits_corpus("Site/B")
    assert not grant.permits_corpus("Site/C/x.smw")
    assert not grant.owner_wide_corpus


def test_sandbox_never_expires(tmp_path):
    principal = sandbox_service(tmp_path).sandbox
    assert principal.expires_utc == sandbox.NO_EXPIRY
    assert principal.identity()["expires_utc"] == sandbox.NO_EXPIRY


def test_sandbox_denied_a_processor_tool_outright(tmp_path):
    from mcp_server.access.policy import decide

    service = sandbox_service(tmp_path)
    decision = decide(service.sandbox, "deploy_program", {"host": "192.0.2.100"}, default_slot=1)
    assert not decision.allowed
    assert decision.reason == errors.OPERATION_NOT_GRANTED
    assert service.sandbox.grant.targets == ()
    assert not service.sandbox.grant.permits_target("192.0.2.100")


@pytest.mark.parametrize("tool", ["scenario_validate", "scenario_resolve", "scenario_contract"])
def test_sandbox_refuses_offline_target_tools_by_naming_the_policy(tmp_path, tool):
    """An offline tool that names a host is still a statement about one
    processor; Demo holds no target, and the refusal says that is the policy."""

    service = sandbox_service(tmp_path)
    with pytest.raises(AccessDenied) as raised:
        with service.request("Demo", tool, {"host": "192.0.2.175"}):
            pass
    assert raised.value.reason == errors.TARGET_NOT_GRANTED
    assert raised.value.policy == errors.NO_TARGET_AUTHORITY
    assert "Demo" not in raised.value.policy


def test_sandbox_denied_bench_health_outright(tmp_path):
    from mcp_server.access.policy import decide

    service = sandbox_service(tmp_path)
    decision = decide(service.sandbox, "bench_health", {}, default_slot=1)
    assert not decision.allowed
    assert decision.reason == errors.OPERATION_NOT_GRANTED


def test_sandbox_is_never_offered_list_programs(tmp_path):
    from mcp_server.access.policy import visible_tools

    service = sandbox_service(tmp_path)
    offered = visible_tools(service.sandbox, ["list_programs", "read_program", "resolve_project"])
    assert offered == ["read_program", "resolve_project"]


def test_sandbox_handle_never_reads_as_a_swm_credential(tmp_path):
    from mcp_server.access.tokens import PREFIX

    handle = sandbox_service(tmp_path).sandbox.handle
    assert not handle.startswith(PREFIX)


def test_an_overlapping_edit_build_call_is_refused_while_one_is_in_flight(tmp_path):
    service = sandbox_service(tmp_path)
    first = service.request("Demo", "resolve_project", {})
    first.__enter__()
    try:
        second = service.request("Demo", "resolve_project", {})
        with pytest.raises(AccessDenied) as raised:
            second.__enter__()
        assert raised.value.reason == errors.SANDBOX_BUSY
    finally:
        first.__exit__(None, None, None)

    with service.request("Demo", "resolve_project", {}):
        pass


def test_the_slot_is_released_even_when_the_call_raises(tmp_path):
    service = sandbox_service(tmp_path)
    with pytest.raises(RuntimeError):
        with service.request("Demo", "resolve_project", {}):
            raise RuntimeError("the tool blew up")
    with service.request("Demo", "resolve_project", {}):
        pass


def test_the_generators_finally_runs_on_a_thrown_cancellation():
    with tempfile.TemporaryDirectory() as tmp:
        service = sandbox_service(Path(tmp))
        manager = service.request("Demo", "resolve_project", {})
        manager.__enter__()
        assert service._sandbox_build_lock.locked()
        with pytest.raises(asyncio.CancelledError):
            manager.gen.throw(asyncio.CancelledError())
        assert not service._sandbox_build_lock.locked()


def test_a_real_anyio_cancellation_does_not_free_the_slot_early(tmp_path):
    anyio = pytest.importorskip("anyio")
    fastmcp_mod = pytest.importorskip("fastmcp")
    FastMCP = fastmcp_mod.FastMCP
    from mcp_server.access.binding import install

    app = FastMCP("sandbox-cancel-probe")
    started = threading.Event()
    release = threading.Event()

    @app.tool(name="resolve_project")
    def _blocking_build() -> str:
        started.set()
        assert release.wait(timeout=5), "test bug: never released"
        return "build-ok"

    service = install(
        app,
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
            sandbox_corpus=("Site/PublicDemo",),
            sandbox_profile=SiteProfile(mcp_authorization="Bearer Demo"),
        ),
    )

    def busy_once() -> str:
        with pytest.raises(AccessDenied) as raised:
            with service.request("Demo", "resolve_project", {}):
                pass
        return raised.value.reason

    async def scenario() -> None:
        inner: dict[str, object] = {}

        async def runner() -> None:
            # A nested scope, so cancelling it leaves the driving code below running.
            with anyio.CancelScope() as scope:
                inner["scope"] = scope
                with service.request("Demo", "resolve_project", {}):
                    tool = await app.get_tool("resolve_project")
                    await tool.run({})

        async with anyio.create_task_group() as tg:
            tg.start_soon(runner)
            await anyio.to_thread.run_sync(started.wait, 5)
            assert busy_once() == errors.SANDBOX_BUSY
            inner["scope"].cancel()
            await anyio.sleep(0.1)
            assert busy_once() == errors.SANDBOX_BUSY
            release.set()
        with service.request("Demo", "resolve_project", {}):
            pass

    anyio.run(scenario)


def test_reads_are_never_slot_limited(tmp_path):
    service = sandbox_service(tmp_path)
    with service.request("Demo", "read_program", {"program": "Site/PublicDemo/x.smw"}):
        with service.request("Demo", "read_program", {"program": "Site/PublicDemo/y.smw"}):
            pass


def test_a_bearer_principals_edit_build_call_is_unaffected_by_sandboxs_slot(tmp_path):
    from mcp_server.access import grant as grant_mod

    service = sandbox_service(tmp_path)
    other_grant = grant_mod.build_grant(
        subject="agent@example.com",
        audience=AUDIENCE,
        operations=["edit-build"],
        corpus=["Site/PublicDemo"],
        output_namespace="agent",
    )
    minted = service.store.mint(grant=other_grant, label="t", created_by="test", ttl_days=7)
    with service.request("Demo", "resolve_project", {}):
        with service.request(minted.token, "resolve_project", {}):
            pass


def test_a_busy_refusal_is_audited(tmp_path):
    service = sandbox_service(tmp_path)
    with service.request("Demo", "resolve_project", {}):
        with pytest.raises(AccessDenied):
            with service.request("Demo", "resolve_project", {}):
                pass
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    records = [json.loads(line) for line in lines]
    assert any(
        record["outcome"] == {"status": "refused", "reason": errors.SANDBOX_BUSY}
        for record in records
    )


fastmcp = pytest.importorskip("fastmcp")
pytest.importorskip("uvicorn")
pytest.importorskip("httpx")

import httpx  # noqa: E402
import uvicorn  # noqa: E402
from fastmcp import Client, FastMCP  # noqa: E402
from fastmcp.client.transports import StreamableHttpTransport  # noqa: E402

from mcp_server.access.binding import http_middleware, install  # noqa: E402


def _sandbox_app(tmp_path) -> tuple[FastMCP, AccessService]:
    app = FastMCP("sandbox-real-transport")

    @app.tool(name="corpus_query")
    async def _read(query: str = "") -> str:
        return "read-ok"

    @app.tool(name="scenario_validate")
    async def _target(host: str = "") -> str:
        return "target-ok"

    @app.tool(name="resolve_project")
    async def _build() -> str:
        # Long enough that an overlapping call lands while this one is in flight.
        await asyncio.sleep(0.2)
        return "build-ok"

    service = install(
        app,
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
            sandbox_corpus=("Site/PublicDemo",),
            sandbox_profile=SiteProfile(mcp_authorization="Bearer Demo"),
        ),
    )
    return app, service


def _run_uds_server(app: FastMCP, service: AccessService, socket_path: str, ready: threading.Event, stop: threading.Event) -> None:
    async def serve() -> None:
        http_app = app.http_app(transport="streamable-http", middleware=http_middleware(service))
        config = uvicorn.Config(http_app, uds=socket_path, log_level="warning", lifespan="on")
        server = uvicorn.Server(config)

        async def watch_stop() -> None:
            while not stop.is_set():
                await asyncio.sleep(0.02)
            server.should_exit = True

        watcher = asyncio.create_task(watch_stop())
        serve_task = asyncio.create_task(server.serve())
        while not server.started and not serve_task.done():
            await asyncio.sleep(0.01)
        ready.set()
        await serve_task
        watcher.cancel()

    asyncio.run(serve())


@pytest.fixture
def sandbox_uds_server(tmp_path, request):
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("needs Unix domain sockets")
    socket_path = str(request.getfixturevalue("socket_dir") / "mcp.sock")
    app, service = _sandbox_app(tmp_path)
    ready = threading.Event()
    stop = threading.Event()
    thread = threading.Thread(
        target=_run_uds_server, args=(app, service, socket_path, ready, stop), daemon=True
    )
    thread.start()
    assert ready.wait(timeout=10), "the Unix-socket server never started"
    try:
        yield socket_path, tmp_path
    finally:
        stop.set()
        thread.join(timeout=10)


def _uds_client(socket_path: str, headers: dict[str, str]) -> Client:
    def factory(**kwargs):
        return httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(uds=socket_path),
            base_url="http://simplwin-sandbox-sandbox",
            **kwargs,
        )

    transport = StreamableHttpTransport(
        url="http://simplwin-sandbox-sandbox/mcp",
        headers=headers,
        httpx_client_factory=factory,
    )
    return Client(transport)


def test_sandbox_succeeds_over_a_real_unix_socket_streamable_http_server(sandbox_uds_server):
    socket_path, _ = sandbox_uds_server
    assert stat_module.S_ISSOCK(os.stat(socket_path).st_mode)

    async def call():
        async with _uds_client(socket_path, {"Authorization": "Bearer Demo"}) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools}
            result = await client.call_tool("corpus_query", {"query": "x"})
            return names, result

    names, result = asyncio.run(call())
    assert names == {"corpus_query", "resolve_project", "scenario_validate"}
    assert result.data == "read-ok"


def test_a_target_refusal_over_the_real_socket_states_the_edge_policy(sandbox_uds_server):
    socket_path, _ = sandbox_uds_server

    async def call():
        async with _uds_client(socket_path, {"Authorization": "Bearer Demo"}) as client:
            return await client.call_tool_mcp("scenario_validate", {"host": "192.0.2.175"})

    result = asyncio.run(call())
    assert result.isError
    text = result.content[0].text
    assert text == f"access denied: {errors.TARGET_NOT_GRANTED} -- {errors.NO_TARGET_AUTHORITY}"


def test_missing_credential_over_the_real_socket_is_a_real_http_401(sandbox_uds_server):
    socket_path, _ = sandbox_uds_server

    async def call():
        async with httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(uds=socket_path),
            base_url="http://simplwin-sandbox-sandbox",
        ) as raw:
            responses = {}
            for method in ("POST", "GET", "DELETE"):
                responses[method] = await raw.request(method, "/mcp")
            return responses

    responses = asyncio.run(call())
    for method, response in responses.items():
        assert response.status_code == 401, (method, response.status_code)
        assert response.headers.get("www-authenticate", "").startswith("Basic")


def test_wrong_credential_over_the_real_socket_is_refused(sandbox_uds_server):
    socket_path, _ = sandbox_uds_server

    async def call():
        async with httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(uds=socket_path),
            base_url="http://simplwin-sandbox-sandbox",
            headers={"Authorization": "Bearer NotDemo"},
        ) as raw:
            return await raw.post("/mcp")

    response = asyncio.run(call())
    assert response.status_code == 401


def test_duplicate_authorization_header_over_the_real_socket_is_refused(sandbox_uds_server):
    socket_path, _ = sandbox_uds_server

    async def call():
        async with httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(uds=socket_path),
            base_url="http://simplwin-sandbox-sandbox",
        ) as raw:
            return await raw.post(
                "/mcp",
                headers=[
                    ("Authorization", "Bearer Demo"),
                    ("Authorization", "Basic " + base64.b64encode(b"Demo:").decode()),
                ],
            )

    response = asyncio.run(call())
    assert response.status_code == 401


def test_an_overlapping_build_call_over_the_real_socket_gets_a_real_mcp_busy_error(
    sandbox_uds_server,
):
    socket_path, _ = sandbox_uds_server

    async def call():
        first = _uds_client(socket_path, {"Authorization": "Bearer Demo"})
        second = _uds_client(socket_path, {"Authorization": "Bearer Demo"})
        async with first, second:
            first_call = asyncio.ensure_future(first.call_tool_mcp("resolve_project", {}))
            await asyncio.sleep(0.05)
            second_result = await second.call_tool_mcp("resolve_project", {})
            first_result = await first_call
            return first_result, second_result

    first_result, second_result = asyncio.run(call())
    outcomes = [first_result, second_result]
    errored = [item for item in outcomes if item.isError]
    ok = [item for item in outcomes if not item.isError]
    assert len(errored) == 1, [o.isError for o in outcomes]
    assert len(ok) == 1
    text = errored[0].content[0].text if errored[0].content else ""
    assert errors.SANDBOX_BUSY in text
