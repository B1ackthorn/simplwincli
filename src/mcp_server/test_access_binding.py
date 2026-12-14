from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

import pytest

pytest.importorskip("fastmcp")

from mcp_server import access  # noqa: E402
from mcp_server.access import context, errors, grant as grant_mod  # noqa: E402
from mcp_server.access.binding import AccessGuard, AccessRefused, install  # noqa: E402
from mcp_server.access.service import AccessConfig, AccessService  # noqa: E402

import mcp_server.simpl_mcp as server  # noqa: E402

AUDIENCE = "simplwin-mcp-test"
# The guard checks expiry against the real clock, so a fixed date would eventually expire every credential.
NOW = datetime.now(timezone.utc)


class FakeMessage:
    def __init__(self, name: str, arguments: dict | None = None) -> None:
        self.name = name
        self.arguments = arguments or {}


class FakeContext:
    def __init__(self, message=None, method: str = "tools/call") -> None:
        self.message = message
        self.method = method


class FakeTool:
    def __init__(self, name: str) -> None:
        self.name = name


def make_grant(**overrides):
    fields = {
        "subject": "agent@example.com",
        "audience": AUDIENCE,
        "operations": ["read"],
        "corpus": ["Site/Building"],
        "targets": [],
        "output_namespace": "agent",
    }
    fields.update(overrides)
    return grant_mod.build_grant(**fields)


@pytest.fixture
def guarded(tmp_path, monkeypatch):
    """A guard whose credential reader is the test's, not an HTTP request's."""

    service = AccessService(
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
        )
    )
    holder = {"credential": None, "client": "203.0.113.7"}

    def reader():
        return holder["credential"], holder["client"]

    monkeypatch.setattr("mcp_server.access.binding.read_credential", reader)
    return service, AccessGuard(service), holder


def mint(service, grant, **kwargs):
    return service.store.mint(
        grant=grant, label="test", created_by="test", ttl_days=7, now=NOW, **kwargs
    )


async def passthrough(context_):
    return "the tool ran"


def test_an_unauthenticated_request_is_refused_before_the_tool_runs(guarded):
    service, guard, holder = guarded
    ran = []

    async def call_next(context_):
        ran.append(context_)
        return "should not happen"

    with pytest.raises(AccessRefused) as raised:
        asyncio.run(guard.on_request(FakeContext(method="tools/call"), call_next))
    assert raised.value.reason == errors.NO_CREDENTIAL
    assert ran == []


def test_an_unauthenticated_request_is_audited_with_its_method(guarded, tmp_path):
    service, guard, holder = guarded
    with pytest.raises(AccessRefused):
        asyncio.run(guard.on_request(FakeContext(method="prompts/get"), passthrough))
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["request"]["method"] == "prompts/get"
    assert record["request"]["client"] == "203.0.113.7"
    assert record["outcome"]["reason"] == errors.NO_CREDENTIAL
    assert record["decision"]["allowed"] is False
    assert record["decision"]["reason"] == "not-authenticated"


def test_an_authenticated_request_is_admitted(guarded):
    service, guard, holder = guarded
    holder["credential"] = mint(service, make_grant()).token
    assert asyncio.run(guard.on_request(FakeContext(), passthrough)) == "the tool ran"


def test_a_tools_call_admission_is_not_separately_audited_by_on_request(guarded, tmp_path):
    service, guard, holder = guarded
    holder["credential"] = mint(service, make_grant()).token
    asyncio.run(guard.on_request(FakeContext(method="tools/call"), passthrough))
    assert not (tmp_path / "audit.jsonl").exists()


def test_an_authenticated_initialize_is_audited_distinctly_from_a_refusal(guarded, tmp_path):
    service, guard, holder = guarded
    minted = mint(service, make_grant())
    holder["credential"] = minted.token
    asyncio.run(guard.on_request(FakeContext(method="initialize"), passthrough))
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["request"]["method"] == "initialize"
    assert record["outcome"] == {"status": "authenticated", "reason": "ok"}
    assert record["identity"]["handle"] == minted.handle
    assert record["decision"]["allowed"] is None
    assert record["decision"]["reason"] == "not-applicable"


def test_an_authenticated_tools_list_admission_is_audited_ahead_of_its_own_listing(
    guarded, tmp_path
):
    service, guard, holder = guarded
    minted = mint(service, make_grant())
    holder["credential"] = minted.token

    async def call_next(context_):
        return []

    asyncio.run(guard.on_request(FakeContext(method="tools/list"), passthrough))
    asyncio.run(guard.on_list_tools(FakeContext(method="tools/list"), call_next))

    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    records = [json.loads(line) for line in lines]
    assert [r["outcome"]["status"] for r in records] == ["authenticated", "completed"]
    assert records[0]["sequence"] == 1
    assert records[1]["sequence"] == 2
    assert records[1]["previous_sha256"] == records[0]["event_sha256"]
    for record in records:
        assert record["decision"]["allowed"] is None
        assert record["decision"]["reason"] == "not-applicable"


def test_a_refused_tool_call_never_reaches_the_tool(guarded):
    service, guard, holder = guarded
    holder["credential"] = mint(service, make_grant(operations=["read"])).token
    ran = []

    async def call_next(context_):
        ran.append(context_)
        return "should not happen"

    with pytest.raises(AccessRefused) as raised:
        asyncio.run(
            guard.on_call_tool(
                FakeContext(FakeMessage("deploy_program", {"host": "h"})), call_next
            )
        )
    assert raised.value.reason == errors.OPERATION_NOT_GRANTED
    assert ran == []


def test_list_programs_is_refused_to_an_authenticated_caller(guarded):
    service, guard, holder = guarded
    holder["credential"] = mint(
        service,
        make_grant(
            operations=["read", "edit-build", "bench-live"],
            corpus=["*"],
            targets=[{"host": "192.0.2.100", "slots": [1]}],
        ),
    ).token
    ran = []

    async def call_next(context_):
        ran.append(context_)
        return "should not happen"

    with pytest.raises(AccessRefused) as raised:
        asyncio.run(
            guard.on_call_tool(FakeContext(FakeMessage("list_programs", {})), call_next)
        )
    assert raised.value.reason == errors.TOOL_LOCAL_ONLY
    assert ran == []


def test_list_programs_never_appears_in_an_authenticated_listing(guarded):
    service, guard, holder = guarded
    holder["credential"] = mint(
        service,
        make_grant(
            operations=["read", "edit-build", "bench-live"],
            corpus=["*"],
            targets=[{"host": "192.0.2.100", "slots": [1]}],
        ),
    ).token
    tools = [FakeTool(n) for n in ("list_programs", "discover_programs", "read_program")]

    async def call_next(context_):
        return tools

    offered = asyncio.run(guard.on_list_tools(FakeContext(method="tools/list"), call_next))
    assert [tool.name for tool in offered] == ["discover_programs", "read_program"]


def test_an_authorized_tool_call_runs_and_is_audited(guarded, tmp_path):
    service, guard, holder = guarded
    minted = mint(service, make_grant())
    holder["credential"] = minted.token
    result = asyncio.run(
        guard.on_call_tool(
            FakeContext(FakeMessage("read_program", {"program": "x"})), passthrough
        )
    )
    assert result == "the tool ran"
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["decision"]["tool"] == "read_program"
    assert record["outcome"]["status"] == "completed"
    assert record["identity"]["handle"] == minted.handle


def test_a_refusal_carries_no_credential_material(guarded):
    service, guard, holder = guarded
    minted = mint(service, make_grant(operations=["read"]))
    holder["credential"] = minted.token
    with pytest.raises(AccessRefused) as raised:
        asyncio.run(
            guard.on_call_tool(
                FakeContext(FakeMessage("deploy_program", {"host": "h"})), passthrough
            )
        )
    message = str(raised.value)
    assert minted.token not in message
    assert minted.token.partition(".")[2] not in message


def test_a_listing_offers_only_what_the_principal_may_call(guarded):
    service, guard, holder = guarded
    holder["credential"] = mint(service, make_grant(operations=["read"])).token
    tools = [FakeTool(n) for n in ("read_program", "deploy_program", "compile_native_project")]

    async def call_next(context_):
        return tools

    offered = asyncio.run(guard.on_list_tools(FakeContext(method="tools/list"), call_next))
    assert [tool.name for tool in offered] == ["read_program"]


def test_an_unauthenticated_listing_offers_nothing(guarded):
    service, guard, holder = guarded

    async def call_next(context_):
        return [FakeTool("read_program")]

    with pytest.raises(AccessRefused):
        asyncio.run(guard.on_list_tools(FakeContext(method="tools/list"), call_next))


def test_a_credential_revoked_mid_session_stops_working_on_the_next_call(
    guarded, tmp_path
):
    service, guard, holder = guarded
    minted = mint(service, make_grant())
    holder["credential"] = minted.token
    assert asyncio.run(guard.on_request(FakeContext(), passthrough)) == "the tool ran"

    operator = access.McpTokenStore(tmp_path / "grants.json")
    assert operator.revoke(minted.handle, by="operator")

    with pytest.raises(AccessRefused) as raised:
        asyncio.run(guard.on_request(FakeContext(), passthrough))
    assert raised.value.reason == errors.REVOKED_CREDENTIAL


def test_the_guard_attaches_to_a_real_server(tmp_path):
    from fastmcp import FastMCP

    server_ = FastMCP("test")
    before = len(server_.middleware)
    service = install(
        server_,
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
        ),
    )
    assert len(server_.middleware) == before + 1
    assert isinstance(server_.middleware[-1], AccessGuard)
    assert service.mode == access.AUTHENTICATED


def test_the_credential_header_survives_fastmcp_header_filtering():
    import inspect

    from mcp_server.access import binding

    source = inspect.getsource(binding.read_credential)
    assert "include=" in source
    assert "authorization" in binding._CREDENTIAL_HEADERS


@pytest.fixture
def rooted(tmp_path, monkeypatch):
    programs = tmp_path / "programs"
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    for relative in ("Site/Building/allowed.smw", "Other/forbidden.smw"):
        path = programs / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs.resolve())
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs.resolve())
    monkeypatch.setattr(server, "BENCH_ALLOWLIST", ["192.0.2.100", "192.0.2.101"])
    return programs.resolve(), outputs.resolve()


@pytest.fixture
def bound_read():
    principal = access.Principal(
        token_id="deadbeef",
        grant=make_grant(corpus=["Site/Building"]),
        expires_utc="2099-01-01T00:00:00Z",
    )
    ctx, token = context.bind(principal)
    try:
        yield ctx
    finally:
        context.unbind(token)


@pytest.fixture
def bound_live():
    principal = access.Principal(
        token_id="deadbeef",
        grant=make_grant(
            operations=["bench-live"],
            corpus=["Site/Building"],
            targets=[{"host": "192.0.2.100", "slots": [1]}],
        ),
        expires_utc="2099-01-01T00:00:00Z",
    )
    ctx, token = context.bind(principal)
    try:
        yield ctx
    finally:
        context.unbind(token)


def test_a_post_yield_refusal_is_audited_as_refused_not_as_a_generic_failure(
    tmp_path, rooted
):
    from fastmcp import Client, FastMCP
    from fastmcp.client.transports import FastMCPTransport

    app = FastMCP("post-yield-refusal-probe")
    app.tool()(server.read_program)

    service = AccessService(
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
        )
    )
    minted = mint(service, make_grant(corpus=["Site/Building"]))
    app.add_middleware(AccessGuard(service))

    # FastMCPTransport carries no HTTP headers, so the credential reader is patched.
    import mcp_server.access.binding as binding_mod

    original_reader = binding_mod.read_credential
    binding_mod.read_credential = lambda: (minted.token, "in-memory")
    try:
        async def call():
            transport = FastMCPTransport(app)
            async with Client(transport) as client:
                return await client.call_tool_mcp(
                    "read_program", {"program": "Other/forbidden.smw"}
                )

        result = asyncio.run(call())
    finally:
        binding_mod.read_credential = original_reader

    assert result.isError
    text = result.content[0].text if result.content else ""
    assert errors.CORPUS_NOT_GRANTED in text

    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    record = json.loads(lines[-1])
    assert record["outcome"]["status"] == "refused", record["outcome"]
    assert record["outcome"]["reason"] == errors.CORPUS_NOT_GRANTED
    assert access.verify_chain(tmp_path / "audit.jsonl") == len(lines)


def test_the_programs_resolver_refuses_a_path_outside_the_corpus(rooted, bound_read):
    programs, _ = rooted
    assert server._safe_path("Site/Building/allowed.smw").name == "allowed.smw"
    with pytest.raises(access.AccessDenied) as raised:
        server._safe_path("Other/forbidden.smw")
    assert raised.value.reason == errors.CORPUS_NOT_GRANTED


def test_an_absolute_path_is_narrowed_the_same_way(rooted, bound_read):
    programs, _ = rooted
    with pytest.raises(access.AccessDenied):
        server._safe_path(str(programs / "Other" / "forbidden.smw"))


def test_resolve_program_narrows_the_sibling_it_finds_for_itself(rooted, bound_read):
    resolved = server._resolve_program("Site/Building/allowed.smw")
    assert resolved["smw"].name == "allowed.smw"
    with pytest.raises(access.AccessDenied):
        server._resolve_program("Other/forbidden.smw")


def test_list_programs_shows_only_the_granted_corpus(rooted, bound_read):
    listed = [entry["smw"] for entry in server.list_programs()]
    assert listed == ["Site/Building/allowed.smw"]


def test_list_programs_shows_everything_when_nobody_is_authenticated(rooted):
    assert context.current() is None
    listed = sorted(entry["smw"] for entry in server.list_programs())
    assert listed == ["Other/forbidden.smw", "Site/Building/allowed.smw"]


def test_outputs_land_in_the_identitys_own_namespace(rooted, bound_read):
    _, outputs = rooted
    assert server._new_output("build").parent == outputs / "agent"
    assert server._new_output_index("index.json").parent == outputs / "agent"
    assert server._new_output_scenario("s.json").parent == outputs / "agent"


def test_two_identities_using_one_output_name_do_not_collide(rooted):
    _, outputs = rooted
    seen = []
    for namespace in ("alpha", "beta"):
        principal = access.Principal(
            token_id="x",
            grant=make_grant(output_namespace=namespace),
            expires_utc="2099-01-01T00:00:00Z",
        )
        ctx, token = context.bind(principal)
        try:
            seen.append(server._new_output("build"))
        finally:
            context.unbind(token)
    assert seen[0] != seen[1]
    assert {path.parent.name for path in seen} == {"alpha", "beta"}


def test_an_identity_cannot_read_back_another_identitys_artifact(rooted):
    _, outputs = rooted
    (outputs / "beta").mkdir()
    (outputs / "beta" / "result.json").write_text("{}", encoding="utf-8")
    principal = access.Principal(
        token_id="x",
        grant=make_grant(output_namespace="alpha"),
        expires_utc="2099-01-01T00:00:00Z",
    )
    ctx, token = context.bind(principal)
    try:
        with pytest.raises(ValueError):
            server._safe_output_file(
                str(outputs / "beta" / "result.json"), suffixes=(".json",)
            )
    finally:
        context.unbind(token)


def test_outputs_are_unnamespaced_when_nobody_is_authenticated(rooted):
    _, outputs = rooted
    assert context.current() is None
    assert server._new_output("build") == outputs / "build"


def test_the_host_allowlist_is_narrowed_to_the_granted_targets(rooted):
    principal = access.Principal(
        token_id="x",
        grant=make_grant(
            operations=["bench-live"],
            targets=[{"host": "192.0.2.100", "slots": [1]}],
        ),
        expires_utc="2099-01-01T00:00:00Z",
    )
    ctx, token = context.bind(principal)
    try:
        assert server._check_host("192.0.2.100") == "192.0.2.100"
        # Allowlisted by the server, not granted to this identity.
        with pytest.raises(access.AccessDenied) as raised:
            server._check_host("192.0.2.101")
        assert raised.value.reason == errors.TARGET_NOT_GRANTED
    finally:
        context.unbind(token)


def test_bench_health_refuses_an_unauthorized_target_instead_of_reporting_it(rooted):
    principal = access.Principal(
        token_id="x",
        grant=make_grant(
            operations=["bench-live"],
            targets=[{"host": "192.0.2.100", "slots": [1]}],
        ),
        expires_utc="2099-01-01T00:00:00Z",
    )
    ctx, token = context.bind(principal)
    try:
        with pytest.raises(access.AccessDenied):
            server.bench_health("192.0.2.101")
    finally:
        context.unbind(token)


def test_a_dual_root_input_does_not_fall_back_past_a_corpus_refusal(rooted, bound_read):
    programs, _ = rooted
    with pytest.raises(access.AccessDenied) as raised:
        server._dual_root_input("Other/forbidden.smw", suffix=".smw")
    assert raised.value.reason == errors.CORPUS_NOT_GRANTED


def test_the_startup_path_resolves_local_only_on_loopback(monkeypatch):
    monkeypatch.delenv("SIMPLWIN_MCP_ACCESS_MODE", raising=False)
    monkeypatch.delenv("SIMPLWIN_MCP_ACCESS_TOKENS", raising=False)
    monkeypatch.delenv("SIMPLWIN_MCP_ACCESS_AUDIENCE", raising=False)
    monkeypatch.delenv("SIMPLWIN_MCP_ACCESS_AUDIT", raising=False)
    monkeypatch.delenv("SIMPLWIN_MCP_REQUIRE_ACCESS", raising=False)
    assert server._install_access("127.0.0.1") == access.LOCAL_ONLY


def test_the_startup_path_refuses_an_undeclared_public_bind(monkeypatch):
    for name in (
        "SIMPLWIN_MCP_ACCESS_MODE",
        "SIMPLWIN_MCP_ACCESS_TOKENS",
        "SIMPLWIN_MCP_ACCESS_AUDIENCE",
        "SIMPLWIN_MCP_ACCESS_AUDIT",
        "SIMPLWIN_MCP_REQUIRE_ACCESS",
    ):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(access.AccessContractError):
        server._install_access("0.0.0.0")


def test_the_bound_scope_reaches_a_sync_tool_body_in_its_worker_thread(
    guarded, rooted, tmp_path
):
    import anyio.to_thread

    service, guard, holder = guarded
    programs, _ = rooted
    minted = mint(service, make_grant(corpus=["Site/Building"]))
    holder["credential"] = minted.token
    seen: dict[str, object] = {}

    def sync_tool_body():
        seen["thread_context"] = context.current()
        seen["allowed"] = server._safe_path("Site/Building/allowed.smw")
        try:
            server._safe_path("Other/forbidden.smw")
        except access.AccessDenied as denied:
            seen["refused"] = denied.reason

    async def call_next(context_):
        await anyio.to_thread.run_sync(sync_tool_body)
        return "the tool ran"

    async def drive():
        return await guard.on_call_tool(
            FakeContext(FakeMessage("read_program", {"program": "x"})), call_next
        )

    assert asyncio.run(drive()) == "the tool ran"
    assert seen["thread_context"] is not None
    assert seen["allowed"].name == "allowed.smw"
    assert seen["refused"] == errors.CORPUS_NOT_GRANTED
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["touched"]["corpus"] == ["Site/Building/allowed.smw"]


def test_a_request_is_refused_when_the_store_cannot_be_re_established(guarded, tmp_path):
    service, guard, holder = guarded
    minted = mint(service, make_grant())
    holder["credential"] = minted.token
    ran = []

    async def call_next(context_):
        ran.append(context_)
        return "the tool ran"

    (tmp_path / "grants.json").write_text("{ this is not json", encoding="utf-8")

    async def drive():
        return await guard.on_call_tool(
            FakeContext(FakeMessage("read_program", {"program": "x"})), call_next
        )

    with pytest.raises(AccessRefused) as raised:
        asyncio.run(drive())
    assert raised.value.reason == errors.STORE_UNAVAILABLE
    assert ran == []


def test_an_unreadable_store_refusal_is_audited(guarded, tmp_path):
    service, guard, holder = guarded
    minted = mint(service, make_grant())
    holder["credential"] = minted.token
    (tmp_path / "grants.json").write_text("{ this is not json", encoding="utf-8")

    async def drive():
        return await guard.on_request(FakeContext(method="tools/list"), passthrough)

    with pytest.raises(AccessRefused):
        asyncio.run(drive())
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip().splitlines()[-1])
    assert record["outcome"]["reason"] == errors.STORE_UNAVAILABLE
    assert access.verify_chain(tmp_path / "audit.jsonl") >= 1


def _write_probe_inputs(programs, slot):
    directory = programs / "Site" / "Building"
    (directory / "record.json").write_text(
        json.dumps(
            {
                "schema_version": "simplwin.deploy-transaction/v1",
                "target": {"host": "192.0.2.100", "port": 22, "slot": slot},
            }
        ),
        encoding="utf-8",
    )
    for name in ("lock.json", "policy.json", "build.json"):
        (directory / name).write_text("{}", encoding="utf-8")


def test_a_probes_document_carried_slot_is_bound_before_the_tool_contacts_anything(
    rooted, bound_live
):
    programs, _ = rooted
    _write_probe_inputs(programs, slot=3)
    with pytest.raises(access.AccessDenied) as raised:
        server.scenario_probe(
            host="192.0.2.100",
            source="Site/Building/allowed.smw",
            output_name="probe",
            deploy_record="Site/Building/record.json",
            project_lock="Site/Building/lock.json",
            target_policy="Site/Building/policy.json",
            build_result="Site/Building/build.json",
            plan_only=True,
        )
    assert raised.value.reason == errors.SLOT_NOT_GRANTED
    assert bound_live.touched()["slots"] == []


def test_a_probe_whose_record_names_the_granted_slot_passes_the_boundary(
    rooted, bound_live
):
    programs, _ = rooted
    _write_probe_inputs(programs, slot=1)
    result = server.scenario_probe(
        host="192.0.2.100",
        source="Site/Building/allowed.smw",
        output_name="probe",
        deploy_record="Site/Building/record.json",
        project_lock="Site/Building/lock.json",
        target_policy="Site/Building/policy.json",
        build_result="Site/Building/build.json",
        plan_only=True,
    )
    # The stub documents make the product refuse, under its own reason rather than an access one.
    assert "MCPA-" not in json.dumps(result)
    assert bound_live.touched()["slots"] == ["192.0.2.100#1"]


@pytest.mark.parametrize("uri", ["simpl://lessons", "simpl://lessons/example", "simpl://naming-conventions",
                                 "simpl://programming-standards"])
@pytest.mark.parametrize("restriction", ["narrow", "build", "sandbox"])
def test_private_resources_require_owner_read_authority(guarded, uri, restriction, monkeypatch):
    service, guard, holder = guarded
    grant = make_grant(corpus=["Site"] if restriction == "narrow" else ["*"],
                       operations=["edit-build"] if restriction == "build" else ["read"])
    holder["credential"] = mint(service, grant).token
    if restriction == "sandbox":
        principal = service.authenticate(holder["credential"])
        service.sandbox = principal
        monkeypatch.setattr(service, "authenticate", lambda auth: principal)
    message = FakeMessage("")
    message.uri = uri
    with pytest.raises(AccessRefused, match="NOT-GRANTED"):
        asyncio.run(guard.on_request(FakeContext(message, "resources/read"), passthrough))
    record = json.loads(service.config.audit_path.read_text())
    assert record["outcome"]["status"] == "refused"
    assert uri not in str(record)


@pytest.mark.parametrize("uri,corpus", [("simpl://lessons", "*"), ("simpl://start", "Site"), ("simpl://diagnose", "Site")])
def test_resource_dispatch_has_the_callers_actual_scope(guarded, uri, corpus):
    service, guard, holder = guarded
    holder["credential"] = mint(service, make_grant(corpus=[corpus])).token
    message = FakeMessage("")
    message.uri = uri

    async def read(_):
        return context.current().principal.grant.corpus

    assert asyncio.run(guard.on_request(FakeContext(message, "resources/read"), read)) == (corpus,)
    assert context.current() is None


def _live_call(guarded):
    service, guard, holder = guarded
    holder["credential"] = mint(service, make_grant(
        operations=["bench-live"], targets=[{"host": "lab.example", "slots": [2]}],
    )).token
    return service, guard, FakeContext(FakeMessage("deploy_program", {"host": "lab.example", "slot": 2}))


def test_live_tool_cannot_run_when_its_start_cannot_be_audited(guarded, monkeypatch):
    service, guard, call = _live_call(guarded)

    def unavailable(**kwargs):
        raise errors.AccessContractError("fixture")

    async def forbidden(_):
        pytest.fail("dispatch without durable audit")

    monkeypatch.setattr(service.audit, "append", unavailable)
    with pytest.raises(AccessRefused, match="MCPA-AUDIT-UNAVAILABLE"):
        asyncio.run(guard.on_call_tool(call, forbidden))


def test_live_request_has_linked_start_and_finish_records(guarded):
    service, guard, call = _live_call(guarded)

    async def run(_):
        entry = json.loads(service.config.audit_path.read_text())
        assert entry["outcome"]["status"] == "started"
        return "ok"

    assert asyncio.run(guard.on_call_tool(call, run)) == "ok"
    start, finish = map(json.loads, service.config.audit_path.read_text().splitlines())
    assert finish["request"]["start_sha256"] == start["event_sha256"]
    assert finish["outcome"]["status"] == "completed"
    assert access.verify_chain(service.config.audit_path) == 2


def test_finish_audit_failure_reports_the_actual_state_without_retry(guarded, monkeypatch):
    from fastmcp.tools import ToolResult

    service, guard, call = _live_call(guarded)

    def unavailable(**kwargs):
        raise OSError("fixture")

    async def run(_):
        monkeypatch.setattr(service.audit, "append", unavailable)
        return ToolResult(structured_content={"success": True, "data": {"state": "committed"}})

    result = asyncio.run(guard.on_call_tool(call, run))
    assert result.structured_content["data"]["state"] == "committed"
    assert result.structured_content["success"] is False
    assert "MCPA-AUDIT-INCOMPLETE" in result.content[0].text
    assert access.verify_chain(service.config.audit_path) == 1


def test_mcp_resource_reads_use_the_bound_identity(guarded):
    from fastmcp import Client, FastMCP
    from mcp.shared.exceptions import McpError

    service, guard, holder = guarded
    app = FastMCP("resource-scope")
    app.add_middleware(guard)
    called = []

    @app.resource("simpl://lessons/{lesson_id}")
    def lesson(lesson_id: str) -> str:
        called.append(lesson_id)
        return "private"

    @app.resource("simpl://start")
    def start() -> str:
        return context.current().principal.handle

    minted = mint(service, make_grant())
    holder["credential"] = minted.token

    async def read():
        async with Client(app) as client:
            with pytest.raises(McpError, match=errors.CORPUS_NOT_GRANTED):
                await client.read_resource("simpl://lessons/example")
            entry, = await client.read_resource("simpl://start")
            assert entry.text == minted.handle

    asyncio.run(read())
    assert called == []
