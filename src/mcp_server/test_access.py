from __future__ import annotations

import ast
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from mcp_server import access
from mcp_server.access import audit as audit_mod
from mcp_server.access import (
    catalog,
    context,
    documents as documents_mod,
    errors,
    grant as grant_mod,
    policy,
)
from mcp_server.access.errors import AccessContractError, AccessDenied
from mcp_server.access.service import (
    AUTHENTICATED,
    ENV_AUDIENCE,
    ENV_AUDIT,
    ENV_MODE,
    ENV_REQUIRE,
    ENV_TOKENS,
    LOCAL_ONLY,
    AccessConfig,
    AccessService,
    _unwrap_access_denied,
    bearer_from_headers,
    resolve_access,
)

SERVER = Path(__file__).resolve().parent / "simpl_mcp.py"
AUDIENCE = "simplwin-mcp-test"
NOW = datetime.now(timezone.utc)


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
def store(tmp_path):
    return access.McpTokenStore(tmp_path / "grants.json")


@pytest.fixture
def service(tmp_path):
    return AccessService(
        AccessConfig(
            store_path=tmp_path / "grants.json",
            audience=AUDIENCE,
            audit_path=tmp_path / "audit.jsonl",
            default_slot=1,
        )
    )


def mint(service_or_store, grant, *, ttl_days=7, now=NOW):
    store = getattr(service_or_store, "store", service_or_store)
    return store.mint(
        grant=grant, label="test", created_by="test", ttl_days=ttl_days, now=now
    )


def _registered_tools() -> dict[str, list[str]]:
    tree = ast.parse(SERVER.read_text(encoding="utf-8"), filename=str(SERVER))
    tools: dict[str, list[str]] = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if isinstance(target, ast.Attribute) and target.attr == "tool":
                arguments = node.args
                tools[node.name] = [
                    argument.arg
                    for argument in (
                        arguments.posonlyargs + arguments.args + arguments.kwonlyargs
                    )
                ]
    return tools


def test_every_registered_tool_has_an_operation_class():
    unclassified = sorted(set(_registered_tools()) - set(catalog.TOOL_CLASSES))
    assert unclassified == [], (
        "these tools are registered on the MCP surface with no operation class, "
        f"so a public edge cannot decide them: {unclassified}"
    )


def test_the_table_classifies_nothing_that_is_not_a_tool():
    stale = sorted(set(catalog.TOOL_CLASSES) - set(_registered_tools()))
    assert stale == [], f"the access table classifies tools that do not exist: {stale}"


def test_an_unclassified_tool_is_refused_by_name():
    with pytest.raises(AccessDenied) as raised:
        catalog.classify("a_tool_that_does_not_exist")
    assert raised.value.reason == errors.UNCLASSIFIED_TOOL


def test_no_read_tool_names_an_output():
    offenders = sorted(
        name
        for name, arguments in _registered_tools().items()
        if catalog.TOOL_CLASSES[name].operation == grant_mod.READ
        and set(arguments) & catalog.OUTPUT_ARGUMENTS
    )
    assert offenders == [], f"classified read yet naming an output: {offenders}"


def test_every_live_tool_binds_a_host():
    offenders = sorted(
        name
        for name, arguments in _registered_tools().items()
        if catalog.TOOL_CLASSES[name].operation == grant_mod.BENCH_LIVE
        and catalog.HOST_ARGUMENT not in arguments
    )
    assert offenders == [], f"bench-live yet naming no host: {offenders}"


def test_every_slot_taking_tool_actually_takes_a_slot():
    mismatched = sorted(
        name
        for name, arguments in _registered_tools().items()
        if catalog.TOOL_CLASSES[name].takes_slot
        and catalog.SLOT_ARGUMENT not in arguments
    )
    assert mismatched == [], f"declared slot-taking with no slot argument: {mismatched}"


def _called_names(function: ast.AST) -> set[str]:
    names = set()
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        target = node.func
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, ast.Attribute):
            names.add(target.attr)
    return names


def _server_functions() -> dict[str, ast.AST]:
    tree = ast.parse(SERVER.read_text(encoding="utf-8"), filename=str(SERVER))
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def test_every_document_slot_tool_binds_the_documents_it_names():
    functions = _server_functions()
    offenders = sorted(
        name
        for name, tool in catalog.TOOL_CLASSES.items()
        if tool.slot == catalog.SLOT_FROM_DOCUMENT
        and catalog.DOCUMENT_BINDER not in _called_names(functions[name])
    )
    assert offenders == [], (
        "these tools take their slot from a document and never bind it, so the "
        f"grant's slot scope does not reach them: {offenders}"
    )


def test_the_document_binder_routes_to_the_access_context():
    binder = _server_functions()[catalog.DOCUMENT_BINDER]
    assert "require_document_target" in _called_names(binder)


def test_no_live_tool_reaches_a_slot_without_declaring_where_it_comes_from():
    slotless = sorted(
        name
        for name, tool in catalog.TOOL_CLASSES.items()
        if tool.operation == grant_mod.BENCH_LIVE and tool.slot == catalog.SLOT_NONE
    )
    assert slotless == [
        "bench_health", "device_connectivity",
        # A Home driver package goes to the processor's import folder, not a slot.
        "handoff_home_package_import", "inspect_target_route", "panel_screenshot", "plan_home_package_import",
    ], (
        "these bench-live tools declare that they reach no program slot; if one "
        f"of them now does, declare its slot source: {slotless}"
    )


def test_a_grant_missing_a_dimension_is_refused_not_widened():
    document = make_grant().to_dict()
    del document["corpus"]
    with pytest.raises(AccessContractError, match="missing required fields"):
        grant_mod.AccessGrant.from_dict(document)


def test_an_empty_corpus_is_refused():
    with pytest.raises(AccessContractError):
        make_grant(corpus=[])


def test_an_owner_wide_corpus_must_stand_alone():
    with pytest.raises(AccessContractError, match="stand alone"):
        make_grant(corpus=["*", "Site"])
    assert make_grant(corpus=["*"]).owner_wide_corpus


def test_a_bench_live_grant_must_name_a_target():
    with pytest.raises(AccessContractError, match="at least one target"):
        make_grant(operations=["bench-live"], targets=[])


def test_a_target_must_name_at_least_one_slot():
    with pytest.raises(AccessContractError, match="between one slot"):
        make_grant(
            operations=["bench-live"], targets=[{"host": "192.0.2.100", "slots": []}]
        )


def test_corpus_prefixes_bound_by_segment_not_by_string():
    granted = make_grant(corpus=["Site/Building"])
    assert granted.permits_corpus("Site/Building/Program.smw")
    assert granted.permits_corpus("Site/Building")
    # `Site/BuildingAnnex` shares a string prefix and is a different place.
    assert not granted.permits_corpus("Site/BuildingAnnex/Program.smw")
    assert not granted.permits_corpus("Other/Program.smw")
    assert not granted.permits_corpus("")


def test_slots_are_bound_per_target_not_crossed_with_the_host_set():
    granted = make_grant(
        operations=["bench-live"],
        targets=[
            {"host": "192.0.2.100", "slots": [1]},
            {"host": "192.0.2.101", "slots": [3]},
        ],
    )
    assert granted.permits_slot("192.0.2.100", 1)
    assert granted.permits_slot("192.0.2.101", 3)
    assert not granted.permits_slot("192.0.2.100", 3)
    assert not granted.permits_slot("192.0.2.101", 1)
    assert not granted.permits_slot("192.0.2.102", 1)


def test_a_boolean_is_not_a_slot():
    granted = make_grant(
        operations=["bench-live"], targets=[{"host": "h", "slots": [1]}]
    )
    assert not granted.permits_slot("h", True)


def test_a_grant_round_trips_through_its_document():
    original = make_grant(
        operations=["read", "bench-live"],
        corpus=["Site/A", "Site/B"],
        targets=[{"host": "192.0.2.100", "slots": [1, 2]}],
    )
    assert grant_mod.AccessGrant.from_dict(original.to_dict()) == original


def test_operations_do_not_imply_one_another():
    live = make_grant(
        operations=["bench-live"], targets=[{"host": "h", "slots": [1]}]
    )
    assert live.permits_operation(grant_mod.BENCH_LIVE)
    assert not live.permits_operation(grant_mod.READ)
    assert not live.permits_operation(grant_mod.EDIT_BUILD)


def test_no_credential_is_refused(service):
    with pytest.raises(AccessDenied) as raised:
        service.authenticate(None)
    assert raised.value.reason == errors.NO_CREDENTIAL


@pytest.mark.parametrize(
    "credential",
    ["", "not-a-token", "swm_deadbeef", "external_abcdef.secret", "Bearer swm_a.b"],
)
def test_a_malformed_or_foreign_credential_is_refused(service, credential):
    principal, reason = service.store.verify(credential, audience=AUDIENCE)
    assert principal is None
    assert reason in {errors.NO_CREDENTIAL, errors.MALFORMED_CREDENTIAL}


def test_a_foreign_operator_token_is_not_authority_here(service):
    principal, reason = service.store.verify("external_1234.secret", audience=AUDIENCE)
    assert principal is None
    assert reason == errors.MALFORMED_CREDENTIAL


def test_an_unknown_credential_is_refused(service):
    principal, reason = service.store.verify("swm_00000000.nope", audience=AUDIENCE)
    assert principal is None
    assert reason == errors.UNKNOWN_CREDENTIAL


def test_a_wrong_secret_is_refused(service):
    minted = mint(service, make_grant())
    handle, _, _ = minted.token.partition(".")
    principal, reason = service.store.verify(handle + ".wrong", audience=AUDIENCE)
    assert principal is None
    assert reason == errors.BAD_SECRET


def test_an_expired_credential_is_refused(service):
    minted = mint(service, make_grant(), ttl_days=1)
    later = NOW + timedelta(days=1, seconds=1)
    principal, reason = service.store.verify(
        minted.token, audience=AUDIENCE, now=later
    )
    assert principal is None
    assert reason == errors.EXPIRED_CREDENTIAL
    live, ok = service.store.verify(minted.token, audience=AUDIENCE, now=NOW)
    assert ok == "ok" and live is not None


def test_a_revoked_credential_is_refused(service):
    minted = mint(service, make_grant())
    assert service.store.revoke(minted.handle, by="test", now=NOW)
    principal, reason = service.store.verify(
        minted.token, audience=AUDIENCE, now=NOW
    )
    assert principal is None
    assert reason == errors.REVOKED_CREDENTIAL


def test_a_credential_minted_for_another_audience_is_refused(service):
    minted = mint(service, make_grant(audience="some-other-deployment"))
    principal, reason = service.store.verify(
        minted.token, audience=AUDIENCE, now=NOW
    )
    assert principal is None
    assert reason == errors.WRONG_AUDIENCE


def test_a_record_whose_grant_no_longer_parses_is_no_grant_at_all(service, tmp_path):
    mint(service, make_grant())
    path = tmp_path / "grants.json"
    document = json.loads(path.read_text())
    token_id = next(iter(document["tokens"]))
    del document["tokens"][token_id]["grant"]["corpus"]
    path.write_text(json.dumps(document))
    with pytest.raises(AccessContractError):
        access.McpTokenStore(path)


def test_the_store_never_writes_a_secret(service, tmp_path):
    minted = mint(service, make_grant())
    raw = (tmp_path / "grants.json").read_text()
    secret = minted.token.partition(".")[2]
    assert secret not in raw
    assert minted.token not in raw
    assert all("token_sha256" not in view for view in service.store.list_tokens())


def test_a_principal_carries_no_secret(service):
    minted = mint(service, make_grant())
    principal, _ = service.store.verify(minted.token, audience=AUDIENCE, now=NOW)
    assert minted.token not in json.dumps(principal.identity())
    assert principal.handle == minted.handle


def decide(granted, tool, arguments=None, default_slot=1):
    principal = access.Principal(
        token_id="deadbeef", grant=granted, expires_utc="2099-01-01T00:00:00Z"
    )
    return policy.decide(principal, tool, arguments, default_slot=default_slot)


def test_a_read_identity_cannot_build():
    verdict = decide(make_grant(operations=["read"]), "compile_native_project", {})
    assert not verdict.allowed
    assert verdict.reason == errors.OPERATION_NOT_GRANTED


def test_a_read_identity_cannot_touch_a_processor():
    for tool in ("deploy_program", "send_console_command", "transaction_run"):
        verdict = decide(make_grant(operations=["read"]), tool, {"host": "h"})
        assert not verdict.allowed, tool
        assert verdict.reason == errors.OPERATION_NOT_GRANTED


def test_a_build_identity_cannot_touch_a_processor():
    verdict = decide(make_grant(operations=["edit-build"]), "deploy_program", {})
    assert not verdict.allowed
    assert verdict.reason == errors.OPERATION_NOT_GRANTED


def test_an_unauthorized_target_is_refused_before_the_tool_runs():
    granted = make_grant(
        operations=["bench-live"], targets=[{"host": "192.0.2.100", "slots": [1]}]
    )
    verdict = decide(granted, "bench_health", {"host": "192.0.2.9"})
    assert not verdict.allowed
    assert verdict.reason == errors.TARGET_NOT_GRANTED
    assert verdict.target == "192.0.2.9"


def test_an_unauthorized_slot_is_refused():
    granted = make_grant(
        operations=["bench-live"], targets=[{"host": "192.0.2.100", "slots": [1]}]
    )
    verdict = decide(granted, "deploy_program", {"host": "192.0.2.100", "slot": 2})
    assert not verdict.allowed
    assert verdict.reason == errors.SLOT_NOT_GRANTED
    assert verdict.slot == 2 and verdict.slot_source == policy.SUPPLIED


def test_an_omitted_slot_is_checked_against_the_server_default():
    granted = make_grant(
        operations=["bench-live"], targets=[{"host": "192.0.2.100", "slots": [2]}]
    )
    verdict = decide(granted, "deploy_program", {"host": "192.0.2.100"}, default_slot=1)
    assert not verdict.allowed
    assert verdict.reason == errors.SLOT_NOT_GRANTED
    assert verdict.slot == 1 and verdict.slot_source == policy.SERVER_DEFAULT


def test_an_authorized_live_call_is_allowed_and_reports_its_binding():
    granted = make_grant(
        operations=["bench-live"], targets=[{"host": "192.0.2.100", "slots": [1]}]
    )
    verdict = decide(granted, "deploy_program", {"host": "192.0.2.100", "slot": 1})
    assert verdict.allowed
    assert verdict.target == "192.0.2.100" and verdict.slot == 1


def test_a_target_is_checked_even_on_an_offline_tool_that_names_one():
    granted = make_grant(
        operations=["edit-build"], targets=[{"host": "192.0.2.100", "slots": [1]}]
    )
    verdict = decide(granted, "transaction_validate", {"host": "192.0.2.9"})
    assert not verdict.allowed
    assert verdict.reason == errors.TARGET_NOT_GRANTED


def test_a_document_carried_slot_is_recorded_as_unchecked_never_as_checked():
    granted = make_grant(
        operations=["bench-live"], targets=[{"host": "192.0.2.100", "slots": [1]}]
    )
    verdict = decide(granted, "transaction_run", {"host": "192.0.2.100"})
    assert verdict.allowed
    assert verdict.slot is None
    assert verdict.slot_source == policy.DOCUMENT_CARRIED


def test_a_tool_with_no_slot_argument_that_drives_one_is_checked_against_it():
    granted = make_grant(
        operations=["bench-live"], targets=[{"host": "192.0.2.100", "slots": [2]}]
    )
    verdict = decide(granted, "panel_stim", {"host": "192.0.2.100"}, default_slot=1)
    assert not verdict.allowed
    assert verdict.reason == errors.SLOT_NOT_GRANTED
    assert verdict.slot == 1 and verdict.slot_source == policy.SERVER_DEFAULT


HOST = "192.0.2.100"

TRANSACTION_DOCUMENT = {
    "schema_version": "simplwin.processor-transaction/v1",
    "target": {"host": HOST, "port": 22, "slot": 3, "hostname": "Example-Processor"},
}
SCENARIO_DOCUMENT = {
    "schema_version": "simplwin.typed-scenario/v1",
    "binding": {"target": {"host": HOST, "port": 22, "slot": 3}},
}
DEPLOY_RECORD = {
    "schema_version": "simplwin.fresh-build-deploy/v1",
    "deploy": {"target": {"host": HOST, "port": 22, "slot": 3}},
}


def write_document(tmp_path, document, name="document.json"):
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def bind_principal(grant_document):
    principal = access.Principal(
        token_id="deadbeef", grant=grant_document, expires_utc="2099-01-01T00:00:00Z"
    )
    return context.bind(principal)


def live_grant(slots=(1,), host=HOST):
    return make_grant(
        operations=["bench-live"], targets=[{"host": host, "slots": list(slots)}]
    )


@pytest.mark.parametrize(
    "document", [TRANSACTION_DOCUMENT, SCENARIO_DOCUMENT, DEPLOY_RECORD]
)
def test_a_document_carried_slot_outside_the_grant_is_refused(tmp_path, document):
    path = write_document(tmp_path, document)
    ctx, token = bind_principal(live_grant(slots=(1,)))
    try:
        with pytest.raises(AccessDenied) as raised:
            context.require_document_target(path)
        assert raised.value.reason == errors.SLOT_NOT_GRANTED
        assert ctx.touched()["slots"] == []
    finally:
        context.unbind(token)


@pytest.mark.parametrize(
    "document", [TRANSACTION_DOCUMENT, SCENARIO_DOCUMENT, DEPLOY_RECORD]
)
def test_a_document_carried_slot_inside_the_grant_is_admitted_and_recorded(
    tmp_path, document
):
    path = write_document(tmp_path, document)
    ctx, token = bind_principal(live_grant(slots=(1, 3)))
    try:
        assert context.require_document_target(path) == path
        assert ctx.touched()["slots"] == [f"{HOST}#3"]
        assert ctx.touched()["targets"] == [HOST]
    finally:
        context.unbind(token)


def test_a_document_carried_host_outside_the_grant_is_refused(tmp_path):
    path = write_document(tmp_path, SCENARIO_DOCUMENT)
    ctx, token = bind_principal(live_grant(slots=(3,), host="192.0.2.9"))
    try:
        with pytest.raises(AccessDenied) as raised:
            context.require_document_target(path)
        assert raised.value.reason == errors.TARGET_NOT_GRANTED
    finally:
        context.unbind(token)


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"schema_version": "simplwin.typed-scenario/v1"},
        {"binding": {"target": {"host": HOST, "port": 22}}},
        {"binding": {"target": {"slot": 1}}},
        {"binding": {"target": {"host": HOST, "slot": True}}},
    ],
)
def test_a_document_this_boundary_cannot_read_is_refused_never_admitted(
    tmp_path, document
):
    path = write_document(tmp_path, document)
    ctx, token = bind_principal(live_grant(slots=(1, 3)))
    try:
        with pytest.raises(AccessDenied) as raised:
            context.require_document_target(path)
        assert raised.value.reason == errors.DOCUMENT_NOT_BOUND
    finally:
        context.unbind(token)


def test_a_document_that_is_not_json_is_refused(tmp_path):
    path = tmp_path / "document.json"
    path.write_bytes(b"\xff\xfe not json at all")
    ctx, token = bind_principal(live_grant())
    try:
        with pytest.raises(AccessDenied) as raised:
            context.require_document_target(path)
        assert raised.value.reason == errors.DOCUMENT_NOT_BOUND
    finally:
        context.unbind(token)


def test_a_document_that_is_not_there_is_refused(tmp_path):
    ctx, token = bind_principal(live_grant())
    try:
        with pytest.raises(AccessDenied) as raised:
            context.require_document_target(tmp_path / "absent.json")
        assert raised.value.reason == errors.DOCUMENT_NOT_BOUND
    finally:
        context.unbind(token)


def test_every_host_and_slot_a_document_names_must_be_granted(tmp_path):
    path = write_document(
        tmp_path,
        {
            "binding": {"target": {"host": HOST, "port": 22, "slot": 1}},
            "rollback": {"elsewhere": [{"host": HOST, "slot": 4}]},
        },
    )
    ctx, token = bind_principal(live_grant(slots=(1,)))
    try:
        with pytest.raises(AccessDenied) as raised:
            context.require_document_target(path)
        assert raised.value.reason == errors.SLOT_NOT_GRANTED
    finally:
        context.unbind(token)


def test_a_document_bound_by_nobody_is_a_no_op(tmp_path):
    assert context.current() is None
    assert context.require_document_target(tmp_path / "absent.json")


def test_a_document_deeper_than_the_walk_is_refused_not_skipped(tmp_path):
    document = {"host": HOST, "slot": 1}
    for _ in range(documents_mod.MAX_DEPTH + 4):
        document = {"nested": document}
    path = write_document(tmp_path, document)
    ctx, token = bind_principal(live_grant())
    try:
        with pytest.raises(AccessDenied) as raised:
            context.require_document_target(path)
        assert raised.value.reason == errors.DOCUMENT_NOT_BOUND
    finally:
        context.unbind(token)


def test_a_tool_a_principal_cannot_call_is_not_offered():
    principal = access.Principal(
        token_id="deadbeef",
        grant=make_grant(operations=["read"]),
        expires_utc="2099-01-01T00:00:00Z",
    )
    offered = policy.visible_tools(
        principal, ["read_program", "deploy_program", "compile_native_project"]
    )
    assert offered == ["read_program"]


def test_every_classified_tool_is_offered_to_some_operation_class():
    principals = [
        access.Principal(
            token_id="x",
            grant=make_grant(
                operations=[operation],
                targets=[{"host": "h", "slots": [1], "home_logs": operation == grant_mod.FIELD_LIVE}],
            ),
            expires_utc="2099-01-01T00:00:00Z",
        )
        for operation in grant_mod.OPERATIONS
    ]
    reachable: set[str] = set()
    for principal in principals:
        reachable.update(
            policy.visible_tools(principal, sorted(catalog.TOOL_CLASSES))
        )
    unbindable = {
        name
        for name, tool in catalog.TOOL_CLASSES.items()
        if tool.slot == catalog.SLOT_UNBINDABLE
    }
    local_only = {
        name for name, tool in catalog.TOOL_CLASSES.items() if tool.local_only
    }
    assert unbindable == {"send_console_command"}
    assert local_only == {"list_programs"}
    assert reachable == set(catalog.TOOL_CLASSES) - unbindable - local_only


def test_a_tool_whose_slot_cannot_be_bound_is_refused_to_every_principal():
    widest = make_grant(
        operations=["read", "edit-build", "bench-live"],
        corpus=["*"],
        targets=[{"host": "192.0.2.100", "slots": list(range(1, 11))}],
    )
    verdict = decide(widest, "send_console_command", {"host": "192.0.2.100", "slot": 1})
    assert not verdict.allowed
    assert verdict.reason == errors.TOOL_NOT_SLOT_BINDABLE


def test_list_programs_is_refused_to_every_authenticated_principal():
    widest = make_grant(
        operations=["read", "edit-build", "bench-live"],
        corpus=["*"],
        targets=[{"host": "192.0.2.100", "slots": [1]}],
    )
    verdict = decide(widest, "list_programs", {})
    assert not verdict.allowed
    assert verdict.reason == errors.TOOL_LOCAL_ONLY


def test_list_programs_is_never_listed_for_an_authenticated_principal():
    principal = access.Principal(
        token_id="deadbeef",
        grant=make_grant(operations=["read"], corpus=["*"]),
        expires_utc="2099-01-01T00:00:00Z",
    )
    offered = policy.visible_tools(principal, ["list_programs", "discover_programs"])
    assert offered == ["discover_programs"]


def test_the_unbindable_tools_slot_argument_is_never_read_by_its_body():
    body = _server_functions()["send_console_command"]
    assert catalog.SLOT_ARGUMENT in [
        argument.arg for argument in body.args.args
    ]
    assert catalog.SLOT_ARGUMENT not in {
        node.id for node in ast.walk(body) if isinstance(node, ast.Name)
    }


@pytest.fixture
def bound():
    """Bind one read-only principal scoped to `Site/Building`."""

    principal = access.Principal(
        token_id="deadbeef", grant=make_grant(), expires_utc="2099-01-01T00:00:00Z"
    )
    ctx, token = context.bind(principal)
    try:
        yield ctx
    finally:
        context.unbind(token)


def test_an_unbound_server_narrows_nothing(tmp_path):
    programs = tmp_path / "programs"
    (programs / "Anything").mkdir(parents=True)
    target = programs / "Anything" / "p.smw"
    target.touch()
    assert context.current() is None
    assert context.require_corpus_path(target, programs) == target
    assert context.output_root(tmp_path / "outputs") == tmp_path / "outputs"
    assert context.require_target_host("192.0.2.9") == "192.0.2.9"
    assert list(context.iter_visible([target], programs)) == [target]


def test_a_path_outside_the_granted_corpus_is_refused(tmp_path, bound):
    programs = tmp_path / "programs"
    (programs / "Other").mkdir(parents=True)
    intruder = programs / "Other" / "p.smw"
    intruder.touch()
    with pytest.raises(AccessDenied) as raised:
        context.require_corpus_path(intruder, programs)
    assert raised.value.reason == errors.CORPUS_NOT_GRANTED


def test_a_path_inside_the_granted_corpus_is_admitted_and_recorded(tmp_path, bound):
    programs = tmp_path / "programs"
    (programs / "Site" / "Building").mkdir(parents=True)
    allowed = programs / "Site" / "Building" / "p.smw"
    allowed.touch()
    assert context.require_corpus_path(allowed, programs) == allowed
    assert bound.touched()["corpus"] == ["Site/Building/p.smw"]


def test_a_corpus_refusal_is_not_a_value_error(tmp_path, bound):
    programs = tmp_path / "programs"
    (programs / "Other").mkdir(parents=True)
    intruder = programs / "Other" / "p.smw"
    intruder.touch()
    with pytest.raises(PermissionError):
        context.require_corpus_path(intruder, programs)
    assert not isinstance(AccessDenied("x"), ValueError)


def test_an_enumeration_shows_only_the_granted_corpus(tmp_path, bound):
    programs = tmp_path / "programs"
    for relative in ("Site/Building/a.smw", "Site/BuildingAnnex/b.smw", "Other/c.smw"):
        path = programs / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    everything = sorted(programs.rglob("*.smw"))
    assert len(everything) == 3
    visible = [p.relative_to(programs).as_posix() for p in context.iter_visible(everything, programs)]
    assert visible == ["Site/Building/a.smw"]


def test_the_owner_wide_form_sees_everything_and_says_so():
    principal = access.Principal(
        token_id="x", grant=make_grant(corpus=["*"]), expires_utc="2099-01-01T00:00:00Z"
    )
    ctx, token = context.bind(principal)
    try:
        assert ctx.permits_corpus("anything/at/all.smw")
        assert principal.identity()["corpus"] == ["*"]
    finally:
        context.unbind(token)


def test_two_identities_cannot_reach_each_others_outputs(tmp_path):
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    roots = {}
    for namespace in ("alpha", "beta"):
        principal = access.Principal(
            token_id="x",
            grant=make_grant(output_namespace=namespace),
            expires_utc="2099-01-01T00:00:00Z",
        )
        ctx, token = context.bind(principal)
        try:
            roots[namespace] = context.output_root(outputs)
        finally:
            context.unbind(token)
    assert roots["alpha"] != roots["beta"]
    assert roots["alpha"] == outputs / "alpha"
    assert roots["beta"] == outputs / "beta"
    assert (roots["alpha"] / "build") != (roots["beta"] / "build")


def test_an_unauthorized_host_is_refused_at_the_allowlist(bound):
    with pytest.raises(AccessDenied) as raised:
        context.require_target_host("192.0.2.9")
    assert raised.value.reason == errors.TARGET_NOT_GRANTED


def authenticated_env(tmp_path):
    return {
        ENV_TOKENS: str(tmp_path / "grants.json"),
        ENV_AUDIENCE: AUDIENCE,
        ENV_AUDIT: str(tmp_path / "audit.jsonl"),
    }


@pytest.mark.parametrize("bind_host", ["127.0.0.1", "::1", "localhost", "127.0.1.1"])
def test_a_loopback_bind_needs_no_declaration(bind_host):
    assert resolve_access({}, bind_host=bind_host) is None


@pytest.mark.parametrize("bind_host", ["0.0.0.0", "192.0.2.5", "::", "mcp.example.com"])
def test_an_undeclared_non_loopback_bind_refuses_to_start(bind_host):
    with pytest.raises(AccessContractError, match=errors.ACCESS_NOT_CONFIGURED):
        resolve_access({}, bind_host=bind_host)


def test_a_non_loopback_bind_refuses_even_explicit_local_only():
    with pytest.raises(AccessContractError, match=errors.ACCESS_NOT_CONFIGURED):
        resolve_access({ENV_MODE: LOCAL_ONLY}, bind_host="0.0.0.0")


def test_require_access_refuses_local_only_even_on_loopback():
    with pytest.raises(AccessContractError, match=errors.ACCESS_NOT_CONFIGURED):
        resolve_access(
            {ENV_MODE: LOCAL_ONLY, ENV_REQUIRE: "1"}, bind_host="127.0.0.1"
        )


def test_a_configured_store_yields_authenticated_mode(tmp_path):
    config = resolve_access(authenticated_env(tmp_path), bind_host="0.0.0.0")
    assert config is not None
    assert config.audience == AUDIENCE


@pytest.mark.parametrize("dropped", [ENV_TOKENS, ENV_AUDIENCE, ENV_AUDIT])
def test_a_half_configured_edge_refuses_rather_than_downgrading(tmp_path, dropped):
    env = authenticated_env(tmp_path)
    del env[dropped]
    with pytest.raises(AccessContractError, match=errors.ACCESS_NOT_CONFIGURED):
        resolve_access(env, bind_host="0.0.0.0")


def test_declaring_local_only_while_configuring_a_store_is_a_contradiction(tmp_path):
    env = authenticated_env(tmp_path)
    env[ENV_MODE] = LOCAL_ONLY
    with pytest.raises(AccessContractError, match="contradicts"):
        resolve_access(env, bind_host="0.0.0.0")


def test_an_unrecognised_mode_is_refused(tmp_path):
    with pytest.raises(AccessContractError, match=ENV_MODE):
        resolve_access({ENV_MODE: "public"}, bind_host="127.0.0.1")


def test_authenticated_mode_declared_without_a_store_is_refused():
    with pytest.raises(AccessContractError, match=errors.ACCESS_NOT_CONFIGURED):
        resolve_access({ENV_MODE: AUTHENTICATED}, bind_host="127.0.0.1")


@pytest.mark.parametrize(
    "headers,expected",
    [
        ({"Authorization": "Bearer swm_a.b"}, "swm_a.b"),
        ({"authorization": "bearer swm_a.b"}, "swm_a.b"),
        ({"AUTHORIZATION": "Bearer   swm_a.b  "}, "swm_a.b"),
        ({"Authorization": "Basic swm_a.b"}, None),
        ({"Authorization": "Bearer"}, None),
        ({}, None),
        (None, None),
    ],
)
def test_the_bearer_credential_is_read_case_insensitively(headers, expected):
    assert bearer_from_headers(headers) == expected


def test_one_authorized_call_writes_one_credential_free_record(service, tmp_path):
    minted = mint(service, make_grant())
    with service.request(minted.token, "read_program", {"program": "Site/Building/p.smw"}):
        pass
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["schema_version"] == access.AUDIT_SCHEMA
    assert record["identity"]["handle"] == minted.handle
    assert record["identity"]["subject"] == "agent@example.com"
    assert record["identity"]["audience"] == AUDIENCE
    assert record["decision"]["allowed"] is True
    assert record["outcome"]["status"] == "completed"
    assert record["request"]["argument_names"] == ["program"]
    assert record["identity"]["operations"] == ["read"]
    assert record["identity"]["corpus"] == ["Site/Building"]
    assert minted.token not in lines[0]
    assert minted.token.partition(".")[2] not in lines[0]


def test_an_argument_value_never_reaches_the_audit_record(service, tmp_path):
    minted = mint(service, make_grant())
    with service.request(minted.token, "read_program", {"program": "Site/Building/secret-name.smw"}):
        pass
    assert "secret-name" not in (tmp_path / "audit.jsonl").read_text()


def test_a_refusal_is_audited_too(service, tmp_path):
    minted = mint(service, make_grant(operations=["read"]))
    with pytest.raises(AccessDenied):
        with service.request(minted.token, "deploy_program", {"host": "h"}):
            pass
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["outcome"]["status"] == "refused"
    assert record["decision"]["reason"] == errors.OPERATION_NOT_GRANTED


def test_an_unauthenticated_attempt_is_audited_anonymously(service, tmp_path):
    with pytest.raises(AccessDenied):
        with service.request(None, "read_program", {}):
            pass
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["identity"] == audit_mod.ANONYMOUS
    assert record["outcome"]["reason"] == errors.NO_CREDENTIAL


def test_a_failing_tool_is_recorded_as_failed_not_refused(service, tmp_path):
    minted = mint(service, make_grant())
    with pytest.raises(RuntimeError):
        with service.request(minted.token, "read_program", {}):
            raise RuntimeError("the tool itself broke")
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["outcome"] == {"status": "failed", "reason": "RuntimeError"}


def test_what_a_call_touched_is_recorded_not_what_it_claimed(service, tmp_path):
    minted = mint(service, make_grant())
    programs = tmp_path / "programs"
    (programs / "Site" / "Building").mkdir(parents=True)
    allowed = programs / "Site" / "Building" / "p.smw"
    allowed.touch()
    with service.request(minted.token, "read_program", {"program": "whatever"}):
        context.require_corpus_path(allowed, programs)
    record = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert record["touched"]["corpus"] == ["Site/Building/p.smw"]


def test_the_audit_chain_verifies_and_detects_a_deletion(service, tmp_path):
    minted = mint(service, make_grant())
    for _ in range(3):
        with service.request(minted.token, "read_program", {}):
            pass
    path = tmp_path / "audit.jsonl"
    assert access.verify_chain(path) == 3
    lines = path.read_text().strip().splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    with pytest.raises(AccessContractError):
        access.verify_chain(path)


def test_the_audit_chain_detects_an_edited_record(service, tmp_path):
    minted = mint(service, make_grant())
    with service.request(minted.token, "read_program", {}):
        pass
    path = tmp_path / "audit.jsonl"
    record = json.loads(path.read_text().strip())
    record["decision"]["allowed"] = False
    path.write_text(json.dumps(record) + "\n")
    with pytest.raises(AccessContractError, match="does not match its digest"):
        access.verify_chain(path)


def test_a_bearer_shaped_string_can_never_be_written(tmp_path):
    log = access.AccessAuditLog(tmp_path / "audit.jsonl")
    principal = access.Principal(
        token_id="deadbeef", grant=make_grant(), expires_utc="2099-01-01T00:00:00Z"
    )
    with pytest.raises(AccessContractError, match="bearer-shaped"):
        log.append(
            principal=principal,
            decision=None,
            request={"tool": "read_program", "leaked": "swm_deadbeef.thesecret"},
            touched={},
            outcome={"status": "completed"},
        )


def test_a_handle_is_not_a_credential_and_is_allowed(tmp_path):
    log = access.AccessAuditLog(tmp_path / "audit.jsonl")
    principal = access.Principal(
        token_id="deadbeef", grant=make_grant(), expires_utc="2099-01-01T00:00:00Z"
    )
    written = log.append(
        principal=principal,
        decision=None,
        request={"tool": "read_program"},
        touched={},
        outcome={"status": "completed"},
    )
    assert written["identity"]["handle"] == "swm_deadbeef"
    assert access.verify_chain(tmp_path / "audit.jsonl") == 1


def test_a_revocation_takes_effect_on_the_next_call(service, tmp_path):
    minted = mint(service, make_grant())
    with service.request(minted.token, "read_program", {}):
        pass
    other = access.McpTokenStore(tmp_path / "grants.json")
    assert other.revoke(minted.handle, by="operator")
    service.reload()
    with pytest.raises(AccessDenied) as raised:
        service.authenticate(minted.token)
    assert raised.value.reason == errors.REVOKED_CREDENTIAL


def test_an_unreadable_store_refuses_rather_than_serving_stale_authority(
    service, tmp_path
):
    path = tmp_path / "grants.json"
    minted = mint(service, make_grant())
    good = path.read_bytes()
    path.write_text("{ this is not json")
    with pytest.raises(AccessDenied) as raised:
        service.authenticate(minted.token)
    assert raised.value.reason == errors.STORE_UNAVAILABLE
    path.write_bytes(good)
    assert service.authenticate(minted.token).handle == minted.handle


def test_a_store_that_cannot_be_opened_at_all_refuses_by_name(service, tmp_path):
    path = tmp_path / "grants.json"
    minted = mint(service, make_grant())
    path.unlink()
    path.mkdir()
    with pytest.raises(AccessDenied) as raised:
        service.authenticate(minted.token)
    assert raised.value.reason == errors.STORE_UNAVAILABLE


def test_a_store_refusal_names_the_file_and_not_the_credential(service, tmp_path):
    assert errors.STORE_UNAVAILABLE in errors.AUTHENTICATION_REASONS
    assert errors.STORE_UNAVAILABLE not in {
        errors.UNKNOWN_CREDENTIAL,
        errors.REVOKED_CREDENTIAL,
        errors.EXPIRED_CREDENTIAL,
    }


def test_a_missing_store_is_an_empty_store_not_an_unavailable_one(service):
    with pytest.raises(AccessDenied) as raised:
        service.authenticate(access.PREFIX + "0" * 32 + ".example-secret")
    assert raised.value.reason == errors.UNKNOWN_CREDENTIAL


def test_a_revocation_that_lands_between_calls_is_seen_without_a_reload_call(
    service, tmp_path
):
    minted = mint(service, make_grant())
    assert service.authenticate(minted.token).handle == minted.handle
    other = access.McpTokenStore(tmp_path / "grants.json")
    assert other.revoke(minted.handle, by="operator")
    with pytest.raises(AccessDenied) as raised:
        service.authenticate(minted.token)
    assert raised.value.reason == errors.REVOKED_CREDENTIAL


def test_unwrap_finds_a_direct_access_denied():
    denied = AccessDenied(errors.CORPUS_NOT_GRANTED, "detail")
    assert _unwrap_access_denied(denied) is denied


def test_unwrap_finds_an_access_denied_one_cause_down():
    denied = AccessDenied(errors.OUTPUT_NOT_GRANTED, "detail")
    wrapper = RuntimeError("Error calling tool 'x'")
    wrapper.__cause__ = denied
    assert _unwrap_access_denied(wrapper) is denied


def test_unwrap_finds_an_access_denied_several_causes_down():
    denied = AccessDenied(errors.SLOT_NOT_GRANTED, "detail")
    inner = RuntimeError("inner")
    inner.__cause__ = denied
    outer = RuntimeError("outer")
    outer.__cause__ = inner
    assert _unwrap_access_denied(outer) is denied


def test_unwrap_returns_none_for_an_unrelated_failure():
    assert _unwrap_access_denied(ValueError("nothing to do with access")) is None


def test_unwrap_does_not_loop_on_a_self_referential_cause():
    a = RuntimeError("a")
    b = RuntimeError("b")
    a.__cause__ = b
    b.__cause__ = a
    assert _unwrap_access_denied(a) is None


def test_a_refusal_raised_inside_the_tool_body_is_audited_as_refused(
    service, tmp_path
):
    minted = mint(service, make_grant())
    denied = AccessDenied(errors.CORPUS_NOT_GRANTED, "outside the granted corpus")

    with pytest.raises(RuntimeError):
        with service.request(minted.token, "read_program", {"program": "x"}):
            wrapped = RuntimeError("Error calling tool 'read_program'")
            wrapped.__cause__ = denied
            raise wrapped

    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    record = json.loads(lines[-1])
    assert record["outcome"]["status"] == "refused"
    assert record["outcome"]["reason"] == errors.CORPUS_NOT_GRANTED


def test_a_request_never_writes_to_the_credential_store(service, tmp_path):
    minted = mint(service, make_grant())
    path = tmp_path / "grants.json"
    before = path.read_bytes()
    path.chmod(0o400)
    try:
        with service.request(minted.token, "read_program", {}):
            pass
    finally:
        path.chmod(0o600)
    assert path.read_bytes() == before


def test_an_unchanged_store_is_not_re_read_on_every_request(service, monkeypatch):
    mint(service, make_grant())
    service.reload()  # the mint changed the file, so this one must re-read
    opened = []
    original = access.McpTokenStore.__init__

    def counting(self, path):
        opened.append(path)
        original(self, path)

    monkeypatch.setattr(access.McpTokenStore, "__init__", counting)
    service.reload()
    service.reload()
    assert opened == []


def test_a_symlinked_output_namespace_is_refused(tmp_path):
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (outputs / "agent").symlink_to(elsewhere, target_is_directory=True)
    principal = access.Principal(
        token_id="x", grant=make_grant(), expires_utc="2099-01-01T00:00:00Z"
    )
    ctx, token = context.bind(principal)
    try:
        with pytest.raises(AccessDenied) as raised:
            context.output_root(outputs)
        assert raised.value.reason == errors.OUTPUT_NOT_GRANTED
    finally:
        context.unbind(token)


def test_no_credential_record_carries_a_last_used_stamp(service, tmp_path):
    mint(service, make_grant())
    document = json.loads((tmp_path / "grants.json").read_text())
    record = next(iter(document["tokens"].values()))
    assert "last_used_utc" not in record
    assert not hasattr(access.McpTokenStore, "stamp_use")
