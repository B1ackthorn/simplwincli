from __future__ import annotations

import json

import jsonschema
import pytest

from simpl_uploader.transaction import TargetPolicy
from simplwin_session.route import ROUTES_ENV_VAR

SCHEMA = json.loads(
    open("src/simpl_uploader/schemas/target-policy-v1.schema.json", encoding="utf-8").read()
)


def _policy(tmp_path, **extra):
    value = {
        "schema_version": "simplwin.target-policy/v1",
        "target_id": "lab/dev/processor",
        "target_profile": "crestron/cp4n/logic-micro-v1",
        "endpoint": {"host": "192.0.2.175", "port": 22},
        "identity_sha256": "0" * 64,
        "classification": "lab",
        "allowed_slots": [2],
        "transactional_deploy": True,
        "runtime_truth_table_required": False,
        **extra,
    }
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(value))
    jsonschema.validate(value, SCHEMA)
    return TargetPolicy.load(path)


NODE_ROUTE = {"kind": "node-socks5", "node": "SITE-NODE"}


def test_a_policy_without_a_route_admits_any_live_route(tmp_path, monkeypatch):
    policy = _policy(tmp_path)
    assert policy.require_route() == {"kind": "direct"}
    monkeypatch.setenv(ROUTES_ENV_VAR, "192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213")
    assert policy.require_route()["node"] == "SITE-NODE"


def test_a_node_policy_admits_only_its_node(tmp_path, monkeypatch):
    policy = _policy(tmp_path, route=NODE_ROUTE)
    with pytest.raises(ValueError, match="requires route"):
        policy.require_route()
    monkeypatch.setenv(ROUTES_ENV_VAR, "192.0.2.175=socks5://CP4N-W2Bench@127.0.0.1:7213")
    with pytest.raises(ValueError, match="requires route"):
        policy.require_route()
    monkeypatch.setenv(ROUTES_ENV_VAR, "192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213")
    assert policy.require_route() == {
        "kind": "node-socks5", "node": "SITE-NODE", "proxy": "127.0.0.1:7213",
    }


def test_a_direct_policy_refuses_a_tunnel(tmp_path, monkeypatch):
    policy = _policy(tmp_path, route={"kind": "direct"})
    monkeypatch.setenv(ROUTES_ENV_VAR, "192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213")
    with pytest.raises(ValueError):
        policy.require_route()


def test_self_route_requires_its_hosting_slot_and_distinguishes_other_slots(tmp_path, monkeypatch):
    monkeypatch.setenv(ROUTES_ENV_VAR, "192.0.2.175=socks5://SITE-NODE@127.0.0.1:7213/127.0.0.1")
    with pytest.raises(ValueError, match="NODE-ROUTE-SLOT-REQUIRED"):
        _policy(tmp_path, route=NODE_ROUTE).route_depends_on_slot(2)
    policy = _policy(tmp_path, route={**NODE_ROUTE, "program_slot": 2})
    assert policy.route_depends_on_slot(2) is True
    assert policy.route_depends_on_slot(1) is False
    assert policy.require_route()["program_slot"] == 2


@pytest.mark.parametrize("slot", [True, 0, 11, "2", None])
def test_route_hosting_slot_must_be_an_explicit_supported_integer(tmp_path, slot):
    with pytest.raises(jsonschema.ValidationError):
        _policy(tmp_path, route={**NODE_ROUTE, "program_slot": slot})


@pytest.mark.parametrize("route", [
    {"kind": "node-socks5"},
    {"kind": "node-socks5", "node": "bad node"},
    {"kind": "socks5", "node": "X"},
    {"kind": "direct", "node": "X"},
    "node",
])
def test_malformed_routes_are_refused(tmp_path, route):
    path = tmp_path / "policy.json"
    value = json.loads(json.dumps({
        "schema_version": "simplwin.target-policy/v1", "target_id": "a", "target_profile": "b",
        "endpoint": {"host": "h", "port": 22}, "identity_sha256": "0" * 64,
        "classification": "lab", "allowed_slots": [2], "transactional_deploy": True,
        "runtime_truth_table_required": False, "route": route,
    }))
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        TargetPolicy.load(path)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(value, SCHEMA)


def test_deploy_inspect_reports_a_refused_login_as_a_named_refusal(tmp_path, monkeypatch, capsys):
    from simpl_uploader import transaction_cli
    from simpl_uploader._transport import UploadError

    def refuse(*args, **kwargs):
        raise UploadError("auth", "authentication was refused")

    monkeypatch.setattr(transaction_cli, "inspect_target_identity", refuse)
    monkeypatch.setenv("R12_TEST_PASSWORD", "sentinel")
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("fixture\n")
    code = transaction_cli.main([
        "inspect", "--host", "bench.invalid", "--known-hosts", str(known_hosts),
        "--password-env", "R12_TEST_PASSWORD",
    ])
    out = json.loads(capsys.readouterr().err)
    assert code != 0
    assert out["fail_stage"] == "auth" and out["success"] is False
