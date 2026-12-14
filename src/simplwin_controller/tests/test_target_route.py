from __future__ import annotations

import pytest

from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_controller.adapters import inspect_target_route
from simplwin_controller.errors import AdapterInputError
from simplwin_session.route import inspect_route


def test_adapter_matches_shared_offline_route_report(monkeypatch):
    monkeypatch.setenv("SIMPLWIN_TARGET_ROUTES", "site=socks5://NODE@localhost:7103/127.0.0.1")
    result = inspect_target_route({"host": "site", "port": 2222, "expected_node": "NODE"})
    assert result.success is True
    assert result.data == inspect_route("site", 2222, expected_node="NODE")


@pytest.mark.parametrize("extra", [{"password": "sentinel"}, {"proxy": "other"}, {"command": "ver"}, {"port": True}, {"expected_node": 123}])
def test_adapter_refuses_extra_or_malformed_inputs(extra):
    with pytest.raises(AdapterInputError):
        inspect_target_route({"host": "site", **extra})


def test_controller_requires_an_allowed_target():
    result = SimplWinController(ControllerConfig(live_host_allowlist=())).execute(
        "processor.route.inspect", {"host": "site"})
    assert result.success is False
    assert result.result_kind == "target_not_allowlisted"
