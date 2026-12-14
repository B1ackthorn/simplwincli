from __future__ import annotations

import ipaddress

import pytest

from simplwin_scenario.contract import ScenarioError
from simplwin_scenario.field import FieldConfig
from simplwin_session import host_scope
from simplwin_session.host_scope import HostScope


def test_operator_list_matches_addresses_ranges_and_names_as_written():
    scope = HostScope.parse("198.51.100.5, 192.0.2.0/24, Proc-1.site.example, 2001:db8::/64")
    for host in ("198.51.100.5", "192.0.2.77", "proc-1.SITE.example", "2001:db8::9"):
        assert scope.permits(host)
    # The integer and short forms reach an address through the resolver, not through this list.
    for host in ("198.51.100.6", "203.0.113.1", "proc-2.site.example", "3325256709", "198.51.25605", "::ffff:198.51.100.5"):
        assert not scope.permits(host)
    assert scope.report() == {
        "source": "operator-list",
        "networks": ["192.0.2.0/24", "198.51.100.5/32", "2001:db8::/64"],
        "hostnames": ["proc-1.site.example"],
    }


@pytest.mark.parametrize("text", ["", " , ", "192.0.2.300", "192.0.2.5/24", "1.2.3", "bad host", "name/24", "-x"])
def test_a_malformed_operator_list_is_refused(text):
    with pytest.raises(ValueError):
        HostScope.parse(text)


def test_connected_subnets_leave_out_loopback():
    networks = host_scope.connected_networks()
    assert all(not network.is_loopback for network in networks)
    assert not HostScope.connected().permits("127.0.0.1")
    assert not HostScope.connected().permits("localhost")


def test_direct_route_defaults_to_the_connected_subnets(tmp_path, monkeypatch):
    monkeypatch.delenv("SIMPLWIN_TARGET_ROUTES", raising=False)
    monkeypatch.setattr(
        host_scope, "connected_networks", lambda: (ipaddress.ip_network("192.0.2.0/24"),)
    )
    config = FieldConfig(True, tmp_path / "known_hosts", allow_direct=True)
    assert config.route("192.0.2.40", None).kind == "direct"
    for host in ("198.51.100.7", "processor.example"):
        with pytest.raises(ScenarioError, match="FIELD-HOST-NOT-ALLOWED"):
            config.route(host, None)
    assert config.report()["direct_hosts"] == {
        "source": "connected-subnets", "networks": ["192.0.2.0/24"], "hostnames": [],
    }


def test_a_malformed_list_allows_no_direct_host(tmp_path, monkeypatch):
    monkeypatch.delenv("SIMPLWIN_TARGET_ROUTES", raising=False)
    config = FieldConfig(True, tmp_path / "known_hosts", allow_direct=True, hosts="192.0.2.300")
    with pytest.raises(ScenarioError, match="FIELD-HOST-SCOPE-INVALID"):
        config.route("192.0.2.3", None)
    assert config.report()["direct_hosts"]["source"] == "invalid"
    assert FieldConfig(True, tmp_path / "known_hosts").report()["direct_hosts"] is None
