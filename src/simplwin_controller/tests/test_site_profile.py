from __future__ import annotations

import json

import pytest

from simplwin_controller.site_profile import (
    NEUTRAL,
    NEUTRAL_EVIDENCE_NAMESPACE,
    RemoteRoute,
    SiteProfile,
    SiteProfileError,
    load_site_profile,
    parse_site_profile,
)


def _profile(**fields) -> bytes:
    return json.dumps({"schema_version": "simplwin.site-profile/v1", **fields}).encode()


def test_programming_standards_are_bounded_optional_text():
    value = "Keep each room's logic together.\nLabel every module by function."
    assert parse_site_profile(_profile(programming_standards=value)).programming_standards == value
    assert parse_site_profile(_profile()).programming_standards == ""
    for bad in (None, [], "   ", "a\rb", "\ud800", "two\x00lines", "é" * 4097):
        with pytest.raises(SiteProfileError, match="programming_standards"):
            parse_site_profile(_profile(programming_standards=bad))


def test_no_profile_is_neutral() -> None:
    assert load_site_profile({}) == NEUTRAL
    assert NEUTRAL.canonical_mcp_url is None
    assert NEUTRAL.evidence_namespace == NEUTRAL_EVIDENCE_NAMESPACE


def test_a_named_profile_supplies_each_value(tmp_path) -> None:
    path = tmp_path / "site.json"
    path.write_bytes(_profile(canonical_mcp_url="https://mcp.example.com/mcp",
                              evidence_namespace="https://builds.example.com/product/"))
    assert load_site_profile({"SIMPLWIN_SITE_PROFILE": str(path)}) == SiteProfile(
        "https://mcp.example.com/mcp", "https://builds.example.com/product/")
    path.write_bytes(_profile())
    assert load_site_profile({"SIMPLWIN_SITE_PROFILE": str(path)}) == NEUTRAL


@pytest.mark.parametrize("data", [
    b"[]",
    b"{}",
    _profile(extra=1),
    _profile(field_mcp_url="http://example.org/mcp"),
    _profile(sandbox_namespace="../outputs"),
    _profile(mcp_text={"unknown": "example"}),
    _profile(mcp_text={"route_name": "line\nbreak"}),
    _profile(operator_token_prefix=""),
    _profile(canonical_mcp_url="http://mcp.example.com/mcp"),
    _profile(canonical_mcp_url=7),
    _profile(evidence_namespace="https://builds.example.com/product"),
    _profile(home_layout=[]),
    _profile(home_layout={"extra": "Site"}),
    _profile(home_layout={"driver": "Same", "core": "Same"}),
    _profile(home_layout={"driver": "bad name"}),
    _profile(remote_route=[]),
    _profile(remote_route={"label": "Site"}),
    _profile(remote_route={"label": "site", "module": "Tunnel"}),
    _profile(remote_route={"module": "Tunnel", "library": "bad name"}),
    _profile(remote_route={"dependency_prefixes": ["Upper"]}),
    _profile(remote_route={"dependency_files": "seed.dat"}),
    _profile(remote_route={"proxy": "x"}),
    _profile(mcp_authorization=7),
    _profile(mcp_authorization="secret"),
    _profile(mcp_authorization="Bearer a\nb"),
    _profile(registry_terms=[]),
    _profile(registry_terms={"x": "y"}),
    _profile(registry_terms={"WordA": ""}),
    b'{"schema_version": "simplwin.site-profile/v1", "schema_version": "simplwin.site-profile/v1"}',
    b"\xff",
])
def test_a_malformed_profile_is_refused(data) -> None:
    with pytest.raises(SiteProfileError):
        parse_site_profile(data)


def test_a_named_profile_that_cannot_be_read_is_refused(tmp_path) -> None:
    with pytest.raises(SiteProfileError, match="cannot be read"):
        load_site_profile({"SIMPLWIN_SITE_PROFILE": str(tmp_path / "absent.json")})


def test_the_remote_route_is_neutral_unless_the_profile_names_it() -> None:
    assert NEUTRAL.remote_route == RemoteRoute()
    assert (NEUTRAL.remote_route.kind, NEUTRAL.remote_route.module) == ("node-socks5", None)
    assert NEUTRAL.remote_route.code("SLOT-REQUIRED") == "NODE-ROUTE-SLOT-REQUIRED"
    named = parse_site_profile(_profile(remote_route={
        "label": "site", "module": "SiteTunnel", "library": "SiteSimpl",
        "dependency_prefixes": ["site"], "dependency_files": ["seed.dat"]})).remote_route
    assert named == RemoteRoute("site", "SiteTunnel", "SiteSimpl", ("site",), ("seed.dat",))
    assert (named.kind, named.code("DEPENDENCY-CHANGED")) == ("site-socks5", "SITE-ROUTE-DEPENDENCY-CHANGED")


def test_the_mcp_login_is_absent_unless_the_profile_names_it() -> None:
    assert NEUTRAL.mcp_authorization is None
    assert parse_site_profile(_profile()).mcp_authorization is None
    assert parse_site_profile(_profile(mcp_authorization="Bearer example-token")).mcp_authorization == "Bearer example-token"
    assert "example-token" not in repr(parse_site_profile(_profile(mcp_authorization="Bearer example-token")))


def test_registry_terms_replace_each_neutral_word_in_every_string_once() -> None:
    profile = parse_site_profile(_profile(registry_terms={"WordA": "WordB", "WordB": "Other-1"}))
    document = {"k": ["WordA and WordB", {"n": 3}], "WordA": None}
    assert profile.localize(document) == {"k": ["WordB and Other-1", {"n": 3}], "WordA": None}
    assert NEUTRAL.localize(document) is document


def test_the_home_layout_is_neutral_unless_the_profile_names_it() -> None:
    assert NEUTRAL.home_layout.driver == "HomeDriver"
    assert NEUTRAL.home_layout.core == "HomeCore"
    named = parse_site_profile(_profile(home_layout={"driver": "SiteHome", "core": "SiteCore"}))
    assert (named.home_layout.driver, named.home_layout.core) == ("SiteHome", "SiteCore")
    assert parse_site_profile(_profile(home_layout={"driver": "SiteHome"})).home_layout.core == "HomeCore"
