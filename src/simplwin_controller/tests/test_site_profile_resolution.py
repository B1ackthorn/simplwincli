from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import re

import pytest

from release.evidence import generate_evidence
from release.test_release_evidence import REVISION, _source, _wheel
from simpl_uploader.tests.test_target_policy_route import _policy
from simplwin_artifact.route_preservation import RoutePreservationError, require_route_preservation, route_inventory
from simplwin_artifact.tests.test_route_preservation import make_route_lpz
from simplwin_controller import doctor
from simplwin_controller.registry import CapabilityRegistry
from simplwin_controller.site_profile import load_site_profile
from simplwin_controller.tests import synthetic_site as site
from simplwin_home.layout import home_names
from simplwin_home.package import inspect_home_pkg
from simplwin_home.tests.test_package import fixture_members
from simplwin_session import route

ROOT = Path(__file__).resolve().parents[3]
NAMESPACE = site.EVIDENCE_NAMESPACE
BUILD_TYPE = NAMESPACE + "build-types/reproducible-python-wheel/v1"
BUILDER_ID = NAMESPACE + "builders/local-release-evidence/v1"
REFERENCE_TYPE = NAMESPACE + "external-references/pip-candidate-artifact-sha256"
PRESERVATION_SCHEMA = f"simplwin.{site.LABEL}-route-preservation/v1"
DRIVER, CORE = site.HOME_LAYOUT["driver"], site.HOME_LAYOUT["core"]
HOME_MEMBERS = (
    f"{DRIVER}.dll", f"{DRIVER}.dat", f"{CORE}.Ota.dll", f"{CORE}.CrestronLoader.exe",
    "BouncyCastle.Cryptography.dll", f"uidefinitions/{DRIVER}.xml", f"core/{CORE}.Bcl.dll",
    f"core/{CORE}.dll", f"core/{CORE}.Crestron.dll", "translations/en-US.json",
)
HOME_EMBEDDED_RESOURCE = f"{DRIVER}.{DRIVER}.json"
ROUTE_MEMBERS = (f"{site.REMOTE_ROUTE['module']}.dll", f"{site.REMOTE_ROUTE['library']}.dll", *site.REMOTE_ROUTE["dependency_files"])


def _trust_name(node: str, destination: str) -> str:
    digest = sha256(f"{node}\0{destination.casefold()}".encode("ascii")).hexdigest()[:32]
    return f"{site.LABEL}-{node}-{digest}"


@pytest.fixture
def site_profile(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "profile").mkdir()
    monkeypatch.setenv("SIMPLWIN_SITE_PROFILE", str(site.write_profile(tmp_path / "profile")))


def test_the_profile_names_the_values_the_product_does_not_default(site_profile) -> None:
    profile = load_site_profile()
    assert profile.canonical_mcp_url == site.CANONICAL_MCP_URL
    assert profile.evidence_namespace == NAMESPACE
    assert profile.mcp_authorization == site.MCP_AUTHORIZATION


def test_the_home_layout_resolves_to_the_profile_names(site_profile) -> None:
    names = home_names()
    assert names.members == HOME_MEMBERS
    assert names.embedded_resource == HOME_EMBEDDED_RESOURCE
    assert (names.package, names.metadata_source, names.loader) == (
        f"{DRIVER}.pkg", f"{DRIVER}.json", f"{CORE}.CrestronLoader")
    assert names.core_members == HOME_MEMBERS[6:9]


def test_a_home_package_under_the_profile_carries_its_members(site_profile) -> None:
    from simplwin_home.package import build_home_pkg

    source = 'const string Status = "status"; const string Command = "Restart";'
    data, receipt = build_home_pkg(fixture_members(), source)
    members, _ = inspect_home_pkg(data)
    assert tuple(members) == HOME_MEMBERS == tuple(receipt["member_hashes"])


def test_the_profile_home_names_satisfy_the_packaged_schemas() -> None:
    schemas = ROOT / "src" / "simplwin_home" / "schemas"
    result = json.loads((schemas / "home-project-result-v1.schema.json").read_text())
    artifact = result["properties"]["artifacts"]["items"]["properties"]["relative_path"]["pattern"]
    resource = result["properties"]["embedded_metadata"]["properties"]["resource"]["pattern"]
    plan = json.loads((schemas / "home-import-plan-v1.schema.json").read_text())
    package = plan["properties"]["package"]["properties"]["file_name"]["pattern"]
    assert all(re.fullmatch(artifact, name) for name in (f"{DRIVER}.dll", f"{DRIVER}.pkg"))
    assert re.fullmatch(resource, HOME_EMBEDDED_RESOURCE)
    assert re.fullmatch(package, f"{DRIVER}.pkg")


def test_the_packaged_registry_resolves_its_neutral_words_under_the_profile(site_profile) -> None:
    text = json.dumps(CapabilityRegistry(ROOT).raw)
    assert all(real in text for real in site.REGISTRY_TERMS.values())
    assert not any(neutral in text for neutral in site.REGISTRY_TERMS)


def test_the_packaged_registry_stays_neutral_without_the_profile(monkeypatch) -> None:
    monkeypatch.delenv("SIMPLWIN_SITE_PROFILE", raising=False)
    text = json.dumps(CapabilityRegistry(ROOT).raw)
    assert not any(term in text for term in site.REGISTRY_TERMS.values())
    assert all(neutral in text for neutral in site.REGISTRY_TERMS)


def test_doctor_under_the_profile_checks_its_endpoint(site_profile, monkeypatch) -> None:
    called = []
    monkeypatch.setattr(doctor, "source_identity", lambda: {"source_sha": "a" * 40, "origin": "git", "dirty": False})
    monkeypatch.setattr(doctor, "mcp_status", lambda url, auth, timeout: called.append((url, auth)) or {
        "url": url, "server": {}, "tool_count": 1, "source_sha": "a" * 40})
    assert doctor.doctor_main([]) == 0
    assert called == [(site.CANONICAL_MCP_URL, site.MCP_AUTHORIZATION)]


def test_release_evidence_under_the_profile_uses_its_namespace(site_profile, tmp_path) -> None:
    source = _source(tmp_path / "source")
    (tmp_path / "wheel").mkdir()
    receipt = generate_evidence(source, _wheel(tmp_path / "wheel"), tmp_path / "evidence",
                                source_mode="export", source_revision=REVISION)
    spdx = json.loads((tmp_path / "evidence" / receipt["spdx"]["name"]).read_bytes())
    provenance = json.loads((tmp_path / "evidence" / receipt["provenance"]["name"]).read_bytes())
    assert provenance["predicate"]["buildDefinition"]["buildType"] == BUILD_TYPE
    assert provenance["predicate"]["runDetails"]["builder"]["id"] == BUILDER_ID
    assert spdx["documentNamespace"] == f"{NAMESPACE}spdx/{receipt['wheel']['sha256']}"
    references = {ref["referenceType"] for package in spdx["packages"] for ref in package.get("externalRefs", ())}
    assert REFERENCE_TYPE in references
    assert spdx["packages"][0]["licenseDeclared"] == "LicenseRef-Proprietary"


def test_routes_take_their_kind_and_ssh_trust_names_from_the_profile(site_profile) -> None:
    routes = route.parse_routes("site-a=socks5://NODE-1@127.0.0.1:7213/192.0.2.10,site-b=socks5://NODE-2@127.0.0.1:7213")
    assert {host: item.kind for host, item in routes.items()} == {"site-a": site.ROUTE_KIND, "site-b": site.ROUTE_KIND}
    assert routes["site-a"].ssh_host("site-a") == _trust_name("NODE-1", "192.0.2.10")
    assert routes["site-b"].known_hosts_name("site-b", 2222) == f"[{_trust_name('NODE-2', 'site-b')}]:2222"


def test_target_policies_take_their_route_kind_and_codes_from_the_profile(site_profile, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv(route.ROUTES_ENV_VAR, "192.0.2.175=socks5://NODE-1@127.0.0.1:7213/127.0.0.1")
    policy = _policy(tmp_path, route={"kind": site.ROUTE_KIND, "node": "NODE-1"})
    assert policy.require_route()["kind"] == site.ROUTE_KIND
    with pytest.raises(ValueError, match=f"^{site.LABEL.upper()}-ROUTE-SLOT-REQUIRED: "):
        policy.route_depends_on_slot(2)


def test_route_preservation_takes_its_members_schema_and_codes_from_the_profile(site_profile, tmp_path) -> None:
    before = make_route_lpz(tmp_path / "before.lpz", coreseed=b"seed", names=ROUTE_MEMBERS)
    report = require_route_preservation(make_route_lpz(tmp_path / "after.lpz", coreseed=b"seed", names=ROUTE_MEMBERS), before)
    assert report["schema_version"] == PRESERVATION_SCHEMA
    assert sorted(item["name"] for item in report["candidate"]["members"]) == sorted(ROUTE_MEMBERS)
    with pytest.raises(RoutePreservationError, match=f"^{site.LABEL.upper()}-ROUTE-DEPENDENCY-CHANGED: "):
        require_route_preservation(make_route_lpz(tmp_path / "seedless.lpz", names=ROUTE_MEMBERS), before)
    with pytest.raises(RoutePreservationError, match=f"^{site.LABEL.upper()}-ROUTE-DEPENDENCY-INVALID: "):
        route_inventory(make_route_lpz(tmp_path / "inactive.lpz", active=False, names=ROUTE_MEMBERS))
