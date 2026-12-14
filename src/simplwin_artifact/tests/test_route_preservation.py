from __future__ import annotations

import json
import zipfile

import pytest

from simpl_compiler.codegen.bin_gen import SplusModulePrimitive, splus_module_record
from simplwin_artifact.route_preservation import RoutePreservationError, route_inventory, require_route_preservation
from simplwin_artifact.tests.test_managed_assembly import build_assembly

SITE_ROUTE = {"label": "site", "module": "SiteTunnel", "library": "SiteSimpl",
              "dependency_prefixes": ["site", "bouncycastle"], "dependency_files": ["seed.dat"]}


def use_site_route(directory, monkeypatch) -> None:
    path = directory / "site-profile.json"
    path.write_text(json.dumps({"schema_version": "simplwin.site-profile/v1", "remote_route": SITE_ROUTE}))
    monkeypatch.setenv("SIMPLWIN_SITE_PROFILE", str(path))


@pytest.fixture(autouse=True)
def _site_route(tmp_path, monkeypatch):
    use_site_route(tmp_path, monkeypatch)


def make_route_lpz(path, *, timestamp=1, mvid=b"1" * 16, module=True, active=True,
                   library=True, boot_loads=True, parameters=(), filler=None, coreseed=None,
                   duplicate=False, compiled_on="2026/07/16 09:30:00",
                   names=("SiteTunnel.dll", "SiteSimpl.dll", "seed.dat")):
    members = {}
    primitive = SplusModulePrimitive(
        label="S-1", assembly_filename=names[0], tag10=1, tag11=0,
        tag12=1, tag13=1, output_signums=(33,), input_signums=(32,), str_params=parameters,
    )
    members["program.bin"] = splus_module_record(primitive).encode() if active else splus_module_record(
        SplusModulePrimitive(label="S-1", assembly_filename="Other.dll", tag10=0, tag11=0,
            tag12=0, tag13=0, output_signums=(), input_signums=())
    ).encode()
    if duplicate:
        members["program.bin"] += members["program.bin"]
    options = {"timestamp": timestamp, "mvid": mvid}
    if filler is not None:
        options["filler"] = filler
    if module:
        members[names[0]] = build_assembly(**options)
    if library:
        members[names[1]] = build_assembly(**options)
    if coreseed is not None:
        members[names[2]] = coreseed
    listed = [name for name in members if name.endswith(".dll")]
    members["boot.bt"] = (
        "[LG_BOOT_DATA]\n" + f"CompileDateTime={compiled_on}\nBinFileName=program.bin\n"
        + f"LogosSPlusExists={'True' if boot_loads else 'False'}\nNumIRData=0\n"
        + "[LG_SPLUS_INFO]\n" + f"LogosNumSplusFiles={len(listed)}\n"
        + "".join(f"LogosSplusFilename{i}={name}\n" for i, name in enumerate(listed, 1))
        + "[LG_MANIFEST_INFO]\n" + f"NumFilesInManifest={len(members) + 1}\n"
        + "".join(f"ManifestEntry{i}={name}\n" for i, name in enumerate([*members, "boot.bt"], 1))
    ).encode()
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return path


def test_preserves_active_tunnel_and_classified_rebuild_variance(tmp_path):
    before = make_route_lpz(tmp_path / "before.lpz")
    after = make_route_lpz(tmp_path / "after.lpz", timestamp=2, mvid=b"2" * 16)
    report = require_route_preservation(after, before)
    assert report["passed"] is True
    assert {item["status"] for item in report["dependencies"]} == {"classified-rebuild-variance-only"}
    assert all(value is False for value in report["claims"].values())


@pytest.mark.parametrize("change", [
    {"module": False}, {"library": False}, {"active": False}, {"boot_loads": False},
    {"duplicate": True},
])
def test_missing_or_inactive_tunnel_is_refused(tmp_path, change):
    before = make_route_lpz(tmp_path / "before.lpz")
    after = make_route_lpz(tmp_path / "after.lpz", **change)
    with pytest.raises(RoutePreservationError, match="SITE-ROUTE-DEPENDENCY-INVALID"):
        require_route_preservation(after, before)


@pytest.mark.parametrize("change", [{"filler": b"changed implementation"}, {"parameters": ("new-value",)}, {"coreseed": b"new seed"}])
def test_dependency_or_parameter_changes_require_an_independent_route(tmp_path, change):
    before = make_route_lpz(tmp_path / "before.lpz")
    after = make_route_lpz(tmp_path / "after.lpz", **change)
    with pytest.raises(RoutePreservationError, match="independent node") as exc:
        require_route_preservation(after, before)
    assert exc.value.report["passed"] is False


def test_seed_removal_or_change_is_refused(tmp_path):
    before = make_route_lpz(tmp_path / "before.lpz", coreseed=b"known seed")
    for number, seed in enumerate((None, b"changed seed")):
        after = make_route_lpz(tmp_path / f"after-{number}.lpz", coreseed=seed)
        with pytest.raises(RoutePreservationError, match="independent node"):
            require_route_preservation(after, before)


def test_malformed_managed_member_is_not_accepted_by_name(tmp_path):
    path = make_route_lpz(tmp_path / "input.lpz")
    with zipfile.ZipFile(path) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    members["SiteSimpl.dll"] = b"not a managed assembly"
    with zipfile.ZipFile(path, "w") as archive:
        for name, value in members.items():
            archive.writestr(name, value)
    with pytest.raises(RoutePreservationError, match="SITE-ROUTE-DEPENDENCY-INVALID"):
        route_inventory(path)


def test_a_site_profile_without_a_route_module_refuses_rather_than_guesses(tmp_path, monkeypatch):
    path = make_route_lpz(tmp_path / "input.lpz")
    monkeypatch.delenv("SIMPLWIN_SITE_PROFILE")
    with pytest.raises(RoutePreservationError, match="NODE-ROUTE-DEPENDENCY-INVALID: the site profile names no"):
        route_inventory(path)


def test_the_report_and_codes_carry_the_site_label(tmp_path):
    before = make_route_lpz(tmp_path / "before.lpz")
    report = require_route_preservation(make_route_lpz(tmp_path / "after.lpz"), before)
    assert report["schema_version"] == "simplwin.site-route-preservation/v1"
    assert [item["name"] for item in report["candidate"]["members"]] == ["SiteSimpl.dll", "SiteTunnel.dll"]
