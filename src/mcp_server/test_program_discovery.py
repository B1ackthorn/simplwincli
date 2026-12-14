from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest


pytest.importorskip("fastmcp")

from mcp_server import access  # noqa: E402
from mcp_server.access import context, grant as grant_mod  # noqa: E402

import mcp_server.simpl_mcp as server  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
AUDIENCE = "simplwin-mcp-discovery-test"
EXAMPLE_SMW = ROOT / "examples/and-gate/AndGate.smw"


def make_grant(**overrides):
    fields = {
        "subject": "agent@example.com",
        "audience": AUDIENCE,
        "operations": ["read"],
        "corpus": ["*"],
        "targets": [],
        "output_namespace": "agent",
    }
    fields.update(overrides)
    return grant_mod.build_grant(**fields)


def bind(token_id: str = "deadbeef", **grant_overrides):
    principal = access.Principal(
        token_id=token_id,
        grant=make_grant(**grant_overrides),
        expires_utc="2099-01-01T00:00:00Z",
    )
    return context.bind(principal)


def unbind(token) -> None:
    context.unbind(token)


@pytest.fixture
def roots(tmp_path, monkeypatch):
    # Not named "programs", so redaction must follow the patched root rather than a substring of this path.
    programs = tmp_path / "corpus"
    outputs = tmp_path / "outputs"
    programs.mkdir()
    outputs.mkdir()
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs.resolve())
    monkeypatch.setattr(server, "OUTPUT_ROOT", outputs.resolve())
    return programs.resolve(), outputs.resolve()


def _write(root: Path, relative: str, content: str = "[\n]\n") -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    return path


def _all_handles(page_limit: int = 200, **kwargs) -> list[dict]:
    out: list[dict] = []
    cursor = None
    while True:
        result = server.discover_programs(limit=page_limit, cursor=cursor, **kwargs)
        out.extend(result["programs"])
        cursor = result["next_cursor"]
        if cursor is None:
            break
    return out


def test_empty_corpus_returns_a_bounded_empty_page(roots):
    result = server.discover_programs()
    assert result == {
        "schema_version": "simplwin.mcp-program-discovery/v1",
        "programs": [],
        "returned": 0,
        "total_matching": 0,
        "next_cursor": None,
    }


def test_a_query_matching_nothing_is_empty_not_an_error(roots):
    programs, _ = roots
    _write(programs, "Lobby.smw")
    result = server.discover_programs(query="no-such-program")
    assert result["programs"] == []
    assert result["total_matching"] == 0
    assert result["next_cursor"] is None


def test_entries_carry_only_a_handle_and_approved_display_metadata(roots):
    programs, _ = roots
    _write(programs, "Site/Building/Lobby.smw")
    _write(programs, "Site/Building/Lobby.sig", "{}")
    result = server.discover_programs()
    assert result["returned"] == 1
    entry = result["programs"][0]
    assert set(entry) == {"handle", "name", "size_bytes", "has_sig"}
    assert entry["name"] == "Lobby"
    assert entry["has_sig"] is True
    assert entry["handle"].startswith(server.PROGRAM_HANDLE_PREFIX)
    assert "Site" not in entry["handle"]
    assert "Building" not in entry["handle"]
    assert "Lobby" not in entry["handle"]


def test_unicode_names_round_trip_through_discovery_and_resolution(roots):
    programs, _ = roots
    _write(programs, "Café-Lobby-日本語.smw")
    result = server.discover_programs()
    assert result["returned"] == 1
    entry = result["programs"][0]
    assert entry["name"] == "Café-Lobby-日本語"
    resolved = server._resolve_program(entry["handle"])
    assert resolved["smw"].name == "Café-Lobby-日本語.smw"


def test_query_filters_by_name_case_insensitively(roots):
    programs, _ = roots
    _write(programs, "Site/LobbyMain.smw")
    _write(programs, "Site/Kitchen.smw")
    result = server.discover_programs(query="lobby")
    assert [entry["name"] for entry in result["programs"]] == ["LobbyMain"]
    assert result["total_matching"] == 1


def test_query_also_matches_the_folder_name_but_never_the_rest_of_the_path(roots):
    programs, _ = roots
    _write(programs, "Campus/Medium/Room Main.smw")
    _write(programs, "Campus/Other/Lobby.smw")
    _write(programs, "Loose.smw")
    assert [e["name"] for e in server.discover_programs(query="medium")["programs"]] == ["Room Main"]
    assert [e["name"] for e in server.discover_programs(query="room")["programs"]] == ["Room Main"]
    assert server.discover_programs(query="campus")["total_matching"] == 0
    assert server.discover_programs(query="corpus")["total_matching"] == 0


def test_same_display_name_in_two_directories_gets_distinct_handles(roots):
    programs, _ = roots
    a = _write(programs, "SiteA/Lobby.smw")
    b = _write(programs, "SiteB/Lobby.smw")
    result = server.discover_programs()
    entries = result["programs"]
    assert [entry["name"] for entry in entries] == ["Lobby", "Lobby"]
    handles = {entry["handle"] for entry in entries}
    assert len(handles) == 2

    resolved = {server._resolve_program(h)["smw"] for h in handles}
    assert resolved == {a.resolve(), b.resolve()}


def test_a_unique_display_name_carries_no_disambiguator(roots):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    entry = server.discover_programs()["programs"][0]
    assert "disambiguator" not in entry


def test_duplicate_display_names_get_distinct_deterministic_disambiguators(roots):
    programs, _ = roots
    _write(programs, "SiteA/Lobby.smw")
    _write(programs, "SiteB/Lobby.smw")
    _write(programs, "SiteC/Lobby.smw")
    entries = server.discover_programs()["programs"]
    assert len(entries) == 3
    tags = {entry["handle"]: entry["disambiguator"] for entry in entries}
    assert len(set(tags.values())) == 3
    for tag in tags.values():
        assert tag.endswith("-of-3")

    for tag in tags.values():
        assert "Site" not in tag


def test_disambiguator_is_stable_across_repeated_identical_calls(roots):
    programs, _ = roots
    _write(programs, "SiteA/Lobby.smw")
    _write(programs, "SiteB/Lobby.smw")
    first = {e["handle"]: e["disambiguator"] for e in server.discover_programs()["programs"]}
    second = {e["handle"]: e["disambiguator"] for e in server.discover_programs()["programs"]}
    assert first == second


def test_disambiguator_is_stable_across_pagination_boundaries(roots):
    programs, _ = roots
    _write(programs, "SiteA/Lobby.smw")
    _write(programs, "SiteB/Lobby.smw")
    _write(programs, "SiteC/Lobby.smw")
    _write(programs, "SiteD/Kitchen.smw")

    whole = {
        e["handle"]: e.get("disambiguator")
        for e in server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)["programs"]
    }
    paged = {}
    cursor = None
    while True:
        page = server.discover_programs(limit=1, cursor=cursor)
        for entry in page["programs"]:
            paged[entry["handle"]] = entry.get("disambiguator")
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert paged == whole


def test_disambiguator_scopes_to_the_query_filtered_matches(roots):
    programs, _ = roots
    _write(programs, "SiteA/Lobby.smw")
    _write(programs, "SiteB/Lobby.smw")
    _write(programs, "SiteC/Kitchen.smw")

    filtered = server.discover_programs(query="kitchen")["programs"]
    assert "disambiguator" not in filtered[0]

    unfiltered = server.discover_programs()["programs"]
    lobby_tags = {e["disambiguator"] for e in unfiltered if e["name"] == "Lobby"}
    assert lobby_tags == {"1-of-2", "2-of-2"}


def test_disambiguator_scopes_to_the_authorized_corpus(roots):
    programs, _ = roots
    _write(programs, "SiteA/Lobby.smw")
    _write(programs, "SiteB/Lobby.smw")

    ctx, token = bind(corpus=["SiteA"])
    try:
        entries = server.discover_programs()["programs"]
        assert len(entries) == 1
        assert "disambiguator" not in entries[0]
    finally:
        unbind(token)


def test_handle_is_stable_across_repeated_calls(roots):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    first = server.discover_programs()["programs"][0]["handle"]
    second = server.discover_programs()["programs"][0]["handle"]
    assert first == second


def test_a_moved_program_invalidates_its_old_handle(roots):
    programs, _ = roots
    original = _write(programs, "Site/Lobby.smw")
    handle = server.discover_programs()["programs"][0]["handle"]
    assert server._resolve_program(handle)["smw"] == original.resolve()

    moved = programs / "Site" / "Lobby-Renamed.smw"
    original.rename(moved)

    with pytest.raises(FileNotFoundError):
        server._resolve_program(handle)
    refreshed = server.discover_programs()["programs"][0]
    assert refreshed["handle"] != handle
    assert server._resolve_program(refreshed["handle"])["smw"] == moved.resolve()


def test_a_deleted_program_invalidates_its_handle(roots):
    programs, _ = roots
    path = _write(programs, "Site/Lobby.smw")
    handle = server.discover_programs()["programs"][0]["handle"]
    path.unlink()
    with pytest.raises(FileNotFoundError):
        server._resolve_program(handle)


def test_content_mutation_alone_leaves_the_handle_valid(roots):
    programs, _ = roots
    path = _write(programs, "Site/Lobby.smw", "[\n]\n")
    handle = server.discover_programs()["programs"][0]["handle"]
    path.write_text("[\n  mutated\n]\n", encoding="utf-8")
    assert server._resolve_program(handle)["smw"] == path.resolve()


def test_pagination_is_bounded_by_the_default_limit(roots, monkeypatch):
    programs, _ = roots
    monkeypatch.setattr(server, "DEFAULT_DISCOVERY_LIMIT", 3)
    for i in range(5):
        _write(programs, f"P{i}.smw")
    first = server.discover_programs()
    assert first["returned"] == 3
    assert first["total_matching"] == 5
    assert first["next_cursor"] is not None
    second = server.discover_programs(cursor=first["next_cursor"])
    assert second["returned"] == 2
    assert second["next_cursor"] is None


def test_limit_is_validated(roots):
    _write(roots[0], "P.smw")
    with pytest.raises(ValueError):
        server.discover_programs(limit=0)
    with pytest.raises(ValueError):
        server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT + 1)
    with pytest.raises(ValueError):
        server.discover_programs(limit=1.5)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        server.discover_programs(limit=True)  # type: ignore[arg-type]


def test_a_page_stays_under_its_byte_budget_even_with_a_large_limit(roots, monkeypatch):
    programs, _ = roots
    monkeypatch.setattr(server, "MAX_DISCOVERY_PAGE_BYTES", 400)
    for i in range(20):
        _write(programs, f"Program-{i:03d}.smw")
    result = server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)
    assert result["returned"] < 20
    assert result["next_cursor"] is not None
    assert result["returned"] >= 1
    all_entries = _all_handles(page_limit=server.MAX_DISCOVERY_LIMIT)
    assert len({entry["handle"] for entry in all_entries}) == 20


def test_pagination_across_a_1003_program_corpus_is_exhaustive_and_deterministic(roots):
    programs, _ = roots
    for i in range(1003):
        _write(programs, f"Corpus/P{i:04d}.smw")

    first_pass = _all_handles(page_limit=137)  # an awkward, non-divisor page size
    second_pass = _all_handles(page_limit=41)

    assert len(first_pass) == 1003
    handles_first = [entry["handle"] for entry in first_pass]
    handles_second = [entry["handle"] for entry in second_pass]
    assert len(set(handles_first)) == 1003, "no duplicate or dropped entries"
    assert handles_first == handles_second, "ordering does not depend on page size"

    sample = handles_first[::137]
    for handle in sample:
        assert server._resolve_program(handle)["smw"].parent.name == "Corpus"


def test_authorization_narrows_before_counting_or_paging(roots):
    programs, _ = roots
    _write(programs, "SiteA/Lobby.smw")
    _write(programs, "SiteA/Kitchen.smw")
    _write(programs, "SiteB/Lobby.smw")

    ctx, token = bind(corpus=["SiteA"])
    try:
        result = server.discover_programs()
        assert result["total_matching"] == 2
        assert {entry["name"] for entry in result["programs"]} == {"Lobby", "Kitchen"}
        filtered = server.discover_programs(query="lobby")
        assert filtered["total_matching"] == 1
    finally:
        unbind(token)


def test_a_handle_outside_the_grant_does_not_resolve_even_if_computed_directly(roots):
    programs, _ = roots
    outside = _write(programs, "SiteB/Lobby.smw")
    rel = outside.relative_to(programs).as_posix()
    handle = server._program_handle(rel)

    ctx, token = bind(corpus=["SiteA"])
    try:
        assert handle not in {
            entry["handle"] for entry in server.discover_programs()["programs"]
        }
        with pytest.raises(FileNotFoundError):
            server._resolve_program(handle)
    finally:
        unbind(token)


def test_an_unauthenticated_local_caller_sees_the_whole_corpus(roots):
    programs, _ = roots
    _write(programs, "SiteA/Lobby.smw")
    _write(programs, "SiteB/Lobby.smw")
    assert context.current() is None
    result = server.discover_programs()
    assert result["total_matching"] == 2


def test_an_unparsable_cursor_is_refused(roots):
    _write(roots[0], "P.smw")
    with pytest.raises(ValueError):
        server.discover_programs(cursor="not-a-real-cursor")
    with pytest.raises(ValueError):
        server.discover_programs(cursor="")


def test_a_tampered_cursor_is_refused(roots):
    programs, _ = roots
    for i in range(3):
        _write(programs, f"P{i}.smw")
    result = server.discover_programs(limit=1)
    cursor = result["next_cursor"]
    assert cursor is not None
    body, _, signature = cursor.rpartition(".")
    tampered = body + "." + ("0" if signature[0] != "0" else "1") + signature[1:]
    with pytest.raises(ValueError):
        server.discover_programs(limit=1, cursor=tampered)


def test_a_cursor_from_a_different_query_is_refused(roots):
    programs, _ = roots
    _write(programs, "Lobby-1.smw")
    _write(programs, "Lobby-2.smw")
    result = server.discover_programs(query="lobby", limit=1)
    cursor = result["next_cursor"]
    assert cursor is not None
    with pytest.raises(ValueError):
        server.discover_programs(query="different-query", cursor=cursor)
    resumed = server.discover_programs(query="lobby", limit=1, cursor=cursor)
    assert resumed["returned"] == 1


def test_a_cursor_from_a_different_identity_is_refused(roots):
    programs, _ = roots
    for i in range(3):
        _write(programs, f"P{i}.smw")

    ctx_a, token_a = bind(token_id="aaaaaaaa", corpus=["*"])
    try:
        cursor = server.discover_programs(limit=1)["next_cursor"]
    finally:
        unbind(token_a)
    assert cursor is not None

    ctx_b, token_b = bind(token_id="bbbbbbbb", corpus=["*"])
    try:
        with pytest.raises(ValueError):
            server.discover_programs(limit=1, cursor=cursor)
    finally:
        unbind(token_b)

    with pytest.raises(ValueError):
        server.discover_programs(limit=1, cursor=cursor)


def test_list_programs_contract_is_unchanged(roots):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    entries = server.list_programs()
    assert entries == [
        {
            "name": "Lobby",
            "smw": "Site/Lobby.smw",
            "sig": None,
            "size_bytes": 4,
        }
    ]


def test_resolve_program_still_accepts_a_legacy_raw_path(roots):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    resolved = server._resolve_program("Site/Lobby.smw")
    assert resolved["smw"] == (programs / "Site" / "Lobby.smw").resolve()


def test_a_discovered_handle_continues_seamlessly_into_describe_program(roots):
    programs, _ = roots
    shutil.copy(EXAMPLE_SMW, programs / EXAMPLE_SMW.name)
    result = server.discover_programs()
    assert result["returned"] == 1
    handle = result["programs"][0]["handle"]

    described = server.describe_program(handle)
    assert described["counts"]["signals"] == 3
    assert described["counts"]["symbols"] == 2
    assert described["path"] == handle


def test_a_raw_path_call_still_sees_its_own_relative_path(roots):
    programs, _ = roots
    shutil.copy(EXAMPLE_SMW, programs / EXAMPLE_SMW.name)
    described = server.describe_program(EXAMPLE_SMW.name)
    assert described["path"] == EXAMPLE_SMW.name


def test_a_symlink_escaping_the_root_reveals_no_foreign_metadata_and_refuses_indistinguishably(
    roots,
):
    programs, outputs = roots
    outside = outputs / "Secret.smw"
    outside.write_text("[\n  a considerably larger foreign body than any local one\n]\n", encoding="utf-8")
    link = programs / "Escape.smw"
    link.symlink_to(outside)

    handle = server._program_handle("Escape.smw")
    matching = [
        entry
        for entry in server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)[
            "programs"
        ]
        if entry["handle"] == handle
    ]
    assert matching == []

    with pytest.raises(FileNotFoundError, match="no program is registered"):
        server._resolve_program(handle)
    unknown = server._program_handle("does-not-exist.smw")
    with pytest.raises(FileNotFoundError, match="no program is registered"):
        server._resolve_program(unknown)


def test_a_symlinked_directory_escaping_the_root_hides_its_contents(roots):
    programs, outputs = roots
    outside_dir = outputs / "OutsideSite"
    outside_dir.mkdir()
    _write(outside_dir, "Lobby.smw")
    (programs / "LinkedSite").symlink_to(outside_dir)

    result = server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)
    assert result["programs"] == []
    assert result["total_matching"] == 0


def test_live_smw_stat_returns_metadata_for_a_live_entry(roots):
    programs, _ = roots
    path = _write(programs, "Live.smw", "[\n  x\n]\n")
    live = server._live_smw_stat(path)
    assert live is not None
    resolved, st = live
    assert resolved == path.resolve()
    assert st.st_size == path.stat().st_size


def test_live_smw_stat_treats_a_deleted_entry_as_vanished(roots):
    programs, _ = roots
    path = _write(programs, "Deleted.smw")
    path.unlink()
    assert server._live_smw_stat(path) is None


def test_live_smw_stat_treats_a_dangling_symlink_as_vanished(roots):
    programs, _ = roots
    link = programs / "Dangling.smw"
    link.symlink_to(programs / "nowhere.smw")
    assert server._live_smw_stat(link) is None


def test_live_smw_stat_treats_a_non_regular_replacement_as_vanished(roots):
    programs, _ = roots
    path = programs / "WasAFile.smw"
    path.mkdir()
    assert server._live_smw_stat(path) is None


def test_live_smw_stat_does_not_hide_a_permission_failure(roots, monkeypatch):
    programs, _ = roots
    path = _write(programs, "Guarded.smw")

    def denied(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "stat", denied)
    with pytest.raises(PermissionError):
        server._live_smw_stat(path)


def test_live_smw_stat_treats_an_out_of_root_symlink_as_vanished(roots):
    programs, outputs = roots
    outside = outputs / "Foreign.smw"
    outside.write_text("[\n]\n", encoding="utf-8")
    link = programs / "Escape.smw"
    link.symlink_to(outside)

    assert server._live_smw_stat(link) is None


def test_live_smw_stat_treats_a_real_symlink_loop_as_vanished(roots):
    programs, _ = roots
    loop_a = programs / "LoopA.smw"
    loop_b = programs / "LoopB.smw"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)

    assert server._live_smw_stat(loop_a) is None


def test_a_symlink_loop_entry_is_omitted_but_discovery_continues(roots):
    programs, _ = roots
    _write(programs, "Keep.smw")
    loop_a = programs / "LoopA.smw"
    loop_b = programs / "LoopB.smw"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)

    result = server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)
    assert {entry["name"] for entry in result["programs"]} == {"Keep"}

    handle = server._program_handle("LoopA.smw")
    with pytest.raises(FileNotFoundError, match="no program is registered"):
        server._resolve_program(handle)


def test_a_resolved_handle_never_re_resolves_its_path(roots, monkeypatch):
    programs, outputs = roots
    inside = _write(programs, "Real.smw")
    link = programs / "Flippable.smw"
    link.symlink_to(inside)
    handle = server._program_handle("Flippable.smw")

    outside = _write(outputs, "Foreign.smw")

    real_resolve = Path.resolve
    calls = []

    def flipping_resolve(self, *args, **kwargs):
        result = real_resolve(self, *args, **kwargs)
        if self == link:
            calls.append(result)
            if len(calls) > 1:
                return outside
        return result

    monkeypatch.setattr(Path, "resolve", flipping_resolve)

    resolved = server._resolve_program(handle)["smw"]

    assert len(calls) == 1, "a second resolve() call reopens the TOCTOU window"
    assert resolved == inside.resolve()


@pytest.mark.skipif(os.name == "nt", reason="Windows ignores a directory's permission bits")
def test_live_smw_stat_does_not_leak_the_owner_path_on_a_real_permission_failure(roots):
    programs, _ = roots
    locked = programs / "Locked"
    locked.mkdir()
    target = _write(locked, "Owner Secret Site.smw")

    os.chmod(locked, 0o444)
    try:
        with pytest.raises(PermissionError) as raised:
            server._live_smw_stat(target)
        message = str(raised.value)
        assert raised.value.filename is None
        assert str(programs) not in message
        assert "Locked" not in message
        assert "Owner Secret Site" not in message
    finally:
        os.chmod(locked, 0o755)


def test_a_dangling_symlink_entry_is_omitted_but_discovery_continues(roots):
    programs, _ = roots
    _write(programs, "Keep.smw")
    (programs / "Dangling.smw").symlink_to(programs / "nowhere.smw")

    result = server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)
    assert {entry["name"] for entry in result["programs"]} == {"Keep"}
    assert result["returned"] == 1


def test_a_program_deleted_mid_page_is_skipped_not_aborted(roots, monkeypatch):
    programs, _ = roots
    _write(programs, "Keep.smw")
    doomed = _write(programs, "Doomed.smw")

    real_stat = Path.stat
    triggered = False

    def racing_stat(self, *args, **kwargs):
        nonlocal triggered
        if self == doomed and not triggered:
            triggered = True
            doomed.unlink()
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", racing_stat)

    result = server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)
    assert {entry["name"] for entry in result["programs"]} == {"Keep"}
    assert result["returned"] == 1
    assert not doomed.exists()


def test_a_program_replaced_by_a_directory_mid_page_is_skipped(roots, monkeypatch):
    programs, _ = roots
    _write(programs, "Keep.smw")
    doomed = _write(programs, "Doomed.smw")

    real_stat = Path.stat
    triggered = False

    def racing_stat(self, *args, **kwargs):
        nonlocal triggered
        if self == doomed and not triggered:
            triggered = True
            doomed.unlink()
            doomed.mkdir()
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", racing_stat)

    result = server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)
    assert {entry["name"] for entry in result["programs"]} == {"Keep"}


def test_a_genuine_permission_failure_during_discovery_is_not_swallowed(roots, monkeypatch):
    programs, _ = roots
    guarded = _write(programs, "Guarded.smw")

    real_stat = Path.stat

    def denies_guarded(self, *args, **kwargs):
        if self == guarded:
            raise PermissionError(13, "Permission denied")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", denies_guarded)

    with pytest.raises(PermissionError):
        server.discover_programs()


@pytest.mark.skipif(os.name == "nt", reason="Windows ignores a directory's permission bits")
def test_a_genuine_permission_failure_via_discover_programs_names_no_owner_path(roots):
    programs, _ = roots
    locked = programs / "Locked"
    locked.mkdir()
    _write(locked, "Owner Secret Site.smw")

    os.chmod(locked, 0o444)
    try:
        with pytest.raises(PermissionError) as raised:
            server.discover_programs()
        message = str(raised.value)
        assert str(programs) not in message
        assert "Locked" not in message
        assert "Owner Secret Site" not in message
    finally:
        os.chmod(locked, 0o755)


@pytest.mark.skipif(os.name == "nt", reason="Windows ignores a directory's permission bits")
def test_a_genuine_permission_failure_via_a_handle_names_no_owner_path(roots):
    programs, _ = roots
    locked = programs / "Locked"
    locked.mkdir()
    _write(locked, "Owner Secret Site.smw")
    handle = server.discover_programs()["programs"][0]["handle"]

    os.chmod(locked, 0o444)
    try:
        with pytest.raises(PermissionError) as raised:
            server._resolve_program(handle)
        message = str(raised.value)
        assert raised.value.filename is None
        assert str(programs) not in message
        assert "Locked" not in message
        assert "Owner Secret Site" not in message

        with pytest.raises(PermissionError):
            server._resolve_reference(handle)
    finally:
        os.chmod(locked, 0o755)


def test_pagination_stays_bounded_and_exhaustive_when_entries_vanish_between_pages(roots):
    programs, _ = roots
    kept = [_write(programs, f"Keep-{i}.smw") for i in range(4)]
    doomed = [_write(programs, f"Gone-{i}.smw") for i in range(4)]

    first = server.discover_programs(limit=4)
    assert first["next_cursor"] is not None
    assert first["total_matching"] == 8

    for path in doomed:
        path.unlink(missing_ok=True)

    delivered = list(first["programs"])
    cursor = first["next_cursor"]
    pages = 1
    while cursor is not None:
        assert pages < 10, "pagination must terminate, not loop"
        page = server.discover_programs(limit=4, cursor=cursor)
        delivered.extend(page["programs"])
        cursor = page["next_cursor"]
        pages += 1

    # Entries deleted mid-walk may or may not appear; every surviving entry must.
    names = {entry["name"] for entry in delivered}
    assert {path.stem for path in kept} <= names
    handles = [entry["handle"] for entry in delivered]
    assert len(handles) == len(set(handles)), "no duplicate delivery"


def test_a_handle_removed_mid_resolution_gets_the_generic_refusal(roots, monkeypatch):
    programs, _ = roots
    path = _write(programs, "Site/Lobby.smw")
    handle = server.discover_programs()["programs"][0]["handle"]
    resolved = path.resolve()

    real_stat = Path.stat
    triggered = False

    def racing_stat(self, *args, **kwargs):
        nonlocal triggered
        if self == resolved and not triggered:
            triggered = True
            resolved.unlink()
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", racing_stat)

    with pytest.raises(FileNotFoundError, match="no program is registered"):
        server._resolve_program(handle)


def test_a_dangling_symlink_handle_refuses_indistinguishably_from_unknown(roots):
    programs, _ = roots
    (programs / "Dangling.smw").symlink_to(programs / "nowhere.smw")
    handle = server._program_handle("Dangling.smw")

    with pytest.raises(FileNotFoundError, match="no program is registered"):
        server._resolve_program(handle)


def test_missing_moved_dangling_and_unknown_handles_share_one_refusal_message(roots):
    programs, outputs = roots

    deleted_path = _write(programs, "Deleted.smw")
    deleted_handle = server._program_handle("Deleted.smw")
    deleted_path.unlink()

    moved_path = _write(programs, "Moved.smw")
    moved_handle = server._program_handle("Moved.smw")
    moved_path.rename(programs / "Moved-Elsewhere.smw")

    (programs / "Dangling.smw").symlink_to(programs / "nowhere.smw")
    dangling_handle = server._program_handle("Dangling.smw")

    outside = _write(outputs, "Foreign.smw")
    (programs / "Escaping.smw").symlink_to(outside)
    escaping_handle = server._program_handle("Escaping.smw")

    unknown_handle = server._program_handle("never-existed.smw")

    for handle in (
        deleted_handle,
        moved_handle,
        dangling_handle,
        escaping_handle,
        unknown_handle,
    ):
        with pytest.raises(FileNotFoundError) as raised:
            server._resolve_program(handle)
        message = str(raised.value)
        assert str(programs) not in message
        assert message == f"no program is registered under handle {handle!r}"


def test_total_matching_and_disambiguator_are_a_pre_liveness_snapshot(roots):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    (programs / "Other").mkdir()
    (programs / "Other" / "Lobby.smw").symlink_to(programs / "nowhere.smw")

    result = server.discover_programs(limit=server.MAX_DISCOVERY_LIMIT)
    assert result["total_matching"] == 2
    assert result["returned"] == 1
    live = result["programs"][0]
    assert live["name"] == "Lobby"
    assert live["disambiguator"] in {"1-of-2", "2-of-2"}


#: Both parsers fail on these and quote the absolute path they were given.
_MALFORMED_SMW = "not a real smw file at all\n"
_MALFORMED_SIG = b"not a real sig file at all"

#: Spaces and an apostrophe, which a redaction pattern stopping at whitespace or quotes would miss.
_OWNER_DIRS = ("Owner Confidential/Secret Site", "Client's Job/Sub Room")

_SMW_TOOLS = (
    lambda ref: server.describe_program(ref),
    lambda ref: server.program_semantic_identities(ref),
    lambda ref: server.find_module_instances(ref, ".*"),
    lambda ref: server.read_program(ref),
    lambda ref: server.read_symbol(ref, 1),
    lambda ref: server.program_config_report(ref),
    lambda ref: server.trace_signal(ref, "Anything"),
    lambda ref: server.device_endpoints(ref),
    lambda ref: server.get_module_pins(ref),
)

_SIG_TOOLS = (
    lambda ref: server.resolve_signal(ref, "x"),
    lambda ref: server.get_signal_map(ref),
    lambda ref: server.search_signals(ref, "x"),
)


@pytest.fixture(params=_OWNER_DIRS, ids=["space", "apostrophe"])
def owner_dir(request):
    return request.param


@pytest.fixture
def malformed_smw(roots, owner_dir):
    programs, _ = roots
    path = _write(programs, f"{owner_dir}/bad.smw", _MALFORMED_SMW)
    handle = server.discover_programs()["programs"][0]["handle"]
    return programs, path, handle, owner_dir


@pytest.fixture
def malformed_sig(roots, owner_dir):
    programs, _ = roots
    smw = _write(programs, f"{owner_dir}/bad.smw", _MALFORMED_SMW)
    smw.with_suffix(".sig").write_bytes(_MALFORMED_SIG)
    handle = server.discover_programs()["programs"][0]["handle"]
    return programs, smw, handle, owner_dir


def test_a_handle_based_smw_failure_never_names_the_owner_path(malformed_smw):
    programs, path, handle, owner_dir = malformed_smw
    for call in _SMW_TOOLS:
        with pytest.raises(Exception) as raised:
            call(handle)
        message = str(raised.value)
        assert str(programs) not in message, call
        for component in owner_dir.split("/"):
            assert component not in message, call


def test_a_raw_path_smw_failure_still_names_the_path(malformed_smw):
    programs, path, handle, owner_dir = malformed_smw
    rel = str(path.relative_to(programs))
    with pytest.raises(Exception) as raised:
        server.describe_program(rel)
    # The diagnostic quotes the path, which doubles a Windows separator.
    assert repr(str(programs))[1:-1] in str(raised.value)


def test_a_handle_based_sig_failure_never_names_the_owner_path(malformed_sig):
    programs, path, handle, owner_dir = malformed_sig
    for call in _SIG_TOOLS:
        with pytest.raises(Exception) as raised:
            call(handle)
        message = str(raised.value)
        assert str(programs) not in message, call
        for component in owner_dir.split("/"):
            assert component not in message, call


def test_a_raw_path_sig_failure_still_names_the_path(malformed_sig):
    programs, path, handle, owner_dir = malformed_sig
    rel = str(path.relative_to(programs))
    with pytest.raises(Exception) as raised:
        server.resolve_signal(rel, "x")
    assert str(programs) in str(raised.value)


def test_redact_owner_paths_strips_the_given_paths_verbatim_and_reprd(roots, owner_dir):
    programs, _ = roots
    owner_path = programs / owner_dir / "bad.smw"
    message = f"cannot parse bad.smw: {owner_path!r}: bad header at offset 4"
    redacted = server._redact_owner_paths(message, str(owner_path))
    assert str(owner_path) not in redacted
    for component in owner_dir.split("/"):
        assert component not in redacted
    assert "cannot parse bad.smw" in redacted
    assert "bad header at offset 4" in redacted


def test_extract_owner_paths_finds_paths_under_the_configured_root(roots):
    programs, _ = roots
    owner_path = programs / "Owner Confidential" / "bad.smw"
    found = server._extract_owner_paths(
        "not a path", str(owner_path), {"nested": owner_path}, [owner_path]
    )
    assert found.count(str(owner_path)) == 3


def test_diagnose_preserves_exception_type_and_redacts_for_a_handle(roots, owner_dir):
    programs, _ = roots
    owner_path = programs / owner_dir / "bad.smw"

    def boom(path):
        raise ValueError(f"{path!r}: framing error")

    with pytest.raises(ValueError) as raised:
        server._diagnose(True, boom, owner_path)
    message = str(raised.value)
    assert str(owner_path) not in message
    for component in owner_dir.split("/"):
        assert component not in message

    with pytest.raises(ValueError) as raised:
        server._diagnose(False, boom, owner_path)
    assert owner_path.as_posix() in str(raised.value)


def test_diagnose_never_reconstructs_an_access_denied(roots):
    def boom():
        raise access.AccessDenied(
            "MCPA-TARGET-NOT-GRANTED",
            "the requested host is outside this identity's authorized targets",
        )

    for is_handle in (True, False):
        with pytest.raises(access.AccessDenied) as raised:
            server._diagnose(is_handle, boom)
        assert raised.value.reason == "MCPA-TARGET-NOT-GRANTED"
        assert raised.value.detail == (
            "the requested host is outside this identity's authorized targets"
        )


import base64  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import random  # noqa: E402
import time  # noqa: E402

from mcp_server.access import binding as binding_mod  # noqa: E402
from mcp_server.access import identity as identity_mod  # noqa: E402
from mcp_server.access.errors import AccessContractError  # noqa: E402


@pytest.fixture(autouse=True)
def _restore_discovery_identity(monkeypatch):
    """`_install_access` sets process-wide identity state; no test may leak it."""

    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", server._DISCOVERY_IDENTITY)
    monkeypatch.setattr(
        server,
        "_DISCOVERY_IDENTITY_MUST_BE_DURABLE",
        server._DISCOVERY_IDENTITY_MUST_BE_DURABLE,
    )
    for name in (identity_mod.ENV_IDENTITY, identity_mod.ENV_MIN_GENERATION):
        monkeypatch.delenv(name, raising=False)


def _shuffled_names(seed: int, count: int) -> list[str]:
    """Shuffled because a rotation defect depends on where an old marker lands in the new ordering."""

    names = [f"P{index:04d}" for index in range(count)]
    random.Random(seed).shuffle(names)
    return names


def _identity_state(tmp_path: Path, seed: str = "primary", *, generation: int = 7) -> Path:
    secret = base64.urlsafe_b64encode(
        hashlib.sha256(f"simplwin-discovery-test/{seed}".encode("utf-8")).digest()
    ).decode("ascii").rstrip("=")
    path = tmp_path / f"identity-{seed}.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": identity_mod.IDENTITY_SCHEMA,
                "generation": generation,
                "active": f"k{generation}",
                "keys": {
                    f"k{generation}": {
                        "status": "active",
                        "generation": generation,
                        "secret_base64": secret,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    os.chmod(path, 0o600)
    return path


def _authenticated_env(tmp_path: Path, monkeypatch) -> None:
    store = tmp_path / "grants.json"
    store.write_text(
        json.dumps({"schema_version": "simplwin.mcp-access-store/v1", "tokens": {}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_MODE", "authenticated")
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_TOKENS", str(store))
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_AUDIT", str(tmp_path / "audit.jsonl"))
    monkeypatch.delenv(identity_mod.ENV_IDENTITY, raising=False)
    monkeypatch.delenv(identity_mod.ENV_MIN_GENERATION, raising=False)
    # `install` would attach an AccessGuard to the module-global server for every later test.
    monkeypatch.setattr(binding_mod, "install", lambda *args, **kwargs: None)


def test_authenticated_startup_without_durable_identity_refuses(tmp_path, monkeypatch):
    _authenticated_env(tmp_path, monkeypatch)

    with pytest.raises(AccessContractError) as excinfo:
        server._install_access("0.0.0.0")
    assert str(excinfo.value).startswith(identity_mod.NOT_CONFIGURED)


def test_authenticated_startup_with_durable_identity_establishes_it(tmp_path, monkeypatch):
    _authenticated_env(tmp_path, monkeypatch)
    monkeypatch.setenv(identity_mod.ENV_IDENTITY, str(_identity_state(tmp_path)))
    monkeypatch.setenv(identity_mod.ENV_MIN_GENERATION, "7")

    assert server._install_access("0.0.0.0") == access.AUTHENTICATED
    assert server._discovery_identity().durable is True
    assert server._DISCOVERY_IDENTITY_MUST_BE_DURABLE is True


def test_authenticated_startup_refuses_rolled_back_identity(tmp_path, monkeypatch):
    _authenticated_env(tmp_path, monkeypatch)
    monkeypatch.setenv(identity_mod.ENV_IDENTITY, str(_identity_state(tmp_path)))
    monkeypatch.setenv(identity_mod.ENV_MIN_GENERATION, "8")

    with pytest.raises(AccessContractError) as excinfo:
        server._install_access("0.0.0.0")
    assert str(excinfo.value).startswith(identity_mod.ROLLBACK)


def test_local_only_startup_keeps_the_development_posture(tmp_path, monkeypatch):
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_MODE", "local-only")
    for name in (
        "SIMPLWIN_MCP_ACCESS_TOKENS",
        "SIMPLWIN_MCP_ACCESS_AUDIENCE",
        "SIMPLWIN_MCP_ACCESS_AUDIT",
        identity_mod.ENV_IDENTITY,
        identity_mod.ENV_MIN_GENERATION,
    ):
        monkeypatch.delenv(name, raising=False)

    assert server._install_access("127.0.0.1") == access.LOCAL_ONLY
    assert server._discovery_identity().mode == identity_mod.DEVELOPMENT
    assert server._DISCOVERY_IDENTITY_MUST_BE_DURABLE is False


def test_local_only_startup_still_refuses_broken_configured_identity(tmp_path, monkeypatch):
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_MODE", "local-only")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    os.chmod(broken, 0o600)
    monkeypatch.setenv(identity_mod.ENV_IDENTITY, str(broken))
    monkeypatch.setenv(identity_mod.ENV_MIN_GENERATION, "1")

    with pytest.raises(AccessContractError) as excinfo:
        server._install_access("127.0.0.1")
    assert str(excinfo.value).startswith(identity_mod.MALFORMED)


def test_a_required_durable_runtime_refuses_a_development_identity_at_use(monkeypatch):
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", identity_mod.development_identity())
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY_MUST_BE_DURABLE", True)

    with pytest.raises(AccessContractError) as excinfo:
        server._program_handle("Site/Lobby.smw")
    assert str(excinfo.value).startswith(identity_mod.NOT_DURABLE)


def _use_identity(monkeypatch, path: Path, *, min_generation: int = 1) -> None:
    """Point the server at one key state, the way a restart would."""

    monkeypatch.setattr(
        server,
        "_DISCOVERY_IDENTITY",
        identity_mod.load_state(path, min_generation=min_generation),
    )
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY_MUST_BE_DURABLE", True)


def test_a_handle_survives_a_restart_under_durable_identity(roots, tmp_path, monkeypatch):
    programs, _ = roots
    original = _write(programs, "Site/Lobby.smw")
    state = _identity_state(tmp_path)

    _use_identity(monkeypatch, state)
    handle = server.discover_programs()["programs"][0]["handle"]

    _use_identity(monkeypatch, state)
    assert server.discover_programs()["programs"][0]["handle"] == handle
    assert server._resolve_program(handle)["smw"] == original.resolve()


def test_a_cursor_survives_a_restart_under_durable_identity(roots, tmp_path, monkeypatch):
    programs, _ = roots
    for index in range(3):
        _write(programs, f"P{index}.smw")
    state = _identity_state(tmp_path)

    _use_identity(monkeypatch, state)
    first = server.discover_programs(limit=1)
    cursor = first["next_cursor"]
    assert cursor is not None

    _use_identity(monkeypatch, state)
    resumed = server.discover_programs(limit=1, cursor=cursor)

    assert resumed["returned"] == 1
    assert resumed["programs"][0]["handle"] != first["programs"][0]["handle"]


def test_a_handle_from_another_installation_does_not_resolve(roots, tmp_path, monkeypatch):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")

    _use_identity(monkeypatch, _identity_state(tmp_path, "elsewhere"))
    foreign = server.discover_programs()["programs"][0]["handle"]

    _use_identity(monkeypatch, _identity_state(tmp_path, "here"))
    assert server.discover_programs()["programs"][0]["handle"] != foreign
    with pytest.raises(FileNotFoundError):
        server._resolve_program(foreign)


def test_a_handle_minted_before_rotation_resolves_during_grace(roots, tmp_path, monkeypatch):
    programs, _ = roots
    original = _write(programs, "Site/Lobby.smw")

    _use_identity(monkeypatch, _identity_state(tmp_path, "gen7", generation=7))
    before = server.discover_programs()["programs"][0]["handle"]

    _use_identity(monkeypatch, _rotated_state(tmp_path), min_generation=7)
    assert server.discover_programs()["programs"][0]["handle"] != before
    assert server._resolve_program(before)["smw"] == original.resolve()

    _use_identity(monkeypatch, _identity_state(tmp_path, "gen8", generation=8), min_generation=8)
    with pytest.raises(FileNotFoundError):
        server._resolve_program(before)


def test_an_expired_cursor_is_refused_by_discover_programs(roots, tmp_path, monkeypatch):
    programs, _ = roots
    for index in range(3):
        _write(programs, f"P{index}.smw")
    _use_identity(monkeypatch, _identity_state(tmp_path))

    stale = server._discovery_identity().mint_cursor(
        after=server._program_handle("P0.smw"),
        query="",
        scope=server._discovery_scope(),
        now=time.time() - identity_mod.CURSOR_MAX_AGE_SECONDS - 60,
    )

    with pytest.raises(ValueError) as excinfo:
        server.discover_programs(limit=1, cursor=stale)
    assert identity_mod.CURSOR_EXPIRED in str(excinfo.value)


def _rotated_state(tmp_path: Path, *, retiring: bool = True) -> Path:
    old = json.loads(_identity_state(tmp_path, "gen7", generation=7).read_text("utf-8"))
    new = json.loads(_identity_state(tmp_path, "gen8", generation=8).read_text("utf-8"))
    if retiring:
        new["keys"]["k7"] = dict(old["keys"]["k7"], status="retiring")
    path = tmp_path / f"rotated-{'grace' if retiring else 'retired'}.json"
    path.write_text(json.dumps(new), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _walk(limit: int, *, pages: int | None = None, cursor: str | None = None):
    """Returns (handles in order, last cursor), stopping after `pages` pages when given."""

    seen: list[str] = []
    drawn = 0
    while True:
        page = server.discover_programs(limit=limit, cursor=cursor)
        seen.extend(entry["handle"] for entry in page["programs"])
        cursor = page["next_cursor"]
        drawn += 1
        if cursor is None or (pages is not None and drawn >= pages):
            break
    return seen, cursor


@pytest.mark.parametrize(
    "seed,corpus,limit,pages_before",
    [
        (1, 20, 5, 1),
        (2, 20, 3, 2),
        (3, 37, 7, 1),
        (4, 37, 4, 3),
        (5, 50, 10, 2),
        (6, 50, 1, 4),
        (7, 13, 2, 5),
        (8, 13, 6, 1),
        (9, 64, 9, 3),
        (10, 64, 16, 1),
        (11, 8, 3, 1),
        (12, 101, 25, 2),
    ],
)
def test_a_rotation_mid_pagination_delivers_every_program_exactly_once(
    roots, tmp_path, monkeypatch, seed, corpus, limit, pages_before
):
    programs, _ = roots
    names = _shuffled_names(seed, corpus)
    for name in names:
        _write(programs, f"{name}.smw")

    _use_identity(monkeypatch, _identity_state(tmp_path, "gen7", generation=7))
    before, cursor = _walk(limit, pages=pages_before)
    assert cursor is not None, "the walk must still be mid-pagination"

    _use_identity(monkeypatch, _rotated_state(tmp_path), min_generation=7)
    after, final = _walk(limit, cursor=cursor)

    assert final is None
    delivered = before + after
    assert len(delivered) == len(set(delivered)), "a program was delivered twice"
    assert len(delivered) == corpus, "a program was never delivered"


def test_a_grace_resumed_walk_keeps_the_ordering_its_own_key_mints(
    roots, tmp_path, monkeypatch
):
    programs, _ = roots
    for name in _shuffled_names(21, 24):
        _write(programs, f"{name}.smw")

    _use_identity(monkeypatch, _identity_state(tmp_path, "gen7", generation=7))
    complete, _ = _walk(200)
    before, cursor = _walk(6, pages=1)

    _use_identity(monkeypatch, _rotated_state(tmp_path), min_generation=7)
    resumed, _ = _walk(6, cursor=cursor)

    assert before + resumed == complete
    for handle in resumed:
        assert server._resolve_program(handle)["smw"].exists()


def test_a_walk_resumed_after_its_key_is_retired_refuses_rather_than_reinterpreting(
    roots, tmp_path, monkeypatch
):
    programs, _ = roots
    for name in _shuffled_names(22, 20):
        _write(programs, f"{name}.smw")

    _use_identity(monkeypatch, _identity_state(tmp_path, "gen7", generation=7))
    _before, cursor = _walk(5, pages=1)
    assert cursor is not None

    _use_identity(
        monkeypatch, _identity_state(tmp_path, "gen8", generation=8), min_generation=8
    )
    with pytest.raises(ValueError) as excinfo:
        server.discover_programs(limit=5, cursor=cursor)
    assert identity_mod.CURSOR_UNVERIFIED in str(excinfo.value)


def test_a_fresh_walk_after_rotation_uses_the_new_active_key(roots, tmp_path, monkeypatch):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")

    _use_identity(monkeypatch, _identity_state(tmp_path, "gen7", generation=7))
    old = server.discover_programs()["programs"][0]["handle"]

    _use_identity(monkeypatch, _rotated_state(tmp_path), min_generation=7)
    fresh = server.discover_programs()["programs"][0]["handle"]
    deployment = server._discovery_identity()

    assert fresh != old
    assert fresh == deployment.handle_under(deployment.active, "Site/Lobby.smw")


def test_the_development_posture_keeps_handles_stable_across_a_restart(roots, monkeypatch):
    programs, _ = roots
    _write(programs, "Site/Lobby.smw")
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", identity_mod.development_identity())
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY_MUST_BE_DURABLE", False)
    handle = server.discover_programs()["programs"][0]["handle"]

    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", identity_mod.development_identity())
    assert server.discover_programs()["programs"][0]["handle"] == handle


def test_no_discovery_response_carries_key_material(roots, tmp_path, monkeypatch):
    programs, _ = roots
    for index in range(3):
        _write(programs, f"P{index}.smw")
    state = _identity_state(tmp_path)
    _use_identity(monkeypatch, state)
    deployment = server._discovery_identity()

    payload = json.dumps(server.discover_programs(limit=1))

    assert deployment.active.handle_key.hex() not in payload
    assert deployment.active.cursor_key.hex() not in payload
    assert json.loads(state.read_text("utf-8"))["keys"]["k7"]["secret_base64"] not in payload


def test_a_non_loopback_local_only_bind_refuses_startup(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_MODE", "local-only")
    for name in (
        "SIMPLWIN_MCP_ACCESS_TOKENS",
        "SIMPLWIN_MCP_ACCESS_AUDIENCE",
        "SIMPLWIN_MCP_ACCESS_AUDIT",
    ):
        monkeypatch.delenv(name, raising=False)

    with pytest.raises(AccessContractError, match="MCPA-ACCESS-NOT-CONFIGURED"):
        server._install_access("0.0.0.0")


def test_a_loopback_bind_says_nothing_extra(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SIMPLWIN_MCP_ACCESS_MODE", "local-only")
    for name in (
        "SIMPLWIN_MCP_ACCESS_TOKENS",
        "SIMPLWIN_MCP_ACCESS_AUDIENCE",
        "SIMPLWIN_MCP_ACCESS_AUDIT",
    ):
        monkeypatch.delenv(name, raising=False)

    assert server._install_access("127.0.0.1") == access.LOCAL_ONLY
    assert capsys.readouterr().err == ""


def test_refusals_that_strand_a_reader_name_the_next_step(roots) -> None:
    programs, _ = roots
    _write(programs, "site/medium/Room Main.smw")
    found = server.discover_programs(query="site")
    assert found["total_matching"] == 0 and "without query" in found["next"]
    handle = server.discover_programs(query="Room Main")["programs"][0]["handle"]
    assert "next" not in server.discover_programs(query="Room Main")
    with pytest.raises(FileNotFoundError, match="put the program's compiled .sig beside its .smw"):
        server.search_signals(handle, "Mute")
    with pytest.raises(FileNotFoundError, match="use trace_signal"):
        server.resolve_signal(handle, "Mute")
    with pytest.raises(ValueError, match="use one of summary, symbols, module_instances, inputs, outputs, parameters"):
        server.program_inspection_page(handle, section="signals")
