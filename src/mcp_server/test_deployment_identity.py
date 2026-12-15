from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from simplwin_fsio import write_atomic
from mcp_server.access import identity
from mcp_server.access.errors import AccessContractError

ROOT = Path(__file__).resolve().parents[2]
PINNED_NOW = 1_700_000_000.0
SCOPE = "swm_aaaaaaaa"
QUERY = "lobby"


def published_secret(seed: str) -> str:
    """32 bytes of published, high-distinct-byte test material, base64url."""

    raw = hashlib.sha256(f"simplwin-identity-test/{seed}".encode("utf-8")).digest()
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def key_entry(seed: str, generation: int, status: str = "active") -> dict:
    entry: dict = {"status": status, "generation": generation}
    if status != "retired":
        entry["secret_base64"] = published_secret(seed)
    return entry


def document(**overrides) -> dict:
    fields = {
        "schema_version": identity.IDENTITY_SCHEMA,
        "generation": 7,
        "active": "k7",
        "keys": {"k7": key_entry("k7", 7)},
    }
    fields.update(overrides)
    return fields


def write_state(tmp_path: Path, doc, *, name: str = "identity.json", mode: int = 0o600) -> Path:
    path = tmp_path / name
    write_atomic(path, (doc if isinstance(doc, str) else json.dumps(doc, indent=2)).encode())
    if mode != 0o600:
        path.chmod(mode)
    return path


def load(tmp_path: Path, doc, *, min_generation: int = 1, **kwargs):
    return identity.load_state(
        write_state(tmp_path, doc, **kwargs), min_generation=min_generation
    )


def refusal(excinfo) -> str:
    return str(excinfo.value).split(":", 1)[0]


def env(path: Path | None, floor: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if path is not None:
        out[identity.ENV_IDENTITY] = str(path)
    if floor is not None:
        out[identity.ENV_MIN_GENERATION] = floor
    return out


def test_a_well_formed_single_key_state_resolves_durable(tmp_path):
    resolved = load(tmp_path, document())

    assert resolved.mode == identity.DURABLE
    assert resolved.durable is True
    assert resolved.generation == 7
    assert [key.key_id for key in resolved.keys] == ["k7"]


def test_absent_key_state_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        identity.load_state(tmp_path / "missing.json", min_generation=1)
    assert refusal(excinfo) == identity.ABSENT


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_key_state_readable_beyond_its_owner_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(), mode=0o644)
    assert refusal(excinfo) == identity.PERMISSIVE_MODE


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_group_readable_key_state_is_refused_too(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(), mode=0o640)
    assert refusal(excinfo) == identity.PERMISSIVE_MODE


def test_oversize_key_state_is_refused_without_being_parsed(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, "x" * (identity.MAX_STATE_BYTES + 1))
    assert refusal(excinfo) == identity.OVERSIZE


def test_key_state_that_is_not_json_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, "{not json")
    assert refusal(excinfo) == identity.MALFORMED


def test_key_state_that_is_not_an_object_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, "[]")
    assert refusal(excinfo) == identity.MALFORMED


def test_a_foreign_schema_version_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(schema_version="simplwin.mcp-discovery-identity/v2"))
    assert refusal(excinfo) == identity.MALFORMED


def test_an_unexpected_top_level_field_is_refused(tmp_path):
    doc = document()
    doc["min_generation"] = 1
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.UNEXPECTED_FIELD


def test_an_unexpected_per_key_field_is_refused(tmp_path):
    doc = document()
    doc["keys"]["k7"]["comment"] = "rotated by hand"
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.UNEXPECTED_FIELD


def test_a_key_id_outside_the_permitted_alphabet_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(active="k 7", keys={"k 7": key_entry("k7", 7)}))
    assert refusal(excinfo) == identity.BAD_KEY_ID


def test_state_with_no_active_key_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(keys={"k7": key_entry("k7", 7, status="retiring")}))
    assert refusal(excinfo) == identity.NO_ACTIVE_KEY


def test_two_active_keys_are_ambiguous_and_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(
            tmp_path,
            document(keys={"k7": key_entry("k7", 7), "k6": key_entry("k6", 6)}),
        )
    assert refusal(excinfo) == identity.AMBIGUOUS_ACTIVE_KEY


def test_active_pointer_disagreeing_with_the_declared_status_is_refused(tmp_path):
    doc = document(
        active="k6",
        keys={"k7": key_entry("k7", 7), "k6": key_entry("k6", 6, status="retiring")},
    )
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.AMBIGUOUS_ACTIVE_KEY


def test_an_unknown_status_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(keys={"k7": key_entry("k7", 7, status="primary")}))
    assert refusal(excinfo) == identity.UNKNOWN_STATUS


def test_a_retired_key_still_holding_secret_material_is_refused(tmp_path):
    retired = key_entry("k5", 5, status="retired")
    retired["secret_base64"] = published_secret("k5")
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(keys={"k7": key_entry("k7", 7), "k5": retired}))
    assert refusal(excinfo) == identity.RETIRED_SECRET


def test_a_retired_key_without_material_is_a_record_and_never_accepted(tmp_path):
    resolved = load(
        tmp_path,
        document(keys={"k7": key_entry("k7", 7), "k5": key_entry("k5", 5, "retired")}),
    )

    assert [key.key_id for key in resolved.keys] == ["k7"]


def test_a_grace_set_wider_than_the_bound_is_refused(tmp_path):
    keys = {"k7": key_entry("k7", 7)}
    for generation in (6, 5, 4):
        keys[f"k{generation}"] = key_entry(f"k{generation}", generation, "retiring")
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(keys=keys))
    assert refusal(excinfo) == identity.GRACE_TOO_WIDE


def test_more_entries_than_the_state_bound_are_refused(tmp_path):
    keys = {"k99": key_entry("k99", 99)}
    for generation in range(1, identity.MAX_STATE_KEYS + 1):
        keys[f"k{generation}"] = key_entry(f"k{generation}", generation, "retired")
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(generation=99, active="k99", keys=keys))
    assert refusal(excinfo) == identity.GRACE_TOO_WIDE


def test_two_keys_declaring_the_same_generation_are_refused(tmp_path):
    doc = document(
        keys={"k7": key_entry("k7", 7), "k7b": key_entry("k7b", 7, "retiring")}
    )
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.BAD_GENERATION


def test_a_state_generation_disagreeing_with_its_active_key_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(generation=8))
    assert refusal(excinfo) == identity.BAD_GENERATION


def test_a_retiring_key_newer_than_the_active_one_is_refused(tmp_path):
    doc = document(
        keys={"k7": key_entry("k7", 7), "k9": key_entry("k9", 9, "retiring")}
    )
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.BAD_GENERATION


@pytest.mark.parametrize("generation", [0, -1, "7", 7.0, True, None])
def test_a_generation_that_is_not_a_positive_integer_is_refused(tmp_path, generation):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(generation=generation))
    assert refusal(excinfo) == identity.BAD_GENERATION


def test_secret_material_shorter_than_the_floor_is_refused(tmp_path):
    doc = document()
    doc["keys"]["k7"]["secret_base64"] = base64.urlsafe_b64encode(
        os.urandom(identity.MIN_SECRET_BYTES - 1)
    ).decode("ascii")
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.WEAK_SECRET


def test_low_entropy_secret_material_is_refused(tmp_path):
    doc = document()
    doc["keys"]["k7"]["secret_base64"] = base64.urlsafe_b64encode(
        bytes(identity.MIN_SECRET_BYTES)
    ).decode("ascii")
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.WEAK_SECRET


def test_a_repeated_pattern_passphrase_is_refused(tmp_path):
    doc = document()
    doc["keys"]["k7"]["secret_base64"] = base64.urlsafe_b64encode(
        b"changeme" * 8
    ).decode("ascii")
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.WEAK_SECRET


def test_missing_secret_material_is_refused(tmp_path):
    doc = document()
    del doc["keys"]["k7"]["secret_base64"]
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.WEAK_SECRET


def test_secret_material_that_is_not_base64_is_refused_not_silently_truncated(tmp_path):
    doc = document()
    doc["keys"]["k7"]["secret_base64"] = published_secret("k7")[:-4] + "!!!!"
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.MALFORMED


def test_two_keys_sharing_secret_material_are_refused(tmp_path):
    doc = document(
        keys={"k7": key_entry("k7", 7), "k6": key_entry("k7", 6, "retiring")}
    )
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)
    assert refusal(excinfo) == identity.DUPLICATE_SECRET


def test_key_state_below_the_anti_rollback_floor_is_refused(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, document(), min_generation=8)
    assert refusal(excinfo) == identity.ROLLBACK


def test_a_retiring_key_below_the_floor_cannot_be_resurrected(tmp_path):
    doc = document(
        keys={"k7": key_entry("k7", 7), "k5": key_entry("k5", 5, "retiring")}
    )
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc, min_generation=6)
    assert refusal(excinfo) == identity.ROLLBACK


def test_the_floor_admits_exactly_the_generations_at_or_above_it(tmp_path):
    doc = document(
        keys={"k7": key_entry("k7", 7), "k6": key_entry("k6", 6, "retiring")}
    )
    resolved = load(tmp_path, doc, min_generation=6)

    assert [key.generation for key in resolved.keys] == [7, 6]
    assert resolved.min_generation == 6


def test_authenticated_startup_without_configured_state_refuses(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        identity.resolve({}, require_durable=True)
    assert refusal(excinfo) == identity.NOT_CONFIGURED


def test_unconfigured_development_startup_gets_the_development_posture():
    resolved = identity.resolve({}, require_durable=False)

    assert resolved.mode == identity.DEVELOPMENT
    assert resolved.durable is False


def test_configured_state_requires_the_anti_rollback_floor(tmp_path):
    path = write_state(tmp_path, document())
    with pytest.raises(AccessContractError) as excinfo:
        identity.resolve(env(path, None), require_durable=False)
    assert refusal(excinfo) == identity.NOT_CONFIGURED


def test_a_floor_without_configured_state_is_ambiguous_and_refused():
    with pytest.raises(AccessContractError) as excinfo:
        identity.resolve(env(None, "7"), require_durable=False)
    assert refusal(excinfo) == identity.NOT_CONFIGURED


@pytest.mark.parametrize("floor", ["0", "-1", "seven", "1.0", "007", " ", "1 2"])
def test_a_floor_that_is_not_a_positive_integer_is_refused(tmp_path, floor):
    path = write_state(tmp_path, document())
    with pytest.raises(AccessContractError) as excinfo:
        identity.resolve(env(path, floor), require_durable=False)
    assert refusal(excinfo) in (identity.BAD_MIN_GENERATION, identity.NOT_CONFIGURED)


def test_broken_configured_state_refuses_even_when_durability_is_not_required(tmp_path):
    path = write_state(tmp_path, "{not json")
    with pytest.raises(AccessContractError) as excinfo:
        identity.resolve(env(path, "1"), require_durable=False)
    assert refusal(excinfo) == identity.MALFORMED


def test_rolled_back_state_refuses_before_anything_is_served(tmp_path):
    path = write_state(tmp_path, document())
    with pytest.raises(AccessContractError) as excinfo:
        identity.resolve(env(path, "8"), require_durable=True)
    assert refusal(excinfo) == identity.ROLLBACK


def test_the_development_posture_is_refused_where_durability_is_required():
    with pytest.raises(AccessContractError) as excinfo:
        identity.require_durable(identity.development_identity())
    assert refusal(excinfo) == identity.NOT_DURABLE


def test_a_durable_posture_passes_the_durability_requirement(tmp_path):
    path = write_state(tmp_path, document())
    resolved = identity.resolve(env(path, "7"), require_durable=True)

    assert identity.require_durable(resolved) is resolved


def test_a_handle_has_the_frozen_wire_shape(tmp_path):
    handle = load(tmp_path, document()).program_handle("Site/Lobby.smw")

    assert handle.startswith(identity.PROGRAM_HANDLE_PREFIX)
    assert identity.is_program_handle(handle)
    assert len(handle) == len(identity.PROGRAM_HANDLE_PREFIX) + identity.PROGRAM_HANDLE_HEX


@pytest.mark.parametrize(
    "text",
    [
        "prg_",
        "prg_0123456789abcdef",
        "prg_" + "0" * 33,
        "prg_" + "A" * 32,
        "prg_" + "g" * 32,
        "Site/Lobby.smw",
        "PRG_" + "0" * 32,
        "",
    ],
)
def test_a_non_handle_is_not_mistaken_for_one(text):
    assert identity.is_program_handle(text) is False


def test_two_loads_of_one_state_mint_the_same_handle(tmp_path):
    path = write_state(tmp_path, document())
    first = identity.load_state(path, min_generation=1)
    second = identity.load_state(path, min_generation=1)

    assert first.program_handle("Site/Lobby.smw") == second.program_handle("Site/Lobby.smw")
    assert second.accepts_program_handle(
        first.program_handle("Site/Lobby.smw"), "Site/Lobby.smw"
    )


def test_two_installations_mint_unrelated_handles_for_the_same_path(tmp_path):
    here = load(tmp_path, document(), name="a.json")
    there = load(
        tmp_path,
        document(keys={"k7": key_entry("other-installation", 7)}),
        name="b.json",
    )

    assert here.program_handle("Site/Lobby.smw") != there.program_handle("Site/Lobby.smw")
    assert not there.accepts_program_handle(
        here.program_handle("Site/Lobby.smw"), "Site/Lobby.smw"
    )


def test_a_guessed_relative_path_cannot_be_confirmed_without_the_secret(tmp_path):
    resolved = load(tmp_path, document())
    handle = resolved.program_handle("Site/Lobby.smw")
    guesses = {
        hashlib.sha256(b"simplwin.mcp-program-handle/v1\x00Site/Lobby.smw").hexdigest()[:32],
        hashlib.sha256(b"simplwin.mcp-program-handle/v2\x00Site/Lobby.smw").hexdigest()[:32],
        hashlib.sha256(b"Site/Lobby.smw").hexdigest()[:32],
    }

    assert handle.removeprefix(identity.PROGRAM_HANDLE_PREFIX) not in guesses


def test_a_handle_names_one_path_only(tmp_path):
    resolved = load(tmp_path, document())
    handle = resolved.program_handle("Site/Lobby.smw")

    assert resolved.accepts_program_handle(handle, "Site/Lobby.smw")
    assert not resolved.accepts_program_handle(handle, "Site/Lobby-2.smw")
    assert not resolved.accepts_program_handle(handle, "Other/Site/Lobby.smw")


def test_the_development_posture_mints_its_own_distinct_handles(tmp_path):
    durable = load(tmp_path, document())
    development = identity.development_identity()

    assert development.program_handle("Site/Lobby.smw") != durable.program_handle(
        "Site/Lobby.smw"
    )
    assert development.program_handle("Site/Lobby.smw") == (
        identity.development_identity().program_handle("Site/Lobby.smw")
    )


def rotated(tmp_path: Path, *, min_generation: int = 7) -> tuple:
    """`(before, after)` -- one deployment either side of one rotation."""

    before = load(tmp_path, document(), name="before.json", min_generation=7)
    after = load(
        tmp_path,
        document(
            generation=8,
            active="k8",
            keys={"k8": key_entry("k8", 8), "k7": key_entry("k7", 7, "retiring")},
        ),
        name="after.json",
        min_generation=min_generation,
    )
    return before, after


def test_rotation_mints_under_the_new_key(tmp_path):
    before, after = rotated(tmp_path)

    assert after.active.key_id == "k8"
    assert after.program_handle("Site/Lobby.smw") != before.program_handle("Site/Lobby.smw")


def test_a_handle_minted_before_rotation_still_resolves_during_grace(tmp_path):
    before, after = rotated(tmp_path)

    assert after.accepts_program_handle(
        before.program_handle("Site/Lobby.smw"), "Site/Lobby.smw"
    )


def test_a_handle_minted_before_rotation_stops_resolving_once_retired(tmp_path):
    before, _ = rotated(tmp_path)
    retired = load(
        tmp_path,
        document(
            generation=8,
            active="k8",
            keys={"k8": key_entry("k8", 8), "k7": key_entry("k7", 7, "retired")},
        ),
        name="retired.json",
        min_generation=8,
    )

    assert not retired.accepts_program_handle(
        before.program_handle("Site/Lobby.smw"), "Site/Lobby.smw"
    )


def test_a_cursor_minted_before_rotation_is_accepted_during_grace(tmp_path):
    before, after = rotated(tmp_path)
    cursor = before.mint_cursor(
        after=before.program_handle("Site/Lobby.smw"),
        query=QUERY,
        scope=SCOPE,
        now=PINNED_NOW,
    )

    assert opened(after, cursor) == before.program_handle("Site/Lobby.smw")


def test_a_cursor_minted_before_rotation_is_refused_once_retired(tmp_path):
    before, _ = rotated(tmp_path)
    retired = load(
        tmp_path,
        document(generation=8, active="k8", keys={"k8": key_entry("k8", 8)}),
        name="retired.json",
        min_generation=8,
    )
    cursor = before.mint_cursor(
        after=before.program_handle("Site/Lobby.smw"),
        query=QUERY,
        scope=SCOPE,
        now=PINNED_NOW,
    )

    with pytest.raises(identity.CursorRefused) as excinfo:
        retired.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_UNVERIFIED


def test_a_cursor_minted_after_rotation_is_refused_by_the_pre_rotation_state(tmp_path):
    before, after = rotated(tmp_path)
    cursor = after.mint_cursor(
        after=after.program_handle("Site/Lobby.smw"),
        query=QUERY,
        scope=SCOPE,
        now=PINNED_NOW,
    )

    with pytest.raises(identity.CursorRefused) as excinfo:
        before.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_UNVERIFIED


@pytest.fixture
def deployment(tmp_path):
    return load(tmp_path, document())


def mint(deployment, *, after=None, query=QUERY, scope=SCOPE, now=PINNED_NOW, key=None):
    return deployment.mint_cursor(
        after=after or deployment.program_handle("Site/Lobby.smw"),
        query=query,
        scope=scope,
        now=now,
        key=key,
    )


def opened(deployment, cursor, *, query=QUERY, scope=SCOPE, now=PINNED_NOW):
    return deployment.open_cursor(cursor, query=query, scope=scope, now=now).after


def test_a_cursor_round_trips(deployment):
    handle = deployment.program_handle("Site/Lobby.smw")

    assert opened(deployment, mint(deployment)) == handle


def test_two_loads_of_one_state_mint_byte_identical_cursors(tmp_path):
    path = write_state(tmp_path, document())
    first = identity.load_state(path, min_generation=1)
    second = identity.load_state(path, min_generation=1)

    assert mint(first) == mint(second)


def test_a_cursor_survives_a_restart_and_a_replica_hop(tmp_path):
    path = write_state(tmp_path, document())
    minted = mint(identity.load_state(path, min_generation=1))
    fresh = identity.load_state(path, min_generation=1)

    assert opened(fresh, minted) == fresh.program_handle("Site/Lobby.smw")


def test_a_cursor_from_another_installation_is_refused(tmp_path):
    here = load(tmp_path, document(), name="a.json")
    there = load(
        tmp_path, document(keys={"k7": key_entry("elsewhere", 7)}), name="b.json"
    )

    with pytest.raises(identity.CursorRefused) as excinfo:
        here.open_cursor(mint(there), query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_UNVERIFIED


@pytest.mark.parametrize(
    "cursor", ["", ".", "abc", "abc.", ".abc", "not-base64!.0123", "a" * 64]
)
def test_a_malformed_cursor_is_refused(deployment, cursor):
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason in (
        identity.CURSOR_MALFORMED,
        identity.CURSOR_UNVERIFIED,
    )


def test_a_tampered_signature_is_refused(deployment):
    body, _, signature = mint(deployment).rpartition(".")
    flipped = ("0" if signature[0] != "0" else "1") + signature[1:]

    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(
            f"{body}.{flipped}", query=QUERY, scope=SCOPE, now=PINNED_NOW
        )
    assert excinfo.value.reason == identity.CURSOR_UNVERIFIED


def test_a_tampered_payload_is_refused(deployment):
    body, _, signature = mint(deployment).rpartition(".")
    payload = json.loads(
        base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")
    )
    payload["t"] = payload["t"] + identity.CURSOR_MAX_AGE_SECONDS * 100
    forged = base64.urlsafe_b64encode(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")

    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(
            f"{forged}.{signature}", query=QUERY, scope=SCOPE, now=PINNED_NOW
        )
    assert excinfo.value.reason == identity.CURSOR_UNVERIFIED


def signed(deployment, payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(
        deployment.active.cursor_key,
        b"simplwin.mcp-discovery-cursor/v1\x00" + raw,
        hashlib.sha256,
    ).hexdigest()[:32]
    body = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"{body}.{signature}"


def test_a_correctly_signed_cursor_of_a_foreign_version_is_refused(deployment):
    cursor = signed(
        deployment,
        {
            "v": identity.CURSOR_VERSION + 1,
            "a": deployment.program_handle("Site/Lobby.smw"),
            "q": "0" * 16,
            "s": "0" * 16,
            "t": int(PINNED_NOW),
        },
    )
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_MALFORMED


def test_a_correctly_signed_cursor_naming_no_handle_is_refused(deployment):
    cursor = signed(
        deployment,
        {
            "v": identity.CURSOR_VERSION,
            "a": "../../etc/passwd",
            "q": "0" * 16,
            "s": "0" * 16,
            "t": int(PINNED_NOW),
        },
    )
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_MALFORMED


def test_a_correctly_signed_cursor_carrying_no_issue_time_is_refused(deployment):
    cursor = signed(
        deployment,
        {
            "v": identity.CURSOR_VERSION,
            "a": deployment.program_handle("Site/Lobby.smw"),
            "q": "0" * 16,
            "s": "0" * 16,
        },
    )
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_MALFORMED


def test_a_cursor_from_a_different_query_is_refused(deployment):
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(
            mint(deployment, query="a different query"),
            query=QUERY,
            scope=SCOPE,
            now=PINNED_NOW,
        )
    assert excinfo.value.reason == identity.CURSOR_QUERY_MISMATCH


def test_a_cursor_from_a_different_authorization_scope_is_refused(deployment):
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(
            mint(deployment, scope="swm_bbbbbbbb"),
            query=QUERY,
            scope=SCOPE,
            now=PINNED_NOW,
        )
    assert excinfo.value.reason == identity.CURSOR_SCOPE_MISMATCH


def test_a_cursor_carries_no_readable_credential_handle(deployment):
    body, _, _ = mint(deployment).rpartition(".")
    payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")

    assert SCOPE not in payload
    assert "swm_" not in payload


def test_a_cursor_expires_at_its_bounded_lifetime(deployment):
    cursor = mint(deployment)
    edge = PINNED_NOW + identity.CURSOR_MAX_AGE_SECONDS

    assert opened(deployment, cursor, now=edge)
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(cursor, query=QUERY, scope=SCOPE, now=edge + 1)
    assert excinfo.value.reason == identity.CURSOR_EXPIRED


def test_a_cursor_stamped_within_replica_skew_is_accepted(deployment):
    cursor = mint(deployment, now=PINNED_NOW + identity.CURSOR_MAX_SKEW_SECONDS)

    assert opened(deployment, cursor)


def test_a_cursor_stamped_beyond_replica_skew_is_refused(deployment):
    cursor = mint(deployment, now=PINNED_NOW + identity.CURSOR_MAX_SKEW_SECONDS + 1)

    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_NOT_YET_VALID


def test_no_secret_material_survives_into_the_resolved_identity(tmp_path):
    resolved = load(tmp_path, document())
    raw = base64.urlsafe_b64decode(published_secret("k7") + "=")

    reachable = json.dumps(asdict(resolved), default=lambda value: value.hex())
    assert raw.hex() not in reachable
    assert published_secret("k7") not in reachable


def test_no_derived_key_is_a_bare_digest_of_the_secret(tmp_path):
    resolved = load(tmp_path, document())
    raw = base64.urlsafe_b64decode(published_secret("k7") + "=")
    bare = {
        hashlib.sha256(raw).digest(),
        hmac.new(raw, b"", hashlib.sha256).digest(),
    }

    assert resolved.active.handle_key not in bare
    assert resolved.active.cursor_key not in bare
    assert resolved.active.handle_key != resolved.active.cursor_key


def test_the_operator_posture_report_carries_no_key_material(tmp_path):
    resolved = load(tmp_path, document())
    report = json.dumps(resolved.posture())

    assert published_secret("k7") not in report
    assert resolved.active.handle_key.hex() not in report
    assert resolved.active.cursor_key.hex() not in report
    assert resolved.posture() == {
        "mode": identity.DURABLE,
        "durable": True,
        "generation": 7,
        "min_generation": 1,
        "accepted_generations": [7],
    }


def test_no_refusal_message_repeats_the_secret_it_rejected(tmp_path):
    doc = document()
    doc["keys"]["k7"]["secret_base64"] = base64.urlsafe_b64encode(
        bytes(identity.MIN_SECRET_BYTES)
    ).decode("ascii")
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doc)

    assert doc["keys"]["k7"]["secret_base64"] not in str(excinfo.value)


_CHILD = """
import json, sys
from pathlib import Path
from mcp_server.access import identity

state, cursor = sys.argv[1], sys.argv[2]
deployment = identity.load_state(Path(state), min_generation=1)
print(json.dumps({
    "handle": deployment.program_handle("Site/Lobby.smw"),
    "cursor": deployment.mint_cursor(
        after=deployment.program_handle("Site/Lobby.smw"),
        query=%r,
        scope=%r,
        now=%r,
    ),
    "opened": deployment.open_cursor(
        cursor, query=%r, scope=%r, now=%r
    ).after,
}))
""" % (QUERY, SCOPE, PINNED_NOW, QUERY, SCOPE, PINNED_NOW)


def test_a_second_process_reading_the_same_state_agrees_exactly(tmp_path):
    path = write_state(tmp_path, document())
    here = identity.load_state(path, min_generation=1)
    cursor = mint(here)

    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(
        [str(ROOT / "src")] + ([environment["PYTHONPATH"]] if environment.get("PYTHONPATH") else [])
    )
    completed = subprocess.run(
        [sys.executable, "-c", _CHILD, str(path), cursor],
        cwd=str(ROOT),
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    child = json.loads(completed.stdout)

    assert child["handle"] == here.program_handle("Site/Lobby.smw")
    assert child["cursor"] == cursor
    assert child["opened"] == here.program_handle("Site/Lobby.smw")


def test_a_cursor_binds_the_key_that_minted_it(deployment):
    body, _, _ = mint(deployment).rpartition(".")
    payload = json.loads(
        base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")
    )

    assert sorted(payload) == ["a", "k", "q", "s", "t", "v"]
    assert payload["v"] == 3
    assert len(payload["k"]) == 16


def test_a_cursor_naming_a_foreign_key_identity_is_refused(deployment):
    cursor = signed(
        deployment,
        {
            "v": identity.CURSOR_VERSION,
            "a": deployment.program_handle("Site/Lobby.smw"),
            "k": "f" * 16,
            "q": "0" * 16,
            "s": "0" * 16,
            "t": int(PINNED_NOW),
        },
    )
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(cursor, query=QUERY, scope=SCOPE, now=PINNED_NOW)
    assert excinfo.value.reason == identity.CURSOR_KEY_MISMATCH


def test_the_key_identity_binding_separates_generations(tmp_path):
    before, after = rotated(tmp_path)

    def binding(deployment, key=None):
        cursor = mint(deployment, key=key)
        body, _, _ = cursor.rpartition(".")
        return json.loads(
            base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")
        )["k"]

    retiring = next(key for key in after.keys if key.key_id == "k7")
    assert binding(after) != binding(after, retiring)
    assert binding(before) == binding(after, retiring)


def test_the_query_fingerprint_is_keyed_not_a_bare_digest(tmp_path):
    here = load(tmp_path, document(), name="a.json")
    there = load(
        tmp_path, document(keys={"k7": key_entry("elsewhere", 7)}), name="b.json"
    )

    def fingerprint(deployment):
        body, _, _ = mint(deployment).rpartition(".")
        return json.loads(
            base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")
        )["q"]

    bare = hashlib.sha256(QUERY.encode("utf-8")).hexdigest()[:16]
    assert fingerprint(here) != bare
    assert fingerprint(here) != fingerprint(there)


def test_a_cursor_payload_carries_no_readable_query(deployment):
    body, _, _ = mint(deployment, query="Executive Boardroom").rpartition(".")
    payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode("utf-8")

    assert "Executive" not in payload
    assert "Boardroom" not in payload


def test_the_cursor_signature_is_over_a_labelled_message(deployment):
    body, _, signature = mint(deployment).rpartition(".")
    payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    unlabelled = hmac.new(
        deployment.active.cursor_key, payload, hashlib.sha256
    ).hexdigest()[:32]

    assert signature != unlabelled
    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(
            f"{body}.{unlabelled}", query=QUERY, scope=SCOPE, now=PINNED_NOW
        )
    assert excinfo.value.reason == identity.CURSOR_UNVERIFIED


def test_a_duplicate_member_in_key_state_is_refused(tmp_path):
    raw = json.dumps(document())
    doubled = raw.replace('"generation": 7,', '"generation": 9, "generation": 7,', 1)
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, doubled)
    assert refusal(excinfo) == identity.MALFORMED


def test_a_duplicate_member_in_a_signed_cursor_payload_is_refused(deployment):
    raw = (
        '{"a":"%s","k":"%s","q":"%s","q":"%s","s":"%s","t":%d,"v":%d}'
        % (
            deployment.program_handle("Site/Lobby.smw"),
            "0" * 16,
            "0" * 16,
            "1" * 16,
            "0" * 16,
            int(PINNED_NOW),
            identity.CURSOR_VERSION,
        )
    ).encode("utf-8")
    body = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    signature = hmac.new(
        deployment.active.cursor_key,
        b"simplwin.mcp-discovery-cursor/v1\x00" + raw,
        hashlib.sha256,
    ).hexdigest()[:32]

    with pytest.raises(identity.CursorRefused) as excinfo:
        deployment.open_cursor(
            f"{body}.{signature}", query=QUERY, scope=SCOPE, now=PINNED_NOW
        )
    assert excinfo.value.reason == identity.CURSOR_MALFORMED


def test_two_keys_order_the_same_corpus_differently(tmp_path):
    _before, after = rotated(tmp_path)
    corpus = [f"Site/P{index:03d}.smw" for index in range(40)]
    retiring = next(key for key in after.keys if key.key_id == "k7")

    def ranks(key):
        ordering = sorted(after.handle_under(key, path) for path in corpus)
        return [ordering.index(after.handle_under(key, path)) for path in corpus]

    active_ranks, retiring_ranks = ranks(after.active), ranks(retiring)

    assert active_ranks != retiring_ranks


def test_a_cursor_minted_under_a_retiring_key_reports_that_key(tmp_path):
    _before, after = rotated(tmp_path)
    retiring = next(key for key in after.keys if key.key_id == "k7")

    state = after.open_cursor(
        mint(after, after=after.handle_under(retiring, "Site/Lobby.smw"), key=retiring),
        query=QUERY,
        scope=SCOPE,
        now=PINNED_NOW,
    )

    assert state.key == retiring
    assert state.after == after.handle_under(retiring, "Site/Lobby.smw")


def test_minting_or_deriving_under_an_unaccepted_key_is_refused(tmp_path):
    here = load(tmp_path, document(), name="a.json")
    there = load(
        tmp_path, document(keys={"k7": key_entry("elsewhere", 7)}), name="b.json"
    )

    with pytest.raises(identity.CursorRefused):
        here.mint_cursor(
            after=here.program_handle("Site/Lobby.smw"),
            query=QUERY,
            scope=SCOPE,
            key=there.active,
            now=PINNED_NOW,
        )
    with pytest.raises(identity.CursorRefused):
        here.handle_under(there.active, "Site/Lobby.smw")


def test_restoring_the_key_file_below_the_floor_is_refused(tmp_path):
    rolled_back = document(generation=6, active="k6", keys={"k6": key_entry("k6", 6)})
    with pytest.raises(AccessContractError) as excinfo:
        load(tmp_path, rolled_back, min_generation=7)
    assert refusal(excinfo) == identity.ROLLBACK


def test_restoring_the_key_file_within_the_open_grace_window_is_accepted(tmp_path):
    accepted = load(
        tmp_path,
        document(generation=7, active="k7", keys={"k7": key_entry("k7", 7)}),
        min_generation=7,
    )
    assert accepted.generation == 7

    rotated_state = document(
        generation=8,
        active="k8",
        keys={"k8": key_entry("k8", 8), "k7": key_entry("k7", 7, "retiring")},
    )
    graceful = load(tmp_path, rotated_state, name="grace.json", min_generation=7)
    assert [key.generation for key in graceful.keys] == [8, 7]

    restored = load(
        tmp_path,
        document(generation=7, active="k7", keys={"k7": key_entry("k7", 7)}),
        name="restored.json",
        min_generation=7,
    )
    assert restored.generation == 7
    assert restored.program_handle("Site/Lobby.smw") == accepted.program_handle(
        "Site/Lobby.smw"
    )


def test_closing_the_grace_set_closes_the_rollback_window(tmp_path):
    with pytest.raises(AccessContractError) as excinfo:
        load(
            tmp_path,
            document(
                generation=8,
                active="k8",
                keys={"k8": key_entry("k8", 8), "k7": key_entry("k7", 7, "retiring")},
            ),
            min_generation=8,
        )
    assert refusal(excinfo) == identity.ROLLBACK

    closed = load(
        tmp_path,
        document(generation=8, active="k8", keys={"k8": key_entry("k8", 8)}),
        name="closed.json",
        min_generation=8,
    )
    assert [key.generation for key in closed.keys] == [8]

    with pytest.raises(AccessContractError) as excinfo:
        load(
            tmp_path,
            document(generation=7, active="k7", keys={"k7": key_entry("k7", 7)}),
            name="rolled.json",
            min_generation=8,
        )
    assert refusal(excinfo) == identity.ROLLBACK


def test_the_development_posture_past_loopback_is_stated_out_loud():
    warning = identity.posture_warning(identity.development_identity(), loopback=False)

    assert warning is not None
    assert "published constant" in warning
    assert identity.ENV_IDENTITY in warning


def test_the_development_posture_on_loopback_needs_no_warning():
    assert identity.posture_warning(identity.development_identity(), loopback=True) is None


@pytest.mark.parametrize("loopback", [True, False])
def test_a_durable_posture_never_warns(tmp_path, loopback):
    assert identity.posture_warning(load(tmp_path, document()), loopback=loopback) is None
