"""Fixtures are synthetic ``.ush`` text written by these tests; no real interface is read or committed."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path

import pytest

from simpl_compiler.splus_interface import (
    USH_LOCK_AMBIGUOUS,
    USH_LOCK_DRIFT,
    USH_LOCK_MISSING,
    USH_LOCK_SCHEMA_INVALID,
    USH_LOCK_SOURCE_DRIFT,
    USH_LOCK_UNPARSEABLE,
    USH_NOT_LOCKED,
    SPlusInterfaceError,
    load_locked_interfaces,
    resolve_locked_interface,
)
from simpl_compiler.splus_library import LOCK_SCHEMA_VERSION

USP_NAME = "[Site] Room Combine v2.1.usp"
MANGLED = "_Site__Room_Combine_v2_1"
USP_BYTES = b"#SYMBOL_NAME \"Room Combine\"\r\n"


def _ush(source_filename: str = USP_NAME) -> bytes:
    return (
        "[BEGIN]\r\n"
        "  ObjTp=Symbol\r\n"
        "  Name=Room Combine\r\n"
        f"  SmplCName={source_filename}\r\n"
        "  InputCue1=Combine\r\n"
        "  InputSigType1=Digital\r\n"
        "  ParamCue1=[Reference Name]\r\n"
        "[END]\r\n"
    ).encode("ascii")


def _lock(usp: bytes = USP_BYTES, ush: bytes | None = None) -> dict:
    return {
        "schema_version": LOCK_SCHEMA_VERSION,
        "modules": [
            {
                "stem": MANGLED,
                "usp_sha256": sha256(usp).hexdigest(),
                "ush_sha256": sha256(_ush() if ush is None else ush).hexdigest(),
            }
        ],
    }


def _root(tmp_path: Path, name: str, payload: bytes) -> Path:
    root = tmp_path / "owner-install"
    root.mkdir(exist_ok=True)
    (root / name).write_bytes(payload)
    return root


def test_loads_module_rows_keyed_by_folded_stem():
    interfaces = load_locked_interfaces(_lock())
    assert set(interfaces) == {MANGLED.casefold()}
    assert interfaces[MANGLED.casefold()].stem == MANGLED


def test_case_varied_interface_name_is_resolved_literally(tmp_path: Path):
    root = _root(tmp_path, f"{MANGLED.upper()}.USH", _ush())
    result = resolve_locked_interface(USP_NAME, USP_BYTES, interfaces=load_locked_interfaces(_lock()), search_roots=[root])
    assert result.payload == _ush()


def test_interface_search_does_not_recurse_into_other_programs(tmp_path: Path):
    root = tmp_path / "root"
    nested = root / "other"
    nested.mkdir(parents=True)
    (nested / f"{MANGLED}.ush").write_bytes(_ush())
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(USP_NAME, USP_BYTES, interfaces=load_locked_interfaces(_lock()), search_roots=[root])
    assert caught.value.code == USH_LOCK_MISSING


def test_interface_byte_limit_has_a_named_refusal(tmp_path: Path, monkeypatch):
    from simpl_compiler import splus_interface

    root = _root(tmp_path, f"{MANGLED}.ush", _ush())
    monkeypatch.setattr(splus_interface, "MAX_INTERFACE_BYTES", 16)
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(USP_NAME, USP_BYTES, interfaces=load_locked_interfaces(_lock()), search_roots=[root])
    assert caught.value.code == splus_interface.USH_INPUT_LIMIT


def test_wrong_schema_version_refuses():
    document = _lock()
    document["schema_version"] = "something-else/v9"
    with pytest.raises(SPlusInterfaceError) as caught:
        load_locked_interfaces(document)
    assert caught.value.code == USH_LOCK_SCHEMA_INVALID


def test_duplicate_stem_refuses():
    document = _lock()
    document["modules"].append(dict(document["modules"][0]))
    with pytest.raises(SPlusInterfaceError) as caught:
        load_locked_interfaces(document)
    assert caught.value.code == USH_LOCK_SCHEMA_INVALID


def test_non_digest_refuses():
    document = _lock()
    document["modules"][0]["ush_sha256"] = "not-a-digest"
    with pytest.raises(SPlusInterfaceError) as caught:
        load_locked_interfaces(document)
    assert caught.value.code == USH_LOCK_SCHEMA_INVALID


def test_missing_modules_list_is_an_empty_map():
    assert load_locked_interfaces({"schema_version": LOCK_SCHEMA_VERSION}) == {}


def test_unreadable_lock_path_refuses(tmp_path: Path):
    with pytest.raises(SPlusInterfaceError) as caught:
        load_locked_interfaces(tmp_path / "absent.json")
    assert caught.value.code == USH_LOCK_SCHEMA_INVALID


def test_resolves_the_locked_interface(tmp_path: Path):
    root = _root(tmp_path, "[Site] Room Combine v2.1.ush", _ush())
    resolved = resolve_locked_interface(
        USP_NAME,
        USP_BYTES,
        interfaces=load_locked_interfaces(_lock()),
        search_roots=(root,),
    )
    assert resolved.stem == MANGLED
    assert resolved.payload == _ush()
    assert resolved.source_filename == USP_NAME


def test_resolves_a_corpus_copy_stored_under_the_mangled_stem(tmp_path: Path):
    root = _root(tmp_path, f"{MANGLED}.ush", _ush())
    resolved = resolve_locked_interface(
        USP_NAME,
        USP_BYTES,
        interfaces=load_locked_interfaces(_lock()),
        search_roots=(root,),
    )
    assert resolved.payload == _ush()


def test_module_the_lock_does_not_cover_refuses(tmp_path: Path):
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            "Some Other Module v1.0.usp",
            USP_BYTES,
            interfaces=load_locked_interfaces(_lock()),
            search_roots=(tmp_path,),
        )
    assert caught.value.code == USH_NOT_LOCKED


def test_absent_interface_refuses(tmp_path: Path):
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            USP_NAME,
            USP_BYTES,
            interfaces=load_locked_interfaces(_lock()),
            search_roots=(tmp_path,),
        )
    assert caught.value.code == USH_LOCK_MISSING


def test_drifted_interface_refuses(tmp_path: Path):
    root = _root(tmp_path, f"{MANGLED}.ush", _ush().replace(b"Combine", b"Divide"))
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            USP_NAME,
            USP_BYTES,
            interfaces=load_locked_interfaces(_lock()),
            search_roots=(root,),
        )
    assert caught.value.code == USH_LOCK_DRIFT


def test_two_byte_different_interfaces_for_one_name_refuse(tmp_path: Path):
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    root_a.mkdir()
    root_b.mkdir()
    (root_a / f"{MANGLED}.ush").write_bytes(_ush())
    (root_b / f"{MANGLED}.ush").write_bytes(_ush().replace(b"Combine", b"Divide"))
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            USP_NAME,
            USP_BYTES,
            interfaces=load_locked_interfaces(_lock()),
            search_roots=(root_a, root_b),
        )
    assert caught.value.code == USH_LOCK_AMBIGUOUS


def test_identical_copies_in_two_roots_resolve(tmp_path: Path):
    root_a = tmp_path / "a"
    root_b = tmp_path / "b"
    root_a.mkdir()
    root_b.mkdir()
    (root_a / f"{MANGLED}.ush").write_bytes(_ush())
    (root_b / f"{MANGLED}.ush").write_bytes(_ush())
    resolved = resolve_locked_interface(
        USP_NAME,
        USP_BYTES,
        interfaces=load_locked_interfaces(_lock()),
        search_roots=(root_a, root_b),
    )
    assert resolved.payload == _ush()


def test_staged_source_not_matching_the_lock_refuses(tmp_path: Path):
    root = _root(tmp_path, f"{MANGLED}.ush", _ush())
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            USP_NAME,
            b"a different .usp entirely",
            interfaces=load_locked_interfaces(_lock()),
            search_roots=(root,),
        )
    assert caught.value.code == USH_LOCK_SOURCE_DRIFT


def test_interface_naming_a_different_source_refuses(tmp_path: Path):
    mispaired = _ush("Some Other Module v1.0.usp")
    root = _root(tmp_path, f"{MANGLED}.ush", mispaired)
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            USP_NAME,
            USP_BYTES,
            interfaces=load_locked_interfaces(_lock(ush=mispaired)),
            search_roots=(root,),
        )
    assert caught.value.code == USH_LOCK_SOURCE_DRIFT


def test_unparseable_interface_refuses(tmp_path: Path):
    garbage = b"this is not a .ush at all\r\n"
    root = _root(tmp_path, f"{MANGLED}.ush", garbage)
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            USP_NAME,
            USP_BYTES,
            interfaces=load_locked_interfaces(_lock(ush=garbage)),
            search_roots=(root,),
        )
    assert caught.value.code == USH_LOCK_UNPARSEABLE


def test_a_leaf_symlink_inside_the_root_is_refused_not_followed(tmp_path: Path):
    outside = tmp_path / "outside-root"
    outside.mkdir()
    (outside / f"{MANGLED}.ush").write_bytes(_ush())
    root = tmp_path / "owner-install"
    root.mkdir()
    (root / f"{MANGLED}.ush").symlink_to(outside / f"{MANGLED}.ush")
    with pytest.raises(SPlusInterfaceError) as caught:
        resolve_locked_interface(
            USP_NAME,
            USP_BYTES,
            interfaces=load_locked_interfaces(_lock()),
            search_roots=(root,),
        )
    assert caught.value.code == USH_LOCK_MISSING
