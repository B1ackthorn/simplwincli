from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import struct

import pytest
from jsonschema import Draft202012Validator

from simplwin_clz.assembly_safety import (
    AssemblyInput,
    REFUSAL_FIELD_TYPE,
    REFUSAL_INPUT,
    REFUSAL_METADATA,
    REFUSAL_UNSAFE,
    RESULT_SCHEMA,
    analyze_assembly_paths,
    analyze_assembly_set,
    read_manifest_resources,
)
from simplwin_clz.tests.managed_assembly import (
    FieldFixture,
    TypeFixture,
    TypeTarget,
    managed_assembly,
)


SCHEMA = json.loads(
    (
        Path(__file__).parents[1] / "schemas" / "assembly-safety-v1.schema.json"
    ).read_text(encoding="utf-8")
)


def _input(name: str, *types: TypeFixture) -> AssemblyInput:
    return AssemblyInput(name, managed_assembly(name.removesuffix(".dll"), types))


def test_clean_exact_set_is_deterministic_and_unchanged() -> None:
    first = _input(
        "Main.dll",
        TypeFixture(
            "Product",
            "Entry",
            fields=(FieldFixture("Count"), FieldFixture("Instance", static=False)),
        ),
    )
    second = _input("Helper.dll", TypeFixture("Helper", "Value"))
    before = tuple(sha256(item.payload).hexdigest() for item in (first, second))

    forward = analyze_assembly_set((first, second)).to_dict()
    reverse = analyze_assembly_set((second, first)).to_dict()

    assert forward == reverse
    assert forward["schema_version"] == RESULT_SCHEMA
    assert forward["safe"] is True
    assert forward["success"] is True
    assert forward["refusal_code"] is None
    assert forward["collisions"] == []
    assert forward["hierarchical_static_fields"] == []
    assert tuple(sha256(item.payload).hexdigest() for item in (first, second)) == before
    Draft202012Validator(SCHEMA).validate(forward)


def test_global_collisions_include_inaccessible_types_and_every_group() -> None:
    result = analyze_assembly_set(
        (
            _input(
                "First.dll",
                TypeFixture("One", "Widget", visibility=0x00),
                TypeFixture("One", "DEVICE", visibility=0x00),
            ),
            _input(
                "Second.dll",
                TypeFixture("Two", "wIDGet", visibility=0x01),
                TypeFixture("Two", "device", visibility=0x01),
            ),
        )
    ).to_dict()

    assert result["refusal_code"] == REFUSAL_UNSAFE
    assert [item["simple_name_casefold"] for item in result["collisions"]] == [
        "device",
        "widget",
    ]
    assert {
        value["visibility"]
        for group in result["collisions"]
        for value in group["types"]
    } == {"not_public", "public"}


def test_hierarchical_typedef_and_typeref_static_fields_are_both_reported() -> None:
    result = analyze_assembly_set(
        (
            _input(
                "Fields.dll",
                TypeFixture("Owner", "Holder", visibility=0x00, fields=(
                    FieldFixture(
                        "LocalPrivate",
                        TypeTarget("Local.Deep", "LocalRisk"),
                        visibility=0x0001,
                    ),
                    FieldFixture(
                        "ExternalPrivate",
                        TypeTarget("External.Deep", "ExternalRisk", "External"),
                        visibility=0x0001,
                    ),
                    FieldFixture(
                        "IgnoredInstance",
                        TypeTarget("External.Deep", "ExternalRisk", "External"),
                        static=False,
                    ),
                )),
                TypeFixture("Local.Deep", "LocalRisk", visibility=0x00),
            ),
        )
    ).to_dict()

    assert result["refusal_code"] == REFUSAL_UNSAFE
    findings = result["hierarchical_static_fields"]
    assert [item["member"]["name"] for item in findings] == [
        "ExternalPrivate",
        "LocalPrivate",
    ]
    by_name = {item["member"]["name"]: item for item in findings}
    assert by_name["LocalPrivate"]["referenced_type"] == {
        "assembly": "Fields, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null",
        "namespace": "Local.Deep",
        "name": "LocalRisk",
        "full_name": "Local.Deep.LocalRisk",
        "source": "TypeDef",
    }
    assert by_name["ExternalPrivate"]["referenced_type"]["source"] == "TypeRef"
    assert by_name["ExternalPrivate"]["referenced_type"]["namespace"] == "External.Deep"
    assert by_name["ExternalPrivate"]["declaring_type"]["full_name"] == "Owner.Holder"
    assert by_name["ExternalPrivate"]["member"]["metadata_token"].startswith("0x04")


def test_unresolved_field_signature_fails_closed_without_hiding_findings() -> None:
    result = analyze_assembly_set(
        (
            _input(
                "Mixed.dll",
                TypeFixture("Owner", "Holder", fields=(
                    FieldFixture("Broken", signature=b"\x06\x12\x00"),
                    FieldFixture("Risk", TypeTarget("Local.Deep", "Target")),
                )),
                TypeFixture("Local.Deep", "Target"),
            ),
        )
    ).to_dict()

    assert result["refusal_code"] == REFUSAL_FIELD_TYPE
    assert [item["member"]["name"] for item in result["hierarchical_static_fields"]] == [
        "Risk"
    ]
    assert result["errors"] == [
        {
            "assembly": "Mixed.dll",
            "declaring_type": "Owner.Holder",
            "member": "Broken",
            "metadata_token": "0x04000001",
            "code": "unresolved_field_type",
            "detail": "TypeDefOrRef signature token has a zero row",
        }
    ]


def test_malformed_and_native_inputs_fail_closed_with_other_assemblies_accounted() -> None:
    safe = _input("Safe.dll", TypeFixture("Safe", "Control"))
    result = analyze_assembly_set(
        (
            safe,
            AssemblyInput("Native.dll", b"MZ" + b"\0" * 100),
            AssemblyInput("Malformed.dll", safe.payload[:-40]),
        )
    ).to_dict()

    assert result["refusal_code"] == REFUSAL_METADATA
    assert result["safe"] is False
    assert {item["file"]: item["status"] for item in result["assemblies"]} == {
        "Malformed.dll": "error",
        "Native.dll": "error",
        "Safe.dll": "analyzed",
    }
    assert {item["assembly"] for item in result["errors"]} == {
        "Malformed.dll",
        "Native.dll",
    }
    Draft202012Validator(SCHEMA).validate(result)


def test_empty_and_ambiguous_sets_have_actionable_input_refusals() -> None:
    assert analyze_assembly_set(()).refusal_code == REFUSAL_INPUT

    assembly = _input("Same.dll", TypeFixture("Safe", "Control"))
    duplicate_name = analyze_assembly_set(
        (assembly, AssemblyInput("same.DLL", assembly.payload))
    ).to_dict()
    assert duplicate_name["refusal_code"] == REFUSAL_INPUT
    assert {
        "ambiguous_assembly_identity",
        "ambiguous_assembly_name",
    } <= {item["code"] for item in duplicate_name["errors"]}


def test_aggregate_result_reports_collisions_fields_and_signature_errors() -> None:
    result = analyze_assembly_set(
        (
            _input(
                "One.dll",
                TypeFixture("A", "Clash"),
                TypeFixture("Owner", "Fields", fields=(
                    FieldFixture("Bad", signature=b"\x06\x1b"),
                    FieldFixture("Risk", TypeTarget("A.Deep", "Target")),
                )),
                TypeFixture("A.Deep", "Target"),
            ),
            _input("Two.dll", TypeFixture("B", "cLASH", visibility=0x00)),
        )
    ).to_dict()

    assert result["refusal_code"] == REFUSAL_FIELD_TYPE
    assert len(result["collisions"]) == 1
    assert len(result["hierarchical_static_fields"]) == 1
    assert len(result["errors"]) == 1
    assert result["errors"][0]["code"] == "unresolved_field_type"
    Draft202012Validator(SCHEMA).validate(result)


def test_non_named_field_types_are_consumed_without_hiding_named_targets() -> None:
    result = analyze_assembly_set(
        (
            _input(
                "Fields.dll",
                TypeFixture(
                    "Owner",
                    "Holder",
                    fields=(
                        FieldFixture("Var", signature=b"\x06\x13\x00"),
                        FieldFixture("MVarArray", signature=b"\x06\x1d\x1e\x00"),
                        FieldFixture("VarPointer", signature=b"\x06\x0f\x13\x00"),
                        FieldFixture("FunctionPointer", signature=b"\x06\x1b\x00\x00\x01"),
                        FieldFixture(
                            "WrappedFunctionPointer",
                            signature=b"\x06\x0f\x1b\x00\x00\x01",
                        ),
                        FieldFixture(
                            "FunctionPointerWithNamedParameter",
                            signature=b"\x06\x1b\x00\x01\x01\x12\x0c",
                        ),
                        FieldFixture("NamedArray", signature=b"\x06\x1d\x12\x0c"),
                    ),
                ),
                TypeFixture("Named.Deep", "Target"),
            ),
        )
    ).to_dict()

    assert result["refusal_code"] == REFUSAL_UNSAFE
    assert result["errors"] == []
    assert [
        item["member"]["name"] for item in result["hierarchical_static_fields"]
    ] == ["NamedArray"]


def test_malformed_function_pointer_signature_still_fails_closed() -> None:
    result = analyze_assembly_set(
        (
            _input(
                "Fields.dll",
                TypeFixture(
                    "Owner",
                    "Holder",
                    fields=(
                        FieldFixture(
                            "TruncatedFunctionPointer",
                            signature=b"\x06\x1b\x00\x01",
                        ),
                    ),
                ),
            ),
        )
    ).to_dict()

    assert result["refusal_code"] == REFUSAL_FIELD_TYPE
    assert result["errors"][0]["member"] == "TruncatedFunctionPointer"


def _short_optional_header(declared_size: int, trailing_bytes: int) -> bytes:
    pe = 0x80
    data = bytearray(pe + 24 + trailing_bytes)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe)
    data[pe : pe + 4] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH", data, pe + 4, 0x14C, 0, 0, 0, 0, declared_size, 0x2102
    )
    return bytes(data)


def test_every_short_optional_header_returns_typed_metadata_refusal() -> None:
    for declared_size in (0, 1):
        for trailing_bytes in (0, 1, 2):
            result = analyze_assembly_set(
                (
                    AssemblyInput(
                        f"Short-{declared_size}-{trailing_bytes}.dll",
                        _short_optional_header(declared_size, trailing_bytes),
                    ),
                )
            ).to_dict()
            assert result["refusal_code"] == REFUSAL_METADATA
            assert {item["code"] for item in result["errors"]} == {
                "malformed_metadata"
            }


def test_analyze_assembly_paths_never_names_a_host_path(tmp_path: Path) -> None:
    import os
    import stat

    secret = tmp_path / "owner-private-tree"
    secret.mkdir()
    unreadable = secret / "Main.dll"
    unreadable.write_bytes(managed_assembly("Main", (TypeFixture("Product", "Entry"),)))
    os.chmod(unreadable, 0o000)
    try:
        if os.access(unreadable, os.R_OK):
            pytest.skip("this user can read a mode-000 file")
        result = analyze_assembly_paths([unreadable]).to_dict()
    finally:
        os.chmod(unreadable, stat.S_IRUSR | stat.S_IWUSR)

    assert result["refusal_code"] == REFUSAL_INPUT
    assert str(secret) not in json.dumps(result)
    assert str(unreadable) not in json.dumps(result)


def test_manifest_resources_are_read_back_byte_for_byte() -> None:
    payload = managed_assembly(
        "Home",
        (TypeFixture("Home", "Driver"),),
        resources=(("Home.Home.json", b'{"a":1}'), ("Home.extra.json", b"x")),
    )
    results, errors = read_manifest_resources((AssemblyInput("Home.dll", payload),))
    assert errors == ()
    assert results[0].resources == (("Home.Home.json", b'{"a":1}'), ("Home.extra.json", b"x"))


def test_overlapping_manifest_resources_refuse_closed() -> None:
    payload = managed_assembly(
        "Home",
        (TypeFixture("Home", "Driver"),),
        resources=(("Home.Home.json", b"y" * 64), ("Home.extra.json", b"z" * 64)),
        overlap_resources=True,
    )
    results, errors = read_manifest_resources((AssemblyInput("Home.dll", payload),))
    assert results == ()
    assert errors[0]["assembly"] == "Home.dll"
    assert "overlaps" in errors[0]["detail"]
