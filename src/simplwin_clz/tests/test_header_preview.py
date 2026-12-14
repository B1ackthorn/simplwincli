from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import struct

import pytest
from jsonschema import Draft202012Validator

from simplwin_clz.assembly_safety import AssemblyInput, REFUSAL_UNSAFE
from simplwin_clz.header_preview import (
    DIFF_SCHEMA,
    HEADER_REFUSAL_DIFF_INPUT,
    HEADER_REFUSAL_INPUT,
    HEADER_REFUSAL_METADATA,
    MAX_ASSEMBLIES,
    MAX_RENDERED_MEMBERS,
    MAX_RENDERED_TYPES,
    PREVIEW_SCHEMA,
    diff_assembly_paths,
    diff_assembly_sets,
    preview_assembly_paths,
    preview_assembly_set,
)
from simplwin_clz.tests.managed_assembly import (
    FieldFixture,
    MethodFixture,
    TypeFixture,
    TypeTarget,
    managed_assembly,
)


SCHEMAS = Path(__file__).parents[1] / "schemas"
PREVIEW_VALIDATOR = Draft202012Validator(
    json.loads((SCHEMAS / "simplplus-header-preview-v1.schema.json").read_text("utf-8"))
)
DIFF_VALIDATOR = Draft202012Validator(
    json.loads((SCHEMAS / "simplplus-header-diff-v1.schema.json").read_text("utf-8"))
)


def _input(name: str, *types: TypeFixture, version=(1, 0, 0, 0)) -> AssemblyInput:
    return AssemblyInput(
        name, managed_assembly(name.removesuffix(".dll"), types, version=version)
    )


def _clean_pair() -> tuple[AssemblyInput, AssemblyInput]:
    main = _input(
        "Main.dll",
        TypeFixture(
            "Product",
            "Entry",
            fields=(
                FieldFixture("Count", static=False, visibility=0x0006),
                FieldFixture("Label", static=False, visibility=0x0006, signature=b"\x06\x0e"),
            ),
            methods=(
                MethodFixture("Ping", returns="uint16", parameters=("uint16", "string")),
                MethodFixture("Reset"),
                MethodFixture(".ctor", special_name=True),
            ),
        ),
    )
    helper = _input("Helper.dll", TypeFixture("Helper", "Value"))
    return main, helper


def _preview(*assemblies: AssemblyInput) -> dict:
    value = preview_assembly_set(assemblies).to_dict()
    PREVIEW_VALIDATOR.validate(value)
    return value


def _diff(baseline, upgrade) -> dict:
    value = diff_assembly_sets(baseline, upgrade).to_dict()
    DIFF_VALIDATOR.validate(value)
    return value


def test_clean_set_renders_an_emulated_header_that_labels_itself() -> None:
    value = _preview(*_clean_pair())

    assert value["schema_version"] == PREVIEW_SCHEMA
    assert value["success"] is True
    assert value["refusal_code"] is None
    assert value["safety"]["safe"] is True
    assert value["safety"]["would_refuse_packaging"] is False
    assert value["findings"] == []
    assert value["emulation"]["kind"] == "emulated"
    header = value["header"]
    assert "SIMPL+ header preview (emulated)" in header
    assert "not vendor SPlusCC output" in header
    assert value["header_sha256"] == sha256(header.encode("utf-8")).hexdigest()
    assert "namespace Product;" in header
    assert "    class Entry;" in header
    assert "    INTEGER_FUNCTION Ping ( INTEGER, STRING );" in header
    assert "    FUNCTION Reset ();" in header
    assert "    SIGNED_LONG_INTEGER Count;" in header
    assert "    STRING Label;" in header
    assert ".ctor" not in header
    assert value["coverage"]["not_rendered"]["special_name_methods"] == 1
    assert value["coverage"]["method_count"] == 2
    assert value["coverage"]["field_count"] == 2


def test_declaration_provenance_points_at_the_rendered_header_lines() -> None:
    value = _preview(*_clean_pair())
    lines = value["header"].splitlines()

    entry = next(
        item for item in value["declarations"] if item["full_name"] == "Product.Entry"
    )
    assert entry["assembly_name"] == "Main"
    assert entry["kind"] == "class"
    assert lines[entry["header_line"] - 1].startswith("class Entry")
    for member in entry["members"]:
        rendered = lines[member["header_line"] - 1].strip()
        if member["rendered"]:
            assert rendered == member["declaration"]
        else:
            assert rendered.startswith("// unsupported:")
    assert {member["name"] for member in entry["members"]} == {
        "Count",
        "Label",
        "Ping",
        "Reset",
    }


def test_unsupported_member_types_are_disclosed_and_never_invented() -> None:
    value = _preview(
        _input(
            "Main.dll",
            TypeFixture(
                "Product",
                "Entry",
                fields=(
                    FieldFixture(
                        "Gain", static=False, visibility=0x0006, signature=b"\x06\x0d"
                    ),
                ),
                methods=(MethodFixture("Compute", returns="double"),),
            ),
        )
    )

    header = value["header"]
    assert "// unsupported: variable Gain -- System.Double has no SIMPL+ spelling" in header
    assert "// unsupported: method Compute -- System.Double has no SIMPL+ spelling" in header
    assert "DOUBLE" not in header
    assert value["coverage"]["unsupported_member_count"] == 2
    entry = value["declarations"][0]
    assert all(member["rendered"] is False for member in entry["members"])
    assert all(member["declaration"] is None for member in entry["members"])


def test_collision_finding_explains_every_participating_declaration() -> None:
    first = _input("First.dll", TypeFixture("One", "Collision"))
    second = _input("Second.dll", TypeFixture("Two", "cOLLISION"))

    value = _preview(first, second)
    lines = value["header"].splitlines()

    assert value["success"] is True
    assert value["safety"]["safe"] is False
    assert value["safety"]["refusal_code"] == REFUSAL_UNSAFE
    assert value["safety"]["would_refuse_packaging"] is True
    finding = next(
        item for item in value["findings"] if item["rule"] == "type_name_collision"
    )
    assert finding["refusal_code"] == REFUSAL_UNSAFE
    assert "case-insensitively" in finding["reason"]
    assert {item["full_name"] for item in finding["declarations"]} == {
        "One.Collision",
        "Two.cOLLISION",
    }
    for declaration in finding["declarations"]:
        assert lines[declaration["header_line"] - 1].startswith("class ")
    assert sum("SAFETY SPLUS-ASSEMBLY-UNSAFE type_name_collision" in line for line in lines) == 2


def test_hierarchical_static_field_finding_names_the_declaration_and_reason() -> None:
    value = _preview(
        _input(
            "Main.dll",
            TypeFixture(
                "Product",
                "Entry",
                fields=(FieldFixture("Shared", target=TypeTarget("Deep.Nested", "Thing", "External")),),
            ),
        )
    )
    lines = value["header"].splitlines()

    finding = next(
        item
        for item in value["findings"]
        if item["rule"] == "hierarchical_static_field"
    )
    assert finding["declaring_type"] == "Product.Entry"
    assert finding["member"] == "Shared"
    assert finding["referenced_type"] == "Deep.Nested.Thing"
    assert finding["declarations"][0]["full_name"] == "Product.Entry.Shared"
    member_line = finding["declarations"][0]["header_line"]
    assert lines[member_line - 1].strip() == "Thing Shared;    // static; Deep.Nested.Thing"
    assert "SAFETY SPLUS-ASSEMBLY-UNSAFE hierarchical_static_field" in lines[member_line - 3]
    entry = value["declarations"][0]
    member = next(item for item in entry["members"] if item["name"] == "Shared")
    assert member["finding_ids"] == [finding["id"]]


def test_every_finding_is_aggregated_not_just_the_first() -> None:
    first = _input(
        "First.dll",
        TypeFixture(
            "One",
            "Collision",
            fields=(FieldFixture("A", target=TypeTarget("Deep.One", "Thing", "External")),),
        ),
        TypeFixture(
            "One",
            "Second",
            fields=(FieldFixture("B", target=TypeTarget("Deep.Two", "Other", "External")),),
        ),
    )
    second = _input(
        "Second.dll",
        TypeFixture("Two", "collision"),
        TypeFixture("Two", "SECOND"),
    )

    value = _preview(first, second)

    rules = [item["rule"] for item in value["findings"]]
    assert rules.count("type_name_collision") == 2
    assert rules.count("hierarchical_static_field") == 2
    assert value["safety"]["collision_count"] == 2
    assert value["safety"]["hierarchical_static_field_count"] == 2
    header_lines = {
        declaration["header_line"]
        for finding in value["findings"]
        for declaration in finding["declarations"]
    }
    assert len(header_lines) == 6


def test_preview_is_order_independent_and_leaves_inputs_unchanged() -> None:
    main, helper = _clean_pair()
    before = tuple(sha256(item.payload).hexdigest() for item in (main, helper))

    forward = _preview(main, helper)
    reverse = _preview(helper, main)

    assert forward == reverse
    assert forward["header_sha256"] == reverse["header_sha256"]
    assert tuple(sha256(item.payload).hexdigest() for item in (main, helper)) == before


def test_malformed_metadata_refuses_whole_without_partial_output() -> None:
    pe = 0x80
    payload = bytearray(pe + 24)
    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, pe)
    payload[pe : pe + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", payload, pe + 4, 0x14C, 0, 0, 0, 0, 0, 0x2102)
    _, helper = _clean_pair()

    value = _preview(AssemblyInput("Broken.dll", bytes(payload)), helper)

    assert value["success"] is False
    assert value["refusal_code"] == HEADER_REFUSAL_METADATA
    assert "header" not in value
    assert "declarations" not in value
    assert "findings" not in value
    assert "coverage" not in value
    assert value["errors"]
    assert "Helper" not in json.dumps(value["errors"])


def test_ambiguous_and_empty_sets_refuse_as_input() -> None:
    main, _ = _clean_pair()
    duplicate = AssemblyInput("main.dll", main.payload)

    ambiguous = _preview(main, duplicate)
    empty = _preview()

    assert ambiguous["refusal_code"] == HEADER_REFUSAL_INPUT
    assert "header" not in ambiguous
    assert empty["refusal_code"] == HEADER_REFUSAL_INPUT
    assert "header" not in empty


def test_oversized_assembly_set_refuses_before_rendering() -> None:
    main, _ = _clean_pair()
    oversized = [
        AssemblyInput(f"Main{index}.dll", main.payload)
        for index in range(MAX_ASSEMBLIES + 1)
    ]

    value = preview_assembly_set(oversized).to_dict()
    PREVIEW_VALIDATOR.validate(value)

    assert value["refusal_code"] == HEADER_REFUSAL_INPUT
    assert "header" not in value
    assert any(item["code"] == "assembly_set_too_large" for item in value["errors"])


def test_oversized_declaration_set_refuses_before_rendering() -> None:
    fields = tuple(
        FieldFixture(f"Field{index}", static=False) for index in range(MAX_RENDERED_MEMBERS + 1)
    )
    huge = _input("Huge.dll", TypeFixture("Product", "Entry", fields=fields))

    value = preview_assembly_set([huge]).to_dict()
    PREVIEW_VALIDATOR.validate(value)

    assert value["refusal_code"] == HEADER_REFUSAL_INPUT
    assert "header" not in value
    assert "declarations" not in value
    assert "findings" not in value
    assert any(
        item["code"] == "declared_member_set_too_large" for item in value["errors"]
    )
    within_bound = tuple(
        FieldFixture(f"Field{index}", static=False) for index in range(MAX_RENDERED_MEMBERS)
    )
    fits = preview_assembly_set(
        [_input("Fits.dll", TypeFixture("Product", "Entry", fields=within_bound))]
    ).to_dict()
    assert fits["success"] is True


def test_oversized_member_less_type_set_refuses_before_rendering() -> None:
    types = tuple(
        TypeFixture("Product", f"Entry{index}") for index in range(MAX_RENDERED_TYPES + 1)
    )
    huge = _input("Huge.dll", *types)

    value = preview_assembly_set([huge]).to_dict()
    PREVIEW_VALIDATOR.validate(value)

    assert value["refusal_code"] == HEADER_REFUSAL_INPUT
    assert "header" not in value
    assert any(item["code"] == "declared_type_set_too_large" for item in value["errors"])


def test_a_rank_2_array_is_a_distinct_shape_from_a_vector() -> None:
    vector = _preview(
        _input(
            "Lib.dll",
            TypeFixture(
                "N", "T", fields=(FieldFixture("Data", static=False, signature=b"\x06\x1d\x07"),)
            ),
        )
    )
    two_d = _preview(
        _input(
            "Lib.dll",
            TypeFixture(
                "N",
                "T",
                fields=(
                    FieldFixture("Data", static=False, signature=b"\x06\x14\x07\x02\x00\x00"),
                ),
            ),
        )
    )
    vector_member = vector["declarations"][0]["members"][0]
    two_d_member = two_d["declarations"][0]["members"][0]

    assert vector_member["rendered"] is True
    assert vector_member["declaration"] == "INTEGER[] Data;"
    assert two_d_member["rendered"] is False
    assert two_d_member["declaration"] is None
    assert "multi-dimensional" in two_d_member["reason"]
    assert "rank 2" in two_d_member["reason"]
    assert two_d_member["key"] != vector_member["key"]

    upgrade = _diff(
        [
            _input(
                "Lib.dll",
                TypeFixture(
                    "N",
                    "T",
                    fields=(FieldFixture("Data", static=False, signature=b"\x06\x1d\x07"),),
                ),
            )
        ],
        [
            _input(
                "Lib.dll",
                TypeFixture(
                    "N",
                    "T",
                    fields=(
                        FieldFixture(
                            "Data", static=False, signature=b"\x06\x14\x07\x02\x00\x00"
                        ),
                    ),
                ),
            )
        ],
    )
    assert upgrade["semantic_diff"]["counts"]["types_changed"] == 1


def test_a_jagged_array_is_refused_with_its_own_reason() -> None:
    jagged = _preview(
        _input(
            "Lib.dll",
            TypeFixture(
                "N",
                "T",
                fields=(FieldFixture("Data", static=False, signature=b"\x06\x1d\x1d\x07"),),
            ),
        )
    )
    member = jagged["declarations"][0]["members"][0]
    assert member["rendered"] is False
    assert "jagged" in member["reason"]


def test_a_pointer_is_not_spelled_as_its_pointee() -> None:
    scalar = _preview(
        _input(
            "Lib.dll",
            TypeFixture("N", "T", fields=(FieldFixture("Data", static=False, signature=b"\x06\x07"),)),
        )
    )
    pointer = _preview(
        _input(
            "Lib.dll",
            TypeFixture(
                "N", "T", fields=(FieldFixture("Data", static=False, signature=b"\x06\x0f\x07"),)
            ),
        )
    )
    scalar_member = scalar["declarations"][0]["members"][0]
    pointer_member = pointer["declarations"][0]["members"][0]

    assert scalar_member["rendered"] is True
    assert pointer_member["rendered"] is False
    assert pointer_member["declaration"] is None
    assert "pointer" in pointer_member["reason"]
    assert pointer_member["key"] != scalar_member["key"]


def test_generic_instantiations_and_open_generics_refuse_with_distinct_keys() -> None:
    target = TypeTarget("System.Collections.Generic", "List`1", "mscorlib")
    value = _preview(
        _input(
            "Gen.dll",
            TypeFixture(
                "N",
                "T",
                fields=(
                    FieldFixture("Anchor", static=False, target=target),
                    FieldFixture(
                        "Instantiated", static=False, signature=b"\x06\x15\x12\x05\x01\x07"
                    ),
                ),
            ),
        )
    )
    members = {item["name"]: item for item in value["declarations"][0]["members"]}

    assert members["Anchor"]["rendered"] is False
    assert members["Instantiated"]["rendered"] is False
    assert "generic" in members["Anchor"]["reason"]
    assert "generic" in members["Instantiated"]["reason"]
    assert members["Anchor"]["key"] != members["Instantiated"]["key"]
    assert not [
        line
        for line in value["header"].splitlines()
        if "`" in line and not line.lstrip().startswith("//")
    ]

    other_argument = _preview(
        _input(
            "Gen.dll",
            TypeFixture(
                "N",
                "T",
                fields=(
                    FieldFixture("Anchor", static=False, target=target),
                    FieldFixture(
                        "Instantiated", static=False, signature=b"\x06\x15\x12\x05\x01\x0e"
                    ),
                ),
            ),
        )
    )
    changed_argument_member = next(
        item
        for item in other_argument["declarations"][0]["members"]
        if item["name"] == "Instantiated"
    )
    assert changed_argument_member["key"] != members["Instantiated"]["key"]


def test_delegate_types_are_refused_and_counted_not_fabricated() -> None:
    delegate = TypeFixture(
        "N",
        "Handler",
        extends=TypeTarget("System", "MulticastDelegate", "mscorlib"),
        methods=(MethodFixture("Invoke", returns="uint16", parameters=("uint16",)),),
    )
    value = _preview(_input("Lib.dll", delegate))

    assert "INTEGER_FUNCTION Invoke" not in value["header"]
    assert "// unsupported: type Handler" in value["header"]
    entry = value["declarations"][0]
    assert entry["kind"] == "delegate"
    assert entry["members"] == []
    assert value["coverage"]["not_rendered"]["delegate_types"] == 1
    assert value["coverage"]["unsupported_type_count"] == 1


def test_hierarchical_static_field_on_a_delegate_is_not_dropped_from_findings() -> None:
    delegate = TypeFixture(
        "N",
        "Handler",
        extends=TypeTarget("System", "MulticastDelegate", "mscorlib"),
        fields=(FieldFixture("Shared", target=TypeTarget("Deep.Nested", "Thing", "External")),),
        methods=(MethodFixture("Invoke", returns="uint16", parameters=("uint16",)),),
    )
    value = _preview(_input("Lib.dll", delegate))

    assert value["safety"]["would_refuse_packaging"] is True
    finding = next(
        item for item in value["findings"] if item["rule"] == "hierarchical_static_field"
    )
    assert finding["declaring_type"] == "N.Handler"
    assert finding["member"] == "Shared"
    header_line = finding["declarations"][0]["header_line"]
    assert value["header"].splitlines()[header_line - 1].startswith("// unsupported: type Handler")
    assert len(value["findings"]) == (
        value["safety"]["collision_count"] + value["safety"]["hierarchical_static_field_count"]
    )
    assert value["coverage"]["not_rendered"]["delegate_types"] == 1


def test_upgrade_never_reports_an_unrendered_finding_as_resolved() -> None:
    def build(as_delegate: bool) -> AssemblyInput:
        kwargs = {}
        if as_delegate:
            kwargs["extends"] = TypeTarget("System", "MulticastDelegate", "mscorlib")
        holder = TypeFixture(
            "N",
            "Handler",
            fields=(FieldFixture("Shared", target=TypeTarget("Deep.Nested", "Thing", "External")),),
            **kwargs,
        )
        return _input("Lib.dll", holder)

    value = _diff([build(False)], [build(True)])

    assert value["baseline"]["safe"] is False
    assert value["upgrade"]["safe"] is False
    assert value["finding_diff"]["resolved"] == []
    assert value["upgrade_verdict"] != "safety-repair"


def test_delegate_count_in_the_banner_matches_the_coverage_count() -> None:
    first = TypeFixture(
        "N", "First", extends=TypeTarget("System", "MulticastDelegate", "mscorlib")
    )
    second = TypeFixture(
        "N", "Second", extends=TypeTarget("System", "MulticastDelegate", "mscorlib")
    )
    value = _preview(_input("Lib.dll", first, second))

    banner = next(line for line in value["header"].splitlines() if "not rendered:" in line)
    assert "2 delegate type(s)" in banner
    assert value["coverage"]["not_rendered"]["delegate_types"] == 2


def test_a_generic_type_declaration_is_refused_not_fabricated() -> None:
    generic = TypeFixture(
        "Product",
        "Box`1",
        fields=(FieldFixture("Value", static=False, signature=b"\x06\x07"),),
    )
    value = _preview(_input("Lib.dll", generic))

    assert "class Box`1" not in value["header"]
    assert "`" not in value["header"].split("// convention:")[-1].split("/*")[0]
    assert "// unsupported: type Box`1" in value["header"]
    entry = value["declarations"][0]
    assert entry["members"] == []
    assert value["coverage"]["unsupported_type_count"] == 1
    assert value["coverage"]["not_rendered"]["generic_types"] == 1
    forward_lines = [
        line
        for line in value["header"].splitlines()
        if line.strip().startswith("class ") and line.strip().endswith(";")
    ]
    assert not any("Box" in line for line in forward_lines)


def test_two_external_types_sharing_a_simple_name_stay_distinguishable() -> None:
    value = _preview(
        _input(
            "Alias.dll",
            TypeFixture(
                "N",
                "Uses",
                fields=(
                    FieldFixture(
                        "Left", static=False, target=TypeTarget("Vendor.A", "Client", "Ext")
                    ),
                    FieldFixture(
                        "Right", static=False, target=TypeTarget("Vendor.B", "Client", "Ext")
                    ),
                ),
            ),
        )
    )
    lines = [line.strip() for line in value["header"].splitlines() if line.strip().startswith("Client ")]
    assert lines == [
        "Client Left;    // Vendor.A.Client",
        "Client Right;    // Vendor.B.Client",
    ]
    members = {item["name"]: item for item in value["declarations"][0]["members"]}
    assert members["Left"]["key"] != members["Right"]["key"]


def test_aliased_parameter_types_stay_distinguishable_in_the_signature_text() -> None:
    value = _preview(
        _input(
            "Alias.dll",
            TypeFixture(
                "N",
                "Uses",
                methods=(
                    MethodFixture(
                        "Swap",
                        returns=TypeTarget("Vendor.A", "Client", "Ext"),
                        parameters=(
                            TypeTarget("Vendor.A", "Client", "Ext"),
                            TypeTarget("Vendor.B", "Client", "Ext"),
                        ),
                    ),
                ),
            ),
        )
    )
    line = next(
        item.strip() for item in value["header"].splitlines() if "Swap" in item
    )
    assert "Vendor.A.Client" in line
    assert "Vendor.B.Client" in line
    swap = next(
        item for item in value["declarations"][0]["members"] if item["name"] == "Swap"
    )
    assert "Vendor.A.Client" in swap["declaration"]
    assert "Vendor.B.Client" in swap["declaration"]


def test_nested_generic_arguments_stay_distinct_in_the_member_key() -> None:
    target = TypeTarget("System.Collections.Generic", "List`1", "mscorlib")
    inner_ushort = b"\x06\x15\x12\x05\x01\x15\x12\x05\x01\x07"
    inner_string = b"\x06\x15\x12\x05\x01\x15\x12\x05\x01\x0e"

    def build(signature: bytes) -> AssemblyInput:
        holder = TypeFixture(
            "N",
            "T",
            fields=(FieldFixture("X", static=False, target=target, signature=signature),),
        )
        return _input("Gen.dll", holder)

    ushort_value = _preview(build(inner_ushort))
    string_value = _preview(build(inner_string))

    ushort_key = ushort_value["declarations"][0]["members"][0]["key"]
    string_key = string_value["declarations"][0]["members"][0]["key"]
    assert ushort_key != string_key
    assert "UInt16" in ushort_key
    assert "String" in string_key

    diff = _diff((build(inner_ushort),), (build(inner_string),))
    assert diff["semantic_diff"]["counts"]["types_changed"] == 1


def test_path_route_refuses_a_missing_or_symlinked_input(tmp_path: Path) -> None:
    main, _ = _clean_pair()
    real = tmp_path / "Main.dll"
    real.write_bytes(main.payload)
    link = tmp_path / "Link.dll"
    link.symlink_to(real)

    missing = preview_assembly_paths([tmp_path / "Absent.dll"]).to_dict()
    linked = preview_assembly_paths([link]).to_dict()
    PREVIEW_VALIDATOR.validate(missing)
    PREVIEW_VALIDATOR.validate(linked)

    assert missing["refusal_code"] == HEADER_REFUSAL_INPUT
    assert linked["refusal_code"] == HEADER_REFUSAL_INPUT
    assert "header" not in missing and "header" not in linked
    assert preview_assembly_paths([real]).success is True


def test_refusal_never_names_a_host_path(tmp_path: Path) -> None:
    import os
    import stat

    secret = tmp_path / "owner-private-tree"
    secret.mkdir()
    unreadable = secret / "Main.dll"
    unreadable.write_bytes(_clean_pair()[0].payload)
    os.chmod(unreadable, 0o000)
    try:
        if os.access(unreadable, os.R_OK):
            pytest.skip("this user can read a mode-000 file")
        report = preview_assembly_paths([unreadable]).to_dict()
    finally:
        os.chmod(unreadable, stat.S_IRUSR | stat.S_IWUSR)

    PREVIEW_VALIDATOR.validate(report)
    assert report["refusal_code"] == HEADER_REFUSAL_INPUT
    assert "header" not in report
    assert [item["assembly"] for item in report["errors"]] == ["Main.dll"]
    rendered = json.dumps(report)
    assert str(tmp_path) not in rendered
    assert "owner-private-tree" not in rendered


def test_unchanged_dependency_upgrade_diffs_to_an_identical_header() -> None:
    main, helper = _clean_pair()

    value = _diff((main, helper), (helper, main))

    assert value["success"] is True
    assert value["identical_header"] is True
    assert value["header_diff"] == []
    assert value["upgrade_verdict"] == "unchanged"
    assert value["semantic_diff"]["counts"] == {
        "types_added": 0,
        "types_removed": 0,
        "types_changed": 0,
    }
    assert value["finding_diff"]["counts"]["introduced"] == 0


def test_dependency_upgrade_that_introduces_a_collision_is_named_a_regression() -> None:
    main = _input("Main.dll", TypeFixture("Product", "Entry"))
    baseline_helper = _input("Helper.dll", TypeFixture("Helper", "Value"))
    upgrade_helper = _input(
        "Helper.dll", TypeFixture("Helper", "Entry"), version=(2, 0, 0, 0)
    )

    value = _diff((main, baseline_helper), (main, upgrade_helper))

    assert value["success"] is True
    assert value["upgrade_verdict"] == "safety-regression"
    assert value["baseline"]["safe"] is True
    assert value["upgrade"]["safe"] is False
    assert value["identical_header"] is False
    assert value["semantic_diff"]["assemblies"]["version_changed"] == [
        {"name": "Helper", "baseline_version": "1.0.0.0", "upgrade_version": "2.0.0.0"}
    ]
    assert value["semantic_diff"]["types"]["added"] == [
        {"assembly": "Helper", "full_name": "Helper.Entry"}
    ]
    assert value["semantic_diff"]["types"]["removed"] == [
        {"assembly": "Helper", "full_name": "Helper.Value"}
    ]
    introduced = value["finding_diff"]["introduced"]
    assert [item["rule"] for item in introduced] == ["type_name_collision"]
    assert {item["full_name"] for item in introduced[0]["declarations"]} == {
        "Helper.Entry",
        "Product.Entry",
    }
    assert any(line.startswith("+class Entry") for line in value["header_diff"])


def test_dependency_upgrade_that_removes_a_hazard_is_named_a_repair() -> None:
    hazardous = _input(
        "Main.dll",
        TypeFixture(
            "Product",
            "Entry",
            fields=(FieldFixture("Shared", target=TypeTarget("Deep.Nested", "Thing", "External")),),
        ),
    )
    repaired = _input(
        "Main.dll",
        TypeFixture(
            "Product",
            "Entry",
            fields=(FieldFixture("Shared", target=TypeTarget("Flat", "Thing", "External")),),
        ),
        version=(2, 0, 0, 0),
    )

    value = _diff((hazardous,), (repaired,))

    assert value["upgrade_verdict"] == "safety-repair"
    assert value["finding_diff"]["counts"] == {
        "introduced": 0,
        "resolved": 1,
        "baseline_total": 1,
        "upgrade_total": 0,
    }
    assert value["finding_diff"]["resolved"][0]["member"] == "Shared"


def test_member_level_change_is_reported_against_a_stable_type_key() -> None:
    baseline = _input(
        "Main.dll",
        TypeFixture(
            "Product",
            "Entry",
            fields=(FieldFixture("Count", static=False, visibility=0x0006),),
            methods=(MethodFixture("Ping", returns="uint16"),),
        ),
    )
    upgrade = _input(
        "Main.dll",
        TypeFixture(
            "Product",
            "Entry",
            fields=(FieldFixture("Count", static=True, visibility=0x0006),),
            methods=(
                MethodFixture("Ping", returns="uint16"),
                MethodFixture("Stop", parameters=("string",)),
            ),
        ),
        version=(1, 1, 0, 0),
    )

    value = _diff((baseline,), (upgrade,))

    assert value["upgrade_verdict"] == "changed"
    changed = value["semantic_diff"]["types"]["changed"]
    assert len(changed) == 1
    assert changed[0]["full_name"] == "Product.Entry"
    assert changed[0]["members_added"] == ["method:Stop(System.String)"]
    assert changed[0]["members_removed"] == []
    assert len(changed[0]["members_changed"]) == 1
    assert changed[0]["members_changed"][0]["baseline"]["static"] is False
    assert changed[0]["members_changed"][0]["upgrade"]["static"] is True


def test_diff_refuses_whole_when_either_side_cannot_be_previewed(tmp_path: Path) -> None:
    main, helper = _clean_pair()
    good = tmp_path / "Main.dll"
    good.write_bytes(main.payload)
    broken = tmp_path / "Broken.dll"
    broken.write_bytes(b"MZ" + b"\0" * 64)

    value = diff_assembly_paths([good], [broken]).to_dict()
    DIFF_VALIDATOR.validate(value)

    assert value["schema_version"] == DIFF_SCHEMA
    assert value["success"] is False
    assert value["refusal_code"] == HEADER_REFUSAL_DIFF_INPUT
    assert "header_diff" not in value
    assert "semantic_diff" not in value
    assert "finding_diff" not in value
    assert "upgrade_verdict" not in value
    assert [item["side"] for item in value["errors"]] == ["upgrade"]
    assert value["baseline"]["header_sha256"] is not None
    assert value["upgrade"]["header_sha256"] is None


def test_preview_runs_from_the_packaged_product_wheel(tmp_path: Path) -> None:
    import os
    import shutil
    import subprocess
    import sys
    import zipfile

    from release import build_reproducible_wheel

    # Build out of process: the in-process backend memoizes a shared build/ tree that other suites remove.
    root = Path(__file__).resolve().parents[3]
    dist = tmp_path / "dist"
    before = {entry.name for entry in root.iterdir()}
    try:
        build_reproducible_wheel.build_wheel(root, dist)
        wheel = next(dist.glob("*.whl"))
    finally:
        # Clean up under the build lock, keeping the lock file, so a concurrent build is never cut short.
        with build_reproducible_wheel.build_lock(root):
            for entry in root.iterdir():
                if entry.name in before:
                    continue
                if entry.name == "build":
                    for child in entry.iterdir():
                        if child.name != build_reproducible_wheel.BUILD_LOCK_PATH.name:
                            shutil.rmtree(child, ignore_errors=True) if child.is_dir() else child.unlink(missing_ok=True)
                elif entry.name.endswith(".egg-info"):
                    shutil.rmtree(entry, ignore_errors=True)
    installed = tmp_path / "installed"
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        archive.extractall(installed)

    assert "simplwin_clz/header_preview.py" in names
    assert "simplwin_clz/schemas/simplplus-header-preview-v1.schema.json" in names
    assert "simplwin_clz/schemas/simplplus-header-diff-v1.schema.json" in names

    main, helper = _clean_pair()
    for item in (main, helper):
        (tmp_path / item.name).write_bytes(item.payload)
    environment = dict(os.environ, PYTHONPATH=str(installed))
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "simpl_compiler.product_cli",
            "simplsharp-header-preview",
            "--assembly",
            str(tmp_path / main.name),
            "--assembly",
            str(tmp_path / helper.name),
        ],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert completed.returncode == 0, completed.stderr[-2000:]
    value = json.loads(completed.stdout)
    PREVIEW_VALIDATOR.validate(value)
    assert value["header_sha256"] == _preview(main, helper)["header_sha256"]
