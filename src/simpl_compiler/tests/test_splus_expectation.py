"""Synthetic documents only, built here from the minimum ``.smw``/``.umc`` block grammar the derivation reads."""

from __future__ import annotations

import pytest

from simpl_compiler import splus_expectation
from simpl_compiler.splus_expectation import (
    RESERVED_ROOT_HANDLES,
    SE_EXPECTED_LABEL_ABSENT,
    SE_DUPLICATE_EMITTED_LABEL,
    SE_NO_LOGIC_ROOT,
    SE_RESERVED_DECLARATION_HANDLE,
    SE_UNEXPLAINED_EMITTED_LABEL,
    SE_RESOURCE_LIMIT,
    SE_INVALID_TREE,
    SplusExpectationError,
    derive_splus_expectation,
    verify_emitted_labels,
)


def _block(**pairs: object) -> str:
    body = "\n".join(f"{key}={value}" for key, value in pairs.items())
    return f"[\n{body}\n]\n"


def _document(*blocks: str) -> bytes:
    header = _block(ObjTp="FSgntr", Sgntr="SimplWindow") + _block(ObjTp="Hd", PrNm="T")
    return (header + "".join(blocks)).encode("latin-1")


def _logic(handle: int, *children: int, name: str = "Logic") -> str:
    pairs: dict[str, object] = {"ObjTp": "Sm", "H": handle, "SmC": 156, "Nm": name}
    pairs["mC"] = len(children)
    for slot, child in enumerate(children, start=1):
        pairs[f"C{slot}"] = child
    return _block(**pairs)


def _symbol(handle: int, smc: int, name: str, *children: int, **extra: object) -> str:
    pairs: dict[str, object] = {"ObjTp": "Sm", "H": handle, "SmC": smc, "Nm": name}
    if children:
        pairs["mC"] = len(children)
        for slot, child in enumerate(children, start=1):
            pairs[f"C{slot}"] = child
    pairs.update(extra)
    return _block(**pairs)


def test_a_top_level_splus_instance_is_expected_at_its_slot() -> None:
    document = _document(
        _logic(4, 10, 11),
        _symbol(10, 3, "OR"),
        _symbol(11, 103, "Thing v1.0.usp"),
    )

    expectation = derive_splus_expectation(document, {})

    assert expectation.expected_labels == ("S-2",)
    assert expectation.expected_modules == ("Thing v1.0.usp",)
    assert expectation.exact is True


def test_nesting_starts_a_new_label_segment_per_module_body() -> None:
    module = _document(
        _logic(4, 20, 21),
        _symbol(20, 3, "OR"),
        _symbol(21, 103, "Inner v1.0.usp"),
    )
    document = _document(
        _logic(4, 9),
        _symbol(9, 156, "SUBSYSTEM", 10),
        _symbol(10, 155, "Mod.umc"),
    )

    expectation = derive_splus_expectation(document, {"Mod.umc": module})

    assert expectation.expected_labels == ("S-1.1:S-2",)
    assert expectation.consulted_modules == ("Mod.umc",)


def test_one_module_declared_twice_yields_two_distinct_labels() -> None:
    module = _document(_logic(4, 20), _symbol(20, 103, "Inner v1.0.usp"))
    document = _document(
        _logic(4, 10, 11),
        _symbol(10, 155, "Mod.umc"),
        _symbol(11, 155, "Mod.umc"),
    )

    expectation = derive_splus_expectation(document, {"Mod.umc": module})

    assert expectation.expected_labels == ("S-1:S-1", "S-2:S-1")


def test_a_suppressed_declaration_and_its_subtree_are_not_expected() -> None:
    module = _document(_logic(4, 20), _symbol(20, 103, "Inner v1.0.usp"))
    document = _document(
        _logic(4, 10, 11, 12),
        _symbol(10, 155, "Mod.umc", **{"OpF": 0}),
        _symbol(11, 155, "Mod.umc"),
        _symbol(12, 103, "Direct v1.0.usp", **{"OpF": 0}),
    )

    expectation = derive_splus_expectation(document, {"Mod.umc": module})

    assert expectation.expected_labels == ("S-2:S-1",)
    assert [item.label for item in expectation.suppressed] == ["S-1", "S-3"]
    assert expectation.exact is True


def test_a_nonzero_opf_does_not_suppress() -> None:
    document = _document(
        _logic(4, 10),
        _symbol(10, 103, "Thing v1.0.usp", **{"OpF": 1}),
    )

    assert derive_splus_expectation(document, {}).expected_labels == ("S-1",)


def test_a_module_body_the_closure_does_not_carry_is_opaque_not_missing() -> None:
    document = _document(_logic(4, 10), _symbol(10, 155, "Vendor.cmc"))

    expectation = derive_splus_expectation(document, {})

    assert expectation.expected_labels == ()
    assert [(d.label, d.reason) for d in expectation.opaque] == [
        ("S-1", "body-not-locked")
    ]
    assert expectation.exact is False


def test_a_body_with_no_logic_root_is_opaque() -> None:
    body = _document(_symbol(1, 157, "Central Control Modules"))
    document = _document(_logic(4, 10), _symbol(10, 155, "Rootless.umc"))

    expectation = derive_splus_expectation(document, {"Rootless.umc": body})

    assert expectation.expected_labels == ()
    assert [d.reason for d in expectation.opaque] == ["body-no-logic-root"]
    assert expectation.exact is False


def test_a_shifted_body_is_walked_rather_than_treated_as_opaque() -> None:
    plain = _document(_logic(4, 20), _symbol(20, 103, "Inner v1.0.usp"))
    shifted = b"[\nObjTp=Hd\n]\nFeSchVr=001\n" + bytes(
        byte << 1 & 0xFF for byte in plain
    )
    document = _document(_logic(4, 10), _symbol(10, 155, "Shifted.umc"))

    expectation = derive_splus_expectation(document, {"Shifted.umc": shifted})

    assert expectation.expected_labels == ("S-1:S-1",)
    assert expectation.opaque == ()
    assert expectation.exact is True


def test_a_module_cycle_is_opaque_rather_than_unbounded() -> None:
    module = _document(_logic(4, 20), _symbol(20, 155, "Mod.umc"))
    document = _document(_logic(4, 10), _symbol(10, 155, "Mod.umc"))

    expectation = derive_splus_expectation(document, {"Mod.umc": module})

    assert expectation.expected_labels == ()
    assert [d.reason for d in expectation.opaque] == ["module-cycle"]


def test_oversized_shifted_body_is_opaque_and_never_exact() -> None:
    encoded = b"\x1e999999999999999999\x1dA\x1f"
    shifted = b"FeSchVr=001\n" + bytes(byte << 1 for byte in encoded)
    document = _document(_logic(4, 10), _symbol(10, 155, "Oversized.umc"))

    expectation = derive_splus_expectation(document, {"Oversized.umc": shifted})

    assert expectation.expected_labels == ()
    assert [(d.module, d.reason) for d in expectation.opaque] == [("Oversized.umc", "body-unparseable")]
    assert expectation.exact is False


def test_inflated_child_count_refuses_before_walking_slots() -> None:
    document = _document(_block(ObjTp="Sm", H=4, SmC=156, Nm="Logic", mC=10**20))
    with pytest.raises(SplusExpectationError, match="child count exceeds") as caught:
        derive_splus_expectation(document, {})
    assert caught.value.code == SE_RESOURCE_LIMIT


def test_folder_cycle_is_a_named_refusal() -> None:
    document = _document(_logic(4, 10), _symbol(10, 156, "Loop", 10))
    with pytest.raises(SplusExpectationError, match="child lists contain a cycle") as caught:
        derive_splus_expectation(document, {})
    assert caught.value.code == SE_INVALID_TREE


def test_deep_folder_chain_is_bounded(monkeypatch) -> None:
    monkeypatch.setattr(splus_expectation, "_MAX_TREE_DEPTH", 3)
    document = _document(_logic(4, 10), _symbol(10, 156, "A", 11),
                         _symbol(11, 156, "B", 12), _symbol(12, 156, "C", 13), _symbol(13, 103, "End.usp"))
    with pytest.raises(SplusExpectationError, match="logic nesting exceeds"):
        derive_splus_expectation(document, {})


def test_repeated_module_expansion_consumes_one_shared_visit_budget(monkeypatch) -> None:
    monkeypatch.setattr(splus_expectation, "_MAX_DECLARATIONS", 4)
    document = _document(_logic(4, 10, 11, 12), *(_symbol(h, 155, "Mod.umc") for h in (10, 11, 12)))
    module = _document(_logic(4, 20), _symbol(20, 103, "Inner.usp"))
    with pytest.raises(SplusExpectationError, match="expanded declaration count exceeds"):
        derive_splus_expectation(document, {"Mod.umc": module})


def test_decoded_budget_counts_each_distinct_body_once(monkeypatch) -> None:
    module = _document(_logic(4, 20), _symbol(20, 103, "Inner.usp"))
    monkeypatch.setattr(splus_expectation, "_MAX_DECODED_BODY_BYTES", len(module))
    repeated = _document(_logic(4, 10, 11), _symbol(10, 155, "A.umc"), _symbol(11, 155, "A.umc"))
    assert derive_splus_expectation(repeated, {"A.umc": module}).exact
    distinct = repeated.replace(b"H=11\nSmC=155\nNm=A.umc", b"H=11\nSmC=155\nNm=B.umc")
    with pytest.raises(SplusExpectationError, match="decoded module bytes exceed"):
        derive_splus_expectation(distinct, {"A.umc": module, "B.umc": module})


def test_module_count_is_bounded(monkeypatch) -> None:
    monkeypatch.setattr(splus_expectation, "_MAX_MODULE_BODIES", 1)
    document = _document(_logic(4, 10), _symbol(10, 155, "A.umc"))
    with pytest.raises(SplusExpectationError, match="module body count exceeds"):
        derive_splus_expectation(document, {"A.umc": b"", "B.umc": b""})


def test_duplicate_child_slot_is_ambiguous() -> None:
    document = _document(_logic(4, 10).replace("C1=10", "C1=10\nC1=11"), _symbol(10, 103, "A.usp"))
    with pytest.raises(SplusExpectationError, match="repeats child slot") as caught:
        derive_splus_expectation(document, {})
    assert caught.value.code == SE_INVALID_TREE


def test_the_logic_root_is_chosen_by_name_not_by_handle() -> None:
    """Device trees number their children from 1 too, so the root matters."""

    document = _document(
        _symbol(1, 157, "Central Control Modules", 30),
        _symbol(30, 7051, "Cresnet", 31),
        _symbol(31, 103, "NotLogic v1.0.usp"),
        _logic(4, 10),
        _symbol(10, 103, "Real v1.0.usp"),
    )

    expectation = derive_splus_expectation(document, {})

    assert expectation.expected_labels == ("S-1",)
    assert expectation.expected_modules == ("Real v1.0.usp",)


def test_a_top_level_declaration_on_a_reserved_root_handle_refuses() -> None:
    document = _document(
        _logic(4, 5),
        _symbol(5, 103, "Thing v1.0.usp"),
    )

    with pytest.raises(SplusExpectationError) as excinfo:
        derive_splus_expectation(document, {})
    assert excinfo.value.code == SE_RESERVED_DECLARATION_HANDLE
    assert excinfo.value.detail == ["S-1"]


def test_every_reserved_root_handle_refuses_a_top_level_declaration() -> None:
    for handle in sorted(RESERVED_ROOT_HANDLES):
        # The root lives at handle 100, so a declaration can sit on each reserved handle 1-5 without colliding with it.
        document = _document(_logic(100, handle), _symbol(handle, 103, "Thing v1.0.usp"))

        with pytest.raises(SplusExpectationError) as excinfo:
            derive_splus_expectation(document, {})
        assert excinfo.value.code == SE_RESERVED_DECLARATION_HANDLE


def test_a_nested_declaration_on_a_reserved_handle_is_unaffected() -> None:
    module = _document(_logic(4, 5), _symbol(5, 103, "Inner v1.0.usp"))
    document = _document(_logic(4, 10), _symbol(10, 155, "Mod.umc"))

    expectation = derive_splus_expectation(document, {"Mod.umc": module})

    assert expectation.expected_labels == ("S-1:S-1",)


def test_an_ordinary_handle_above_the_reserved_band_is_unaffected() -> None:
    document = _document(_logic(4, 6), _symbol(6, 103, "Thing v1.0.usp"))

    expectation = derive_splus_expectation(document, {})

    assert expectation.expected_labels == ("S-1",)


def test_a_document_without_a_logic_container_refuses() -> None:
    document = _document(_symbol(1, 157, "Central Control Modules"))

    with pytest.raises(SplusExpectationError) as excinfo:
        derive_splus_expectation(document, {})
    assert excinfo.value.code == SE_NO_LOGIC_ROOT


def test_module_bodies_are_matched_case_insensitively_on_the_basename() -> None:
    module = _document(_logic(4, 20), _symbol(20, 103, "Inner v1.0.usp"))
    document = _document(_logic(4, 10), _symbol(10, 155, "SUB\\MOD.UMC"))

    expectation = derive_splus_expectation(document, {"Mod.umc": module})

    assert expectation.expected_labels == ("S-1:S-1",)


def _expectation(*labels: str):
    document = _document(
        _logic(4, *range(10, 10 + len(labels))),
        *(
            _symbol(10 + index, 103, f"M{index}.usp")
            for index in range(len(labels))
        ),
    )
    return derive_splus_expectation(document, {})


def test_verify_accepts_an_exactly_matching_run() -> None:
    expectation = _expectation("a", "b")

    report = verify_emitted_labels(expectation, ("S-1", "S-2"))

    assert report["expected_instances"] == 2
    assert report["emitted_instances"] == 2
    assert report["attributed_to_opaque_declarations"] == []
    assert report["exact"] is True


def test_verify_refuses_a_partial_run_and_names_every_missing_label() -> None:
    expectation = _expectation("a", "b")

    with pytest.raises(SplusExpectationError) as excinfo:
        verify_emitted_labels(expectation, ("S-1",))
    assert excinfo.value.code == SE_EXPECTED_LABEL_ABSENT
    assert excinfo.value.detail == ["S-2"]


def test_verify_refuses_an_emitted_label_the_source_does_not_explain() -> None:
    expectation = _expectation("a")

    with pytest.raises(SplusExpectationError) as excinfo:
        verify_emitted_labels(expectation, ("S-1", "S-4:S-2"))
    assert excinfo.value.code == SE_UNEXPLAINED_EMITTED_LABEL
    assert excinfo.value.detail == ["S-4:S-2"]


def test_verify_attributes_an_extra_record_to_an_opaque_declaration() -> None:
    document = _document(
        _logic(4, 10, 11),
        _symbol(10, 103, "Thing v1.0.usp"),
        _symbol(11, 155, "Vendor.cmc"),
    )
    expectation = derive_splus_expectation(document, {})

    report = verify_emitted_labels(expectation, ("S-1", "S-2:S-2"))

    assert report["attributed_to_opaque_declarations"] == ["S-2:S-2"]
    assert report["exact"] is False


def test_an_opaque_prefix_does_not_excuse_a_merely_similar_label() -> None:
    document = _document(_logic(4, 10), _symbol(10, 155, "Vendor.cmc"))
    expectation = derive_splus_expectation(document, {})

    # "S-12:S-2" shares a textual prefix with "S-1" but is a different slot.
    with pytest.raises(SplusExpectationError) as excinfo:
        verify_emitted_labels(expectation, ("S-12:S-2",))
    assert excinfo.value.code == SE_UNEXPLAINED_EMITTED_LABEL


def test_verify_refuses_a_duplicated_emitted_label() -> None:
    expectation = _expectation("a")

    with pytest.raises(SplusExpectationError) as excinfo:
        verify_emitted_labels(expectation, ("S-1", "S-1"))
    assert excinfo.value.code == SE_DUPLICATE_EMITTED_LABEL
