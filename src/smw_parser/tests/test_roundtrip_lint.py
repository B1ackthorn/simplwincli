from copy import deepcopy

import pytest

from smw_parser.parse_smw import RawBlock, RawDocument
from smw_parser.roundtrip_lint import RoundtripError, lint_roundtrip, require_roundtrip, require_splus_filenames


def program() -> RawDocument:
    return RawDocument(blocks=[
        RawBlock([("Version", "1")]),
        RawBlock([("ObjTp", "FSgntr"), ("Sgntr", "SimplWindow"), ("RelVrs", "4.0"),
                  ("IntStrVrs", "1"), ("MinSMWVrs", "4.0"), ("MinTIOVrs", "1"), ("SavedBy", "SMW4.0")]),
        RawBlock([("ObjTp", "Hd"), ("PrNm", "Synthetic.smw"),
                  ("S0Nd", "1"), ("S1Nd", "2"), ("SLNd", "3")]),
        RawBlock([("ObjTp", "Dv"), ("H", "2"), ("Ad", "00"), ("PrH", "1"),
                  ("mC", "1"), ("C1", "3")]),
        RawBlock([("ObjTp", "Dv"), ("H", "3.10"), ("Ad", "01"), ("PrH", "2")]),
        RawBlock([("ObjTp", "Sm"), ("H", "1"), ("SmC", "900001"), ("Nm", "Container"),
                  ("mC", "1"), ("C1", "2")]),
        RawBlock([("ObjTp", "Sm"), ("H", "2"), ("SmC", "900002"), ("Nm", "Synthetic symbol"),
                  ("PrH", "1"), ("DvH", "5"), ("mI", "2"), ("I1", "2"), ("I2", "4"),
                  ("mO", "1"), ("tO", "1"), ("O1", "5")]),
        RawBlock([("ObjTp", "Sg"), ("H", "4"), ("Nm", "Input [café] \\ x=y")]),
        RawBlock([("ObjTp", "Sg"), ("H", "5"), ("Nm", "Output"), ("SgTp", "2")]),
    ])


def rules(source):
    return {f.rule for f in lint_roundtrip(source)}


def test_synthetic_vendor_structure_is_byte_exact():
    doc = program()
    payload = doc.to_bytes()
    assert not lint_roundtrip(payload)
    assert RawDocument.parse_bytes(payload).to_bytes() == payload


@pytest.mark.parametrize("transform, rule", [
    (lambda b: b.replace(b"\r\n", b"\n"), "line_endings"),
    (lambda b: b[:-2], "line_endings"),
    (lambda b: b.replace(b"\r\n", b"\n", 1), "framing"),
    (lambda b: b"\xef\xbb\xbf" + b, "encoding"),
    (lambda b: b.replace(b"Output", b"Out\0put"), "encoding"),
    (lambda b: b + b"[\r\n", "framing"),
])
def test_named_byte_failures(transform, rule):
    assert f"roundtrip.{rule}" in rules(transform(program().to_bytes()))


@pytest.mark.parametrize("transform", [lambda b: b.replace(b"\r\n", b"\n"), lambda b: b[:-2]])
def test_consistent_lf_and_eof_without_a_delimiter_preserve_input_bytes(transform):
    payload = transform(program().to_bytes())
    findings = lint_roundtrip(payload)
    assert [(f.rule, f.severity) for f in findings] == [("roundtrip.line_endings", "WARN")]
    assert RawDocument.parse_bytes(payload).to_bytes() == payload
    require_roundtrip(payload)


def test_mutated_document_is_strictly_reparsed():
    doc = program()
    doc.blocks[-1].pairs.append(("Nm", "injected\r\n]\r\n"))
    assert rules(doc) == {"roundtrip.serialization"}
    doc = program()
    doc.lossy = True
    assert rules(doc) == {"roundtrip.serialization"}


@pytest.mark.parametrize("kind,key", [("FSgntr", "SavedBy"), ("Hd", "PrNm"), ("Sm", "SmC"), ("Dv", "Ad"), ("Sg", "Nm")])
def test_required_fields(kind, key):
    doc = program()
    next(doc.of_type(kind)).remove(key)
    assert "roundtrip.required_key" in rules(doc)


def test_unknown_fields_and_object_types_fail_closed():
    doc = program()
    doc.blocks[-1].set("FutureSemanticField", "1")
    assert "roundtrip.unknown_key" in rules(doc)
    doc.blocks[-1].set("ObjTp", "FutureObject")
    assert "roundtrip.object_type" in rules(doc)


def test_device_tag_survives_an_unrelated_edit():
    doc = program()
    next(doc.of_type("Dv")).set("DvTg", "72")
    original = doc.to_bytes()
    parsed = RawDocument.parse_bytes(original)
    next(parsed.of_type("Hd")).set("PrNm", "Edited.smw")
    edited = parsed.to_bytes()
    require_roundtrip(edited)
    assert edited == original.replace(b"PrNm=Synthetic.smw", b"PrNm=Edited.smw")


@pytest.mark.parametrize("kind,key,value,rule", [
    ("Dv", "DvTg", "", "value_form"),
    ("Dv", "DvTg", "0", "value_form"),
    ("Dv", "DvTg", "027", "value_form"),
    ("Dv", "DvTg", "-27", "value_form"),
    ("Dv", "DvTg", "2.7", "value_form"),
    ("Dv", "DvTg", "2147483648", "value_form"),
    ("Dv", "DvTg", "9" * 11, "value_form"),
    ("Sm", "DvTg", "27", "unknown_key"),
    ("Dv", "DvTg1", "27", "unknown_key"),
])
def test_device_tag_refusals(kind, key, value, rule):
    doc = program()
    next(doc.of_type(kind)).set(key, value)
    with pytest.raises(RoundtripError) as error:
        require_roundtrip(doc)
    assert [(f.rule, f.obj_type) for f in error.value.findings] == [(f"roundtrip.{rule}", kind)]


def test_order_and_duplicate_singletons():
    doc = program()
    doc.blocks.append(deepcopy(doc.blocks[1]))
    assert {"roundtrip.section_order", "roundtrip.section_count"} <= rules(doc)
    doc = program()
    doc.blocks[-1].pairs.reverse()
    assert "roundtrip.field_order" in rules(doc)


@pytest.mark.parametrize("handle", ["0", "-2", "3.2", "2,2", "2.4,4.6", "2147483648", "2..3"])
def test_invalid_device_handles(handle):
    doc = program()
    list(doc.of_type("Dv"))[1].set("H", handle)
    assert "roundtrip.handle_form" in rules(doc)


def test_compressed_ranges_are_indexed_without_expansion():
    doc = program()
    list(doc.of_type("Dv"))[1].set("H", "3.2147483647")
    assert not lint_roundtrip(doc)
    doc.blocks.insert(5, RawBlock([("ObjTp", "Dv"), ("H", "10"), ("Ad", "02")]))
    assert "roundtrip.duplicate_handle" in rules(doc)


def test_duplicate_handles_and_fields_are_never_collapsed():
    doc = program()
    doc.blocks[-1].set("H", "4")
    assert "roundtrip.duplicate_handle" in rules(doc)
    doc = program()
    list(doc.of_type("Sm"))[1].pairs.append(("I2", "5"))
    assert "roundtrip.duplicate_key" in rules(doc)


@pytest.mark.parametrize("key,value,rule", [
    ("I1", "0", "reference_missing"), ("I1", "-1", "reference_form"),
    ("I1", "9", "reference_missing"), ("I1", "x", "reference_form"),
    ("DvH", "11", "reference_missing"), ("PrH", "900", "reference_missing"),
])
def test_typed_reference_integrity(key, value, rule):
    doc = program()
    list(doc.of_type("Sm"))[1].set(key, value)
    assert f"roundtrip.{rule}" in rules(doc)


def test_only_explicit_header_constants_resolve():
    doc = program()
    next(doc.of_type("Hd")).remove("S1Nd")
    assert "roundtrip.reference_missing" in rules(doc)
    doc = program()
    doc.blocks[-1].set("H", "2")
    assert "roundtrip.reserved_collision" in rules(doc)


def test_parent_recovery_does_not_require_reciprocal_child_lists():
    doc = program()
    parent = next(doc.of_type("Sm"))
    parent.remove("mC")
    parent.remove("C1")
    assert not lint_roundtrip(doc)


def test_cycles_and_dangling_children():
    doc = program()
    next(doc.of_type("Sm")).set("PrH", "2")
    assert "roundtrip.parent_cycle" in rules(doc)
    doc = program()
    next(doc.of_type("Sm")).set("C1", "900")
    assert "roundtrip.child_missing" in rules(doc)


def test_refusal_carries_diagnostics():
    with pytest.raises(RoundtripError) as caught:
        require_roundtrip(b"")
    assert caught.value.code.startswith("roundtrip.")
    assert caught.value.findings


def test_logic_order_is_reported_and_device_order_is_refused():
    doc = program()
    doc.blocks[5:] = doc.blocks[7:] + doc.blocks[5:7]
    findings = lint_roundtrip(doc)
    assert [(f.rule, f.severity) for f in findings] == [("roundtrip.logic_order", "WARN")]
    require_roundtrip(doc)
    doc.blocks.append(doc.blocks.pop(4))
    assert "roundtrip.section_order" in rules(doc)


def test_child_count_and_parent_disagreement():
    doc = program()
    next(doc.of_type("Sm")).set("mC", "2")
    assert "roundtrip.child_count" in rules(doc)
    doc = program()
    list(doc.of_type("Sm"))[1].remove("PrH")
    assert "roundtrip.child_parent" in rules(doc)


def test_authored_device_goes_before_logic_and_unedited_source_roundtrips(tmp_path):
    doc = program()
    doc.blocks[5:] = doc.blocks[7:] + doc.blocks[5:7]
    device = doc.blocks.pop(4)
    doc.blocks.append(device)
    original = doc.to_bytes()
    path = tmp_path / "room.smw"
    parsed = RawDocument.parse_bytes(original)
    parsed.write(path)
    assert path.read_bytes() == original
    next(parsed.of_type("Hd")).set("PrNm", "room.smw")
    parsed.write(path)
    assert [b.obj_type for b in parsed.blocks] == ["", "FSgntr", "Hd", "Dv", "Dv", "Sg", "Sg", "Sm", "Sm"]
    require_roundtrip(path.read_bytes())


def test_child_beyond_stored_count_resolves_by_its_parent():
    doc = program()
    next(doc.of_type("Sm")).set("mC", "0")
    assert not lint_roundtrip(doc)


@pytest.mark.parametrize("prefix,bound", [("I", "mI"), ("O", "tO"), ("P", "mP")])
def test_sparse_lists_still_require_a_bound(prefix, bound):
    doc = program()
    block = list(doc.of_type("Sm"))[1]
    block.set(f"{prefix}9", "4" if prefix != "P" else "opaque \\x01")
    block.set(bound, "8")
    assert "roundtrip.list_bound" in rules(doc)
    block.set(bound, "9")
    assert not lint_roundtrip(doc)


def test_cosmetic_window_handles_may_repeat():
    doc = program()
    window = RawBlock([("ObjTp", "Bw"), ("H", "1"), ("Hi", "0"), ("Ht", "0"),
                       ("Lx", "0"), ("Ly", "0"), ("Rx", "0"), ("Ry", "0"), ("SH", "1"),
                       ("Xm", "-1"), ("Ym", "-1"), ("Z", "0")])
    doc.blocks[5:5] = [window, deepcopy(window)]
    assert not lint_roundtrip(doc)
    window.set("H", "invalid")
    assert "roundtrip.handle_form" in rules(doc)


def test_interface_filenames_preserve_spaces_and_case_insensitive_binding():
    require_splus_filenames("Mixed Case.usp", "mixed case.USP", "Mixed Case.ush")
    require_splus_filenames(r"C:\Modules\Mixed Case.usp", "Mixed Case.usp", "Mixed Case.ush")
    for source, header in [("Mixed_Case.usp", "Mixed Case.ush"), ("Mixed Case.usp", "Visible Label.ush"),
                           ("", "Mixed Case.ush"), ("Mixed Case.usp", "")]:
        with pytest.raises(RoundtripError, match="roundtrip.interface_filename"):
            require_splus_filenames("Mixed Case.usp", source, header)


def test_huge_index_has_a_named_diagnostic():
    doc = program()
    list(doc.of_type("Sm"))[1].set("I" + "9" * 5000, "4")
    assert lint_roundtrip(doc)
