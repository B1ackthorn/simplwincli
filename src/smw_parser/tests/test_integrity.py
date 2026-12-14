from dataclasses import asdict

import pytest

from smw_parser.integrity import IntegrityLibrary, lint_integrity, require_integrity
from smw_parser.lint_smw import lint
from smw_parser.parse_smw import RawBlock, RawDocument, SmwResourceLimitError


def block(kind, handle=None, **fields):
    pairs = [("ObjTp", kind)]
    if handle is not None:
        pairs.append(("H", str(handle)))
    return RawBlock(pairs + [(key, str(value)) for key, value in fields.items()])


def document(*blocks):
    return RawDocument(list(blocks))


@pytest.mark.parametrize(("kind", "label"), [
    ("Ui", "A User Interface object"), ("Db", "A Database object"), ("Cm", "Communication port object"),
    ("Cs", "connection sheet"), ("SrU", "Serial Upload Info"), ("CrU", "Cresnet Upload Info"),
    ("EtU", "Ethernet Upload Info"),
])
def test_object_device(kind, label):
    doc = document(block("Dv", "10.14,20", PrH=1), block(kind, 2, DvH=15), block(kind, 3, DvH=13))
    finding, = lint(doc, rule_set="integrity")
    assert asdict(finding) == {
        "severity": "ERROR", "ide_severity": 3, "rule": "integrity.object_device",
        "message": f"Program data integrity: {label} [2] is linked to Device instance at handle [15] that does not exist. Contact Crestron.",
        "handle": "2", "obj_type": kind, "block_index": 1,
    }
    with pytest.raises(ValueError, match="IDE severity 3.*--allow-integrity-errors"):
        require_integrity(doc)
    require_integrity(doc, allow_integrity_errors=True)
    with pytest.raises(ValueError, match="must be a boolean"):
        require_integrity(doc, allow_integrity_errors="true")


@pytest.mark.parametrize(("key", "kind", "label"), [
    ("SmH", "Sm", "Device Symbol"), ("CmH", "Cm", "COM Port Info"), ("DbH", "Db", "Database Info"),
    ("UiH", "Ui", "VTPro lnked project info"), ("CsH", "Cs", "Connection Sheet"), ("EtH", "Et", "Ethernet info"),
])
def test_device_item(key, kind, label):
    doc = document(block("Dv", 2, PrH=1, Nm="Unit", DvC=30, **{key: 9}))
    finding, = lint_integrity(doc, IntegrityLibrary({}, {30: {}}, {}))
    assert finding.rule == "integrity.device_item" and finding.ide_severity == 3
    assert f"[{label}] item at handle [9]" in finding.message
    doc.blocks.append(block(kind, 9, DvH=2))
    assert not lint_integrity(doc)


def test_hdbt_ethernet_link_uses_library_property():
    doc = document(block("Dv", 2, DvC=30, EtH=9))
    assert not lint_integrity(doc, IntegrityLibrary({}, {30: {"IsHDBT": "True"}}, {}))
    assert not lint_integrity(doc)
    with pytest.raises(ValueError, match="locked device table"):
        require_integrity(doc, allow_integrity_errors=True)


@pytest.mark.parametrize(("key", "label"), [
    ("SmH", "symbol handle"), ("SbH", "subsystem handle"), ("Sb2H", "subsystem2 handle"),
    ("CmH", "COM Port Info"), ("DbH", "Database Info"), ("UiH", "VTPro linked project info"),
    ("CsH", "Connection Sheet"), ("EtH", "Ethernet info handle"),
])
def test_slot_data(key, label):
    doc = document(block("Dv", 5, DvF="Sl", **{key: 9}))
    f, = lint_integrity(doc)
    assert f.rule == "integrity.device_data" and f.ide_severity == 3
    assert f"missing data [{label} : 9]" in f.message


@pytest.mark.parametrize(("key", "kind"), [("SerUpl", "SrU"), ("EthUpl", "EtU"), ("NetUpl", "CrU")])
def test_upload_links(key, kind):
    doc = document(block("Dv", 2, **{key: 4}), block("Dv", 3, DvF="Sl", **{key: 4}))
    assert [(f.rule, f.ide_severity) for f in lint_integrity(doc)] == [
        ("integrity.device_upload", 2), ("integrity.slot_upload", 2),
    ]
    require_integrity(doc)
    doc.blocks.append(block(kind, 4, DvH=2))
    assert [f.rule for f in lint_integrity(doc)] == ["integrity.slot_upload"]


def test_device_tree_parent_child_and_reciprocal():
    doc = document(block("Dv", 2, PrH=1, mC=1, C1=20), block("Dv", 4, PrH=2), block("Dv", 8, PrH=9))
    assert [(f.rule, f.handle, f.ide_severity) for f in lint_integrity(doc)] == [
        ("integrity.device_child", "2", 3), ("integrity.device_backlink", "4", 3), ("integrity.device_parent", "8", 3),
    ]
    doc.blocks[0].set("C1", "4")
    doc.blocks[2].set("DvC", "424")
    assert not lint_integrity(doc)


def test_symbol_tree_parent_child_and_repair():
    doc = document(block("Sm", 2, Nm="Parent", mC=1, C1=5), block("Sm", 3, Nm="Child", PrH=2),
                   block("Sm", 7, PrH=6, DvH=10))
    assert "from symbol [S-0] to symbol [S-2]" in lint_integrity(doc)[1].message
    assert [(f.rule, f.ide_severity) for f in lint_integrity(doc)] == [
        ("integrity.symbol_child", 3), ("integrity.symbol_backlink", 2),
        ("integrity.symbol_parent", 3), ("integrity.symbol_data", 3),
    ]


def test_locked_library_codes_and_original_data_source():
    doc = document(block("Sm", 2, SmC=91), block("Dv", 3, DvC=92, TioFile="Part.tio", DvVr="2.0"))
    library = IntegrityLibrary({}, {}, {})
    device, symbol = lint_integrity(doc, library)
    assert device.rule == "integrity.device_code" and device.ide_severity == 3
    assert "Original data source is: [Part.tio : 2.0]." in device.message
    assert symbol.rule == "integrity.symbol_code" and symbol.ide_severity == 3
    assert not lint_integrity(doc, IntegrityLibrary({91: {}}, {92: {}}, {}))


def test_signal_pins_and_recreated_signal():
    doc = document(block("Hd", S0Nd=1, S1Nd=2, SLNd=3), block("Sm", 5, mI=2, I1=7, I2=19,
                   tO=3, mO=1, O1=1, O2=7, O3=4), block("Sg", 4), block("Sg", 9))
    high, hole = lint_integrity(doc)
    assert (high.rule, high.ide_severity) == ("integrity.symbol_data", 3)
    assert "missing data [signal : 19]" in high.message
    assert (hole.rule, hole.ide_severity) == ("integrity.signal_recreated", 2)
    assert "[SIMPL_ADDED_SIG_7]" in hole.message


def test_smart_object_symbol_is_fatal_and_minus_one_is_discarded():
    doc = document(block("CED", 2, SmH=-1), block("CED", 3, SmH=7))
    f, = lint_integrity(doc)
    assert (f.rule, f.ide_severity) == ("integrity.smart_object_symbol", 4)
    with pytest.raises(ValueError, match="IDE severity 4"):
        require_integrity(doc, allow_integrity_errors=True)


def test_fusion_guid_uses_active_system_and_first_guid_parameter():
    doc = document(block("Hd", TargetFusionProcessor=2), block("FusionGUID", Code=2, SH1=9, GUID1="ABCD"),
                   block("Sm", 9, SmC=31, mP=2, P1="wrong", P2="abcd"))
    library = IntegrityLibrary({31: RawBlock([("ParamIsGuid2", "True")])}, {}, {})
    assert not lint_integrity(doc, library)
    doc.blocks[-1].set("P2", "different")
    f, = lint_integrity(doc, library)
    assert (f.rule, f.ide_severity) == ("integrity.fusion_guid", 2)


def test_empty_dsp_resync_data():
    doc = document(block("DSJ", 4, DsjFile=r"Project\Audio.dsj"),
                   block("Resync", 2, DsjH=4, ResyncLibId="SyntheticDSP"))
    f, = lint_integrity(doc)
    assert (f.rule, f.ide_severity, f.severity) == ("integrity.dsp_resync", 1, "INFO")
    assert "[Audio]" in f.message
    doc.blocks[1].set("SmplCOutputCue1", "Output")
    assert not lint_integrity(doc)


def test_compressed_handle_budget_is_checked_before_expansion():
    with pytest.raises(SmwResourceLimitError, match="logical record"):
        require_integrity(document(block("Dv", "4.1999999999")), allow_integrity_errors=True)


def test_undefined_reserved_signal_uses_the_severity_three_diagnostic():
    doc = document(block("Sm", 5, mI=1, I1=2), block("Sg", 9))
    finding, = lint_integrity(doc)
    assert (finding.rule, finding.ide_severity) == ("integrity.undefined_signal", 3)
    assert "undefined signal [handle 2]" in finding.message


def test_slot_link_to_a_tio_symbol_names_its_origin():
    doc = document(block("Dv", 5, DvF="Sl", SmH=9), block("Sm", 9, TioFile="Control.tio", DvVr="2"))
    finding, = lint_integrity(doc)
    assert finding.message.endswith("Original data source is: [Control.tio : 2]. Contact Crestron.")
