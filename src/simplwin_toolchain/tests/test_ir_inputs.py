from dataclasses import replace
from hashlib import sha256

import pytest

from smw_parser.parse_smw import RawBlock, RawDocument

from simplwin_toolchain.ir_inputs import (
    IrAsset,
    IrAssetLock,
    IrInputError,
    ResolvedIrInputs,
    derive_ir_expectation,
    parse_ir_driver,
)


def driver(*names: str) -> bytes:
    def tlv(tag, payload):
        return bytes((len(payload) + 2, tag)) + payload

    directory = b"\x01" + b"".join(
        i.to_bytes(2, "little") for i in range(1, len(names) + 1)
    )
    return (
        b"\x04\xf0IR"
        + tlv(253, directory)
        + b"".join(tlv(i, name.encode()) for i, name in enumerate(names, 1))
        + b"\x02\xff"
        + b"".join(tlv(i, b"c\x00" + bytes((i, 0, 0))) for i in range(1, len(names) + 1))
        + b"\x00"
    )


def source(*, origin="1", filename="Device.ir") -> bytes:
    return f"""[
ObjTp=Sm
H=1
SmC=157
mC=1
C1=10
]
[
ObjTp=Sm
H=10
SmC=3392
PrH=1
DvH=31
CF=2
mC=1
C1=20
]
[
ObjTp=Db
H=40
DvH=30
Whc={origin}
DrF={filename}
]
[
ObjTp=Sm
H=20
SmC=107
ObjVer=1
CF=2
DvH=30
PrH=10
n1I=3
mI=3
I2=100
I3=101
mP=2
P1=On
P2=Off
]
[
ObjTp=Dv
H=30
SmH=20
PrH=40
Ad=01
]
[
ObjTp=Dv
H=40
PrH=31
Ad=01
mC=1
C1=30
]
[
ObjTp=Dv
H=31
SmH=10
Ad=06
mC=1
C1=40
]
[
ObjTp=Sg
H=100
Nm=Power_On
]
[
ObjTp=Sg
H=101
Nm=Power_Off
]
""".encode()


def lock_for(
    blob: bytes, *, src: bytes | None = None, origin="stock", name="Device.ir"
) -> IrAssetLock:
    src = src if src is not None else source()
    return IrAssetLock(
        sha256(src).hexdigest(),
        (IrAsset(name, origin, len(blob), sha256(blob).hexdigest()),),
    )


def resolved() -> ResolvedIrInputs:
    blob = driver("On", "Off")
    lock = lock_for(blob)
    assets = {"Device.ir": blob}
    return ResolvedIrInputs(
        lock, tuple(assets.items()), derive_ir_expectation(source(), lock, assets)
    )


def test_exact_source_and_driver_commands_are_bound():
    item = resolved()
    item.validate(source())
    assert [c.name for c in item.expectation.commands] == ["On", "Off"]
    assert [c.input_pin for c in item.expectation.commands] == [2, 3]
    assert item.to_dict()["expectation"]["routing_verified"] is False
    assert item.to_dict()["lock_sha256"] == item.lock.digest
    assert "payload" not in item.to_dict()["expectation"]["commands"][0]


@pytest.mark.parametrize("origin", ["stock", "user", "project"])
@pytest.mark.parametrize("whc", ["1", "2", "4"])
def test_source_origin_requires_the_declared_lock_origin(origin, whc):
    blob = driver("On", "Off")
    src = source(origin=whc)
    lock = lock_for(blob, src=src, origin=origin)
    if (whc, origin) in {("1", "stock"), ("2", "user"), ("2", "project"), ("4", "project")}:
        result = derive_ir_expectation(src, lock, {"Device.ir": blob})
        assert [command.payload for command in result.commands] == list(parse_ir_driver(blob).values())
        assert result.to_dict()["routing_verified"] is False
    else:
        with pytest.raises(IrInputError, match="origin"):
            derive_ir_expectation(src, lock, {"Device.ir": blob})


def test_project_origin_never_rebinds_source_or_driver_identity():
    blob = driver("On", "Off")
    src = source(origin="4")
    lock = lock_for(blob, src=src, origin="project")
    with pytest.raises(IrInputError, match="entrypoint differs"):
        derive_ir_expectation(src.replace(b"Whc=4", b"Whc=2"), lock, {"Device.ir": blob})
    with pytest.raises(IrInputError, match="drifted"):
        derive_ir_expectation(src, lock, {"Device.ir": driver("On", "Bad")})


@pytest.mark.parametrize(
    "before,after",
    [
        (b"Whc=4", b"Whc=3"),
        (b"Whc=4", b"Whc=04"),
        (b"Whc=4", b'Whc="4"'),
        (b"Whc=4", b"Whc=4\nWhc=4"),
        (b"DrF=Device.ir", b"DrF=../Device.ir"),
        (b"n1I=3", b"n1I=4"),
        (b"P1=On", b"P1=Unknown"),
        (b"I2=100", b"I1=100\nI2=100"),
        (b"CF=2", b"CF=2\nOpF=0"),
        (b"C1=20", b"C1=999"),
    ],
)
def test_project_origin_preserves_source_refusals(before, after):
    blob = driver("On", "Off")
    src = source(origin="4").replace(before, after)
    with pytest.raises(IrInputError):
        derive_ir_expectation(src, lock_for(blob, src=src, origin="project"), {"Device.ir": blob})


@pytest.mark.parametrize("origin,locked_origin", [("1", "stock"), ("2", "user"), ("4", "project")])
@pytest.mark.parametrize("connected", [False, True])
def test_only_wired_slots_require_usable_command_data(origin, locked_origin, connected):
    blob = driver("On", "Off")
    src = source(origin=origin).replace(b"P1=On", b"P1=")
    if not connected:
        src = src.replace(b"I2=100\n", b"")
    lock = lock_for(blob, src=src, origin=locked_origin)
    if connected:
        with pytest.raises(IrInputError, match="IR-WIRED-FUNCTION-MISSING"):
            derive_ir_expectation(src, lock, {"Device.ir": blob})
    else:
        assert [c.name for c in derive_ir_expectation(src, lock, {"Device.ir": blob}).commands] == ["Off"]


@pytest.mark.parametrize(
    "name",
    [
        "../Device.ir",
        "folder/Device.ir",
        "C:Device.ir",
        "NUL.ir",
        "Device.ir ",
        '"Device.ir"',
        "a\x00.ir",
    ],
)
def test_unsafe_names_refuse(name):
    with pytest.raises(IrInputError, match="filename"):
        IrAssetLock.from_dict(lock_for(driver("On", "Off"), name=name).to_dict())


def test_lock_json_rejects_duplicate_fields_and_unclassified_fields(tmp_path):
    path = tmp_path / "lock.json"
    path.write_text('{"assets":[],"assets":[]}')
    with pytest.raises(IrInputError, match="duplicate"):
        IrAssetLock.from_path(path)
    doc = resolved().lock.to_dict()
    doc["fallback"] = True
    with pytest.raises(IrInputError, match="unsupported"):
        IrAssetLock.from_dict(doc)


@pytest.mark.parametrize("value", [None, [], {}, 1])
def test_non_string_asset_origin_refuses(value):
    doc = resolved().lock.to_dict()
    doc["assets"][0]["origin"] = value
    with pytest.raises(IrInputError):
        IrAssetLock.from_dict(doc)


def test_explicit_null_or_partial_archive_identity_refuses():
    doc = resolved().lock.to_dict()
    doc["stock_archive"] = None
    with pytest.raises(IrInputError):
        IrAssetLock.from_dict(doc)
    with pytest.raises(IrInputError):
        replace(resolved().lock, stock_archive_bytes=1).to_dict()


def test_resolved_input_cannot_hide_duplicate_asset_entries():
    item = resolved()
    with pytest.raises(IrInputError, match="multiplicity"):
        replace(item, assets=item.assets + item.assets).validate(source())


@pytest.mark.parametrize(
    "before,after",
    [
        (b"Whc=1", b"Whc=3"),
        (b"Whc=1", b"Whc=2"),
        (b"DrF=Device.ir", b"DrF=Device.ir\nDrF=Device.ir"),
        (b"DvH=30\nWhc", b"DvH=31\nWhc"),
        (b"mP=2", b"mP=3"),
        (b"n1I=3", b"n1I=4"),
        (b"I2=100", b"I2=100\nI2=100"),
        (b"I2=100", b"I1=100\nI2=100"),
        (b"I2=100", b"I2=0"),
        (b"I2=100", b"I2=-1"),
        (b"P1=On", b"P1=Unknown"),
        (b"P2=Off", b"P3=Off"),
        (b"CF=2", b"CF=2\nOpF=0"),
        (b"SmC=157", b"SmC=157\nOpF=0"),
        (b"PrH=1", b"PrH=999"),
        (b"C1=20", b"C1=999"),
        (b"ObjVer=1", b"ObjVer=2"),
        (b"SmC=107", b'SmC="107"'),
        (b"ObjTp=Db", b'ObjTp="Db"'),
        (b"DrF=Device.ir", b"DRF=Device.ir"),
        (b"ObjTp=Sm\nH=20", b"ObjTp=sm\nH=20"),
    ],
)
def test_unclassified_or_ambiguous_source_refuses(before, after):
    blob = driver("On", "Off")
    src = source().replace(before, after)
    with pytest.raises(IrInputError):
        derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})


def test_disconnected_command_is_not_required_but_still_must_resolve():
    blob = driver("On", "Off")
    src = source().replace(b"I3=101\n", b"")
    expected = derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})
    assert [c.name for c in expected.commands] == ["On"]


def test_same_count_but_wrong_source_or_driver_refuses():
    item = resolved()
    with pytest.raises(IrInputError, match="entrypoint differs"):
        item.validate(source().replace(b"P1=On", b"P1=Off"))
    with pytest.raises(IrInputError, match="drifted"):
        derive_ir_expectation(source(), item.lock, {"Device.ir": driver("On", "Bad")})


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b[:-1],
        lambda b: b + b"\x00",
        lambda b: b[:4] + b"\x00" + b[5:],
        lambda b: b.replace(b"\x02\xff", b"\x02\xfe"),
        lambda b: b.replace(b"\x05\x02Off", b"\x05\x01Off"),
    ],
)
def test_malformed_driver_refuses(mutate):
    blob = mutate(driver("On", "Off"))
    with pytest.raises(IrInputError):
        parse_ir_driver(blob)


def test_driver_names_are_data_not_a_product_whitelist():
    assert set(parse_ir_driver(driver("Arbitrary", "Another"))) == {
        "Arbitrary",
        "Another",
    }


@pytest.mark.parametrize("directory", [b"", b"\x04\xfd\x01\x01"])
def test_legacy_and_compact_directories_keep_name_command_bijection(directory):
    blob = driver("On", "Off")
    full = b"\x07\xfd\x01\x01\x00\x02\x00"
    blob = blob.replace(full, directory)
    assert set(parse_ir_driver(blob)) == {"On", "Off"}
    assert list(parse_ir_driver(blob.replace(b"\x05\x02Off", b"\x05\x03Off"))) == ["On"]


@pytest.mark.parametrize("directory", [
    b"\x04\xfd\x01\x02", b"\x04\xfd\x02\x01",
])
def test_malformed_directories_refuse(directory):
    blob = driver("On", "Off").replace(b"\x07\xfd\x01\x01\x00\x02\x00", directory)
    with pytest.raises(IrInputError, match="directory"):
        parse_ir_driver(blob)


@pytest.mark.parametrize("encoding", [69, 106, 122, 255])
def test_wired_function_copies_opaque_encoding(encoding):
    blob = driver("On", "Off").replace(b"c\x00\x02", bytes((encoding, 0, 2)))
    src = source().replace(b"I3=101\n", b"")
    result = derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})
    assert [command.name for command in result.commands] == ["On"]
    result = derive_ir_expectation(source(), lock_for(blob), {"Device.ir": blob})
    assert result.commands[1].payload[2] == encoding


def test_dish_encoding_is_selected_without_changing_command_bytes():
    blob = driver("On", "Off").replace(b"c\x00", b"F\x00")
    result = derive_ir_expectation(source(), lock_for(blob), {"Device.ir": blob})
    assert [command.payload for command in result.commands] == [
        b"\x07\x01F\x00\x01\x00\x00", b"\x07\x02F\x00\x02\x00\x00",
    ]


def test_encoding_103_keeps_the_selected_code_in_the_emitted_resource():
    from simpl_compiler.table_route.ir_drivers import InfraredData
    from simplwin_artifact.ir_completeness import parse_ird_records

    control = driver("On", "Off")
    code = bytes((9, 2, 103, 0, 7, 0, 240, 0, 5))
    blob = control.replace(b"\x07\x02c\x00\x02\x00\x00", code)
    selected = derive_ir_expectation(source(), lock_for(blob), {"Device.ir": blob})
    assert selected.commands[1].payload == code
    resource = InfraredData()
    assert resource.index(code) == resource.index(code) == 0
    assert parse_ird_records(resource.resource()) == (code,)


def two_ir_symbols(*, suppressed_handle=None, flag="0"):
    document = RawDocument.parse_bytes(source())
    symbols = {block.get("H"): block for block in document.of_type("Sm")}
    symbols["1"].set("mC", "2")
    symbols["1"].set("C2", "11")
    parent = RawBlock(symbols["10"].pairs)
    parent.set("H", "11")
    parent.set("C1", "21")
    leaf = RawBlock(symbols["20"].pairs)
    leaf.set("H", "21")
    leaf.set("PrH", "11")
    leaf.set("DvH", "32")
    database = RawBlock(next(document.of_type("Db")).pairs)
    database.set("H", "41")
    database.set("DvH", "32")
    document.blocks.extend((parent, leaf, database))
    if suppressed_handle is not None:
        block = next(b for b in document.of_type("Sm") if b.get("H") == suppressed_handle)
        block.set("OpF", flag)
        if suppressed_handle == "21":
            block.set("HandF", "1")
    return document.to_bytes()


@pytest.mark.parametrize("handle", ["11", "21"])
def test_explicit_suppression_excludes_commands_but_retains_locked_assets(handle):
    blob = driver("On", "Off")
    src = two_ir_symbols(suppressed_handle=handle)
    result = derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})
    assert [(c.symbol_handle, c.name) for c in result.commands] == [(20, "On"), (20, "Off")]


@pytest.mark.parametrize("flag", ["1", "-1", "00", "", "false"])
@pytest.mark.parametrize("handle", ["11", "21"])
def test_unknown_suppression_flag_refuses(flag, handle):
    blob = driver("On", "Off")
    src = two_ir_symbols(suppressed_handle=handle, flag=flag)
    with pytest.raises(IrInputError, match="suppression flag"):
        derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})


@pytest.mark.parametrize("before,after", [
    (b"PrH=11", b"PrH=999"), (b"C1=21", b"C1=20"),
    (b"OpF=0", b"OpF=0\nOpF=0"), (b"P2=Off", b"P2=Missing"),
])
def test_suppression_cannot_hide_ambiguous_ancestry_or_commands(before, after):
    blob = driver("On", "Off")
    src = two_ir_symbols(suppressed_handle="21").replace(before, after)
    with pytest.raises(IrInputError):
        derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})


def test_orphan_ir_declaration_refuses():
    blob = driver("On", "Off")
    src = source().replace(b"PrH=1\n", b"")
    with pytest.raises(IrInputError, match="rooted"):
        derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})


def test_unknown_source_semantic_fields_refuse():
    blob = driver("On", "Off")
    for field in (b"tI=2", b"Unknown=1", b"n2O=3"):
        src = source().replace(b"CF=2", b"CF=2\n" + field)
        with pytest.raises(IrInputError, match="unclassified"):
            derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})


def test_driver_counts_bound_wired_slots_even_with_extra_stored_keys():
    blob = driver("On", "Off")
    src = source().replace(b"P2=Off", b"P2=OFF\nP3=extra\nI4=102")
    expected = derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})
    assert [c.input_pin for c in expected.commands] == [2, 3]
    src = src.replace(b"I2=100\nI3=101\n", b"")
    expected = derive_ir_expectation(src, lock_for(blob, src=src), {"Device.ir": blob})
    assert expected.active_symbols == (20,) and not expected.commands


def test_unverified_identity_says_adoption_and_the_build_still_run():
    from simplwin_toolchain.ir_report import remedy

    text = remedy("IR-IDENTITY-UNVERIFIED")
    assert text.startswith("Adoption still goes ahead") and "if the build then refuses it" in text
