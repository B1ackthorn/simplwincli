from __future__ import annotations

from typing import Iterable, Sequence

from smw_parser.roundtrip_lint import SEGMENT_ORDER

Block = Sequence[tuple[str, str]]


RESERVED_ROLES = (("S0Nd", "1"), ("S1Nd", "2"), ("SLNd", "3"))


def _header(name: str, roles: Sequence[str] = ("S0Nd", "S1Nd", "SLNd")) -> list[Block]:
    return [
        [("Version", "1")],
        [
            ("ObjTp", "FSgntr"), ("Sgntr", "SimplWindow"), ("RelVrs", "4.30.01"),
            ("IntStrVrs", "2"), ("MinSMWVrs", "4.14.0"), ("MinTIOVrs", "1099"),
            ("SavedBy", "SMW4.3000.01"),
        ],
        [
            ("ObjTp", "Hd"), ("CnC", "6423"), ("CnH", "2"),
            *((role, handle) for role, handle in RESERVED_ROLES if role in roles), ("PrNm", name), ("CmVr", "3.03"), ("PgmNm", "Device Tree Fixture"),
            ("SmVr", "1234"), ("DvVr", "1234"), ("APg", "1"), ("SGMethod", "1"), ("Cmn1", "\\\\"),
        ],
    ]


def _dv(**fields: str) -> Block:
    return [("ObjTp", "Dv"), *fields.items()]


def _sm(*pairs: tuple[str, str]) -> Block:
    return [("ObjTp", "Sm"), *pairs]


def _sg(handle: int, name: str, code: str | None = None) -> Block:
    return [("ObjTp", "Sg"), ("H", str(handle)), ("Nm", name), *([("SgTp", code)] if code else [])]


def render(blocks: Iterable[Block]) -> bytes:
    lines: list[str] = []
    order = {kind: index for index, kind in enumerate(SEGMENT_ORDER)}
    for block in sorted(blocks, key=lambda b: order.get(dict(b).get("ObjTp", ""), len(order))):
        lines.append("[")
        lines.extend(f"{key}={value}" for key, value in block)
        lines.append("]")
    return ("\r\n".join(lines) + "\r\n").encode("latin-1")


def _processor(card_children: Sequence[int]) -> list[Block]:
    return [
        _dv(Nm="CP4N", H="2", PrH="1", DvC="6423", ObjVer="4", DvVr="1234", Ad="00",
            RelStat="Beta", ProdLine="4-Series", mC="1", C1="3"),
        [
            ("ObjTp", "Dv"), ("Nm", "Ethernet Devices"), ("H", "3"), ("PrH", "2"),
            ("DvC", "6425"), ("ObjVer", "1"), ("SlC", "567"), ("DvVr", "1234"), ("Ad", "02"),
            ("SmH", "7"), ("RelStat", "Ignore"), ("mC", str(len(card_children))),
            *((f"C{i}", str(h)) for i, h in enumerate(card_children, 1)),
        ],
        _dv(Nm="Not_Used", H="4.5", PrH="3", ObjVer="1", SlC="17", DvF="Sl", DvVr="1234", Ad="01,02"),
    ]


def _slot(handle: str, address: str, child: int | None = None) -> Block:
    block = [
        ("ObjTp", "Dv"), ("Nm", "P4Ethernet"), ("H", handle), ("PrH", "3"), ("ObjVer", "1"),
        ("SlC", "565"), ("DvF", "Sl"), ("DvVr", "1234"), ("Ad", address),
    ]
    if child is not None:
        block += [("mC", "1"), ("C1", str(child))]
    return block


def _card_symbols(children: Sequence[int]) -> list[Block]:
    return [
        _sm(("H", "1"), ("SmC", "157"), ("Nm", "Central Control Modules"), ("ObjVer", "1"),
            ("CF", "2"), ("mC", "1"), ("C1", "7")),
        _sm(("H", "4"), ("SmC", "156"), ("Nm", "Logic"), ("ObjVer", "1"), ("CF", "2")),
        _sm(("H", "7"), ("SmC", "7052"), ("Nm", "CP4N Ethernet Devices"), ("ObjVer", "1"),
            ("DvH", "3"), ("PrH", "1"), ("CF", "2"), ("Cmn1", "Ethernet Devices"),
            ("mC", str(len(children))), *((f"C{i}", str(h)) for i, h in enumerate(children, 1))),
    ]


def target_program(
    *, roles: Sequence[str] = ("S0Nd", "S1Nd", "SLNd"), extra_signals: Sequence[tuple[int, str]] = ()
) -> bytes:
    return render(
        [
            *_header("target.smw", roles),
            *_processor([4, 5, 6, 7, 8, 9, 10]),
            _slot("6.8", "03,04,05"),
            _slot("9", "10"),
            _slot("10", "20", child=11),
            _dv(Nm="Existing Panel", H="11", PrH="10", DvC="6395", ObjVer="1", DvVr="1234",
                Ad="20", SmH="8", RelStat="Ignore", EtH="1"),
            [("ObjTp", "Et"), ("H", "1"), ("DvH", "11"), ("IPM", "255.255.255.0"), ("IPA", "127.0.0.1")],
            *_card_symbols([8]),
            _sm(("H", "8"), ("SmC", "6840"), ("Nm", "TSW-1070"), ("ObjVer", "4"), ("DvH", "11"),
                ("PrH", "7"), ("CF", "2"), ("n1I", "4"), ("n1O", "4"), ("Cmn1", "Existing Panel"),
                ("mI", "4"), ("I1", "40"), ("mO", "4"), ("tO", "4"), ("O1", "41")),
            _sg(40, "Existing_In"),
            _sg(41, "Existing_Fb"),
            _sg(42, "Shared_Level", "2"),
            *(_sg(handle, name) for handle, name in extra_signals),
        ]
    )


def donor_program(
    *,
    extra_device_fields: Sequence[tuple[str, str]] = (),
    module_in_logic: bool = False,
    ir_driver: bool = False,
    logo: bool = False,
    shared_driver: bool = False,
    device_address: str = "127.0.0.1",
    logic_fields: Sequence[tuple[str, str]] = (),
    dense_gate_hole: bool = False,
    extra_blocks: Sequence[Block] = (),
    module_parameters: Sequence[tuple[str, str]] = (),
) -> bytes:
    logic_children = [("mC", "2"), ("C1", "61"), ("C2", "62")] if module_in_logic else [("mC", "1"), ("C1", "61")]
    blocks: list[Block] = [
        *_header("donor.smw"),
        *_processor([4, 5, 6, 7, 8]),
        _slot("6", "B1", child=20),
        _slot("7.8", "B2,B3"),
        [
            ("ObjTp", "Dv"), ("Nm", "Donor Switcher"), ("H", "20"), ("PrH", "6"), ("DvC", "18580"),
            ("ObjVer", "1"), ("DvVr", "1240"), ("Ad", "B1"), ("SmH", "30"), ("RelStat", "Ignore"),
            ("DbH", "1"), ("EtH", "1"), ("CsH", "1"), *extra_device_fields, ("mC", "1"), ("C1", "21"),
        ],
        _dv(Nm="FixedSlot", H="21", PrH="20", ObjVer="1", SlC="144", DvF="Sl", DvVr="1240",
            Ad="01", mC="3", C1="23", C2="24", C3="25"),
        _dv(Nm="Inputs", H="23", PrH="21", DvC="18581", ObjVer="1", SlC="144", DvVr="1240",
            Ad="01", SmH="31", RelStat="Ignore"),
        _dv(Nm="Not_Used", H="24.25", PrH="21", ObjVer="1", SlC="17", DvF="Sl", DvVr="1240", Ad="02,03"),
        [
            ("ObjTp", "Db"), ("H", "1"), ("DvH", "20"), ("Whc", "3"), ("Mnf", "Crestron"),
            ("Mdl", "HD-PS622"), *([("DrF", "Display.ir")] if ir_driver else []),
            *([("LgF", "Logo.bmp")] if logo else []),
        ],
        [("ObjTp", "Cs"), ("H", "1"), ("DvH", "20")],
        [("ObjTp", "Et"), ("H", "1"), ("DvH", "20"), ("IPM", "255.255.255.0"), ("IPA", device_address)],
        *_card_symbols([30]),
        _sm(("H", "30"), ("SmC", "18840"), ("Nm", "HD-PS622"), ("ObjVer", "1"), ("SmVr", "1240"),
            ("DvH", "20"), ("PrH", "7"), ("CF", "2"), ("n1I", "4"), ("n2I", "1"), ("n1O", "4"),
            ("Cmn1", "Donor Switcher"), ("mC", "1"), ("C1", "31"), ("mI", "6"), ("I3", "1"),
            ("I5", "50"), ("mO", "5"), ("tO", "6"), ("O5", "51")),
        _sm(("H", "31"), ("SmC", "18841"), ("Nm", "HD-PS622 Inputs"), ("ObjVer", "1"), ("SmVr", "1240"),
            ("DvH", "23"), ("PrH", "30"), ("CF", "2"), ("Cmn1", "Inputs"), ("mI", "2"), ("mO", "2"),
            ("tO", "2"), ("O2", "52")),
        _sm(("H", "60"), ("SmC", "156"), ("Nm", "SUBSYSTEM"), ("ObjVer", "1"), ("PrH", "4"), ("CF", "2"),
            ("Cmn1", "Room Logic"), *logic_children),
        _sm(("H", "61"), ("SmC", "6" if dense_gate_hole else "3"), ("Nm", "OR"), ("ObjVer", "1"),
            ("PrH", "60"), ("CF", "2"), ("n1I", "3" if dense_gate_hole else "2"), ("n1O", "1"),
            ("mI", "3" if dense_gate_hole else "2"), ("I1", "53"),
            ("I3" if dense_gate_hole else "I2", "52"), ("mO", "1"), ("tO", "1"),
            ("O1", "52" if shared_driver else "54"), *logic_fields),
    ]
    if module_in_logic:
        blocks.append(
            _sm(("H", "62"), ("SmC", "155"), ("Nm", "Room Helper.umc"), ("ObjVer", "1"), ("PrH", "60"),
                ("CF", "2"), ("mI", "1"), ("I1", "53"), ("mO", "0"), ("tO", "0"), *module_parameters)
        )
    logic_parent = next(b for b in blocks if b[0] == ("ObjTp", "Sm") and ("H", "4") in b)
    blocks[blocks.index(logic_parent)] = [*logic_parent, ("mC", "1"), ("C1", "60")]
    blocks += [
        _sg(50, "Src_Select", "2"),
        _sg(51, "Src_Fb", "2"),
        _sg(52, "Sync_Fb"),
        _sg(53, "Room_On"),
        _sg(54, "Room_Ready"),
    ]
    return render([*blocks[:-5], *extra_blocks, *blocks[-5:]])


def _ced(handle: int, symbol: int) -> Block:
    return [
        ("ObjTp", "CED"), ("H", str(handle)), ("SmH", str(symbol)), ("CedVer", "1"), ("CedMod", ""),
        ("GUID", f"00000000-0000-0000-0000-00000000000{handle}"), ("Hint", "List (Smart Object ID=5)"),
        ("SGControlType", "Subpage Reference List Horizontal"), ("SGControlName", "List"),
    ]


def _vtp(handle: int, device: int, address: str) -> Block:
    return [
        ("ObjTp", "VTP"), ("H", str(handle)), ("DvH", str(device)), ("GuiExtType", "1"),
        ("VtpGuid", f"00000000-0000-0000-0000-0000000000a{handle}"), ("VTPFile", "..\\Interface\\Panel.vtp"),
        ("SGDFile", "..\\Interface\\Panel.sgd"), ("VtpVer", "3"), ("TSAddr", address),
    ]


def panels_program(*, second_address: str = "10") -> bytes:
    def panel(device: int, symbol: int, smart: int, slot: str, address: str, record: int, name: str) -> list[Block]:
        return [
            _dv(Nm=name, H=str(device), PrH=slot, DvC="6395", ObjVer="1", DvVr="1234", Ad=address,
                SmH=str(symbol), RelStat="Ignore", EtH=str(record), VtpH=str(record)),
            [("ObjTp", "Et"), ("H", str(record)), ("DvH", str(device)), ("IPM", "255.255.255.0"),
             ("IPA", "127.0.0.1")],
            _sm(("H", str(symbol)), ("SmC", "6840"), ("Nm", "TSW-1070"), ("ObjVer", "4"), ("DvH", str(device)),
                ("PrH", "7"), ("CF", "2"), ("Cmn1", name), ("mC", "1"), ("C1", str(smart))),
            _sm(("H", str(smart)), ("SmC", "2942"), ("Nm", f"Panel {record}_[Home] List.ced"), ("ObjVer", "1"),
                ("PrH", str(symbol)), ("CF", "2"), ("Cmn1", "v1"), ("CedH", str(record))),
            _ced(record, smart),
            _vtp(record, device, address),
        ]

    return render(
        [
            *_header("panels.smw"),
            *_processor([4, 5, 6, 7, 8, 9, 10]),
            _slot("6.8", "03,04,05"),
            _slot("9", "10", child=13),
            _slot("10", "20", child=11),
            *_card_symbols([8, 9]),
            *panel(11, 8, 12, "10", "20", 1, "Panel One"),
            *panel(13, 9, 14, "9", second_address, 2, "Panel Two"),
        ]
    )


def install_fixture_cues(store):
    from simplwin_assets import AssetRef, AssetSnapshot
    from simplwin_catalog.device_cues import import_device_cues

    path = store.tmp_root / "fixture-symbols.tio"
    path.write_text("[BEGIN]\nObjTp=Symbol\nCode=18840\nName=Fixture\n"
                    "MaxVariableInputs=4\nInputCue1=Switch#\n"
                    "InputList2Cue1=Amount\nInputList3Cue1=Text\n[END]\n")
    asset = store.import_file(path, asset_id="fixture/symbols", version="1", kind="component-definitions",
                              logical_path="symlib.tio", source_uri="fixture:synthetic",
                              license_class="public", distribution="full-mirror")
    snapshot = AssetSnapshot("fixture/tables", "1", (AssetRef(asset.asset_id, asset.version, asset.sha256),),
                             created_utc="2000-01-01T00:00:00Z")
    store.create_snapshot(snapshot)
    store.mark_validated(snapshot.snapshot_id, snapshot.version,
                         {"license": "passed", "integrity": "passed", "provenance": "passed"})
    return import_device_cues(store, snapshot)
