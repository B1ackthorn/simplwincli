from __future__ import annotations

from typing import Sequence

from .device_tree_fixture import Block, _ced, _dv, _header, _sg, _sm, _vtp, render


def _cresnet(*, keypad: bool, unlisted_child: bool) -> list[Block]:
    blocks: list[Block] = [
        _dv(Nm="CresnetCard", H="3", PrH="2", ObjVer="1", SlC="568", DvF="Sl", DvVr="1234", Ad="01", mC="1", C1="4"),
        _dv(Nm="Cresnet Devices", H="4", PrH="3", DvC="6424", ObjVer="1", SlC="568", DvVr="1234", Ad="01",
            SmH="6", RelStat="Ignore", mC="6", C1="5", C2="6", C3="7", C4="8", C5="9", C6="10"),
        _dv(Nm="Not_Used", H="5", PrH="4", ObjVer="1", SlC="17", DvF="Sl", DvVr="1234", Ad="02"),
        _dv(Nm="P4Cresnet", H="6.9", PrH="4", ObjVer="1", SlC="566", DvF="Sl", DvVr="1234", Ad="03,04,07,08"),
    ]
    if not keypad:
        return blocks + [_dv(Nm="P4Cresnet", H="10", PrH="4", ObjVer="1", SlC="566", DvF="Sl", DvVr="1234", Ad="09")]
    return blocks + [
        _dv(Nm="P4Cresnet", H="10", PrH="4", ObjVer="1", SlC="566", DvF="Sl", DvVr="1234", Ad="09", mC="1", C1="11"),
        _dv(Nm="K-01 Keypad", H="11", PrH="10", DvC="4000", ObjVer="1", DvVr="1234", Ad="09", SmH="20",
            RelStat="Release", DbH="1", CsH="1", mC="1", C1="12"),
        _dv(Nm="FixedSlot", H="12", PrH="11", ObjVer="1", SlC="144", DvF="Sl", DvVr="1234", Ad="01",
            mC="2", C1="16", C2="13"),
        _dv(Nm="Not_Used", H="13.14", PrH="12", ObjVer="1", SlC="17", DvF="Sl", DvVr="1234", Ad="02,03"),
        *([_dv(Nm="PowerSlot", H="15", PrH="12", ObjVer="1", SlC="30", DvF="Sl", SlF="Ex", DvVr="1234",
                Ad="None")] if unlisted_child else []),
        _dv(Nm="Buttons", H="16", PrH="12", DvC="4001", ObjVer="1", DvVr="1234", Ad="01", SmH="21",
            RelStat="Ignore"),
    ]


def _ethernet(*, panel: bool) -> list[Block]:
    blocks: list[Block] = [
        _dv(Nm="EthernetCard", H="20", PrH="2", ObjVer="1", SlC="567", DvF="Sl", DvVr="1234", Ad="02", mC="1", C1="21"),
        _dv(Nm="Ethernet Devices", H="21", PrH="20", DvC="6425", ObjVer="1", SlC="567", DvVr="1234", Ad="02",
            SmH="7", RelStat="Ignore", mC="3", C1="22", C2="23", C3="24"),
        _dv(Nm="P4Ethernet", H="22.23", PrH="21", ObjVer="1", SlC="565", DvF="Sl", DvVr="1234", Ad="03,05"),
    ]
    if not panel:
        return blocks + [_dv(Nm="P4Ethernet", H="24", PrH="21", ObjVer="1", SlC="565", DvF="Sl", DvVr="1234", Ad="04")]
    return blocks + [
        _dv(Nm="P4Ethernet", H="24", PrH="21", ObjVer="1", SlC="565", DvF="Sl", DvVr="1234", Ad="04", mC="1", C1="25"),
        _dv(Nm="T-01 Panel", H="25", PrH="24", DvC="6395", ObjVer="1", DvVr="1234", Ad="04", SmH="30",
            RelStat="Ignore", DbH="2", CsH="2", EtH="1", VtpH="1", CmH="1", EthUpl="1"),
    ]


def _ir(*, display: bool, card_symbol: int) -> list[Block]:
    blocks: list[Block] = [
        _dv(Nm="IRCard", H="40", PrH="2", ObjVer="1", SlC="572", DvF="Sl", DvVr="1234", Ad="06", mC="1", C1="41"),
        _dv(Nm="IR Ports", H="41", PrH="40", DvC="6429", ObjVer="1", SlC="572", DvVr="1234", Ad="06",
            SmH=str(card_symbol), RelStat="Ignore", mC="4", C1="42", C2="43", C3="44", C4="45"),
    ]
    port = [("ObjTp", "Dv"), ("Nm", "CP3IR_Port"), ("PrH", "41"), ("ObjVer", "1"), ("SlC", "350"),
            ("DvF", "Sl"), ("SlF", "Ex"), ("DvVr", "1234")]
    if not display:
        return blocks + [[*port[:2], ("H", "42.45"), *port[2:], ("Ad", "01,02,03,04")]]
    return blocks + [
        [*port[:2], ("H", "42"), *port[2:], ("Ad", "01"), ("mC", "1"), ("C1", "46")],
        [*port[:2], ("H", "43.45"), *port[2:], ("Ad", "02,03,04")],
        _dv(Nm="Display", H="46", PrH="42", DvC="133", ObjVer="1", DvVr="1234", Ad="01", SmH="40",
            RelStat="Release", ProdLine="2-Series", DbH="3"),
    ]


def slots_program(
    *,
    keypad: bool = True,
    unlisted_child: bool = False,
    panel: bool = True,
    display: bool = False,
    ir_driver: str | None = "Display.ir",
    ir_card_symbol: int = 11,
    logic_fields: Sequence[tuple[str, str]] = (),
    keypad_fields: Sequence[tuple[str, str]] = (),
    extra_blocks: Sequence[Block] = (),
    or_inputs: Sequence[tuple[str, str]] = (("I1", "60"), ("I2", "63"), ("I3", "64")),
) -> bytes:
    card_children = [6, 7, ir_card_symbol]
    records: list[Block] = []
    symbols: list[Block] = []
    if keypad:
        records += [
            [("ObjTp", "Db"), ("H", "1"), ("DvH", "11"), ("Whc", "3"), ("Mnf", "Crestron"), ("Mdl", "C2N-CBD")],
            [("ObjTp", "Cs"), ("H", "1"), ("DvH", "11")],
        ]
        symbols += [
            _sm(("H", "20"), ("SmC", "5206"), ("Nm", "C2N-CBD"), ("ObjVer", "1"), ("DvH", "11"), ("PrH", "6"),
                ("CF", "2"), ("n1I", "2"), ("n1O", "2"), ("Cmn1", "K-01 Keypad"), ("mC", "1"), ("C1", "21"),
                ("mI", "2"), ("I1", "60"), ("mO", "2"), ("tO", "2"), ("O1", "61"), *keypad_fields),
            _sm(("H", "21"), ("SmC", "5207"), ("Nm", "C2N-CBD Buttons"), ("ObjVer", "1"), ("DvH", "16"),
                ("PrH", "20"), ("CF", "2"), ("Cmn1", "Buttons"), ("mO", "1"), ("tO", "1"), ("O1", "67")),
        ]
    if panel:
        records += [
            [("ObjTp", "Db"), ("H", "2"), ("DvH", "25"), ("Whc", "3"), ("Mnf", "Crestron"), ("Mdl", "TSW-770")],
            [("ObjTp", "Cs"), ("H", "2"), ("DvH", "25")],
            [("ObjTp", "Et"), ("H", "1"), ("DvH", "25"), ("IPM", "255.255.255.0"), ("IPA", "127.0.0.1")],
            _vtp(1, 25, "04"),
            [("ObjTp", "Cm"), ("H", "1"), ("DvH", "25"), ("Tis", "0"), ("Ptl", "(RS232)"), ("BRt", "9600")],
            [("ObjTp", "EtU"), ("H", "1"), ("DvH", "25")],
        ]
        symbols += [
            _sm(("H", "30"), ("SmC", "6840"), ("Nm", "TSW-770"), ("ObjVer", "4"), ("DvH", "25"), ("PrH", "7"),
                ("CF", "2"), ("n1I", "2"), ("n1O", "2"), ("Cmn1", "T-01 Panel"), ("mC", "1"), ("C1", "31"),
                ("mI", "2"), ("I1", "62"), ("mO", "2"), ("tO", "2"), ("O1", "63")),
            _sm(("H", "31"), ("SmC", "2942"), ("Nm", "T-01 Panel_[Home] Sources_List.ced"), ("ObjVer", "1"),
                ("PrH", "30"), ("CF", "2"), ("Cmn1", "v1"), ("CedH", "1")),
        ]
    if display:
        records.append(
            [("ObjTp", "Db"), ("H", "3"), ("DvH", "46"), ("Whc", "2"), ("Mnf", "Samsung"), ("Mdl", "Display"),
             *([("DrF", ir_driver)] if ir_driver else [])]
        )
        symbols.append(
            _sm(("H", "40"), ("SmC", "107"), ("Nm", "Crestron DB IR-controlled device"), ("ObjVer", "1"),
                ("DvH", "46"), ("PrH", str(ir_card_symbol)), ("CF", "2"), ("n1I", "3"), ("Cmn1", "Display"), ("mI", "3"),
                ("I1", "68"), ("mP", "3"), ("P1", "POWER_ON"), ("P2", "POWER_OFF"), ("P3", "HDMI_1"))
        )
    by_card = {6: [20] if keypad else [], 7: [30] if panel else [], ir_card_symbol: [40] if display else []}

    def card(handle: int, code: str, name: str, device: int, comment: str) -> Block:
        children = by_card[handle]
        return _sm(("H", str(handle)), ("SmC", code), ("Nm", name), ("ObjVer", "1"), ("DvH", str(device)),
                   ("PrH", "1"), ("CF", "2"), ("Cmn1", comment),
                   *([("mC", str(len(children)))] if children else []),
                   *((f"C{i}", str(h)) for i, h in enumerate(children, 1)))

    signals = [
        _sg(60, "Room_On"), _sg(61, "Key_Fb"), _sg(62, "Panel_In"), _sg(63, "Panel_Fb"), _sg(64, "Shared"),
        _sg(65, "Or_Out"), _sg(66, "Nor_Out"), _sg(67, "Button_Fb"), _sg(69, "Buf_Out"),
        *([_sg(68, "Display_On")] if display else []),
    ]
    return render(
        [
            *_header("slots.smw"),
            _dv(Nm="CP4N", H="2", PrH="1", DvC="6423", ObjVer="4", DvVr="1234", Ad="00", RelStat="Beta",
                ProdLine="4-Series", mC="3", C1="3", C2="20", C3="40"),
            *_cresnet(keypad=keypad, unlisted_child=unlisted_child),
            *_ethernet(panel=panel),
            *_ir(display=display, card_symbol=ir_card_symbol),
            *records,
            _sm(("H", "1"), ("SmC", "157"), ("Nm", "Central Control Modules"), ("ObjVer", "1"), ("CF", "2"),
                ("mC", str(len(card_children))), *((f"C{i}", str(h)) for i, h in enumerate(card_children, 1))),
            _sm(("H", "4"), ("SmC", "156"), ("Nm", "Logic"), ("ObjVer", "1"), ("CF", "2"), ("mC", "1"), ("C1", "50")),
            card(6, "7051", "CP4N Cresnet Devices", 4, "Cresnet Devices"),
            card(7, "7052", "CP4N Ethernet Devices", 21, "Ethernet Devices"),
            card(ir_card_symbol, "7056", "CP4N IR", 41, "IR Ports"),
            *symbols,
            _sm(("H", "50"), ("SmC", "156"), ("Nm", "SUBSYSTEM"), ("ObjVer", "1"), ("PrH", "4"), ("CF", "2"),
                ("Cmn1", "Room Logic"), ("mC", "3"), ("C1", "51"), ("C2", "52"), ("C3", "53")),
            _sm(("H", "51"), ("SmC", "3"), ("Nm", "OR"), ("ObjVer", "1"), ("PrH", "50"), ("CF", "2"),
                ("n1I", str(len(or_inputs))), ("n1O", "1"), ("mI", str(len(or_inputs))), *or_inputs,
                ("mO", "1"), ("tO", "1"), ("O1", "65"), *logic_fields),
            _sm(("H", "52"), ("SmC", "4"), ("Nm", "NOR"), ("ObjVer", "1"), ("PrH", "50"), ("CF", "2"),
                ("n1I", "2"), ("n1O", "1"), ("mI", "2"), ("I1", "61"), ("I2", "64"), ("mO", "1"), ("tO", "1"),
                ("O1", "66")),
            _sm(("H", "53"), ("SmC", "20"), ("Nm", "Buffer"), ("ObjVer", "1"), ("PrH", "50"), ("CF", "2"),
                ("n1I", "2"), ("n1O", "1"), ("mI", "2"), ("I1", "65"), ("I2", "67"), ("mO", "1"), ("tO", "1"),
                ("O1", "69")),
            *([_ced(1, 31)] if panel else []),
            *extra_blocks,
            *signals,
        ]
    )
