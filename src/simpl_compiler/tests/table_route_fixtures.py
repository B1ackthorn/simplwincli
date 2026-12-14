"""Synthetic tables and programs for table-route tests; none is read from or derived from a vendor database."""

from __future__ import annotations

from pathlib import Path
import re


LIBRARY = """
[BEGIN]
  ObjTp=FSgntr
  RelVrs=9001
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Gate
  Code=901
  Smpl-C=1
  CompilerCode=70
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Timer
  Code=902
  Smpl-C=1
  NumFixedInputs=3
  DefVal1=0
  DefVal2=1
  ParamSigType1=Time
  CompilerCode=71
  CompilerParamCode6=2
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Swap
  Code=903
  Smpl-C=1
  CompilerCode=72
  CompilerInput=2
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Mystery
  Code=904
  Smpl-C=1
  CompilerCode=73
  CompilerParamCode=3
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Folder
  Code=905
  Smpl-C=7
  AllowChild=Yes
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Call
  Code=906
  Smpl-C=13
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Arguments
  SmplCName=DEFARGS
  Code=907
  Smpl-C=3
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Compiled
  Code=908
  Smpl-C=16
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Panel
  Code=920
  Smpl-C=4
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Holder
  Code=921
  Smpl-C=3
  AllowChild=Yes
[END]
"""

PIN_METHODS = """
[General]
NumMethods=2
[BEGIN]
[END]
[BEGIN]
AddOther.S:1.E:1=Visible(2)
AddOther.S:2.E:2=Visible(1)
[END]
"""

PARAMETER_METHODS = """
Version=76
[General]
NumMethods=3
[BEGIN]
[END]
[BEGIN]
DWord.AddTail=SPartition
DWord.AddTail=Param(1)*2+1
[END]
[BEGIN]
StashAsNormal
DWord.AddHead=Mystery
[END]
"""

INS_CFG = "Version=4\n" + PIN_METHODS
OUTS_CFG = "Version=1\n[General]\nNumMethods=1\n[BEGIN]\n[END]\n"
CVT_CFG = "Version=22\n"
IODEV = (
    "[BEGIN]\n  ObjTp=FSgntr\n  RelVrs=8001\n[END]\n"
    "[BEGIN]\n  ObjTp=IoDevice\n  Code=6423\n  Name=CP4N\n  FirmwareName=CP4N\n[END]\n"
    "[BEGIN]\n  ObjTp=CompilerEnv\n  RackCode=6423\n  MinSysRev=1.000.0021\n  OpsSuffix=CP4N\n[END]\n"
)

ROLE_PATHS = {
    "symlib": "Programming/symlib.tio",
    "symlib2": "Programming/symlib2.tio",
    "iodev": "Programming/iodev.tio",
    "ins": "Programming/cfg/LogosIns.cfg",
    "outs": "Programming/cfg/LogosOuts.cfg",
    "parm": "Programming/cfg/LogosParm.cfg",
    "cvt": "Programming/cfg/cmcvtbin.cfg",
}
TABLE_BYTES = {
    "symlib": b"[BEGIN]\n  ObjTp=Symbol\n  Code=1\n[END]\n",
    "symlib2": LIBRARY.encode("latin-1"),
    "iodev": IODEV.encode("latin-1"),
    "ins": INS_CFG.encode("latin-1"),
    "outs": OUTS_CFG.encode("latin-1"),
    "parm": PARAMETER_METHODS.encode("latin-1"),
    "cvt": CVT_CFG.encode("latin-1"),
}


def _block(**pairs) -> str:
    return "[\r\n" + "".join(f"{key}={value}\r\n" for key, value in pairs.items()) + "]\r\n"


def _header(*devices: str) -> str:
    processor = _block(ObjTp="Dv", Nm="CP4N", H=2, PrH=1, DvC=6423, mC=0)
    return (
        _block(
            ObjTp="Hd", CnC=6423, S0Nd=1, S1Nd=2, SLNd=3, CmVr="3.03", DbVr="228.35.001.00",
            DvcDbVr="200.435.001.00", PIT="Main", CltNm="Customer Alpha", PgmNm="Programmer Beta",
        )
        + (processor if not devices else "".join(devices))
    )


def _signals(names: dict[int, str]) -> str:
    return "".join(_block(ObjTp="Sg", H=handle, Nm=name) for handle, name in names.items())


def _handle(block: str) -> int:
    return int(re.search(r"^H=(\d+)", block, re.M).group(1))


def _program(*body: str, devices: tuple[str, ...] = ()) -> str:
    return (
        _header(*devices)
        + _signals({4: "alpha", 5: "beta", 6: "gamma"})
        + _block(ObjTp="Sm", H=1, SmC=905, Nm="Logic", mC=len(body), **{f"C{i}": _handle(item) for i, item in enumerate(body, 1)})
        + "".join(body)
    )


def _symbol(handle: int, code: int, **pairs) -> str:
    return _block(ObjTp="Sm", H=handle, SmC=code, PrH=1, **pairs)


GATE = _symbol(31, 901, n1I=2, mI=2, I1=4, I2=5, n1O=1, mO=1, tO=1, O1=6)


DEVICE_LIBRARY = LIBRARY + """
[BEGIN]
  ObjTp=Symbol
  Name=Device Root
  Code=930
  Smpl-C=7
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Network Bus
  Code=931
  Smpl-C=3
  CompilerCode6=-205
  CompilerParamCode6=4
  DeviceCode=200
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Network Panel
  Code=932
  Smpl-C=4
  CompilerCode6=-12
  CompilerParamCode6=4
  DeviceCode=201
  Analyzable6=True
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Serial Panel
  Code=933
  Smpl-C=4
  CompilerCode6=-12
  CompilerParamCode6=5
  DeviceCode=201
[END]
[BEGIN]
  ObjTp=Symbol
  Name=Infrared Port
  Code=934
  Smpl-C=4
  CompilerCode6=-202
  CompilerParamCode6=4
  DeviceCode=201
  NumFixedInputs=1
  DefVal1=1
  IsIrDriver=True
[END]
"""
# Each device entry lists a first class the library lacks, so its devices keep their slot's label.
DEVICE_IODEV = IODEV + """
[BEGIN]
  ObjTp=Slot
  Name=Bus Slot
  Code=10
[END]
[BEGIN]
  ObjTp=Slot
  Name=Net
  Code=11
  Label=IP-ID
  AddressFormat=HEX
  NetworkType=1
[END]
[BEGIN]
  ObjTp=IoDevice
  Name=Bus
  Code=200
  Occupy1=Unlisted
  ParentTypeForRegistration6=3
[END]
[BEGIN]
  ObjTp=IoDevice
  Name=Panel Model
  Code=201
  Occupy1=Unlisted
  FirmwareName=Panel_Model
  ParamBitField1Compiler6=0x00000022
[END]
"""
DEVICE_PARAMETERS = PARAMETER_METHODS.replace("NumMethods=3", "NumMethods=5") + """
[BEGIN]
DWord.AddTail=SlotOrNetID
DWord.AddTail=ParentTypeForRegistration
DWord.AddTail=ParentIndex
[END]
[BEGIN]
Word.AddTail=Comspec
[END]
"""
DEVICE_TABLES = {
    **TABLE_BYTES,
    "symlib2": DEVICE_LIBRARY.encode("latin-1"),
    "iodev": DEVICE_IODEV.encode("latin-1"),
    "parm": DEVICE_PARAMETERS.encode("latin-1"),
}


def _device_program(panel_code: int = 932, *settings: str) -> str:
    devices = (
        _block(ObjTp="Dv", Nm="CP4N", H=2, PrH=1, DvC=6423, mC=1, C1=3),
        _block(ObjTp="Dv", H=3, PrH=2, SlC=10, Ad="02", mC=1, C1=4),
        _block(ObjTp="Dv", H=4, PrH=3, DvC=200, Ad="02", SmH=40, mC=1, C1=5),
        _block(ObjTp="Dv", H=5, PrH=4, SlC=11, Ad="A1", mC=1, C1=6),
        _block(ObjTp="Dv", Nm="Lobby Panel", H=6, PrH=5, DvC=201, Ad="A1", SmH=41),
    )
    symbols = (
        _block(ObjTp="Sm", H=39, SmC=930, Nm="Devices", mC=1, C1=40)
        + _block(ObjTp="Sm", H=40, SmC=931, PrH=39, DvH=4, mC=1, C1=41)
        + _block(ObjTp="Sm", H=41, SmC=panel_code, PrH=40, DvH=6)
    )
    return _program(GATE, devices=devices) + symbols + "".join(settings)


PANEL_SYMBOL = "SmC=932\r\nPrH=40\r\nDvH=6\r\n"
PANEL_OBJECTS = _block(ObjTp="VTP", H=1, DvH=6, VTPFile="..\\Interfaces\\Panel.vtp", SGDFile="..\\Interfaces\\Panel.sgd")
PANEL_OBJECTS += _block(ObjTp="CED", H=8, SmH=41, CedVer=1, GUID="AB-CD")
# The definition's group marker makes the panel's second output a spacer; the library entry states no cues.
PANEL_DEFINITION = _block(
    ObjTp="Symbol", Name="Panel_[Main]_List.ced", Code=1, GUID="AB-CD", OutputCue2="[~BeginGroup~]Press", OutputCue3="Item"
)


def _panel_job(root: Path, definition: str | None = PANEL_DEFINITION) -> Path:
    job = root / "job"
    job.mkdir(parents=True)
    program = _device_program(932).replace(PANEL_SYMBOL, PANEL_SYMBOL + "n1O=3\r\nmO=3\r\ntO=3\r\nO3=6\r\nCedH=8\r\n") + PANEL_OBJECTS
    (job / "Job.smw").write_bytes(program.encode("latin-1"))
    if definition is not None:
        (job / "PANEL.SGD_").write_bytes(definition.encode("latin-1"))
    return job / "Job.smw"
