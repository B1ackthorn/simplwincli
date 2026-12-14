from __future__ import annotations

import json
import struct
from pathlib import Path
from zipfile import ZipFile, ZipInfo

from jsonschema import Draft202012Validator
import pytest

from simpl_compiler import product_cli
from simplwin_artifact import ArtifactDiffError, compare_lpz
from simplwin_artifact.tests.test_managed_assembly import build_assembly
from simplwin_artifact.tests.test_source_archive import _zip

SCHEMA = Draft202012Validator(json.loads(
    (Path(__file__).resolve().parents[1] / "schemas/artifact-diff-v1.schema.json").read_text()
))
SIG = b"[LOGOSSIG001.000]" + struct.pack("<HHHH", 8, 1, 0, 0)
MODULE = "SynthModule.dll"
PACKED = "Room_archive.zip"
SOURCE = _zip({"Room.smw": b"source", "Room_Manifest.arcv": b"Room.smw\r\n"})
BOOT = (
    "[LG_BOOT_DATA]\r\nBinFileName=Room.bin\r\nSMWFileName=Room.smw\r\nLogosSPlusExists=True\r\n"
    "CompileDateTime=1/1/2000 1:00 PM\r\nEventSchedBitMask=12\r\n"
    "[LG_MANIFEST_INFO]\r\nNumFilesInManifest=3\r\nManifestEntry1=Room.bin\r\n"
    "ManifestEntry2=SynthModule.dll\r\nManifestEntry3=boot.bt\r\n"
    "[LG_SPLUS_INFO]\r\nLogosNumSplusFiles=1\r\nLogosSplusFilename1=SynthModule.dll\r\n"
).encode()


def _image() -> bytes:
    fields = bytearray()
    for kind, value in [(4, "LeadingREM"), (3, "Compiled On: 1/1/2000 1:00 PM\r\n")]:
        data = value.encode("utf-16le")
        fields.extend(struct.pack("<HH", len(data) + 2, kind) + data)
    size = len(fields) + 16
    return struct.pack("<IiII", size, 31, size, size) + fields + struct.pack("<IiII", 17, 1, 16, 16) + b"x"


def _members():
    left = {"boot.bt": BOOT, "Room.bin": _image(), MODULE: build_assembly(linker_major=8), "Room.sig": SIG}
    right = {**left, MODULE: build_assembly(linker_major=48, mvid=b"m" * 16), PACKED: SOURCE}
    right["boot.bt"] = BOOT.replace(b"Mask=12", b"Mask=14\r\nSourceArchive=Room_archive.zip")
    return left, right


def _pair(tmp_path, left, right):
    a, b = tmp_path / "a.lpz", tmp_path / "b.lpz"
    a.write_bytes(_zip(left))
    b.write_bytes(_zip(right))
    return a, b


def _report(a, b):
    report = compare_lpz(a, b)
    SCHEMA.validate(report)
    return report, {r["name"]: r for r in report["entries"]["reports"]}


@pytest.mark.parametrize("reverse", [False, True])
def test_core_match_binds_assembly_and_one_sided_source(tmp_path, reverse):
    a, b = _pair(tmp_path, *_members())
    report, rows = _report(b, a) if reverse else _report(a, b)
    assert report["status"] == "core-matched"
    assert report["parts"]["rebuilt_assembly_count"] == 1
    assert report["parts"]["signal_table"]["status"] == "identical"
    assert rows["Room.bin"]["core_status"] == rows["Room.bin"]["header_status"] == "identical"
    assert rows[MODULE]["boot_key"] == "LG_SPLUS_INFO/LogosSplusFilename1"
    assert rows[MODULE]["module_name_matches_member"] and not rows[MODULE]["behaviour_compared"]
    assert rows[MODULE]["status"] == "rebuilt" and not rows[MODULE]["residual_equal"]
    assert rows[PACKED]["status"] == ("removed" if reverse else "added")
    assert rows[PACKED]["declared_source_archive"]
    assert rows["boot.bt"]["field_verdicts"] == {
        "LG_BOOT_DATA/EventSchedBitMask": "stamp", "LG_BOOT_DATA/SourceArchive": "source-archive",
    }


@pytest.mark.parametrize("mutation", [
    "logic", "signal", "same-linker", "internal-name", "boot-ordinal", "unlisted",
    "undeclared-source", "wrong-source", "empty-source", "other", "order", "serialization", "content",
])
def test_independent_changes_block_a_core_match(tmp_path, mutation):
    left, right = _members()
    if mutation == "logic":
        right["Room.bin"] = right["Room.bin"][:-1] + b"y"
    elif mutation == "signal":
        right["Room.sig"] = SIG[:-1] + b"s"
    elif mutation == "same-linker":
        right[MODULE] = build_assembly(linker_major=8, mvid=b"m" * 16, filler=b"new body")
    elif mutation == "internal-name":
        right[MODULE] = build_assembly(linker_major=48, mvid=b"m" * 16, module_name="Other.dll")
    elif mutation in ("boot-ordinal", "unlisted"):
        for entries in (left, right):
            key = b"Filename1=" if mutation == "boot-ordinal" else b"Filename1=SynthModule.dll"
            entries["boot.bt"] = entries["boot.bt"].replace(key, b"Filename2=" if mutation == "boot-ordinal" else b"Filename1=Other.dll")
    elif mutation == "undeclared-source":
        right["boot.bt"] = BOOT
    elif mutation == "wrong-source":
        right["boot.bt"] = right["boot.bt"].replace(PACKED.encode(), b"Other_archive.zip")
    elif mutation == "empty-source":
        right[PACKED] = _zip({"document": b"unrelated"})
    elif mutation == "other":
        left["unknown.dat"], right["unknown.dat"] = b"field one", b"field two"
    elif mutation == "order":
        right = dict(reversed(right.items()))
    elif mutation == "serialization":
        right["boot.bt"] = right["boot.bt"].replace(b"\r\n", b"\n", 1)
    elif mutation == "content":
        right["boot.bt"] = right["boot.bt"].replace(b"BinFileName=Room", b"BinFileName=Other")
    report, rows = _report(*_pair(tmp_path, left, right))
    assert report["status"] in {"different", "unclassified"}
    if mutation == "logic":
        assert rows["Room.bin"]["core_difference_offset"] == 16
        assert rows["Room.bin"]["changed_record_count"] == 1
    if mutation in ("same-linker", "internal-name", "boot-ordinal", "unlisted"):
        assert rows[MODULE]["status"] == "different" and rows[MODULE]["difference_offset"] >= 0
    if mutation == "other":
        assert rows["unknown.dat"]["difference_offset"] == 6
    if mutation == "content":
        assert rows["boot.bt"]["field_verdicts"]["LG_BOOT_DATA/BinFileName"] == "content"


def test_signal_table_loose_embedded_missing_and_conflicting(tmp_path):
    left, right = _members()
    del left["Room.sig"]
    a, b = _pair(tmp_path, left, right)
    a.with_suffix(".sig").write_bytes(SIG)
    report, _ = _report(a, b)
    signals = report["parts"]["signal_table"]
    assert signals["status"] == "identical"
    assert signals["before"][0]["location"] == "sidecar" and signals["after"][0]["location"] == "member"
    del right["Room.sig"]
    a, b = _pair(tmp_path, left, right)
    assert _report(a, b)[0]["parts"]["signal_table"]["status"] == "missing"
    b.with_suffix(".sig").write_bytes(SIG)
    assert _report(a, b)[0]["status"] == "core-matched"
    right["Room.sig"] = SIG[:-1] + b"s"
    report, _ = _report(*_pair(tmp_path, left, right))
    assert report["status"] == "unclassified"
    assert report["parts"]["signal_table"]["difference_offset"] == len(SIG) - 1


def test_missing_evidence_and_sidecar_links(tmp_path):
    left, right = _members()
    del left["Room.sig"], right["Room.sig"]
    a, b = _pair(tmp_path, left, right)
    report, _ = _report(a, b)
    assert report["parts"]["signal_table"]["status"] == "absent" and report["status"] == "unclassified"
    a.with_suffix(".sig").symlink_to(b)
    with pytest.raises(ArtifactDiffError, match="non-symlink"):
        compare_lpz(a, b)


@pytest.mark.parametrize(("attributes", "expected"), [
    (0x80, "core-matched"), (0x2020, "core-matched"), (0x02, "different"),
])
def test_dos_packaging_attributes_are_named_and_bounded(tmp_path, attributes, expected):
    left, right = _members()
    a, b = tmp_path / "a.lpz", tmp_path / "b.lpz"
    for path, members, attr in ((a, left, attributes), (b, right, 0x20)):
        with ZipFile(path, "w") as archive:
            for name, data in members.items():
                info = ZipInfo(name)
                info.create_system = 0
                info.external_attr = attr if name == "Room.bin" else 0x20
                archive.writestr(info, data)
    report, _ = _report(a, b)
    assert report["status"] == expected
    assert report["archive_metadata"]["changed_fields"] == {"Room.bin": ["external_attr"]}


def test_source_only_and_missing_logic(tmp_path):
    left, right = _members()
    right[MODULE] = left[MODULE]
    report, _ = _report(*_pair(tmp_path, left, right))
    assert report["status"] == "core-matched" and report["parts"]["rebuilt_assembly_count"] == 0
    left["Room.bin"] = right["Room.bin"] = b"unknown record shape"
    report, _ = _report(*_pair(tmp_path, left, right))
    assert report["status"] == report["parts"]["logic_core"] == "unclassified"


def test_cli_verdicts_and_streams(tmp_path, capsys):
    left, right = _members()

    def run(first, second):
        a, b = _pair(tmp_path, first, second)
        code = product_cli.main(["compare", "--before-lpz", str(a), "--after-lpz", str(b)])
        return code, capsys.readouterr()

    assert run(left, left)[0] == 0
    assert run(left, {**left, "boot.bt": BOOT.replace(b"Mask=12", b"Mask=15")})[0] == 0
    code, output = run(left, right)
    assert code == 3 and "Rebuilt assemblies 1 (behaviour untested)" in output.err
    code, output = run(left, {**right, "extra.dat": b"x"})
    assert code == 1 and json.loads(output.out)["status"] == "different"
    code, output = run({**left, "extra.dat": b"x"}, {**right, "extra.dat": b"y"})
    assert code == 4 and json.loads(output.out)["status"] == "unclassified"
