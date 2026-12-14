from __future__ import annotations

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import zipfile

import pytest

from simplwin_artifact import diff as artifact_diff
from simplwin_artifact.build_generation import (
    AMBIGUOUS_CONTROL_AND_EDIT,
    ATTRIBUTION_SCHEMA,
    CONTROL_ASSOCIATED,
    EDIT_ASSOCIATED,
    GENERATION_SCHEMA,
    KNOWN_MISSING_STAGE,
    UNATTRIBUTED,
    BuildGenerationError,
    attribute_build_changes,
    compare_build_generations,
    format_generation_warning,
)


BASE_BOOT = {
    "CompilerVersion": "3.03",
    "CresDBVersion": "228.35.001.00",
    "DeviceDBVersion": "200.435.001.00",
    "SymbolLibraryVersion": "1234",
    "IOLibraryVersion": "1234",
    "SourceEnvironmentVersion": "SIMPL Windows v4.3000.01",
    "IncludeDatVersion": "2.21.177",
    "FriendlyName": "Main",
}

BASE_LEADING = {
    "Compiler Rev": "3.03",
    "CrestronDB": "228.35.001.00",
    "DeviceDB": "200.435.001.00",
    "SYMLIB Rev": "1234",
    "IOLIB Rev": "1234",
    "Source Env": "SIMPL Windows v4.3000.01",
    "Include4.dat": "2.21.177",
}

INSTALLED = {
    "compiler": "3.03",
    "crestron_database": "228.35.001.00",
    "device_database": "200.435.001.00",
    "symbol_library": "1234",
    "io_library": "1234",
    "source_environment": "4.3000.01",
    "include_dat": "2.21.177",
}


def _boot_bytes(values: dict[str, str]) -> bytes:
    lines = ["[LG_BOOT_DATA]"] + [f"{key}={value}" for key, value in values.items()]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _field(type_id: int, payload: bytes) -> bytes:
    return struct.pack("<HH", len(payload) + 2, type_id) + payload


def _leading_rem_bin(metadata: dict[str, str] | None) -> bytes:
    text = "\r\n".join(f"{key}: {value}" for key, value in (metadata or {}).items())
    blob = (
        _field(4, "LeadingREM".encode("utf-16le"))
        + _field(15, (1).to_bytes(4, "little"))
        + _field(3, (text + "\r\n").encode("utf-16le"))
    )
    field_end = 16 + len(blob)
    return struct.pack("<IiII", field_end, 31, field_end, field_end) + blob


def _write_lpz(path: Path, entries: dict[str, bytes]) -> Path:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            info = zipfile.ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, payload)
    path.write_bytes(buffer.getvalue())
    return path


def _package(
    path: Path,
    *,
    boot: dict[str, str] | None = None,
    leading: dict[str, str] | None = None,
    extra: dict[str, bytes] | None = None,
) -> Path:
    entries: dict[str, bytes] = {}
    if boot is not None:
        entries["boot.bt"] = _boot_bytes(boot)
    if leading is not None:
        entries["program.bin"] = _leading_rem_bin(leading)
    entries.update(extra or {})
    return _write_lpz(path, entries)


def _smw(path: Path, header: dict[str, str], *, extra_blocks: str = "") -> Path:
    lines = ["[", "ObjTp=FSgntr", "SavedBy=SMW4.3000.01", "]", "[", "ObjTp=Hd"]
    lines += [f"{key}={value}" for key, value in header.items()]
    lines.append("]")
    path.write_bytes(("\r\n".join(lines) + "\r\n" + extra_blocks).encode("latin-1"))
    return path


@pytest.fixture()
def baseline(tmp_path: Path) -> Path:
    return _package(
        tmp_path / "baseline.lpz",
        boot=BASE_BOOT,
        leading=BASE_LEADING,
        extra={"program.sig": b"sig-baseline", "program.rte": b"rte-shared"},
    )


def test_generation_agreement_is_silent(tmp_path: Path, baseline: Path) -> None:
    source = _smw(
        tmp_path / "p.smw",
        {
            "CmVr": "3.03",
            "DbVr": "228.35.001.00",
            "DvcDbVr": "200.435.001.00",
            "SmVr": "1234",
            "DvVr": "1234",
        },
    )
    report = compare_build_generations(
        installed=INSTALLED, source_smw=source, prior_lpz=baseline
    )
    assert report["schema_version"] == GENERATION_SCHEMA
    assert report["status"] == "agree"
    assert report["drift_axes"] == []
    assert format_generation_warning(report) == ()


def test_verified_source_snapshot_matches_the_existing_path_report(tmp_path: Path) -> None:
    source = _smw(tmp_path / "program.smw", {"CmVr": "3.03", "SmVr": "1234"})
    from_path = compare_build_generations(installed=INSTALLED, source_smw=source)
    from_bytes = compare_build_generations(installed=INSTALLED, source_smw_bytes=source.read_bytes())
    assert from_bytes == from_path
    with pytest.raises(BuildGenerationError, match="not both"):
        compare_build_generations(source_smw=source, source_smw_bytes=source.read_bytes())


def test_source_snapshot_is_bounded_and_immutable(monkeypatch) -> None:
    from simplwin_artifact import build_generation

    with pytest.raises(BuildGenerationError, match="immutable"):
        compare_build_generations(source_smw_bytes=bytearray(b"source"))
    monkeypatch.setattr(build_generation, "MAX_SOURCE_BYTES", 4)
    with pytest.raises(BuildGenerationError, match="bounded"):
        compare_build_generations(source_smw_bytes=b"12345")


def test_generation_drift_is_reported_nonfatally(
    tmp_path: Path, baseline: Path
) -> None:
    source = _smw(
        tmp_path / "p.smw",
        {
            "CmVr": "3.03",
            "DbVr": "228.35.001.00",
            "DvcDbVr": "200.435.001.00",
            "SmVr": "1234",
            "DvVr": "1234",
        },
    )
    installed = dict(INSTALLED, compiler="4.02", crestron_database="229.00.001.00")
    report = compare_build_generations(
        installed=installed, source_smw=source, prior_lpz=baseline
    )

    assert report["status"] == "drift"
    assert report["drift_axes"] == ["compiler", "crestron_database"]
    compiler = next(a for a in report["axes"] if a["name"] == "compiler")
    assert compiler["observations"]["installed"] == {
        "state": "declared",
        "value": "4.02",
        "reason": None,
    }
    assert compiler["observations"]["source_smw"]["value"] == "3.03"
    assert compiler["observations"]["prior_lpz"]["value"] == "3.03"

    lines = format_generation_warning(report)
    assert lines[0].startswith("build-generation: drift")
    assert any("compiler [drift]" in line for line in lines)
    assert "not proof that any output difference was caused by them." in lines[-1]


def test_empty_device_db_declaration_is_not_normalized_away(
    tmp_path: Path,
) -> None:
    package = _package(
        tmp_path / "empty.lpz",
        boot=dict(BASE_BOOT, DeviceDBVersion=""),
        leading=dict(BASE_LEADING, **{"DeviceDB": ""}),
    )
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)

    device = next(a for a in report["axes"] if a["name"] == "device_database")
    assert device["status"] == "empty-declaration"
    assert device["observations"]["prior_lpz"] == {
        "state": "declared-empty",
        "value": "",
        "reason": "key present with no value",
    }
    assert report["status"] == "empty-declaration"
    assert report["empty_declaration_axes"] == ["device_database"]
    assert any("device_database" in line for line in format_generation_warning(report))


def test_absent_metadata_is_reported_not_raised(tmp_path: Path) -> None:
    package = _package(
        tmp_path / "bare.lpz",
        boot={"FriendlyName": "Main"},
        extra={"program.sig": b"sig"},
    )
    report = compare_build_generations(prior_lpz=package)

    assert report["status"] == "incomparable"
    assert sorted(report["incomparable_axes"]) == sorted(
        a["name"] for a in report["axes"]
    )
    device = next(a for a in report["axes"] if a["name"] == "device_database")
    assert device["observations"]["prior_lpz"]["state"] == "absent"
    assert device["observations"]["prior_lpz"]["reason"] == (
        "boot.bt does not declare this axis"
    )
    assert device["observations"]["installed"]["reason"] == "input was not supplied"
    assert report["inputs"]["prior_lpz"]["leading_rem_readable"] is False
    assert report["inputs"]["source_smw"] == {"supplied": False}


def test_readable_but_empty_carriers_declare_nothing(tmp_path: Path) -> None:
    package = _package(tmp_path / "novalues.lpz", boot={}, leading={})
    report = compare_build_generations(prior_lpz=package)
    assert report["status"] == "incomparable"
    assert report["inputs"]["prior_lpz"]["boot_bt_readable"] is True
    assert report["inputs"]["prior_lpz"]["leading_rem_readable"] is True
    for axis in report["axes"]:
        assert axis["observations"]["prior_lpz"]["state"] == "absent"


def test_leading_rem_supplies_an_axis_a_missing_boot_cannot(tmp_path: Path) -> None:
    package = _package(tmp_path / "leadingonly.lpz", leading=BASE_LEADING)
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)
    assert report["status"] == "agree"
    compiler = next(a for a in report["axes"] if a["name"] == "compiler")
    assert compiler["observations"]["prior_lpz"] == {
        "state": "declared",
        "value": "3.03",
        "reason": None,
    }
    assert report["inputs"]["prior_lpz"]["boot_bt_readable"] is False


def test_package_self_disagreement_is_explicitly_ambiguous(tmp_path: Path) -> None:
    package = _package(
        tmp_path / "split.lpz",
        boot=dict(BASE_BOOT, CompilerVersion="3.03"),
        leading=dict(BASE_LEADING, **{"Compiler Rev": "4.02"}),
    )
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)
    compiler = next(a for a in report["axes"] if a["name"] == "compiler")
    assert compiler["status"] == "unclassified"
    assert compiler["observations"]["prior_lpz"] == {
        "state": "ambiguous",
        "value": None,
        "reason": "package boot.bt and LeadingREM declare different values",
    }
    assert report["status"] == "unclassified"


def test_conflicting_smw_header_declarations_are_ambiguous(tmp_path: Path) -> None:
    source = _smw(
        tmp_path / "dup.smw",
        {"CmVr": "3.03"},
        extra_blocks="[\r\nObjTp=Hd\r\nCmVr=4.02\r\n]\r\n",
    )
    report = compare_build_generations(installed=INSTALLED, source_smw=source)
    compiler = next(a for a in report["axes"] if a["name"] == "compiler")
    assert compiler["observations"]["source_smw"]["state"] == "ambiguous"
    assert report["inputs"]["source_smw"]["header_blocks"] == 2


def test_malformed_declaration_value_is_unclassified(tmp_path: Path) -> None:
    package = _package(
        tmp_path / "weird.lpz", boot=dict(BASE_BOOT, CompilerVersion="3.03\tx")
    )
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)
    compiler = next(a for a in report["axes"] if a["name"] == "compiler")
    assert compiler["observations"]["prior_lpz"]["state"] == "malformed"
    assert compiler["observations"]["prior_lpz"]["value"] is None


def test_unknown_installed_axis_refuses() -> None:
    with pytest.raises(BuildGenerationError, match="unknown axes: firmware"):
        compare_build_generations(installed={"firmware": "1.0"})


def test_malformed_prior_package_refuses(tmp_path: Path, baseline: Path) -> None:
    corrupt = tmp_path / "overlay.lpz"
    corrupt.write_bytes(baseline.read_bytes() + b"overlay")
    with pytest.raises(BuildGenerationError, match="prior LPZ refused"):
        compare_build_generations(prior_lpz=corrupt)


def test_malformed_smw_refuses(tmp_path: Path) -> None:
    broken = tmp_path / "broken.smw"
    broken.write_bytes(b"CmVr=3.03\r\n")
    with pytest.raises(BuildGenerationError, match="SMW source is malformed"):
        compare_build_generations(source_smw=broken)


def test_generation_report_is_deterministic_and_content_bound(
    tmp_path: Path, baseline: Path
) -> None:
    first = compare_build_generations(installed=INSTALLED, prior_lpz=baseline)
    second = compare_build_generations(installed=INSTALLED, prior_lpz=baseline)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)

    moved = _package(
        tmp_path / "other.lpz",
        boot=dict(BASE_BOOT, CompilerVersion="4.02"),
        leading=dict(BASE_LEADING, **{"Compiler Rev": "4.02"}),
    )
    other = compare_build_generations(installed=INSTALLED, prior_lpz=moved)
    assert other["inputs_sha256"] != first["inputs_sha256"]
    assert (
        first["inputs"]["prior_lpz"]["sha256"] != other["inputs"]["prior_lpz"]["sha256"]
    )
    assert (
        compare_build_generations(installed=INSTALLED, prior_lpz=baseline)[
            "inputs_sha256"
        ]
        != compare_build_generations(
            installed=dict(INSTALLED, compiler="4.02"), prior_lpz=baseline
        )["inputs_sha256"]
    )


def test_warning_rejects_a_foreign_report() -> None:
    with pytest.raises(BuildGenerationError, match="not a build-generation report"):
        format_generation_warning({"schema_version": "simplwin.artifact-diff/v1"})


@pytest.fixture()
def triple(tmp_path: Path, baseline: Path) -> dict[str, Path]:
    control = _package(
        tmp_path / "control.lpz",
        boot=dict(BASE_BOOT, CompilerVersion="4.02"),
        leading=BASE_LEADING,
        extra={"program.sig": b"sig-baseline", "program.rte": b"rte-shared"},
    )
    edited = _package(
        tmp_path / "edited.lpz",
        boot=dict(BASE_BOOT, CompilerVersion="4.02"),
        leading=BASE_LEADING,
        extra={"program.sig": b"sig-edited", "program.rte": b"rte-shared"},
    )
    return {"baseline": baseline, "control": control, "edited": edited}


def _report(triple: dict[str, Path], **kwargs: object) -> dict:
    kwargs.setdefault("control_source_unchanged", True)
    return attribute_build_changes(
        baseline_lpz=triple["baseline"],
        control_lpz=triple["control"],
        edited_lpz=triple["edited"],
        **kwargs,  # type: ignore[arg-type]
    )


def _row(report: dict, unit: str) -> dict:
    rows = [
        row
        for bucket in report["deltas"].values()
        for row in bucket
        if row["unit"] == unit
    ]
    assert len(rows) == 1, unit
    return rows[0]


def test_control_source_equality_is_not_assumed(triple: dict[str, Path]) -> None:
    report = attribute_build_changes(
        baseline_lpz=triple["baseline"],
        control_lpz=triple["control"],
        edited_lpz=triple["edited"],
    )
    assert report["inputs"]["control_source_unchanged"] is False
    assert report["counts"][CONTROL_ASSOCIATED] == 0
    assert report["counts"][EDIT_ASSOCIATED] == 0
    assert report["counts"][UNATTRIBUTED] == 3


def test_missing_stage_rule_cannot_assert_source_equality(tmp_path: Path) -> None:
    baseline = _package(
        tmp_path / "baseline.lpz", boot=BASE_BOOT, extra={"program.ird": b"ir"}
    )
    control = _package(tmp_path / "control.lpz", boot=BASE_BOOT)
    report = attribute_build_changes(
        baseline_lpz=baseline,
        control_lpz=control,
        edited_lpz=control,
        known_missing_stages=[
            {
                "id": "ir-gap",
                "unit_kind": "manifest",
                "key": "program.ird",
                "expect": "absent",
            }
        ],
    )
    assert report["status"] == "unclassified"
    assert report["counts"][KNOWN_MISSING_STAGE] == 0
    assert report["counts"][UNATTRIBUTED] == 1
    assert report["known_missing_stages"]["matched_ids"] == []


def test_conflicting_carriers_retain_empty_declarations(tmp_path: Path) -> None:
    package = _package(
        tmp_path / "empty.lpz",
        boot=dict(BASE_BOOT, DeviceDBVersion=""),
        leading=BASE_LEADING,
    )
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)
    axis = next(axis for axis in report["axes"] if axis["name"] == "device_database")
    assert axis["observations"]["prior_lpz"]["state"] == "ambiguous"
    assert report["empty_declaration_axes"] == ["device_database"]
    assert axis["package_carriers"]["boot.bt"]["state"] == "declared-empty"
    assert (
        axis["package_carriers"]["LeadingREM"]["value"] == INSTALLED["device_database"]
    )


@pytest.mark.parametrize("first,second", [("Hd", "Sm"), ("Sm", "Hd"), ("FSgntr", "Sm")])
def test_ambiguous_source_carrier_identity_refuses(
    tmp_path: Path, first: str, second: str
) -> None:
    source = tmp_path / "ambiguous.smw"
    source.write_text(
        f"[\nObjTp={first}\nObjTp={second}\nCmVr=3.03\nSavedBy=SMW4.3000.01\n]\n"
    )
    with pytest.raises(BuildGenerationError, match="carrier identity"):
        compare_build_generations(source_smw=source)


@pytest.mark.parametrize("field", ["installed", "label", "rule"])
def test_malformed_unicode_has_a_bounded_api_error(
    triple: dict[str, Path], field: str
) -> None:
    with pytest.raises(BuildGenerationError, match="valid Unicode"):
        if field == "installed":
            compare_build_generations(installed={"compiler": "\ud800"})
        elif field == "label":
            compare_build_generations(installed_label="\ud800")
        else:
            _report(
                triple,
                known_missing_stages=[
                    {
                        "id": "\ud800",
                        "unit_kind": "manifest",
                        "key": "x",
                        "expect": "absent",
                    }
                ],
            )


def test_other_boot_section_cannot_supply_a_generation(tmp_path: Path) -> None:
    package = _write_lpz(
        tmp_path / "wrong-section.lpz",
        {
            "boot.bt": _boot_bytes(BASE_BOOT).replace(b"LG_BOOT_DATA", b"UNRELATED"),
            "program.bin": _leading_rem_bin({}),
        },
    )
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)
    assert all(
        axis["observations"]["prior_lpz"]["state"] == "absent"
        for axis in report["axes"]
    )


def test_source_environment_and_include_dat_are_separate_axes(
    tmp_path: Path, baseline: Path
) -> None:
    source = _smw(tmp_path / "source.smw", {"CmVr": "3.03"})
    report = compare_build_generations(
        installed=dict(INSTALLED, source_environment="4.3200", include_dat="2.21.265"),
        source_smw=source,
        prior_lpz=baseline,
    )
    axes = {axis["name"]: axis for axis in report["axes"]}
    assert report["drift_axes"] == ["include_dat", "source_environment"]
    assert axes["compiler"]["status"] == "agree"
    saved = axes["source_environment"]["observations"]["source_smw"]
    assert saved["value"] == "4.3000.01"
    assert saved["raw_declarations"] == ["SMW4.3000.01"]
    assert axes["include_dat"]["observations"]["source_smw"]["state"] == "absent"


@pytest.mark.parametrize("carrier", ["boot", "leading"])
def test_malformed_declaration_is_not_hidden_by_other_carrier(
    tmp_path: Path, carrier: str
) -> None:
    boot, leading = dict(BASE_BOOT), dict(BASE_LEADING)
    (boot if carrier == "boot" else leading)[
        "CompilerVersion" if carrier == "boot" else "Compiler Rev"
    ] = "x" * 65
    package = _package(tmp_path / "bad.lpz", boot=boot, leading=leading)
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)
    compiler = next(axis for axis in report["axes"] if axis["name"] == "compiler")
    assert compiler["observations"]["prior_lpz"]["state"] == "malformed"
    assert compiler["status"] == "unclassified"


@pytest.mark.parametrize("carrier", ["boot", "leading"])
def test_ambiguous_carrier_is_not_hidden_by_other_carrier(
    tmp_path: Path, carrier: str
) -> None:
    boot = _boot_bytes(BASE_BOOT)
    leading = _leading_rem_bin(BASE_LEADING)
    if carrier == "boot":
        boot += b"CompilerVersion=4.02\r\n"
    else:
        leading = _leading_rem_bin({"Compiler Rev": "3.03\r\nCompiler Rev: 4.02"})
    package = _write_lpz(
        tmp_path / "bad.lpz", {"boot.bt": boot, "program.bin": leading}
    )
    report = compare_build_generations(installed=INSTALLED, prior_lpz=package)
    compiler = next(axis for axis in report["axes"] if axis["name"] == "compiler")
    assert compiler["status"] == "unclassified"


@pytest.mark.parametrize("installed", [{1: "3.03"}, {"compiler": "3.03", None: "x"}])
def test_non_string_installed_keys_refuse(installed: dict) -> None:
    with pytest.raises(BuildGenerationError, match="names must be strings"):
        compare_build_generations(installed=installed)


@pytest.mark.parametrize(
    "field,value", [("id", "x" * 129), ("key", "x" * 129), ("key", "")]
)
def test_known_stage_labels_are_bounded(
    triple: dict[str, Path], field: str, value: str
) -> None:
    rule = {
        "id": "gap",
        "unit_kind": "manifest",
        "key": "program.ird",
        "expect": "absent",
    }
    rule[field] = value
    with pytest.raises(BuildGenerationError, match="bounded strings"):
        _report(triple, known_missing_stages=[rule])


def test_control_and_edit_deltas_are_separated(triple: dict[str, Path]) -> None:
    report = _report(triple)

    assert report["schema_version"] == ATTRIBUTION_SCHEMA
    assert report["status"] == "attributed"
    assert _row(report, "boot-scalar:LG_BOOT_DATA/CompilerVersion")[
        "classification"
    ] == (CONTROL_ASSOCIATED)
    assert _row(report, "manifest:boot.bt")["classification"] == CONTROL_ASSOCIATED
    assert _row(report, "manifest:program.sig")["classification"] == EDIT_ASSOCIATED
    assert not [
        row for row in report["deltas"]["manifest"] if row["key"] == "program.rte"
    ]
    assert report["counts"][CONTROL_ASSOCIATED] == 2
    assert report["counts"][EDIT_ASSOCIATED] == 1
    assert report["counts"][UNATTRIBUTED] == 0
    assert report["claims"]["causal_mechanism_proven"] is False
    assert report["claims"]["classification_is_co_observation_not_causation"] is True


def test_unchanged_control_yields_no_control_deltas(
    tmp_path: Path, baseline: Path
) -> None:
    control = _package(
        tmp_path / "control.lpz",
        boot=BASE_BOOT,
        leading=BASE_LEADING,
        extra={"program.sig": b"sig-baseline", "program.rte": b"rte-shared"},
    )
    edited = _package(
        tmp_path / "edited.lpz",
        boot=BASE_BOOT,
        leading=BASE_LEADING,
        extra={"program.sig": b"sig-edited", "program.rte": b"rte-shared"},
    )
    report = attribute_build_changes(
        baseline_lpz=baseline,
        control_lpz=control,
        edited_lpz=edited,
        control_source_unchanged=True,
    )
    assert report["counts"][CONTROL_ASSOCIATED] == 0
    assert report["counts"][EDIT_ASSOCIATED] == 1
    assert report["counts"][AMBIGUOUS_CONTROL_AND_EDIT] == 0


def test_manifest_additions_and_removals_are_attributed(
    tmp_path: Path, baseline: Path
) -> None:
    control = _package(
        tmp_path / "control.lpz",
        boot=BASE_BOOT,
        leading=BASE_LEADING,
        extra={"program.rte": b"rte-shared", "program.cdm": b"cdm-added"},
    )
    edited = _package(
        tmp_path / "edited.lpz",
        boot=BASE_BOOT,
        leading=BASE_LEADING,
        extra={
            "program.rte": b"rte-shared",
            "program.cdm": b"cdm-added",
            "module.dll": b"edit-added",
        },
    )
    report = attribute_build_changes(
        baseline_lpz=baseline,
        control_lpz=control,
        edited_lpz=edited,
        control_source_unchanged=True,
    )

    assert report["manifest"] == {
        "added_by_control": ["program.cdm"],
        "removed_by_control": ["program.sig"],
        "added_by_edit": ["module.dll"],
        "removed_by_edit": [],
    }
    added = _row(report, "manifest:program.cdm")
    assert added["classification"] == CONTROL_ASSOCIATED
    assert added["shape"] == {
        "baseline": "absent",
        "control": "present",
        "edited": "present",
    }
    assert added["content_sha256"]["baseline"] is None
    removed = _row(report, "manifest:program.sig")
    assert removed["classification"] == CONTROL_ASSOCIATED
    assert removed["shape"]["control"] == "absent"
    assert _row(report, "manifest:module.dll")["classification"] == EDIT_ASSOCIATED


def test_delta_moved_by_both_stages_is_ambiguous(
    tmp_path: Path, baseline: Path
) -> None:
    control = _package(
        tmp_path / "control.lpz",
        boot=dict(BASE_BOOT, CompilerVersion="4.02"),
        leading=BASE_LEADING,
        extra={"program.sig": b"sig-control", "program.rte": b"rte-shared"},
    )
    edited = _package(
        tmp_path / "edited.lpz",
        boot=dict(BASE_BOOT, CompilerVersion="4.03"),
        leading=BASE_LEADING,
        extra={"program.sig": b"sig-edited", "program.rte": b"rte-shared"},
    )
    report = attribute_build_changes(
        baseline_lpz=baseline,
        control_lpz=control,
        edited_lpz=edited,
        control_source_unchanged=True,
    )
    assert report["status"] == "partially-attributed"
    assert _row(report, "manifest:program.sig")["classification"] == (
        AMBIGUOUS_CONTROL_AND_EDIT
    )
    assert _row(report, "boot-scalar:LG_BOOT_DATA/CompilerVersion")[
        "classification"
    ] == (AMBIGUOUS_CONTROL_AND_EDIT)
    assert report["counts"][AMBIGUOUS_CONTROL_AND_EDIT] == 3


def test_known_missing_stage_is_named_not_hidden(
    tmp_path: Path, baseline: Path
) -> None:
    produced = dict(BASE_BOOT, DeviceDBVersion="")
    control = _package(tmp_path / "control.lpz", boot=produced, leading=BASE_LEADING)
    edited = _package(tmp_path / "edited.lpz", boot=produced, leading=BASE_LEADING)
    report = attribute_build_changes(
        baseline_lpz=baseline,
        control_lpz=control,
        edited_lpz=edited,
        control_source_unchanged=True,
    )

    row = _row(report, "boot-scalar:LG_BOOT_DATA/DeviceDBVersion")
    assert row["classification"] == KNOWN_MISSING_STAGE
    assert row["known_missing_stage_id"] == "device-db-version-unpopulated"
    assert row["shape"] == {
        "baseline": "present",
        "control": "empty",
        "edited": "empty",
    }
    assert report["known_missing_stages"]["matched_ids"] == [
        "device-db-version-unpopulated"
    ]


def test_known_missing_stage_does_not_swallow_a_different_shape(
    tmp_path: Path, baseline: Path
) -> None:
    control = _package(
        tmp_path / "control.lpz",
        boot=dict(BASE_BOOT, DeviceDBVersion="200.436.001.00"),
        leading=BASE_LEADING,
    )
    edited = _package(
        tmp_path / "edited.lpz",
        boot=dict(BASE_BOOT, DeviceDBVersion="200.436.001.00"),
        leading=BASE_LEADING,
    )
    report = attribute_build_changes(
        baseline_lpz=baseline,
        control_lpz=control,
        edited_lpz=edited,
        control_source_unchanged=True,
    )
    row = _row(report, "boot-scalar:LG_BOOT_DATA/DeviceDBVersion")
    assert row["classification"] == CONTROL_ASSOCIATED
    assert report["known_missing_stages"]["matched_ids"] == []


def test_unasserted_control_downgrades_every_delta_to_unattributed(
    triple: dict[str, Path],
) -> None:
    report = _report(triple, control_source_unchanged=False)
    assert report["status"] == "unclassified"
    assert report["counts"][CONTROL_ASSOCIATED] == 0
    assert report["counts"][EDIT_ASSOCIATED] == 0
    assert report["counts"][UNATTRIBUTED] == 3
    assert report["inputs"]["control_source_unchanged"] is False


def test_missing_boot_member_leaves_boot_scalars_unclassified(
    tmp_path: Path, baseline: Path
) -> None:
    control = _package(tmp_path / "control.lpz", extra={"program.sig": b"sig-control"})
    edited = _package(tmp_path / "edited.lpz", extra={"program.sig": b"sig-edited"})
    report = attribute_build_changes(
        baseline_lpz=baseline,
        control_lpz=control,
        edited_lpz=edited,
        control_source_unchanged=True,
    )
    assert report["boot_scalars"] == {
        "status": "unclassified",
        "reason": "control package contains no boot.bt",
    }
    assert report["deltas"]["boot_scalars"] == []
    assert report["status"] == "unclassified"
    assert _row(report, "manifest:boot.bt")["classification"] == CONTROL_ASSOCIATED


def test_unparseable_boot_member_is_unclassified_not_normalized(
    tmp_path: Path, baseline: Path
) -> None:
    broken = _write_lpz(tmp_path / "control.lpz", {"boot.bt": b"no-separator-line\r\n"})
    report = attribute_build_changes(
        baseline_lpz=baseline, control_lpz=broken, edited_lpz=broken
    )
    assert report["boot_scalars"]["status"] == "unclassified"
    assert "control boot.bt is unclassified" in report["boot_scalars"]["reason"]


def test_malformed_archive_refuses(tmp_path: Path, baseline: Path) -> None:
    corrupt = tmp_path / "corrupt.lpz"
    corrupt.write_bytes(b"PK\x03\x04not-a-real-archive")
    with pytest.raises(BuildGenerationError, match="control LPZ refused"):
        attribute_build_changes(
            baseline_lpz=baseline, control_lpz=corrupt, edited_lpz=baseline
        )


def test_oversized_archive_refuses(
    tmp_path: Path, baseline: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(artifact_diff, "MAX_ARCHIVE_BYTES", 32)
    with pytest.raises(BuildGenerationError, match="baseline LPZ refused"):
        attribute_build_changes(
            baseline_lpz=baseline, control_lpz=baseline, edited_lpz=baseline
        )


def test_symlinked_archive_refuses(tmp_path: Path, baseline: Path) -> None:
    link = tmp_path / "link.lpz"
    link.symlink_to(baseline)
    with pytest.raises(BuildGenerationError, match="baseline LPZ refused"):
        attribute_build_changes(
            baseline_lpz=link, control_lpz=baseline, edited_lpz=baseline
        )


def test_unknown_known_missing_stage_rule_refuses(triple: dict[str, Path]) -> None:
    with pytest.raises(BuildGenerationError, match="unknown/missing keys"):
        _report(triple, known_missing_stages=[{"id": "x", "unit_kind": "boot-scalar"}])
    with pytest.raises(BuildGenerationError, match="unit_kind 'signal' is unknown"):
        _report(
            triple,
            known_missing_stages=[
                {"id": "x", "unit_kind": "signal", "key": "k", "expect": "empty"}
            ],
        )
    with pytest.raises(BuildGenerationError, match="can only expect absence"):
        _report(
            triple,
            known_missing_stages=[
                {"id": "x", "unit_kind": "manifest", "key": "k", "expect": "empty"}
            ],
        )


def test_attribution_report_is_deterministic_content_bound_and_read_only(
    triple: dict[str, Path],
) -> None:
    def _digests() -> dict[str, str]:
        return {
            name: sha256(path.read_bytes()).hexdigest() for name, path in triple.items()
        }

    digests = _digests()
    first = _report(triple)
    second = _report(triple)
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["inputs"]["baseline"]["sha256"] == digests["baseline"]
    assert first["inputs"]["edited"]["sha256"] == digests["edited"]
    assert _digests() == digests
    assert (
        _report(triple, known_missing_stages=[])["inputs_sha256"]
        != first["inputs_sha256"]
    )


def test_boot_values_are_published_only_as_digests(triple: dict[str, Path]) -> None:
    row = _row(_report(triple), "boot-scalar:LG_BOOT_DATA/CompilerVersion")
    serialized = json.dumps(row)
    assert "3.03" not in serialized and "4.02" not in serialized
    assert row["value_sha256"]["baseline"] != row["value_sha256"]["control"]
