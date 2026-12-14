"""The SIMPL+ archive contract as a CP4N's boot.bt shows it: modules listed in order, boot.bt last in the manifest."""

from __future__ import annotations

import re
import zipfile
from io import BytesIO

from simpl_compiler import native


class _Header(dict):
    pass


class _Symbol:
    def __init__(self, smc=103, params=None) -> None:
        self.smc = smc
        self.params = params or {}


class _Analysis:
    """Minimal stand-in; build_boot only reads counts and the header."""

    def __init__(self, record_symbols=()) -> None:
        self.program = type("P", (), {
            "header": _Header(SmVr="1234", DvVr="1234"),
            "devices": {},
        })()
        self.visible_signals = []
        self.hidden_signals = []
        self.record_symbols = list(record_symbols)
        self.number_signals = 0
        self.source_path = type("S", (), {"name": "x.smw"})()


def _boot(splus_files=(), manifest_extra_members=None, record_symbols=None):
    if record_symbols is None:
        record_symbols = (_Symbol(params={1: ""}),) if splus_files else ()
    return native.build_boot(
        _Analysis(record_symbols), stem="prog", compiled_on="8/6/2026 12:00 AM",
        event_sched_bit_mask=0, splus_files=splus_files,
        manifest_extra_members=manifest_extra_members,
    ).decode("ascii")


def test_a_program_without_modules_declares_no_splus():
    text = _boot()
    assert "LogosSPlusExists=False" in text
    assert "LogosNumSplusFiles=0" in text
    assert "NumFilesInManifest=4" in text


def test_a_module_sets_the_flag_the_loader_gates_on():
    text = _boot(("Mod_A.dll",))
    assert "LogosSPlusExists=True" in text
    assert "LogosNumSplusFiles=1" in text
    assert "LogosSplusFilename1=Mod_A.dll" in text


def test_more_than_one_splus_module_file_fails_closed_instead_of_guessing():
    """LogosSplusFilename lists module files, not instances; wider boot counts are unresolvable from the retained goldens."""

    import pytest

    with pytest.raises(native.SplusBootCountUnverified):
        _boot(("Mod_A.dll", "Mod_B.dll"))


def test_multiple_instances_or_declared_parameters_fail_closed() -> None:
    import pytest

    with pytest.raises(native.SplusBootCountUnverified):
        _boot(("Mod_A.dll",), record_symbols=(_Symbol(), _Symbol()))
    with pytest.raises(native.SplusBootCountUnverified):
        _boot(("Mod_A.dll",), record_symbols=(_Symbol(params={1: "1s"}),))
    with pytest.raises(native.SplusBootCountUnverified):
        _boot(("Mod_A.dll",), record_symbols=(_Symbol(), _Symbol(smc=1)))


def test_splus_file_and_instance_metadata_must_agree() -> None:
    import pytest

    with pytest.raises(native.SplusBootCountUnverified):
        _boot(("Mod_A.dll",), record_symbols=())
    with pytest.raises(native.SplusBootCountUnverified):
        _boot((), record_symbols=(_Symbol(),))


def test_the_manifest_names_every_member_with_boot_last():
    """Exercised with one module plus a manifest-only member, since build_boot refuses two SIMPL+ instances."""

    text = _boot(
        ("Mod_A.dll",), manifest_extra_members=("Mod_A.dll", "SplusLibrary.dll"),
    )
    entries = re.findall(r"ManifestEntry(\d+)=(.+)", text)
    names = [name.strip() for _, name in entries]
    assert names == ["prog.bin", "prog.rte", "prog.cdm", "Mod_A.dll", "SplusLibrary.dll", "boot.bt"]
    assert f"NumFilesInManifest={len(names)}" in text
    assert [int(i) for i, _ in entries] == list(range(1, len(names) + 1))


def test_the_archive_carries_the_extra_members_in_manifest_order():
    artifacts = {
        "prog.bin": b"BIN", "prog.rte": b"RTE", "prog.cdm": b"CDM",
        "boot.bt": b"BOOT", "Mod_A.dll": b"MZ...", "SplusLibrary.dll": b"MZ...",
    }
    blob = native.build_lpz("prog", artifacts, extra_members=("Mod_A.dll", "SplusLibrary.dll"))
    with zipfile.ZipFile(BytesIO(blob)) as archive:
        assert archive.namelist() == [
            "prog.bin", "prog.rte", "prog.cdm", "Mod_A.dll", "SplusLibrary.dll", "boot.bt",
        ]


def test_the_runtime_block_is_the_set_the_incumbent_declares():
    assert "SplusManagerApp.exe" in native.SPLUS_RUNTIME_BLOCK
    assert "SplusLibrary.dll" in native.SPLUS_RUNTIME_BLOCK
    assert "SplusObjects.dll" in native.SPLUS_RUNTIME_BLOCK
    assert "SimplSharpData.dat.der" in native.SPLUS_RUNTIME_BLOCK


def test_the_runtime_block_never_appears_as_a_splus_filename():
    """The vendor manifests the runtime assemblies but never lists them in LogosSplusFilename, which holds modules only."""

    text = _boot(
        splus_files=("Mod_A.dll",),
        manifest_extra_members=("Mod_A.dll", *native.SPLUS_RUNTIME_BLOCK),
    )
    assert "LogosNumSplusFiles=1" in text
    assert "LogosSplusFilename1=Mod_A.dll" in text
    assert "LogosSplusFilename2=" not in text
    for name in native.SPLUS_RUNTIME_BLOCK:
        assert name not in text.split("[LG_SPLUS_INFO]")[1].split("[SNIPPET_INFO]")[0]
    entries = re.findall(r"ManifestEntry(\d+)=(.+)", text)
    names = [name.strip() for _, name in entries]
    assert names == [
        "prog.bin", "prog.rte", "prog.cdm", "Mod_A.dll", *native.SPLUS_RUNTIME_BLOCK, "boot.bt",
    ]


def test_manifest_extra_members_defaults_to_splus_files():
    assert _boot(("Mod_A.dll",)) == _boot(
        ("Mod_A.dll",), manifest_extra_members=None,
    )


def test_the_external_parameters_file_is_always_declared_unshipped_or_not():
    """The vendor always declares <stem>.spp, shipped or not; declaring it FALSE did not stop the CP4N restart loop."""

    without_modules = _boot()
    assert "SPlusWriteParamsToExternalFile=TRUE" in without_modules
    assert "SPlusParametersFile=prog.spp" in without_modules

    with_modules = _boot(("Mod_A.dll",))
    assert "SPlusWriteParamsToExternalFile=TRUE" in with_modules
    assert "SPlusParametersFile=prog.spp" in with_modules


def test_a_splus_instance_with_no_declared_parameters_matches_the_golden_baseline():
    text = _boot(("Mod_A.dll",))
    assert "NumberParameters=3" in text
    assert "NumRealIntegralParams=0" in text
    assert "NumRealStringParams=3" in text


def test_build_boot_takes_no_declared_parameter_argument():
    """A caller-supplied parameter count would double-count against _nonblank_parameter_count, with no golden to settle it."""

    import inspect

    assert "splus_declared_parameters" not in inspect.signature(native.build_boot).parameters
