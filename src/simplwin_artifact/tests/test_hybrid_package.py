from __future__ import annotations

from io import BytesIO
import zipfile

import pytest

from simplwin_artifact.hybrid_package import (
    HP_BOOT_INCOHERENT,
    HP_BOOT_UNREADABLE,
    HP_MANIFEST_MEMBER_MISSING,
    HP_SPLUS_CLOSURE_INCOMPLETE,
    HP_SPLUS_LAYER_ABSENT,
    HP_SPLUS_LAYER_UNEXPECTED,
    HybridPackageError,
    assess_splus_layer,
    compose_hybrid_package,
    read_boot_program_layer,
    require_complete_splus_layer,
)

STEM = "Bench"
GRAPH_MEMBERS = (f"{STEM}.dip", f"{STEM}.bin", f"{STEM}.rte", f"{STEM}.cdm")
MANAGED_MEMBERS = ("Serial_to_Analog_v1_0.dll", "SplusLibrary.dll")


def _boot(
    *,
    splus_exists: bool,
    splus_files: tuple[str, ...],
    manifest: tuple[str, ...],
) -> bytes:
    lines = [
        "[LG_BOOT_DATA]",
        f"BinFileName={STEM}.bin",
        f"LogosSPlusExists={'True' if splus_exists else 'False'}",
        "",
        "[LG_MANIFEST_INFO]",
        f"NumFilesInManifest={len(manifest)}",
    ]
    lines += [f"ManifestEntry{i}={name}" for i, name in enumerate(manifest, start=1)]
    lines += [
        "",
        "[LG_SPLUS_INFO]",
        f"SPlusParametersFile={STEM}.spp",
        f"LogosNumSplusFiles={len(splus_files)}",
    ]
    lines += [
        f"LogosSplusFilename{i}={name}" for i, name in enumerate(splus_files, start=1)
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _graph() -> dict[str, bytes]:
    return {name: f"graph:{name}".encode("ascii") for name in GRAPH_MEMBERS}


def _managed() -> dict[str, bytes]:
    return {name: f"managed:{name}".encode("ascii") for name in MANAGED_MEMBERS}


def _complete_boot() -> bytes:
    return _boot(
        splus_exists=True,
        splus_files=MANAGED_MEMBERS,
        manifest=(*GRAPH_MEMBERS, *MANAGED_MEMBERS, "boot.bt"),
    )


def test_reads_manifest_and_splus_sections():
    layer = read_boot_program_layer(_complete_boot())
    assert layer.logos_splus_exists is True
    assert layer.splus_files == MANAGED_MEMBERS
    assert layer.splus_parameters_file == f"{STEM}.spp"
    assert layer.manifest_members == (*GRAPH_MEMBERS, *MANAGED_MEMBERS, "boot.bt")


def test_boot_table_must_be_readable():
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(b"\xff\xfe not ascii")
    assert caught.value.code == HP_BOOT_UNREADABLE


def test_empty_boot_table_refuses():
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(b"")
    assert caught.value.code == HP_BOOT_UNREADABLE


def test_manifest_count_must_match_its_own_entries():
    boot = _complete_boot().replace(
        f"NumFilesInManifest={len(GRAPH_MEMBERS) + len(MANAGED_MEMBERS) + 1}".encode(),
        b"NumFilesInManifest=99",
    )
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(boot)
    assert caught.value.code == HP_BOOT_INCOHERENT


def test_manifest_ordinals_must_start_at_one():
    boot = _boot(
        splus_exists=False,
        splus_files=(),
        manifest=(*GRAPH_MEMBERS, "boot.bt"),
    ).replace(b"ManifestEntry1=", b"ManifestEntry7=")
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(boot)
    assert caught.value.code == HP_BOOT_INCOHERENT


def test_boot_bt_must_be_the_last_manifest_member():
    boot = _boot(
        splus_exists=False,
        splus_files=(),
        manifest=("boot.bt", *GRAPH_MEMBERS),
    )
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(boot)
    assert caught.value.code == HP_BOOT_INCOHERENT


def test_logos_splus_exists_must_be_present_and_boolean():
    boot = _complete_boot().replace(b"LogosSPlusExists=True", b"LogosSPlusExists=yes")
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(boot)
    assert caught.value.code == HP_BOOT_INCOHERENT


def test_zero_padded_ordinal_colliding_with_a_plain_one_refuses():
    boot = _boot(
        splus_exists=False,
        splus_files=(),
        manifest=(*GRAPH_MEMBERS, "boot.bt"),
    ).replace(b"NumFilesInManifest=5\r\n", b"NumFilesInManifest=5\r\nManifestEntry002=x\r\n")
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(boot)
    assert caught.value.code == HP_BOOT_INCOHERENT


def test_duplicate_manifest_member_refuses():
    boot = _boot(
        splus_exists=False,
        splus_files=(),
        manifest=(GRAPH_MEMBERS[0], GRAPH_MEMBERS[0], "boot.bt"),
    )
    with pytest.raises(HybridPackageError) as caught:
        read_boot_program_layer(boot)
    assert caught.value.code == HP_BOOT_INCOHERENT


def test_ledger_reports_the_exact_deficit():
    boot = read_boot_program_layer(
        _boot(splus_exists=False, splus_files=(), manifest=(*GRAPH_MEMBERS, "boot.bt"))
    )
    ledger = assess_splus_layer(
        declared_instances=80, emitted_records=0, boot=boot, managed_closure=_managed()
    )
    assert ledger.deficit == 80
    assert ledger.complete is False
    assert ledger.to_dict()["deficit"] == 80


def test_absent_splus_layer_refuses_by_name_with_both_counts():
    boot = read_boot_program_layer(
        _boot(splus_exists=False, splus_files=(), manifest=(*GRAPH_MEMBERS, "boot.bt"))
    )
    ledger = assess_splus_layer(
        declared_instances=80, emitted_records=0, boot=boot, managed_closure=_managed()
    )
    with pytest.raises(HybridPackageError) as caught:
        require_complete_splus_layer(ledger)
    assert caught.value.code == HP_SPLUS_LAYER_ABSENT
    assert "80" in str(caught.value)
    assert "0 kind -48" in str(caught.value)


def test_more_records_than_instances_refuses():
    boot = read_boot_program_layer(_complete_boot())
    ledger = assess_splus_layer(
        declared_instances=1, emitted_records=2, boot=boot, managed_closure=_managed()
    )
    with pytest.raises(HybridPackageError) as caught:
        require_complete_splus_layer(ledger)
    assert caught.value.code == HP_SPLUS_LAYER_UNEXPECTED


def test_records_present_but_boot_says_no_splus_refuses():
    boot = read_boot_program_layer(
        _boot(
            splus_exists=False,
            splus_files=(),
            manifest=(*GRAPH_MEMBERS, *MANAGED_MEMBERS, "boot.bt"),
        )
    )
    ledger = assess_splus_layer(
        declared_instances=2, emitted_records=2, boot=boot, managed_closure=_managed()
    )
    with pytest.raises(HybridPackageError) as caught:
        require_complete_splus_layer(ledger)
    assert caught.value.code == HP_SPLUS_LAYER_ABSENT
    assert "LogosSPlusExists=False" in str(caught.value)


def test_boot_named_managed_file_absent_from_closure_refuses():
    boot = read_boot_program_layer(_complete_boot())
    partial = {MANAGED_MEMBERS[0]: b"managed"}
    ledger = assess_splus_layer(
        declared_instances=2, emitted_records=2, boot=boot, managed_closure=partial
    )
    with pytest.raises(HybridPackageError) as caught:
        require_complete_splus_layer(ledger)
    assert caught.value.code == HP_SPLUS_CLOSURE_INCOMPLETE
    assert MANAGED_MEMBERS[1] in str(caught.value)


def test_program_with_no_splus_instances_is_complete():
    boot = read_boot_program_layer(
        _boot(splus_exists=False, splus_files=(), manifest=(*GRAPH_MEMBERS, "boot.bt"))
    )
    ledger = assess_splus_layer(
        declared_instances=0, emitted_records=0, boot=boot, managed_closure={}
    )
    assert ledger.complete is True
    require_complete_splus_layer(ledger)


def _compose(**overrides):
    kwargs = dict(
        graph_artifacts=_graph(),
        managed_closure=_managed(),
        boot_bytes=_complete_boot(),
        declared_instances=2,
        emitted_records=2,
    )
    kwargs.update(overrides)
    return compose_hybrid_package(STEM, **kwargs)


def test_composes_in_boot_manifest_order_with_boot_last():
    package = _compose()
    with zipfile.ZipFile(BytesIO(package.payload)) as archive:
        names = [item.filename for item in archive.infolist()]
    assert names == list(package.members)
    assert names == [*GRAPH_MEMBERS, *MANAGED_MEMBERS, "boot.bt"]
    assert names[-1] == "boot.bt"


def test_composition_is_deterministic():
    assert _compose().sha256 == _compose().sha256


def test_composed_members_carry_the_supplied_bytes():
    package = _compose()
    graph, managed = _graph(), _managed()
    with zipfile.ZipFile(BytesIO(package.payload)) as archive:
        for name, payload in {**graph, **managed}.items():
            assert archive.read(name) == payload
        assert archive.read("boot.bt") == _complete_boot()


def test_boot_bytes_win_over_a_supplied_boot_member():
    package = _compose(graph_artifacts={**_graph(), "boot.bt": b"stale"})
    with zipfile.ZipFile(BytesIO(package.payload)) as archive:
        assert archive.read("boot.bt") == _complete_boot()


def test_manifest_member_missing_from_both_halves_refuses():
    graph = _graph()
    graph.pop(GRAPH_MEMBERS[1])
    with pytest.raises(HybridPackageError) as caught:
        _compose(graph_artifacts=graph)
    assert caught.value.code == HP_MANIFEST_MEMBER_MISSING
    assert GRAPH_MEMBERS[1] in str(caught.value)


def test_same_member_supplied_twice_with_different_bytes_refuses():
    with pytest.raises(HybridPackageError) as caught:
        _compose(managed_closure={**_managed(), GRAPH_MEMBERS[0]: b"different"})
    assert caught.value.code == HP_BOOT_INCOHERENT


def test_composition_refuses_before_packing_when_splus_layer_is_absent():
    boot = _boot(
        splus_exists=False,
        splus_files=(),
        manifest=(*GRAPH_MEMBERS, *MANAGED_MEMBERS, "boot.bt"),
    )
    with pytest.raises(HybridPackageError) as caught:
        _compose(boot_bytes=boot, declared_instances=80, emitted_records=0)
    assert caught.value.code == HP_SPLUS_LAYER_ABSENT
