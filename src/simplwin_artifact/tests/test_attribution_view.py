import pytest

from simplwin_artifact.attribution_view import compare_build_packages
from simplwin_artifact.build_generation import BuildGenerationError
from simplwin_artifact.tests.test_build_generation import _package
from simplwin_assets import canonical_json


def packages(tmp_path, *, entries=0):
    paths = []
    for stage, db, event in (("baseline", "1231", "1"), ("control", "1241", "1"), ("edited", "1241", "2")):
        paths.append(_package(
            tmp_path / f"{stage}.lpz",
            boot={"SymbolLibraryVersion": db, "EventSchedBitMask": event},
            extra={f"{'x' * 900}{number:04}.dat": stage.encode() for number in range(entries)},
        ))
    return paths


def test_source_assertion_is_explicit_and_scalars_explain_observed_changes(tmp_path):
    paths = packages(tmp_path)
    unknown = compare_build_packages(*paths)
    assert unknown["counts"]["unattributed"] == 3
    assert unknown["inputs"]["control_source_unchanged"] is False
    summary = compare_build_packages(*paths, baseline_source_unchanged=True)
    assert summary["counts"] == {
        "control-associated": 1, "edit-associated": 1, "ambiguous-control-and-edit": 1,
        "known-missing-stage": 0, "unattributed": 0,
    }
    page = compare_build_packages(*paths, baseline_source_unchanged=True, section="boot_scalars",
                                  expected_report_sha256=summary["report_sha256"])
    assert {row["key"]: row["classification"] for row in page["items"]} == {
        "LG_BOOT_DATA/EventSchedBitMask": "edit-associated",
        "LG_BOOT_DATA/SymbolLibraryVersion": "control-associated",
    }
    assert page["claims"]["causal_mechanism_proven"] is False


def test_long_rows_page_by_byte_budget_without_repeats_and_bind_input_changes(tmp_path):
    paths = packages(tmp_path, entries=35)
    summary = compare_build_packages(*paths, baseline_source_unchanged=True)
    rows, offset = [], 0
    while offset is not None:
        page = compare_build_packages(*paths, baseline_source_unchanged=True, section="manifest",
                                      offset=offset, limit=20, expected_report_sha256=summary["report_sha256"])
        assert len(canonical_json(page)) <= 8192
        rows.extend(row["key"] for row in page["items"])
        offset = page["next_offset"]
    assert len(rows) == len(set(rows)) == 36
    _package(paths[2], boot={"SymbolLibraryVersion": "1242"})
    with pytest.raises(BuildGenerationError, match="report-drift"):
        compare_build_packages(*paths, baseline_source_unchanged=True,
                               expected_report_sha256=summary["report_sha256"])


@pytest.mark.parametrize("options", [
    {"baseline_source_unchanged": "true"}, {"limit": True}, {"limit": 21},
    {"offset": -1}, {"offset": 1}, {"section": "private"}, {"expected_report_sha256": "0" * 64},
])
def test_invalid_queries_refuse(tmp_path, options):
    with pytest.raises(BuildGenerationError):
        compare_build_packages(*packages(tmp_path), **options)


def test_unreadable_boot_is_visible_in_summary(tmp_path):
    paths = packages(tmp_path)
    _package(paths[1], extra={"program.dat": b"data"})
    result = compare_build_packages(*paths, baseline_source_unchanged=True)
    assert result["boot_scalars"]["status"] == "unclassified"
    assert result["status"] == "unclassified"
