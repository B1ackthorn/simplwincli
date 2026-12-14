from copy import deepcopy
import json

import pytest

from mcp_server.report_pages import MAX_RESPONSE_BYTES, SUMMARY_SCHEMA, prepare_report


def _response(report, **query):
    return prepare_report(report).response(**query)


def _report():
    return {
        "schema_version": "simplwin.program-edit-result/v14", "success": True, "mode": "planned",
        "publication": {"performed": False, "output_filename": None},
        "validation": {"raw_ledger": "passed"}, "lint": {"before": {}, "after": {}},
        "source": {"after_sha256": "a" * 64},
        "operations": [{"operation_id": "import", "op": "import-subtrees", "devices": [{"symbol_handle": 5}]}],
        "raw_ledger": {"modified_blocks": [f'{number}:\\\"\t\n café' * 100 for number in range(200)]},
    }


def test_large_report_summary_and_all_detail_pages_are_bounded():
    report = _report()
    summary = _response(report)
    assert summary["schema_version"] == SUMMARY_SCHEMA
    assert summary["validation"] == report["validation"]
    assert summary["operations"]["items"][0]["devices"]["items"][0]["symbol_handle"] == 5
    assert len(json.dumps(summary, indent=2)) <= MAX_RESPONSE_BYTES
    content = ""
    while True:
        page = _response(
            report, section="report", offset=len(content),
            expected_sha256=summary["details"]["arguments"]["expected_report_sha256"],
        )
        assert len(json.dumps(page, indent=2)) <= MAX_RESPONSE_BYTES
        content += page["content_json"]
        if page["next_offset"] is None:
            break
        assert page["next_offset"] == len(content)
    assert json.loads(content) == {k: v for k, v in report.items() if k not in {"mode", "publication"}}


def test_apply_summary_points_to_the_same_proof_and_changed_input_refuses():
    report = _report()
    applied = {**report, "mode": "applied", "publication": {"performed": True, "output_filename": "candidate.smw"}}
    summary = _response(applied)
    digest = summary["details"]["arguments"]["expected_report_sha256"]
    page = _response(report, section="operations", expected_sha256=digest)
    assert json.loads(page["content_json"]) == report["operations"]
    assert summary["publication"] == applied["publication"]
    changed = deepcopy(report)
    changed["source"]["after_sha256"] = "b" * 64
    with pytest.raises(ValueError, match="changed"):
        _response(changed, section="operations", expected_sha256=digest)


@pytest.mark.parametrize("query", [
    {"offset": -1}, {"offset": True}, {"length": 0}, {"length": 4097},
    {"offset": 1}, {"section": "missing"}, {"expected_sha256": "invalid"},
    {"section": "../operations"}, {"length": "10"}, {"section": None},
])
def test_bad_report_page_queries_refuse(query):
    with pytest.raises(ValueError):
        _response(_report(), **query)


def test_small_report_keeps_its_existing_shape():
    report = _report()
    report.pop("raw_ledger")
    assert _response(report) == report
