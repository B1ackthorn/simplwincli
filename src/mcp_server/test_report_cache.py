import json
from pathlib import Path

from mcp_server.report_cache import ReportCache, input_stamp, request_key
from mcp_server.report_pages import prepare_report
from mcp_server.test_report_pages import _report


def test_donor_contents_invalidate_report_even_if_metadata_is_unchanged(tmp_path, monkeypatch):
    from simplwin_authoring.tests.test_organize import locked_example

    manifest, lock, store = locked_example(tmp_path / "job", tmp_path / "store")
    donor = tmp_path / "donor.smw"
    donor.write_bytes(b"Nm=Old")
    payload = {"manifest": manifest, "lock": lock, "project_root": manifest.parent,
               "store": store, "donor_programs": [donor]}
    before = input_stamp(payload)
    assert before is not None
    frozen, stat = donor.stat(), Path.stat
    donor.write_bytes(b"Nm=New")

    def coarse_stat(path, *args, **kwargs):
        return frozen if path == donor else stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", coarse_stat)
    after = input_stamp(payload)
    assert after is not None and after != before and input_stamp(payload) == after


def test_cached_report_is_immutable_bounded_and_scoped(monkeypatch):
    report = _report()
    prepared = prepare_report(report)
    cache = ReportCache(max_bytes=prepared.size_bytes * 2, max_entries=1, ttl_seconds=10)
    clock = [100.0]
    monkeypatch.setattr("mcp_server.report_cache.time.monotonic", lambda: clock[0])
    cache.put("alice", "inputs-a", prepared)
    report["source"]["after_sha256"] = "b" * 64
    assert cache.get("alice", "inputs-a", prepared.digest) is prepared
    assert json.loads(prepared.response(section="source")["content_json"])["after_sha256"] == "a" * 64
    assert cache.get("bob", "inputs-a", prepared.digest) is None
    assert cache.get("alice", "inputs-b", prepared.digest) is None
    cache.put("bob", "inputs-a", prepared)
    assert cache.get("alice", "inputs-a", prepared.digest) is None
    clock[0] += 11
    assert cache.get("bob", "inputs-a", prepared.digest) is None
    cache = ReportCache(max_bytes=prepared.size_bytes - 1)
    cache.put("alice", "inputs-a", prepared)
    assert cache.get("alice", "inputs-a", prepared.digest) is None


def test_request_identity_ignores_publication_but_preserves_authority_and_inputs():
    payload = {"action": "plan", "manifest": "project.json", "edit_plan": {"op": "a"}}
    key = request_key("alice", "device-tree", payload)
    assert request_key("alice", "device-tree", {
        **payload, "action": "apply", "output": "out.smw", "authorize_write": True,
    }) == key
    assert request_key("bob", "device-tree", payload) != key
    assert request_key("alice", "room-template", payload) != key
    assert request_key("alice", "device-tree", {**payload, "edit_plan": {"op": "b"}}) != key


def test_room_template_summary_and_details_reconstruct_the_complete_result():
    report = _report()
    report["schema_version"] = "simplwin.room-template-result/v1"
    report["instances"] = [{"name": f"Room {n}", "symbols": list(range(100))} for n in range(20)]
    prepared = prepare_report(report, family="room-template")
    summary = prepared.response()
    assert summary["details"]["tool"] == "plan_room_template"
    assert len(json.dumps(summary, indent=2)) <= 8192
    content = ""
    while True:
        page = prepared.response(section="report", offset=len(content), expected_sha256=prepared.digest)
        assert len(json.dumps(page, indent=2)) <= 8192
        content += page["content_json"]
        if page["next_offset"] is None:
            break
    assert {**json.loads(content), "mode": summary["mode"], "publication": summary["publication"]} == report


def test_escaping_cannot_overflow_the_page_budget():
    report = _report()
    report["raw_ledger"] = "\\" * 10000
    prepared = prepare_report(report)
    page = prepared.response(section="raw_ledger")
    assert 0 < page["length"] < 4096
    assert page["next_offset"] == page["length"]
    assert len(json.dumps(page, indent=2)) <= 8192
