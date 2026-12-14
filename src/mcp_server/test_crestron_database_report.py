import json

import pytest

pytest.importorskip("fastmcp")
from mcp_server import simpl_mcp as server
from simplwin_project import crestron_update


def test_no_installation_reports_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path)
    assert server._crestron_database() is None


def test_the_receipt_and_last_update_are_read_on_every_call(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path)
    (tmp_path / "installation.json").write_text(json.dumps({
        "tables": "installed/tables/x@1", "runtime": "installed/splus-runtime@2",
        "generation": {"id": "228.70.002.00+200.475.002.00", "crestron_database": "228.70.002.00"}}))
    (tmp_path / crestron_update.STATUS_FILE).write_text(json.dumps({"status": "promoted", "finished_utc": "2026-11-30T20:00:00Z"}))
    report = server._crestron_database()
    assert report["current"]["crestron_database"] == "228.70.002.00" and report["last_update"]["status"] == "promoted"
    assert report["folder"]["agrees"] is None and report["folder"]["source"] in {"default-mount", "fixed"}
    (tmp_path / "installation.json").write_text(json.dumps({
        "tables": "installed/tables/y@1", "runtime": "installed/splus-runtime@2",
        "generation": {"id": "229.01.001.00+201.001.001.00", "crestron_database": "229.01.001.00"}}))
    assert server._crestron_database()["current"]["crestron_database"] == "229.01.001.00"
