from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_controller.adapters import diagnose_processor_snapshot
from simplwin_controller.errors import AdapterInputError
from simplwin_controller import ControllerConfig, SimplWinController


def _payload(tmp_path: Path):
    return {
        "host": "fixture.invalid", "slot": 2, "username": "operator",
        "credential_ref": "env-dev:TEST_SECRET",
        "known_hosts": str(tmp_path / "known_hosts"),
    }


def test_adapter_preserves_partial_report(monkeypatch, tmp_path):
    import simplwin_session.diagnostics as diagnostics

    def fake(host, **kwargs):
        assert host == "fixture.invalid"
        assert kwargs["slot"] == 2
        assert kwargs["credential_ref"] == "env-dev:TEST_SECRET"
        return {"status": "incomplete", "failure": "command_timeout", "observations": [{"command": "ver"}]}

    monkeypatch.setattr(diagnostics, "diagnose_processor", fake)
    result = diagnose_processor_snapshot(_payload(tmp_path))
    assert result.success is False
    assert result.data["observations"] == [{"command": "ver"}]


def test_adapter_refuses_raw_password_and_command(monkeypatch, tmp_path):
    import simplwin_session.diagnostics as diagnostics

    monkeypatch.setattr(diagnostics, "diagnose_processor", lambda *a, **k: pytest.fail("connected"))
    for extra in ({"password": "secret"}, {"command": "reboot"}):
        with pytest.raises(AdapterInputError):
            diagnose_processor_snapshot({**_payload(tmp_path), **extra})
    with pytest.raises(AdapterInputError):
        diagnose_processor_snapshot({**_payload(tmp_path), "credential_ref": "secret"})
    no_slot = _payload(tmp_path)
    del no_slot["slot"]
    with pytest.raises(AdapterInputError, match="explicit slot"):
        diagnose_processor_snapshot(no_slot)


def test_controller_route_is_live_readonly():
    root = Path(__file__).resolve().parents[3]
    route = SimplWinController(ControllerConfig(repo_root=root)).describe_route("processor.diagnostics.snapshot")
    assert route.dispatch == "local-adapter"
    assert route.provider == "portable"


def test_adapter_passes_bounded_log_reads(monkeypatch, tmp_path):
    import simplwin_session.diagnostics as diagnostics

    seen = {}

    def fake(host, **kwargs):
        seen.update(kwargs)
        return {"status": "complete", "observations": []}

    monkeypatch.setattr(diagnostics, "diagnose_processor", fake)
    diagnose_processor_snapshot({**_payload(tmp_path), "error_log": True, "log_offset": 5, "log_limit": 10,
                                 "console_seconds": 3, "contains": "Example"})
    assert {key: seen[key] for key in ("error_log", "log_offset", "log_limit", "console_seconds", "contains")} == {
        "error_log": True, "log_offset": 5, "log_limit": 10, "console_seconds": 3, "contains": "Example"}
    diagnose_processor_snapshot(_payload(tmp_path))
    assert (seen["error_log"], seen["console_seconds"], seen["contains"]) == (False, 0, None)
    for bad in ({"log_limit": 101}, {"console_seconds": 31}):
        with pytest.raises(AdapterInputError):
            diagnose_processor_snapshot({**_payload(tmp_path), **bad})
