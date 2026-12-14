from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_controller.adapters import home_driver_import
from simplwin_controller.errors import AdapterInputError


ROOT = Path(__file__).resolve().parents[3]


def _payload(tmp_path: Path, action: str = "plan") -> dict:
    return {
        "action": action, "package": str(tmp_path / "HomeDriver.pkg"),
        "build_receipt": str(tmp_path / "build-result.json"), "host": "home.invalid", "port": 22,
        "known_hosts": str(tmp_path / "known_hosts"),
    }


def test_plan_and_handoff_route_to_the_one_importer(monkeypatch, tmp_path: Path) -> None:
    import simplwin_home.importer as importer

    seen = {}
    monkeypatch.setattr(importer, "plan_home_import", lambda *a, **k: {"plan_sha256": "a" * 64})
    monkeypatch.setattr(importer, "handoff_home_import", lambda *a, **k: seen.update(k) or {"status": "uncertain"})
    assert home_driver_import(_payload(tmp_path)).data == {"plan_sha256": "a" * 64}
    payload = {**_payload(tmp_path, "handoff"), "expected_plan_sha256": "a" * 64, "authorize_write": True,
               "username": "owner", "credential_ref": "env-dev:OWNER"}
    outcome = home_driver_import(payload)
    assert (outcome.success, outcome.result_kind) == (False, "handoff_uncertain")
    assert seen["authorize_write"] is True and seen["timeout"] == 20 and seen["deadline_seconds"] == 300


@pytest.mark.parametrize("change", [{"action": "activate"}, {"password": "x"}, {"remote_path": "/"},
                                    {"reboot": True}])
def test_adapter_refuses_unsupported_actions_and_inputs(tmp_path: Path, change) -> None:
    with pytest.raises(AdapterInputError):
        home_driver_import({**_payload(tmp_path), **change})


def test_adapter_maps_local_refusal_to_input_error(tmp_path: Path) -> None:
    with pytest.raises(AdapterInputError, match="input_unavailable"):
        home_driver_import(_payload(tmp_path))


def test_kernel_requires_live_authorization_and_allowlist(tmp_path: Path) -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT, live_host_allowlist=("home.invalid",)))
    refused = controller.execute("home.driver.import", _payload(tmp_path))
    assert refused.result_kind == "authorization_required"
    blocked = controller.execute("home.driver.import", {**_payload(tmp_path), "host": "pro4.invalid"}, authorize_live=True)
    assert blocked.result_kind == "target_not_allowlisted"
