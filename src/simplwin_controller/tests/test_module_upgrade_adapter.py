from __future__ import annotations

from pathlib import Path

import pytest

import simplwin_authoring
from simplwin_authoring import ModuleUpgradeOutcome
from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_controller.adapters import upgrade_module_candidate
from simplwin_controller.errors import AdapterInputError


ROOT = Path(__file__).resolve().parents[3]
REQUEST = {
    "schema_version": "simplwin.module-upgrade-request/v1",
    "project_id": "example/tests/project",
}


def _payload(tmp_path: Path, action: str = "plan") -> dict[str, object]:
    payload: dict[str, object] = {
        "action": action,
        "before_manifest": str(tmp_path / "before.project.json"),
        "before_lock": str(tmp_path / "before.lock.json"),
        "after_manifest": str(tmp_path / "after.project.json"),
        "after_lock": str(tmp_path / "after.lock.json"),
        "project_root": str(tmp_path),
        "store": str(tmp_path / "assets"),
        "request": REQUEST,
    }
    if action == "bundle":
        payload.update(
            output=str(tmp_path / "candidate"),
            authorize_write=True,
        )
    return payload


def test_adapter_plan_preserves_typed_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = {
        "schema_version": "simplwin.module-upgrade-result/v1",
        "success": False,
        "result_kind": "classification-not-eligible",
    }
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def plan(*args, **kwargs):
        calls.append((args, kwargs))
        return ModuleUpgradeOutcome(False, b"source", report)

    monkeypatch.setattr(simplwin_authoring, "plan_module_upgrade", plan)
    result = upgrade_module_candidate(_payload(tmp_path))
    assert result.success is False
    assert result.result_kind == "classification-not-eligible"
    assert result.reason == "classification-not-eligible"
    assert result.data == report
    assert calls == [
        (
            (
                (tmp_path / "before.project.json").absolute(),
                (tmp_path / "before.lock.json").absolute(),
                (tmp_path / "after.project.json").absolute(),
                (tmp_path / "after.lock.json").absolute(),
                (tmp_path / "assets").absolute(),
                REQUEST,
            ),
            {"project_root": str(tmp_path)},
        )
    ]


def test_adapter_bundle_requires_authorization_and_routes_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = _payload(tmp_path, "bundle")
    payload["authorize_write"] = False
    with pytest.raises(AdapterInputError, match="authorize_write=true"):
        upgrade_module_candidate(payload)

    payload["authorize_write"] = True
    report = {
        "schema_version": "simplwin.module-upgrade-result/v1",
        "success": True,
        "result_kind": "candidate-ready",
    }
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def bundle(*args, **kwargs):
        calls.append((args, kwargs))
        return ModuleUpgradeOutcome(True, b"source", report)

    monkeypatch.setattr(simplwin_authoring, "bundle_module_upgrade", bundle)
    result = upgrade_module_candidate(payload)
    assert result.success is True
    assert result.result_kind == "candidate-ready"
    assert calls[0][0][-1] == (tmp_path / "candidate").absolute()
    assert calls[0][1] == {"project_root": str(tmp_path)}


@pytest.mark.parametrize(
    "mutation",
    [
        {"action": "replace"},
        {"unexpected": "value"},
        {"request": "not-an-object"},
        {"project_root": 7},
    ],
)
def test_adapter_rejects_ambiguous_payloads(
    tmp_path: Path, mutation: dict[str, object]
) -> None:
    payload = _payload(tmp_path)
    payload.update(mutation)
    with pytest.raises(AdapterInputError):
        upgrade_module_candidate(payload)


def test_product_controller_exposes_only_the_native_local_route() -> None:
    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, profile="product-native")
    )
    route = controller.describe_route("module.upgrade.candidate")
    assert route.provider == "portable"
    assert route.dispatch == "local-adapter"
