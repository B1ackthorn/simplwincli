from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_assets import AssetStore
from simplwin_controller import ControllerConfig, SimplWinController
from simplwin_controller.adapters import classify_module_asset_change
from simplwin_controller.errors import AdapterInputError


ROOT = Path(__file__).resolve().parents[3]
SOURCE = (
    b"Name=Router\r\n"
    b"InputCue1='Start'\r\n"
    b"OutputCue1='Done'\r\n"
    b"NumFixedInputs=1\r\n"
    b"NumFixedOutputs=1\r\n"
    b"NumFixedParams=0\r\n"
    b"MinVariableInputs=0\r\n"
    b"MinVariableInputsList2=0\r\n"
    b"MinVariableInputsList3=0\r\n"
    b"MinVariableOutputs=0\r\n"
    b"MinVariableOutputsList2=0\r\n"
    b"MinVariableOutputsList3=0\r\n"
    b"MinVariableParams=0\r\n"
    b"InternalBody=one\r\n"
)


def _store(tmp_path: Path) -> AssetStore:
    store = AssetStore(tmp_path / "assets", create=True)
    for version, payload in (
        ("1.0", SOURCE),
        ("1.1", SOURCE.replace(b"InternalBody=one", b"InternalBody=two")),
    ):
        source = tmp_path / f"router-{version}.usp"
        source.write_bytes(payload)
        store.import_file(
            source,
            asset_id="example/modules/router",
            version=version,
            kind="simplplus-module",
            logical_path="Modules/Router.usp",
            source_uri="forgejo://crestron/modules",
            license_class="organization-licensed",
            distribution="full-mirror",
        )
    return store


def _payload(store: AssetStore) -> dict[str, str]:
    return {
        "store": str(store.root),
        "before_asset_id": "example/modules/router",
        "before_version": "1.0",
        "after_asset_id": "example/modules/router",
        "after_version": "1.1",
    }


def test_adapter_and_product_controller_share_native_route(tmp_path: Path) -> None:
    store = _store(tmp_path)
    direct = classify_module_asset_change(_payload(store))
    assert direct.success is True
    assert direct.result_kind == "implementation-only"
    assert direct.data["claims"]["automatic_promotion_allowed"] is False

    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, profile="product-native")
    )
    route = controller.describe_route("module.change.classify")
    assert route.dispatch == "local-adapter"
    outcome = controller.execute("module.change.classify", _payload(store))
    assert outcome.success is True
    assert outcome.result_kind == "implementation-only"
    assert outcome.data == direct.data


@pytest.mark.parametrize(
    "mutation",
    [
        {"unexpected": "value"},
        {"after_version": "bad\nversion"},
        {"store": ""},
    ],
)
def test_adapter_rejects_ambiguous_or_unbounded_payloads(
    tmp_path: Path, mutation: dict[str, str]
) -> None:
    payload = _payload(_store(tmp_path))
    payload.update(mutation)
    with pytest.raises(AdapterInputError):
        classify_module_asset_change(payload)
