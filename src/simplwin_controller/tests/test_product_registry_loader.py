from __future__ import annotations

import json
from pathlib import Path

import pytest

from simplwin_controller.errors import RegistryError
from simplwin_controller.registry import CapabilityRegistry


def _valid_capability(**overrides: object) -> dict:
    capability = {
        "id": "test.capability",
        "provider": "portable",
        "product_plane": "native-product",
        "status": "verified",
        "risk_class": "safe-readonly",
    }
    capability.update(overrides)
    return capability


def _write_registry(tmp_path: Path, capabilities: list[dict]) -> Path:
    data_dir = tmp_path / "simplwin_controller" / "data"
    data_dir.mkdir(parents=True)
    registry = {
        "schema_version": "simplwin.capability-registry/v1",
        "profile": "product-native",
        "capabilities": capabilities,
        "surfaces": [],
    }
    (data_dir / "product_registry.json").write_text(json.dumps(registry), encoding="utf-8")
    return tmp_path


def test_valid_registry_loads(tmp_path: Path) -> None:
    root = _write_registry(tmp_path, [_valid_capability()])
    registry = CapabilityRegistry(root)
    assert registry.get("test.capability").id == "test.capability"


def test_registry_rejects_capability_with_wrong_product_plane(tmp_path: Path) -> None:
    root = _write_registry(tmp_path, [_valid_capability(product_plane="maintainer-only")])
    with pytest.raises(RegistryError, match="product_plane=native-product"):
        CapabilityRegistry(root)


def test_registry_rejects_capability_with_unknown_product_plane_value(tmp_path: Path) -> None:
    root = _write_registry(tmp_path, [_valid_capability(product_plane="not-a-real-plane")])
    with pytest.raises(RegistryError, match="product_plane=native-product"):
        CapabilityRegistry(root)


def test_registry_rejects_absent_product_plane(tmp_path: Path) -> None:
    capability = _valid_capability()
    del capability["product_plane"]
    root = _write_registry(tmp_path, [capability])
    with pytest.raises(RegistryError, match="product_plane=native-product"):
        CapabilityRegistry(root)


def test_registry_rejects_non_portable_provider(tmp_path: Path) -> None:
    root = _write_registry(tmp_path, [_valid_capability(provider="windows-headless")])
    with pytest.raises(RegistryError, match="provider is not in"):
        CapabilityRegistry(root)


def test_registry_accepts_vendor_licensed_local_provider(tmp_path: Path) -> None:
    root = _write_registry(
        tmp_path, [_valid_capability(provider="ide")]
    )
    registry = CapabilityRegistry(root)
    assert registry.get("test.capability").provider == "ide"


def test_registry_loads_only_the_packaged_copy(tmp_path: Path) -> None:
    root = _write_registry(tmp_path, [_valid_capability()])
    other = root / "capabilities"
    other.mkdir()
    (other / "product_registry.json").write_text("{}", encoding="utf-8")
    assert CapabilityRegistry(root).get("test.capability").id == "test.capability"


def test_registry_without_the_packaged_copy_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "capabilities").mkdir()
    (tmp_path / "capabilities" / "product_registry.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr("simplwin_controller.registry.discover_repo_root", lambda _root: tmp_path)
    with pytest.raises(RegistryError, match="unavailable"):
        CapabilityRegistry(tmp_path)


def test_a_capability_carries_no_readiness_record(tmp_path: Path) -> None:
    capability = CapabilityRegistry(_write_registry(tmp_path, [_valid_capability()])).get("test.capability")
    assert not hasattr(capability, "readiness")
