from __future__ import annotations

from pathlib import Path

from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]
PRODUCT_CONFIG = ControllerConfig(repo_root=ROOT, profile="product-native")


def test_product_registry_routes_new_native_foundation(tmp_path: Path) -> None:
    from simplwin_assets import AssetStore

    store = tmp_path / "assets"
    AssetStore(store, create=True)
    controller = SimplWinController(PRODUCT_CONFIG)
    for capability_id in (
        "artifact.lpz.compare",
        "assets.registry.verify",
        "assets.retention.manage",
        "assets.update.discover",
        "assets.update.monitor",
        "catalog.device.lookup",
        "catalog.device.refresh",
        "catalog.module.query",
        "home.corpus.validate",
        "model.device_endpoints",
        "module.change.classify",
        "module.compile.simplsharp.native",
        "module.upgrade.candidate",
        "module.upgrade.impact",
        "program.corpus.validate",
        "program.edit.structured",
        "program.lint",
        "program.render",
        "program.trace",
        "project.bootstrap",
        "project.doctor",
        "project.resolve",
        "signal.resolve",
    ):
        route = controller.describe_route(capability_id)
        assert route.dispatch == "local-adapter", capability_id
    outcome = controller.execute(
        "assets.registry.verify", {"store": str(store), "full": True}
    )
    assert outcome.success is True
    assert outcome.result_kind == "success"


def test_live_mutation_requires_explicit_authorization() -> None:
    controller = SimplWinController(PRODUCT_CONFIG)
    outcome = controller.execute("program.deploy", {"host": "127.0.0.1"})
    assert outcome.result_kind == "authorization_required"


def test_allowlist_is_applied_before_portable_live_adapter() -> None:
    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, live_host_allowlist=("bench.example",))
    )
    outcome = controller.execute(
        "program.deploy",
        {"host": "other.example", "lpz_path": "missing.lpz"},
        authorize_live=True,
    )
    assert outcome.result_kind == "target_not_allowlisted"


def test_empty_allowlist_denies_every_authorized_live_target() -> None:
    controller = SimplWinController(PRODUCT_CONFIG)
    outcome = controller.execute(
        "program.deploy",
        {"host": "bench.example", "lpz_path": "program.lpz"},
        authorize_live=True,
    )
    assert outcome.result_kind == "target_not_allowlisted"
    assert "permits no hosts" in outcome.reason


def test_deploy_adapter_rejects_plaintext_password_payload(monkeypatch) -> None:
    monkeypatch.setenv("CRESTRON_PASS", "sentinel")
    controller = SimplWinController(
        ControllerConfig(repo_root=ROOT, live_host_allowlist=("bench.example",))
    )
    outcome = controller.execute(
        "program.deploy",
        {
            "host": "bench.example",
            "lpz_path": "program.lpz",
            "password": "must-not-be-accepted",
        },
        authorize_live=True,
    )
    assert outcome.result_kind == "invalid_input"
    assert "password_env" in outcome.reason


def test_bootstrap_adapter_rejects_plaintext_mirror_token() -> None:
    controller = SimplWinController(PRODUCT_CONFIG)
    outcome = controller.execute(
        "project.bootstrap",
        {
            "manifest": "project.json",
            "lock": "project.lock.json",
            "store": "assets",
            "mirror": "https://registry.example.test",
            "token": "must-not-cross-the-contract",
        },
    )
    assert outcome.result_kind == "invalid_input"
    assert "token_env" in outcome.reason
