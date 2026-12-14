from __future__ import annotations

from pathlib import Path

import pytest

import simplwin_authoring
from simplwin_authoring import EditOutcome, EditPlan, EditPlanV2, EditPlanV3
from simplwin_controller import ControllerConfig, SimplWinController


ROOT = Path(__file__).resolve().parents[3]


def _inputs(tmp_path: Path) -> dict[str, str]:
    store = tmp_path / "store"
    store.mkdir()
    result = {"store": str(store)}
    for key in ("manifest", "lock", "edit"):
        path = tmp_path / f"{key}.json"
        path.write_text("{}", encoding="utf-8")
        result[key] = str(path)
    return result


def _edit_document() -> dict[str, object]:
    digest = "0" * 64
    return {
        "schema_version": "simplwin.program-edit/v1",
        "project_id": "example/controller-test",
        "expected_lock_sha256": digest,
        "entrypoint": "Program.smw",
        "expected_source_sha256": digest,
        "signals": [],
        "operations": [
            {
                "op": "insert-module",
                "operation_id": "insert-one",
                "module": {
                    "query": "Module",
                    "version": "1.0",
                    "expected_asset_id": "example/modules/module",
                    "expected_sha256": digest,
                    "expected_interface_sha256": digest,
                },
                "parent_handle": 4,
                "comment": "",
                "input_bindings": {},
                "output_bindings": {},
                "parameters": {},
            }
        ],
    }


def test_structured_edit_plan_routes_through_product_controller(
    tmp_path: Path, monkeypatch
) -> None:
    calls: list[tuple[tuple[object, ...], object]] = []

    def fake_plan(*args, project_root=None):
        calls.append((args, project_root))
        return EditOutcome(b"candidate", {"mode": "planned", "success": True})

    monkeypatch.setattr(simplwin_authoring, "plan_edit", fake_plan)
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    payload = {"action": "plan", **_inputs(tmp_path), "project_root": str(tmp_path)}
    outcome = controller.execute("program.edit.structured", payload)

    assert (
        controller.describe_route("program.edit.structured").dispatch == "local-adapter"
    )
    assert outcome.success is True
    assert outcome.data == {"mode": "planned", "success": True}
    assert len(calls) == 1
    assert all(isinstance(value, Path) and value.is_absolute() for value in calls[0][0])
    assert calls[0][1] == str(tmp_path)


def test_structured_edit_apply_requires_explicit_payload_authorization(
    tmp_path: Path, monkeypatch
) -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    denied = controller.execute("program.edit.structured", {"action": "apply"})
    assert denied.success is False
    assert denied.result_kind == "invalid_input"
    assert "authorize_write=true" in denied.reason

    calls: list[tuple[object, ...]] = []

    def fake_apply(*args, project_root=None):
        calls.append((*args, project_root))
        return EditOutcome(b"candidate", {"mode": "applied", "success": True})

    monkeypatch.setattr(simplwin_authoring, "apply_edit", fake_apply)
    output = tmp_path / "candidate.smw"
    allowed = controller.execute(
        "program.edit.structured",
        {
            "action": "apply",
            "authorize_write": True,
            **_inputs(tmp_path),
            "output": str(output),
        },
    )
    assert allowed.success is True
    assert allowed.data["mode"] == "applied"
    assert calls[0][4] == output.absolute()


def test_structured_edit_bundle_requires_explicit_payload_authorization(
    tmp_path: Path, monkeypatch
) -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    denied = controller.execute("program.edit.structured", {"action": "bundle"})
    assert denied.success is False
    assert denied.result_kind == "invalid_input"
    assert "authorize_write=true" in denied.reason

    calls: list[tuple[object, ...]] = []

    def fake_bundle(*args, project_root=None):
        calls.append((*args, project_root))
        return EditOutcome(b"candidate", {"mode": "bundled", "success": True})

    monkeypatch.setattr(simplwin_authoring, "bundle_edit", fake_bundle)
    output = tmp_path / "candidate-root"
    allowed = controller.execute(
        "program.edit.structured",
        {
            "action": "bundle",
            "authorize_write": True,
            **_inputs(tmp_path),
            "output": str(output),
        },
    )
    assert allowed.success is True
    assert allowed.data["mode"] == "bundled"
    assert calls[0][4] == output.absolute()


def test_structured_edit_accepts_typed_document_without_intermediate_file(
    tmp_path: Path, monkeypatch
) -> None:
    observed: list[object] = []

    def fake_plan(*args, project_root=None):
        observed.append(args[3])
        return EditOutcome(b"candidate", {"mode": "planned", "success": True})

    monkeypatch.setattr(simplwin_authoring, "plan_edit", fake_plan)
    inputs = _inputs(tmp_path)
    inputs.pop("edit")
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    outcome = controller.execute(
        "program.edit.structured",
        {"action": "plan", **inputs, "edit_plan": _edit_document()},
    )
    assert outcome.success is True
    assert isinstance(observed[0], EditPlan)

    denied = controller.execute(
        "program.edit.structured",
        {
            "action": "plan",
            **inputs,
            "edit": str(tmp_path / "edit.json"),
            "edit_plan": _edit_document(),
        },
    )
    assert denied.success is False
    assert denied.result_kind == "invalid_input"
    assert "not both" in denied.reason


def _edit_document_v2() -> dict[str, object]:
    digest = "0" * 64
    return {
        "schema_version": "simplwin.program-edit/v2",
        "project_id": "example/controller-test",
        "expected_lock_sha256": digest,
        "entrypoint": "Program.smw",
        "expected_source_sha256": digest,
        "signals": [],
        "operations": [
            {
                "op": "insert-stock-symbol",
                "operation_id": "insert-one",
                "stock_symbol": {
                    "query": "OR",
                    "version": "v1",
                    "expected_asset_id": "example/catalog/stock-symbols",
                    "expected_sha256": digest,
                    "expected_entry_digest": digest,
                    "expected_shape_digest": digest,
                    "code": 3,
                    "encoder_profile": "simpl-native/logic-micro-v1",
                },
                "parent_handle": 4,
                "comment": "",
                "input_bindings": {},
                "output_bindings": {},
            }
        ],
    }


def test_structured_edit_dispatches_an_edit_plan_v2_document_without_an_intermediate_file(
    tmp_path: Path, monkeypatch
) -> None:
    observed: list[object] = []

    def fake_plan(*args, project_root=None):
        observed.append(args[3])
        return EditOutcome(b"candidate", {"mode": "planned", "success": True})

    monkeypatch.setattr(simplwin_authoring, "plan_edit", fake_plan)
    inputs = _inputs(tmp_path)
    inputs.pop("edit")
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    outcome = controller.execute(
        "program.edit.structured",
        {"action": "plan", **inputs, "edit_plan": _edit_document_v2()},
    )
    assert outcome.success is True
    assert isinstance(observed[0], EditPlanV2)


def _edit_document_v3() -> dict[str, object]:
    digest = "0" * 64
    return {
        "schema_version": "simplwin.program-edit/v3",
        "project_id": "example/controller-test",
        "expected_lock_sha256": digest,
        "entrypoint": "Program.smw",
        "expected_source_sha256": digest,
        "signals": [],
        "operations": [
            {
                "op": "insert-stock-symbol",
                "operation_id": "insert-one",
                "stock_symbol": {
                    "query": "Pulse Stretcher",
                    "version": "v1",
                    "expected_asset_id": "example/catalog/stock-symbols",
                    "expected_sha256": digest,
                    "expected_entry_digest": digest,
                    "expected_shape_digest": digest,
                    "code": 11,
                    "encoder_profile": "simpl-native/logic-micro-v1",
                },
                "parent_handle": 4,
                "comment": "",
                "input_bindings": {},
                "output_bindings": {},
                "dummy_bindings": {},
                "parameters": {},
            }
        ],
    }


def test_structured_edit_dispatches_an_edit_plan_v3_document_without_an_intermediate_file(
    tmp_path: Path, monkeypatch
) -> None:
    observed: list[object] = []

    def fake_plan(*args, project_root=None):
        observed.append(args[3])
        return EditOutcome(b"candidate", {"mode": "planned", "success": True})

    monkeypatch.setattr(simplwin_authoring, "plan_edit", fake_plan)
    inputs = _inputs(tmp_path)
    inputs.pop("edit")
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    outcome = controller.execute(
        "program.edit.structured",
        {"action": "plan", **inputs, "edit_plan": _edit_document_v3()},
    )
    assert outcome.success is True
    assert isinstance(observed[0], EditPlanV3)


def test_structured_edit_rejects_unknown_action() -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    outcome = controller.execute(
        "program.edit.structured", {"action": "import-from-donor"}
    )
    assert outcome.success is False
    assert outcome.result_kind == "invalid_input"


def test_stock_symbol_catalog_query_routes_through_product_controller(
    tmp_path: Path,
) -> None:

    from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
    from simplwin_project import ProjectManifest, ProjectResolver, SnapshotSelector

    store_path = tmp_path / "assets"
    store = AssetStore(store_path, create=True)
    catalog_path = tmp_path / "catalog-user.json"
    catalog_path.write_bytes(
        canonical_json(
            {
                "schema_version": "simplwin.stock-symbol-catalog/v1",
                "entries": [
                    {
                        "role": "stock-symbol",
                        "code": 3,
                        "canonical_name": "or",
                        "display_name": "OR",
                        "database_version": "228.35.001.00",
                        "device_database_version": "200.435.001.00",
                        "encoder_profile": "simpl-native/logic-micro-v1",
                        "shape": {
                            "fixed_inputs": 4,
                            "fixed_outputs": 1,
                            "fixed_parameters": 0,
                        },
                        "inputs": [
                            {"cue": f"I{i}", "signal_type": "digital"}
                            for i in range(1, 5)
                        ],
                        "outputs": [{"cue": "O1", "signal_type": "digital"}],
                        "parameters": [],
                    }
                ],
            }
        )
    )
    descriptor = store.import_file(
        catalog_path,
        asset_id="example/catalog/stock-symbols-user",
        version="v1",
        kind="stock-symbol-catalog",
        logical_path="catalog/user.json",
        source_uri="forgejo://crestron/cleanroom-fixtures",
        license_class="organization-licensed",
        distribution="full-mirror",
    )
    store.create_snapshot(
        AssetSnapshot(
            "example/user-stock-symbols",
            "v1",
            (AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256),),
            state="validated",
        )
    )
    (tmp_path / "Program.smw").write_text("[\nVersion=1\n]\n")
    manifest = ProjectManifest(
        project_id="example/stock-symbol-adapter-test",
        project_type="smw",
        entrypoints=("Program.smw",),
        target_profile="crestron/cp4n/logic-micro-v1",
        snapshots=(SnapshotSelector("user", "example/user-stock-symbols", version="v1"),),
    )
    lock = ProjectResolver(store).resolve(manifest, project_root=tmp_path)
    lock_path = tmp_path / "simplwin.lock.json"
    lock_path.write_bytes(canonical_json(lock.to_dict()))

    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    assert (
        controller.describe_route("catalog.stock_symbol.query").dispatch
        == "local-adapter"
    )
    search = controller.execute(
        "catalog.stock_symbol.query",
        {
            "action": "search",
            "store": str(store_path),
            "lock": str(lock_path),
            "query": "or",
        },
    )
    assert search.success is True
    assert [item["entry"]["code"] for item in search.data["results"]] == [3]

    resolve = controller.execute(
        "catalog.stock_symbol.query",
        {
            "action": "resolve",
            "store": str(store_path),
            "lock": str(lock_path),
            "query": "3",
        },
    )
    assert resolve.success is True
    assert resolve.data["entry"]["code"] == 3
    assert resolve.data["donor_program_consulted"] is False


def _intent_document() -> dict[str, object]:
    digest = "0" * 64
    return {
        "schema_version": "simplwin.program-edit-intent/v1",
        "project_id": "example/controller-test",
        "entrypoint": "Program.smw",
        "expected_lock_sha256": digest,
        "expected_source_sha256": digest,
        "expected_semantic_ir_sha256": digest,
        "operations": [
            {
                "op": "remove-stock-symbol",
                "step_id": "s1",
                "operation_id": "op-1",
                "query": "or-4",
                "target": {"ref": "original", "handle": 22},
                "delete_signals": [],
            },
            {
                "op": "remove-stock-symbol",
                "step_id": "s2",
                "operation_id": "op-2",
                "query": "or-4",
                "target": {"ref": "original", "handle": 23},
                "delete_signals": [],
            },
        ],
    }


def test_intent_plan_routes_through_product_controller(
    tmp_path: Path, monkeypatch
) -> None:
    calls: list[tuple[tuple[object, ...], object]] = []

    def fake_plan(*args, project_root=None, action="plan", output=None):
        calls.append((args, project_root, action, output))
        return simplwin_authoring.IntentOutcome(
            {
                "schema_version": "simplwin.program-edit-intent-result/v1",
                "success": True,
            }
        )

    monkeypatch.setattr(simplwin_authoring, "plan_intent_to_v6", fake_plan)
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    inputs = _inputs(tmp_path)
    payload = {
        "manifest": inputs["manifest"],
        "lock": inputs["lock"],
        "store": inputs["store"],
        "intent": _intent_document(),
        "project_root": str(tmp_path),
    }
    outcome = controller.execute("program.edit.intent", payload)

    assert controller.describe_route("program.edit.intent").dispatch == "local-adapter"
    assert outcome.success is True
    assert outcome.data == {
        "schema_version": "simplwin.program-edit-intent-result/v1",
        "success": True,
    }
    assert len(calls) == 1
    args, project_root, action, output = calls[0]
    assert all(isinstance(value, Path) and value.is_absolute() for value in args[:3])
    assert isinstance(args[3], simplwin_authoring.ProgramEditIntent)
    assert project_root == str(tmp_path)
    assert (action, output) == ("plan", None)


def _intent_document_v2() -> dict[str, object]:
    digest = "0" * 64
    return {
        "schema_version": "simplwin.program-edit-intent/v2",
        "project_id": "example/controller-test",
        "entrypoint": "Program.smw",
        "expected_lock_sha256": digest,
        "expected_source_sha256": digest,
        "expected_semantic_ir_sha256": digest,
        "operations": [
            {
                "op": "remove-stock-symbol",
                "step_id": "s1",
                "operation_id": "op-1",
                "query": "or-4",
                "target": {"ref": "original", "handle": 22},
                "delete_signals": [],
            }
        ],
    }


def test_intent_plan_routes_through_product_controller_for_v2(
    tmp_path: Path, monkeypatch
) -> None:
    v1_calls: list[object] = []
    v2_calls: list[tuple[tuple[object, ...], object]] = []

    def fake_plan_v6(*args, project_root=None, action="plan", output=None):
        v1_calls.append((args, project_root))
        raise AssertionError("a v2 document must never reach plan_intent_to_v6")

    def fake_plan_v2(*args, project_root=None, action="plan", output=None):
        v2_calls.append((args, project_root, action, output))
        return simplwin_authoring.IntentOutcomeV2(
            {
                "schema_version": "simplwin.program-edit-intent-result/v2",
                "success": True,
            }
        )

    monkeypatch.setattr(simplwin_authoring, "plan_intent_to_v6", fake_plan_v6)
    monkeypatch.setattr(simplwin_authoring, "plan_intent_to_v2", fake_plan_v2)
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    inputs = _inputs(tmp_path)
    payload = {
        "manifest": inputs["manifest"],
        "lock": inputs["lock"],
        "store": inputs["store"],
        "intent": _intent_document_v2(),
        "project_root": str(tmp_path),
    }
    outcome = controller.execute("program.edit.intent", payload)

    assert controller.describe_route("program.edit.intent").dispatch == "local-adapter"
    assert outcome.success is True
    assert outcome.data == {
        "schema_version": "simplwin.program-edit-intent-result/v2",
        "success": True,
    }
    assert not v1_calls
    assert len(v2_calls) == 1
    args, project_root, action, output = v2_calls[0]
    assert all(isinstance(value, Path) and value.is_absolute() for value in args[:3])
    assert isinstance(args[3], simplwin_authoring.ProgramEditIntentV2)
    assert project_root == str(tmp_path)
    assert (action, output) == ("plan", None)


def test_intent_plan_accepts_a_bounded_intent_path(tmp_path: Path, monkeypatch) -> None:
    import json

    captured: list[object] = []

    def fake_plan(*args, project_root=None, action="plan", output=None):
        captured.append(args[3])
        return simplwin_authoring.IntentOutcome({"success": True})

    monkeypatch.setattr(simplwin_authoring, "plan_intent_to_v6", fake_plan)
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    inputs = _inputs(tmp_path)
    intent_path = tmp_path / "intent.json"
    intent_path.write_text(json.dumps(_intent_document()), encoding="utf-8")
    outcome = controller.execute(
        "program.edit.intent",
        {
            "manifest": inputs["manifest"],
            "lock": inputs["lock"],
            "store": inputs["store"],
            "intent_path": str(intent_path),
        },
    )
    assert outcome.success is True
    assert isinstance(captured[0], Path)


def test_intent_plan_rejects_both_or_neither_intent_input(tmp_path: Path) -> None:
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    inputs = _inputs(tmp_path)
    base = {
        "manifest": inputs["manifest"],
        "lock": inputs["lock"],
        "store": inputs["store"],
    }

    neither = controller.execute("program.edit.intent", dict(base))
    assert neither.success is False
    assert neither.result_kind == "invalid_input"

    both = controller.execute(
        "program.edit.intent",
        {**base, "intent": _intent_document(), "intent_path": str(tmp_path / "x.json")},
    )
    assert both.success is False
    assert both.result_kind == "invalid_input"


def test_intent_plan_action_never_accepts_output_or_write_authorization(
    tmp_path: Path, monkeypatch
) -> None:
    calls: list[object] = []

    def fake_plan(*args, project_root=None, action="plan", output=None):
        calls.append(args)
        return simplwin_authoring.IntentOutcome({"success": True})

    monkeypatch.setattr(simplwin_authoring, "plan_intent_to_v6", fake_plan)
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    inputs = _inputs(tmp_path)
    base_payload = {
        "manifest": inputs["manifest"],
        "lock": inputs["lock"],
        "store": inputs["store"],
        "intent": _intent_document(),
    }
    for extra in (
        {"authorize_write": True},
        {"output": str(tmp_path / "candidate.smw")},
        {"action": "plan", "output": str(tmp_path / "candidate.smw")},
        {"action": "sideload"},
    ):
        outcome = controller.execute("program.edit.intent", {**base_payload, **extra})
        assert outcome.success is False
        assert outcome.result_kind == "invalid_input"
    assert len(calls) == 0
    assert not (tmp_path / "candidate.smw").exists()


@pytest.mark.parametrize("action", ("apply", "bundle"))
def test_intent_publication_requires_action_authorization_and_output(
    tmp_path: Path, monkeypatch, action: str
) -> None:
    calls: list[tuple[object, ...]] = []

    def fake_plan(*args, project_root=None, action="plan", output=None):
        calls.append((args, action, output))
        return simplwin_authoring.IntentOutcome({"success": True})

    monkeypatch.setattr(simplwin_authoring, "plan_intent_to_v6", fake_plan)
    controller = SimplWinController(ControllerConfig(repo_root=ROOT))
    inputs = _inputs(tmp_path)
    base_payload = {
        "action": action,
        "manifest": inputs["manifest"],
        "lock": inputs["lock"],
        "store": inputs["store"],
        "intent": _intent_document(),
    }
    output = str(tmp_path / "candidate")

    for incomplete in (
        {},
        {"output": output},
        {"authorize_write": True},
        {"output": output, "authorize_write": False},
    ):
        outcome = controller.execute(
            "program.edit.intent", {**base_payload, **incomplete}
        )
        assert outcome.success is False
        assert outcome.result_kind == "invalid_input"
    assert calls == []

    authorized = controller.execute(
        "program.edit.intent",
        {**base_payload, "output": output, "authorize_write": True},
    )
    assert authorized.success is True
    assert len(calls) == 1
    _, forwarded_action, forwarded_output = calls[0]
    assert forwarded_action == action
    assert isinstance(forwarded_output, Path) and forwarded_output.is_absolute()
    assert forwarded_output.name == "candidate"
