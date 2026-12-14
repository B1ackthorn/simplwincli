from __future__ import annotations

from hashlib import sha256

import pytest

import simpl_compiler.build_graph as build_graph_module
from simpl_compiler.build_graph import (
    BUILD_GRAPH_CONTRACT,
    BuildGraphError,
    build_graph_for_locked_project,
    compiler_toolchain_identity,
    verify_source_ir_coupling,
)
from smw_parser.module_inline import module_identity_digest


def _d(label: str) -> str:
    return sha256(label.encode()).hexdigest()


def _inputs(**overrides):
    source = _d("source-v1")
    base = dict(
        project_id="example/native-micro",
        project_sha256=_d("project"),
        target_profile="crestron/cp4n/logic-micro-v1",
        entrypoint="Programs/Test.smw",
        source_sha256=source,
        assets=[
            ("crestron/profiles/cp4n", "1.0", _d("asset-a")),
            ("example/modules/gend1", "1.0", _d("asset-b")),
        ],
        snapshots=[("official", "crestron/native-profile", "1.0", _d("snap-a"))],
        overrides=[],
        profile_id="simpl-native/logic-micro-v1",
        ir_selection_profile="simpl-native/logic-micro-v1",
        semantic_ir_source_sha256=source,
        semantic_ir_model_sha256=_d("model"),
        ir_selection_sha256=_d("selection"),
        supported_families=[
            "structural-container",
            "supported-primitive",
            "expandable-module",
        ],
        closure_ledger_sha256=_d("ledger"),
        closure_profile="simpl-native/logic-micro-v1",
        compiled_on="1/1/2000 12:00 AM",
        event_sched_bit_mask=0x4000,
    )
    base.update(overrides)
    return base


def _graph(**overrides):
    return build_graph_for_locked_project(**_inputs(**overrides))


def _changed(previous, current) -> tuple[str, ...]:
    before, after = previous.component_digests(), current.component_digests()
    return tuple(sorted(name for name in before.keys() & after.keys() if before[name] != after[name]))


def test_key_is_contract_prefixed_and_deterministic() -> None:
    graph = _graph()
    assert graph.contract == BUILD_GRAPH_CONTRACT
    assert graph.key.startswith(f"{BUILD_GRAPH_CONTRACT}:")
    assert len(graph.key.split(":", 1)[1]) == 64
    assert _graph().key == graph.key
    assert set(graph.component_digests()) == {
        "toolchain",
        "compiler_profile",
        "project_identity",
        "entrypoint_source",
        "assets",
        "module_materialization",
        "snapshots",
        "semantic_ir_model",
        "ir_selection",
        "document_closure",
        "build_config",
    }


def test_reordering_assets_and_snapshots_does_not_change_key() -> None:
    baseline = _graph()
    reordered = _graph(
        assets=[
            ("example/modules/gend1", "1.0", _d("asset-b")),
            ("crestron/profiles/cp4n", "1.0", _d("asset-a")),
        ],
        snapshots=[("official", "crestron/native-profile", "1.0", _d("snap-a"))],
        overrides=[],
    )
    assert reordered.key == baseline.key
    assert _changed(baseline, reordered) == ()


@pytest.mark.parametrize(
    "component,overrides",
    (
        ("build_config", {"compiled_on": "2/2/2001 1:00 PM"}),
        ("build_config", {"event_sched_bit_mask": 0x4001}),
        (
            "assets",
            {
                "assets": [
                    ("crestron/profiles/cp4n", "1.0", _d("asset-a")),
                    ("example/modules/gend1", "2.0", _d("asset-b-v2")),
                ]
            },
        ),
        (
            "module_materialization",
            {
                "materialized_modules": [
                    (
                        "user",
                        module_identity_digest("GenD1.umc"),
                        "example/modules/gend1",
                        "1.0",
                        _d("asset-b"),
                    )
                ]
            },
        ),
        (
            "snapshots",
            {"snapshots": [("official", "crestron/native-profile", "2.0", _d("snap-b"))]},
        ),
        ("compiler_profile", {"target_profile": "crestron/cp4n/other"}),
        ("project_identity", {"project_sha256": _d("project-2")}),
        ("semantic_ir_model", {"semantic_ir_model_sha256": _d("model-2")}),
        ("ir_selection", {"ir_selection_sha256": _d("selection-2")}),
        ("document_closure", {"closure_ledger_sha256": _d("ledger-2")}),
    ),
)
def test_single_input_flip_names_only_its_component(component, overrides) -> None:
    baseline = _graph()
    flipped = _graph(**overrides)
    assert flipped.key != baseline.key
    assert _changed(baseline, flipped) == (component,)
    assert baseline.component_digests().keys() == flipped.component_digests().keys()


def test_source_flip_names_the_coupled_source_components() -> None:
    baseline = _graph()
    new_source = _d("source-v2")
    flipped = _graph(source_sha256=new_source, semantic_ir_source_sha256=new_source)
    assert flipped.key != baseline.key
    # The semantic IR model embeds the source digest, so a source change shows in both components.
    assert _changed(baseline, flipped) == ("entrypoint_source", "semantic_ir_model")


def test_ir_source_mismatch_fails_closed() -> None:
    with pytest.raises(BuildGraphError, match="different source bytes"):
        _graph(semantic_ir_source_sha256=_d("other-source"))


def test_toolchain_implementation_identity_is_content_bound_and_relocatable(
    tmp_path,
) -> None:
    def layout(root, payload: bytes) -> None:
        for package in (
            "simpl_compiler",
            "smw_parser",
            "simplwin_assets",
            "simplwin_project",
        ):
            target = root / package
            target.mkdir(parents=True)
            (target / "implementation.py").write_bytes(payload + package.encode())
            tests = target / "tests"
            tests.mkdir()
            (tests / "ignored.py").write_bytes(b"not part of product identity")

    first = tmp_path / "checkout-a"
    second = tmp_path / "checkout-b"
    layout(first, b"v1-")
    layout(second, b"v1-")
    identity_a = compiler_toolchain_identity(package_root=first)
    identity_b = compiler_toolchain_identity(package_root=second)
    assert identity_a == identity_b
    assert identity_a["implementation_files"] == 4

    (second / "simpl_compiler" / "implementation.py").write_bytes(b"v2")
    identity_c = compiler_toolchain_identity(package_root=second)
    assert identity_c["implementation_manifest_sha256"] != (
        identity_a["implementation_manifest_sha256"]
    )


def test_toolchain_identity_flip_invalidates_only_toolchain(monkeypatch) -> None:
    baseline = _graph()
    identity = compiler_toolchain_identity()
    monkeypatch.setattr(
        build_graph_module,
        "compiler_toolchain_identity",
        lambda: {**identity, "implementation_manifest_sha256": _d("changed-code")},
    )
    current = _graph()
    assert _changed(baseline, current) == ("toolchain",)


def test_verify_source_ir_coupling_rejects_malformed_digest() -> None:
    with pytest.raises(BuildGraphError, match="64-hex"):
        verify_source_ir_coupling("not-a-digest", _d("x"))


def test_bad_event_mask_fails_closed() -> None:
    with pytest.raises(BuildGraphError, match="u16"):
        _graph(event_sched_bit_mask=0x10000)
