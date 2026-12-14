from __future__ import annotations

from pathlib import Path

import pytest

from simplwin_assets import AssetStore, TreeImportError, import_module_tree
from smw_parser.module_inline import module_identity_digest


def test_canonical_module_tree_becomes_unpromoted_snapshot(tmp_path: Path) -> None:
    modules = tmp_path / "User Modules"
    modules.mkdir()
    (modules / "MultiDelay.umc").write_bytes(
        b"ObjTp=Symbol\r\nMcNm=MultiDelay\r\nInputCue1='Start'\r\n"
    )
    (modules / "Nested").mkdir()
    (modules / "Nested" / "Router.cmc").write_bytes(
        b"Sgntr=CresMacro\r\nName=Router\r\nOutputCue1='Ready'\r\n"
    )
    store = AssetStore(tmp_path / "registry", create=True)
    snapshot = import_module_tree(
        store,
        modules,
        snapshot_id="example/user-modules",
        version="abcdef1234567890",
        asset_prefix="example/user-modules",
        source_uri="forgejo://crestron/av-simpl-library/commit/abcdef1234567890",
    )
    assert snapshot.state == "candidate"
    assert len(snapshot.assets) == 2
    descriptors = store.list_assets()
    assert {item.metadata["module_name"] for item in descriptors} == {
        "MultiDelay",
        "Router",
    }
    assert {item.metadata["module_identity_sha256"] for item in descriptors} == {
        module_identity_digest("MultiDelay"),
        module_identity_digest("Router"),
    }
    with pytest.raises(Exception, match="validated"):
        store.promote(snapshot.snapshot_id, snapshot.version)


def test_module_tree_rejects_symlinks(tmp_path: Path) -> None:
    modules = tmp_path / "modules"
    modules.mkdir()
    outside = tmp_path / "outside.umc"
    outside.write_bytes(b"ObjTp=Symbol\r\nMcNm=Outside\r\n")
    (modules / "linked.umc").symlink_to(outside)
    store = AssetStore(tmp_path / "registry", create=True)
    with pytest.raises(TreeImportError, match="symlink"):
        import_module_tree(
            store,
            modules,
            snapshot_id="example/user-modules",
            version="commit",
            asset_prefix="example/user-modules",
            source_uri="forgejo://crestron/av-simpl-library/commit/commit",
        )


def test_library_folder_semantics_exclude_misplaced_sources(tmp_path: Path) -> None:
    root = tmp_path / "library"
    for name in ("User Modules", "Simpl+ Modules"):
        (root / name).mkdir(parents=True)
        (root / name / "Macro.umc").write_bytes(b"ObjTp=Symbol\r\nMcNm=Macro\r\nInputCue1='Go'\r\n")
        (root / name / "Plus.usp").write_bytes(b'#SYMBOL_NAME "Plus"\nDIGITAL_INPUT Go;\n')
    store = AssetStore(tmp_path / "registry", create=True)
    snapshot = import_module_tree(
        store, root, snapshot_id="example/modules", version="commit", asset_prefix="example/modules",
        source_uri="forgejo://crestron/av-simpl-library/commit/commit",
    )
    assert {item.metadata["source_relative_path"] for item in store.list_assets()} == {
        "User Modules/Macro.umc", "Simpl+ Modules/Plus.usp",
    }
    assert snapshot.validation["excluded_misplaced_sources"] == "2"


@pytest.mark.parametrize("directory", ["Simpl+ Modules", "Simpl+ Modules/Nested"])
def test_importing_a_named_library_subdirectory_preserves_its_semantics(tmp_path: Path, directory: str) -> None:
    root = tmp_path / directory
    root.mkdir(parents=True)
    (root / "Stray.umc").write_bytes(b"ObjTp=Symbol\r\nMcNm=Stray\r\n")
    store = AssetStore(tmp_path / "registry", create=True)
    with pytest.raises(TreeImportError, match="no supported"):
        import_module_tree(
            store, root, snapshot_id="example/modules", version="commit", asset_prefix="example/modules",
            source_uri="forgejo://crestron/av-simpl-library/commit/commit",
        )
