from __future__ import annotations

import os
from pathlib import Path

import pytest

from release import verify_product_tree
from release.verify_product_tree import verify_tree


def test_clean_product_tree_passes(tmp_path: Path) -> None:
    root = tmp_path / "product"
    (root / "simplwin_assets").mkdir(parents=True)
    (root / "simplwin_assets/__init__.py").write_text("", encoding="utf-8")
    assert verify_tree(root)["success"] is True


def _installed_tree(tmp_path: Path) -> Path:
    root = tmp_path / "installed"
    (root / "simplwin_assets").mkdir(parents=True)
    (root / "simplwin_assets/__init__.py").write_text("", encoding="utf-8")
    dist_info = root / "simplwincli-0.1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text("Metadata-Version: 2.1\n", encoding="utf-8")
    return root


def test_clean_installed_tree_passes_exact_profile(tmp_path: Path) -> None:
    root = _installed_tree(tmp_path)
    (root / "bin").mkdir()
    (root / "bin/simplwin").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    assert verify_tree(root, profile="installed")["success"] is True


@pytest.mark.parametrize(
    "relative",
    (
        "simplwin_oracle/__init__.py",
        "simplwin_home/build.py",
        "smw_parser/compile_smw.ps1",
    ),
)
def test_forbidden_path_or_payload_fails(tmp_path: Path, relative: str) -> None:
    root = tmp_path / "product"
    target = root.joinpath(*relative.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"forbidden")
    with pytest.raises(ValueError, match="forbidden"):
        verify_tree(root)


def test_forbidden_import_under_unlisted_path_fails(tmp_path: Path) -> None:
    root = tmp_path / "product"
    package = root / "simplwin_ide"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden product import resolves"):
        verify_tree(root)


@pytest.mark.parametrize(
    "relative",
    (
        "simplwin_assets/smw_legacy/renamed.py",
        "simplwin_assets/native_packager.py",
    ),
)
def test_relocated_oracle_parts_and_names_fail(tmp_path: Path, relative: str) -> None:
    root = tmp_path / "product"
    target = root.joinpath(*relative.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("# renamed dormant helper\n", encoding="utf-8")
    with pytest.raises(ValueError, match="oracle"):
        verify_tree(root)


def test_relocated_forbidden_python_marker_fails(tmp_path: Path) -> None:
    root = tmp_path / "product"
    target = root / "simplwin_assets/innocent_name.py"
    target.parent.mkdir(parents=True)
    target.write_text('TOOL = "powershell.exe"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        verify_tree(root)


def test_forbidden_python_marker_matching_is_case_insensitive(tmp_path: Path) -> None:
    root = tmp_path / "product"
    target = root / "simplwin_assets/innocent_name.py"
    target.parent.mkdir(parents=True)
    target.write_text('TOOL = "PowerShell.EXE"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        verify_tree(root)


def test_root_level_test_module_fails(tmp_path: Path) -> None:
    root = tmp_path / "product"
    target = root / "smw_parser/test_dormant.py"
    target.parent.mkdir(parents=True)
    target.write_text("# should not ship\n", encoding="utf-8")
    with pytest.raises(ValueError, match="test module present"):
        verify_tree(root)


def test_renamed_executable_magic_fails(tmp_path: Path) -> None:
    root = tmp_path / "product"
    target = root / "simplwin_assets/looks_like_data.txt"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"MZ" + b"\0" * 30)
    with pytest.raises(ValueError, match="renamed executable/archive payload"):
        verify_tree(root)


def test_vendor_dll_renamed_into_toolchain_package_fails(tmp_path: Path) -> None:
    root = tmp_path / "product"
    target = root / "simplwin_toolchain/S3_SPlsCplr.dll"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"MZ" + b"\0" * 62 + b"vendor bytes never ship")
    with pytest.raises(ValueError, match="renamed executable/archive payload"):
        verify_tree(root)


def test_baked_owner_path_in_toolchain_source_fails(tmp_path: Path) -> None:
    root = tmp_path / "product"
    target = root / "simplwin_toolchain/build.py"
    target.parent.mkdir(parents=True)
    target.write_text(
        'DEFAULT_INSTALL_ROOT = "/home/operator/Crestron/SimplWindows"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="baked owner/host filesystem path"):
        verify_tree(root)


def test_baked_owner_path_in_non_python_member_is_not_scanned(
    tmp_path: Path,
) -> None:
    root = _installed_tree(tmp_path)
    (root / "bin").mkdir()
    (root / "bin/simplwin").write_text(
        "#!/usr/bin/env python3\n# /home/operator/Crestron/SimplWindows\n",
        encoding="utf-8",
    )
    assert verify_tree(root, profile="installed")["success"] is True


@pytest.mark.parametrize("profile", ("container", "installed"))
def test_unexpected_top_level_package_fails(tmp_path: Path, profile: str) -> None:
    root = _installed_tree(tmp_path) if profile == "installed" else tmp_path / "product"
    unexpected = root / "simplwin_plugin/payload.py"
    unexpected.parent.mkdir(parents=True)
    unexpected.write_text("# unexpected\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unexpected top-level"):
        verify_tree(root, profile=profile)  # type: ignore[arg-type]


def test_installed_tree_requires_exactly_one_owned_dist_info(tmp_path: Path) -> None:
    root = tmp_path / "installed"
    (root / "simplwin_assets").mkdir(parents=True)
    with pytest.raises(ValueError, match="exactly one dist-info"):
        verify_tree(root, profile="installed")

    foreign = root / "other-1.0.dist-info"
    foreign.mkdir()
    with pytest.raises(ValueError, match="does not belong to simplwincli"):
        verify_tree(root, profile="installed")


def test_installed_tree_scans_bounded_metadata(tmp_path: Path) -> None:
    root = _installed_tree(tmp_path)
    metadata = root / "simplwincli-0.1.0.dist-info/METADATA"
    metadata.write_text(
        "Metadata-Version: 2.1\nBuilt against Crestron.SimplSharp.SDK\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="METADATA advertises forbidden text"):
        verify_tree(root, profile="installed")


def test_static_import_check_never_executes_product_parent_package(tmp_path: Path) -> None:
    root = tmp_path / "product"
    package = root / "simplwin_controller"
    package.mkdir(parents=True)
    sentinel = tmp_path / "executed"
    (package / "__init__.py").write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('bad')\n",
        encoding="utf-8",
    )
    (package / "transport.py").write_text("# forbidden module\n", encoding="utf-8")
    with pytest.raises(ValueError, match="forbidden product import resolves"):
        verify_tree(root)
    assert not sentinel.exists()


def test_symlink_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "product"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("x", encoding="utf-8")
    (root / "link").symlink_to(outside)
    with pytest.raises(ValueError, match="symlink present"):
        verify_tree(root)


def test_non_regular_tree_member_fails_closed(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO creation is unavailable on this host")
    root = tmp_path / "product"
    fifo = root / "simplwin_assets/stream.py"
    fifo.parent.mkdir(parents=True)
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="unexpected product tree member type"):
        verify_tree(root)


def test_case_or_unicode_colliding_paths_fail(tmp_path: Path) -> None:
    root = tmp_path / "product"
    package = root / "simplwin_assets"
    package.mkdir(parents=True)
    first = package / "Collision.py"
    second = package / "collision.py"
    first.write_text("# first\n", encoding="utf-8")
    second.write_text("# second\n", encoding="utf-8")
    if len(list(package.iterdir())) != 2:
        pytest.skip("host filesystem does not permit case-colliding names")
    with pytest.raises(ValueError, match="case/Unicode-colliding"):
        verify_tree(root)


@pytest.mark.parametrize("name", ("CON.py", "trailing. "))
def test_cross_platform_unsafe_path_component_fails(tmp_path: Path, name: str) -> None:
    root = tmp_path / "product"
    target = root / "simplwin_assets" / name
    target.parent.mkdir(parents=True)
    try:
        target.write_text("unsafe\n", encoding="utf-8")
    except OSError:
        pytest.skip("host filesystem refuses the unsafe name before verification")
    if name not in os.listdir(target.parent):
        pytest.skip("host filesystem does not keep the unsafe name")
    with pytest.raises(ValueError, match="unsafe product tree path"):
        verify_tree(root)


def test_python_source_read_is_bounded_and_never_uses_read_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "product"
    source = root / "simplwin_assets/large.py"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"x" * 9)
    monkeypatch.setattr(verify_product_tree, "MAX_PYTHON_SOURCE_BYTES", 8)

    def _boom(self: Path) -> bytes:
        raise AssertionError("unbounded Path.read_bytes() must not be used")

    monkeypatch.setattr(Path, "read_bytes", _boom)
    with pytest.raises(ValueError, match="exceeds bounded read limit"):
        verify_tree(root)


def test_file_count_limit_fails_before_scanning_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "product"
    package = root / "simplwin_assets"
    package.mkdir(parents=True)
    (package / "one.txt").write_bytes(b"1234")
    (package / "two.txt").write_bytes(b"5678")
    monkeypatch.setattr(verify_product_tree, "MAX_PRODUCT_TREE_FILES", 1)
    with pytest.raises(ValueError, match="exceeds file limit"):
        verify_tree(root)


def test_total_byte_limit_fails_before_opening_over_limit_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "product"
    package = root / "simplwin_assets"
    package.mkdir(parents=True)
    (package / "one.txt").write_bytes(b"1234")
    (package / "two.txt").write_bytes(b"5678")
    monkeypatch.setattr(verify_product_tree, "MAX_PRODUCT_TREE_TOTAL_BYTES", 7)
    with pytest.raises(ValueError, match="exceeds total byte limit"):
        verify_tree(root)


def test_entry_limit_bounds_tree_materialization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "product"
    package = root / "simplwin_assets"
    package.mkdir(parents=True)
    for index in range(4):
        (package / f"{index}.txt").write_text("x", encoding="utf-8")
    monkeypatch.setattr(verify_product_tree, "MAX_PRODUCT_TREE_ENTRIES", 2)
    with pytest.raises(ValueError, match="exceeds entry limit"):
        verify_tree(root)


def test_generated_bytecode_is_always_rejected(tmp_path: Path) -> None:
    root = tmp_path / "product"
    cache = root / "simplwin_assets/__pycache__"
    cache.mkdir(parents=True)
    (cache / "module.cpython-312.pyc").write_bytes(b"derived")
    with pytest.raises(ValueError, match="payload present"):
        verify_tree(root)
