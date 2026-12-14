from __future__ import annotations

import ast
from pathlib import Path
from types import MappingProxyType
import warnings

import pytest

from simpl_compiler import native, shape_profile
from simpl_compiler.shape_profile import (
    NATIVE_SHAPE_PROFILE,
    NATIVE_SHAPE_PROFILE_DIGEST,
    NATIVE_SHAPE_PROFILE_DIGEST_ALGORITHM,
    NATIVE_SHAPE_PROFILE_FAMILY_COUNT,
    NATIVE_SHAPE_PROFILE_SCHEMA,
    NATIVE_SHAPE_PROFILE_SHAPE_COUNT,
    canonical_shape_profile_digest,
)
from simpl_compiler.ir_selection import SHAPE_PROFILE_RECORD_SMCS


ROOT = Path(__file__).resolve().parents[3]


def test_schema_and_exact_inventory_counts_are_pinned() -> None:
    assert NATIVE_SHAPE_PROFILE_SCHEMA == "simplwin.native-shape-profile/v1"
    assert NATIVE_SHAPE_PROFILE_DIGEST_ALGORITHM == (
        "sha256-length-prefixed-shape-tuples/v1"
    )
    assert NATIVE_SHAPE_PROFILE_FAMILY_COUNT == 21
    assert NATIVE_SHAPE_PROFILE_SHAPE_COUNT == 79
    assert len(NATIVE_SHAPE_PROFILE) == 21
    assert sum(len(shapes) for shapes in NATIVE_SHAPE_PROFILE.values()) == 79


def test_canonical_digest_is_pinned() -> None:
    assert NATIVE_SHAPE_PROFILE_DIGEST == (
        "4794879b54ee7155affb9daabe2a48a044521aee8906d649bec654f54e84e6af"
    )
    assert canonical_shape_profile_digest(NATIVE_SHAPE_PROFILE) == (
        NATIVE_SHAPE_PROFILE_DIGEST
    )


def test_outer_mapping_is_deeply_immutable() -> None:
    assert isinstance(NATIVE_SHAPE_PROFILE, MappingProxyType)
    with pytest.raises(TypeError):
        NATIVE_SHAPE_PROFILE[1] = frozenset()  # type: ignore[index]
    with pytest.raises(TypeError):
        del NATIVE_SHAPE_PROFILE[1]  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        NATIVE_SHAPE_PROFILE.clear()  # type: ignore[attr-defined]


def test_inner_shape_sets_are_deeply_immutable() -> None:
    for shapes in NATIVE_SHAPE_PROFILE.values():
        assert isinstance(shapes, frozenset)
        with pytest.raises(AttributeError):
            shapes.add(((99,), (99,), ()))  # type: ignore[attr-defined]
        for shape in shapes:
            inputs, outputs, params = shape
            assert isinstance(inputs, tuple)
            assert isinstance(outputs, tuple)
            assert isinstance(params, tuple)


def test_canonicalization_is_stable_under_reordered_reconstructed_input() -> None:
    reordered = dict(reversed(list(NATIVE_SHAPE_PROFILE.items())))
    reordered = {
        code: list(reversed(sorted(shapes)))
        for code, shapes in reordered.items()
    }
    assert canonical_shape_profile_digest(reordered) == NATIVE_SHAPE_PROFILE_DIGEST


def test_canonicalization_changes_when_a_shape_actually_changes() -> None:
    mutated = {
        code: (shapes | {((123,), (123,), ())} if code == 1 else shapes)
        for code, shapes in NATIVE_SHAPE_PROFILE.items()
    }
    assert canonical_shape_profile_digest(mutated) != NATIVE_SHAPE_PROFILE_DIGEST


def test_required_non_claims_are_documented() -> None:
    doc = shape_profile.__doc__ or ""
    assert "admission inventory" in doc
    assert "not a catalog" in doc
    assert "does not authorize authoring" in doc
    assert "encoder_support" in doc
    assert "direct compiler evidence" in doc


def _module_names_imported_from(tree: ast.AST, module: str, level: int = 0) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.ImportFrom)
            and node.module == module
            and node.level == level
        ):
            names.update(alias.name for alias in node.names)
    return names


def test_native_module_consumes_the_public_profile_and_no_second_literal_remains() -> None:
    source = ROOT / "src" / "simpl_compiler" / "native.py"
    text = source.read_text()
    assert "_VALID_SHAPES" not in text
    tree = ast.parse(text)
    assert "NATIVE_SHAPE_PROFILE" in _module_names_imported_from(
        tree, "shape_profile", level=1
    )
    subscript_users = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Name)
        and node.value.id == "_NATIVE_SHAPE_PROFILE"
    ]
    assert len(subscript_users) >= 3


def test_no_valid_shapes_literal_remains_in_executable_compiler_code() -> None:
    for path in sorted(ROOT.joinpath("simpl_compiler").rglob("*.py")):
        if "tests" in path.relative_to(ROOT).parts:
            continue
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "_VALID_SHAPES":
                pytest.fail(f"_VALID_SHAPES literal name found in {path}")


def _imports_shape_profile_module(path: Path) -> bool:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module == "simpl_compiler.shape_profile":
                return True
            if node.level >= 1 and node.module == "shape_profile":
                return True
            if (
                node.module == "simpl_compiler"
                or (node.level >= 1 and node.module is None)
            ) and any(alias.name == "shape_profile" for alias in node.names):
                return True
            if node.module == "simpl_compiler.native" and any(
                alias.name in {"NATIVE_SHAPE_PROFILE", "_NATIVE_SHAPE_PROFILE"}
                for alias in node.names
            ):
                return True
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "simpl_compiler.shape_profile":
                    return True
        if isinstance(node, ast.Call):
            target = node.func
            dynamic_import = (
                isinstance(target, ast.Name)
                and target.id in {"__import__", "import_module"}
            ) or (
                isinstance(target, ast.Attribute) and target.attr == "import_module"
            )
            if (
                dynamic_import
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and node.args[0].value == "simpl_compiler.shape_profile"
            ):
                return True
    return False


def test_encoder_support_does_not_import_or_derive_from_the_public_profile() -> None:
    source = ROOT / "src" / "simpl_compiler" / "encoder_support.py"
    assert not _imports_shape_profile_module(source)
    assert "NATIVE_SHAPE_PROFILE" not in source.read_text()


def test_native_still_exposes_only_the_public_profile_as_its_shape_authority() -> None:
    assert not hasattr(native, "_VALID_SHAPES")
    assert not hasattr(native, "NATIVE_SHAPE_PROFILE")
    assert native._NATIVE_SHAPE_PROFILE is NATIVE_SHAPE_PROFILE


def test_shape_profile_families_match_the_public_native_scope() -> None:
    assert frozenset(NATIVE_SHAPE_PROFILE) == SHAPE_PROFILE_RECORD_SMCS
