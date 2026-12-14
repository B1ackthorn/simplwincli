"""Every identifier here is synthetic; no real release vocabulary, opcode or record fact is used."""

from __future__ import annotations

import ast
from pathlib import Path
import warnings

import pytest

from simpl_compiler.dataset import atoms


ROOT = Path(__file__).resolve().parents[3]


def test_atom_identity_digest_is_domain_separated_by_class() -> None:
    values = {
        atoms.atom_identity_digest(cls, "SharedSpelling") for cls in atoms.ATOM_IDENTITY_CLASSES
    }
    assert len(values) == len(atoms.ATOM_IDENTITY_CLASSES)


def test_atom_identity_digest_rejects_unknown_class() -> None:
    with pytest.raises(atoms.AtomBindingError):
        atoms.atom_identity_digest("not-a-class", "X")
    with pytest.raises(atoms.AtomBindingError):
        atoms.atom_identity_digest(atoms.ATOM_FIELD_CLASS, "")
    with pytest.raises(atoms.AtomBindingError, match="bounded byte limit"):
        atoms.atom_identity_digest(atoms.ATOM_FIELD_CLASS, "x" * 4_097)


_FORBIDDEN_SUBSTRINGS = (
    "shape_profile",
    "codegen",
    "authoring",
    "catalog",
    "controller",
    "mcp",
    "route",
    "registry",
    "readiness",
    "packaging",
    "ir_selection",
    "encoder_support",
    "native",
    "method_lang",
)


def test_atoms_imports_only_dataset_modules_and_no_product_surface() -> None:
    source = ROOT / "src" / "simpl_compiler" / "dataset" / "atoms.py"
    tree = ast.parse(source.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level <= 1, "atoms must not escape the dataset package"
            if node.level == 0 and node.module:
                assert node.module.startswith("simpl_compiler.dataset") or not (
                    node.module.startswith("simpl_compiler")
                ), node.module
                for forbidden in _FORBIDDEN_SUBSTRINGS:
                    assert forbidden not in node.module.lower(), (node.module, forbidden)
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("simpl_compiler"), alias.name
                assert alias.name != "importlib"
        if isinstance(node, ast.Call):
            target = node.func
            if isinstance(target, ast.Name):
                assert target.id not in {"eval", "exec", "__import__", "import_module"}
            if isinstance(target, ast.Attribute):
                assert target.attr not in {"import_module", "system", "popen"}


def test_atoms_module_has_no_method_lang_dependency() -> None:
    from simpl_compiler.dataset import atoms as atoms_module

    assert not hasattr(atoms_module, "Literal")
    assert not hasattr(atoms_module, "method_lang")


def _imports_module(tree: ast.AST, target: str) -> bool:
    short_name = target.rsplit(".", 1)[-1]
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level and node.level >= 1:
                if node.module == short_name:
                    return True
                if node.module is None and any(alias.name == short_name for alias in node.names):
                    return True
                continue
            if node.module and (node.module == target or node.module.startswith(target + ".")):
                return True
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == target or alias.name.startswith(target + "."):
                    return True
    return False


def test_no_other_module_in_the_repository_imports_atoms() -> None:
    """The table route's vocabulary modules import atoms by design; any other importer must be a decision."""

    own_paths = {
        ROOT / "src" / "simpl_compiler" / "dataset" / "atoms.py",
        ROOT / "src" / "simpl_compiler" / "table_route" / "vocabulary.py",
        ROOT / "src" / "simplwin_oracle" / "table_route" / "vocabulary.py",
        ROOT / "src" / "simplwin_oracle" / "table_route" / "tests" / "test_table_route.py",
        Path(__file__).resolve(),
    }
    hits: list[str] = []
    for candidate in ROOT.rglob("*.py"):
        if candidate.resolve() in own_paths:
            continue
        if ".git" in candidate.parts or "build" in candidate.relative_to(ROOT).parts:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(candidate.read_text(encoding="utf-8", errors="strict"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        if _imports_module(tree, "simpl_compiler.dataset.atoms"):
            hits.append(str(candidate.relative_to(ROOT)))
    assert hits == []
