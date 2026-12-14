from __future__ import annotations

import ast
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from release.product_boundary import ALLOWED_CONTAINER_ROOTS, ALLOWED_PACKAGE_ROOTS, FORBIDDEN_IMPORTS  # noqa: E402

#: Directories `.dockerignore` strips from copied packages; imports inside them never run in the image.
_EXCLUDED_DIR_PARTS = frozenset({"tests", "_re", "examples", "__pycache__"})

FIRST_PARTY_ROOTS = frozenset(ALLOWED_PACKAGE_ROOTS) | frozenset(ALLOWED_CONTAINER_ROOTS) | {"mcp_server"}


def _repository_roots() -> frozenset[str]:
    """Wider than `FIRST_PARTY_ROOTS`: a maintainer root reached from shipped code is the worse finding."""

    roots = {path.name for path in (ROOT / "src").iterdir() if path.is_dir() and (path / "__init__.py").exists()}
    # Plus directories importable by sys.path insertion (`src/ctpdbg/ctpdbg.py`) and bare top-level modules.
    roots |= {path.name for path in (ROOT / "src").iterdir() if path.is_dir() and (path / f"{path.name}.py").exists()}
    roots |= {path.stem for path in (ROOT / "src").glob("*.py")}
    # Private modules are absent in a public export but still forbidden in image code.
    forbidden_roots = {name for name in FORBIDDEN_IMPORTS if "." not in name} | {"tools"}
    return frozenset(roots) | FIRST_PARTY_ROOTS | forbidden_roots


def _copy_sources() -> list[str]:
    sources: list[str] = []
    for raw_line in (ROOT / "src" / "mcp_server" / "Dockerfile").read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line.startswith("COPY "):
            fields = shlex.split(line)[1:]
            if any(field.startswith("--from=") for field in fields):
                continue
            while fields and fields[0].startswith("--"):
                fields.pop(0)
            sources.extend(fields[:-1])
    return sources


def _copied_python_files(sources: list[str]) -> list[Path]:
    files: list[Path] = []
    for source in sources:
        path = ROOT / source
        if path.is_file() and path.suffix == ".py":
            files.append(path)
        elif source.endswith("/") and path.is_dir():
            for candidate in path.rglob("*.py"):
                relative_parts = candidate.relative_to(ROOT).parts
                if any(part in _EXCLUDED_DIR_PARTS for part in relative_parts):
                    continue
                files.append(candidate)
    return files


def _repository_imports(tree: ast.AST, known_roots: frozenset[str]) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in known_roots:
                    found.add(root)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            root = node.module.split(".")[0]
            if root in known_roots:
                found.add(root)
    return found


def test_every_repository_import_reachable_from_the_image_is_itself_copied() -> None:
    known_roots = _repository_roots()
    sources = _copy_sources()
    copied_roots = {source.removeprefix("src/").split("/")[0] for source in sources}
    files = _copied_python_files(sources)
    assert files, "no Python files resolved from the Dockerfile's own COPY lines"

    missing: dict[str, set[str]] = {}
    for path in files:
        relative = str(path.relative_to(ROOT))
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
        for root in _repository_imports(tree, known_roots):
            if root in copied_roots:
                continue
            missing.setdefault(root, set()).add(relative)

    assert not missing, (
        "these repository packages are imported by code the image ships, "
        "but are never themselves COPYed into the image -- every such tool "
        "is registered and callable, and fails only at call time:\n"
        + "\n".join(
            f"  {root}: imported from {sorted(paths)}" for root, paths in sorted(missing.items())
        )
    )


def test_no_shipped_product_code_imports_the_maintainer_plane() -> None:
    maintainer_roots = _repository_roots() - FIRST_PARTY_ROOTS
    assert "tools" in maintainer_roots, "the maintainer plane is no longer discoverable"

    reached: dict[str, set[str]] = {}
    for path in _copied_python_files(_copy_sources()):
        relative = str(path.relative_to(ROOT))
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=str(path))
        for root in _repository_imports(tree, frozenset(maintainer_roots)):
            reached.setdefault(root, set()).add(relative)

    assert not reached, (
        "shipped code imports the maintainer plane:\n"
        + "\n".join(f"  {root}: imported from {sorted(paths)}" for root, paths in sorted(reached.items()))
    )


def test_root_authorities_are_themselves_present() -> None:
    assert "simplwin_config" in FIRST_PARTY_ROOTS
    assert "mcp_server" in FIRST_PARTY_ROOTS
    assert len(FIRST_PARTY_ROOTS) > 10
    roots = _repository_roots()
    assert FIRST_PARTY_ROOTS <= roots
    assert {"tools", "ctpdbg", "simplwin_oracle"} <= roots
