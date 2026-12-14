from __future__ import annotations

import ast
import tomllib
from pathlib import Path

from release.product_boundary import ALLOWED_PACKAGE_ROOTS, ALLOWED_TOP_LEVEL_FILES

REPO_ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = REPO_ROOT / "pyproject.toml"
FACADE = REPO_ROOT / "src/simplwin_cli.py"


def _included_roots() -> set[str]:
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    include = config["tool"]["setuptools"]["packages"]["find"]["include"]
    return {entry for entry in include if not entry.endswith(".*")}


def test_every_permitted_package_root_is_built_into_the_wheel():
    missing = sorted(ALLOWED_PACKAGE_ROOTS - _included_roots())
    assert missing == [], (
        "these package roots are permitted in a product wheel but pyproject.toml "
        f"does not build them into one, so the installed product lacks them: {missing}"
    )


def test_device_pin_cues_are_excluded_from_the_package_data_manifest():
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    patterns = config["tool"]["setuptools"]["package-data"]["smw_parser"]
    assert not any(Path("device_cues.json").match(pattern) for pattern in patterns)
    assert not (REPO_ROOT / "src/smw_parser/device_cues.json").is_file()


def test_nothing_is_built_into_the_wheel_that_the_boundary_does_not_permit():
    extra = sorted(_included_roots() - ALLOWED_PACKAGE_ROOTS)
    assert extra == [], (
        "pyproject.toml builds these package roots into the product wheel but "
        f"release/product_boundary.py does not permit them: {extra}"
    )


def test_every_root_the_include_list_names_exists_as_a_package():
    absent = sorted(
        root for root in _included_roots() if not (REPO_ROOT / "src" / root / "__init__.py").is_file()
    )
    assert absent == [], f"pyproject.toml names packages that do not exist: {absent}"


def test_every_shipped_package_that_has_tests_is_in_the_repository_baseline():
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    testpaths = set(config["tool"]["pytest"]["ini_options"]["testpaths"])
    missing = sorted(
        f"src/{root}/tests"
        for root in _included_roots()
        if (REPO_ROOT / "src" / root / "tests").is_dir()
        and f"src/{root}/tests" not in testpaths
        and f"src/{root}" not in testpaths
    )
    assert missing == [], (
        "these shipped packages carry tests that the repository baseline run "
        f"does not collect: {missing}"
    )


def test_every_domain_the_cli_facade_routes_is_a_package_the_wheel_ships():
    tree = ast.parse(FACADE.read_text(encoding="utf-8"), filename=str(FACADE))
    routed: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            routed.add(node.module.split(".")[0])
    shipped = set(ALLOWED_PACKAGE_ROOTS) & _included_roots()
    unshipped = sorted(
        root
        for root in routed
        if root.startswith(("simplwin_", "simpl_", "smw_")) and root not in shipped
    )
    assert unshipped == [], (
        f"{FACADE.name} routes to packages the product wheel does not ship: {unshipped}"
    )
    assert FACADE.name in ALLOWED_TOP_LEVEL_FILES
