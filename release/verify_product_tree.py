#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
from typing import Literal
import unicodedata

try:
    from .product_boundary import (
        ALLOWED_CONTAINER_ROOTS,
        ALLOWED_CONTAINER_TOP_LEVEL_FILES,
        ALLOWED_INSTALLED_AUXILIARY_ROOTS,
        ALLOWED_PACKAGE_ROOTS,
        ALLOWED_TOP_LEVEL_FILES,
        FORBIDDEN_BINARY_PREFIXES,
        FORBIDDEN_IMPORTS,
        FORBIDDEN_METADATA_SUBSTRINGS,
        FORBIDDEN_NAMES,
        FORBIDDEN_PARTS,
        FORBIDDEN_PATH_LEAK_PATTERN,
        FORBIDDEN_PATHS,
        forbidden_python_markers,
        FORBIDDEN_SUFFIXES,
        FORBIDDEN_TREE_PATHS,
        MAX_METADATA_BYTES,
        MAX_PRODUCT_TREE_ENTRIES,
        MAX_PRODUCT_TREE_FILE_BYTES,
        MAX_PRODUCT_TREE_FILES,
        MAX_PRODUCT_TREE_TOTAL_BYTES,
        MAX_PYTHON_SOURCE_BYTES,
        WINDOWS_RESERVED_BASENAMES,
    )
except ImportError:
    from product_boundary import (
        ALLOWED_CONTAINER_ROOTS,
        ALLOWED_CONTAINER_TOP_LEVEL_FILES,
        ALLOWED_INSTALLED_AUXILIARY_ROOTS,
        ALLOWED_PACKAGE_ROOTS,
        ALLOWED_TOP_LEVEL_FILES,
        FORBIDDEN_BINARY_PREFIXES,
        FORBIDDEN_IMPORTS,
        FORBIDDEN_METADATA_SUBSTRINGS,
        FORBIDDEN_NAMES,
        FORBIDDEN_PARTS,
        FORBIDDEN_PATH_LEAK_PATTERN,
        FORBIDDEN_PATHS,
        forbidden_python_markers,
        FORBIDDEN_SUFFIXES,
        FORBIDDEN_TREE_PATHS,
        MAX_METADATA_BYTES,
        MAX_PRODUCT_TREE_ENTRIES,
        MAX_PRODUCT_TREE_FILE_BYTES,
        MAX_PRODUCT_TREE_FILES,
        MAX_PRODUCT_TREE_TOTAL_BYTES,
        MAX_PYTHON_SOURCE_BYTES,
        WINDOWS_RESERVED_BASENAMES,
    )


TreeProfile = Literal["container", "installed"]


def _unsafe_component(part: str) -> bool:
    stem = part.split(".", 1)[0].casefold()
    return (
        not part
        or part in {".", ".."}
        or ":" in part
        or part.rstrip(" .") != part
        or any(ord(character) < 32 for character in part)
        or stem in WINDOWS_RESERVED_BASENAMES
    )


def _open_regular(path: Path):
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValueError("product tree member cannot be opened safely") from exc
    return os.fdopen(descriptor, "rb")


def _identity(value: os.stat_result) -> tuple[int, int, int, int]:
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)


def _bounded_file_bytes(
    path: Path,
    maximum: int,
    *,
    expected: os.stat_result | None = None,
) -> bytes:
    try:
        with _open_regular(path) as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("product tree member is not a regular file")
            if expected is not None and _identity(before) != _identity(expected):
                raise ValueError("product tree member changed before being verified")
            if before.st_size > maximum:
                raise ValueError("product tree member exceeds bounded read limit")
            data = source.read(maximum + 1)
            after = os.fstat(source.fileno())
    except OSError as exc:
        raise ValueError("product tree member cannot be read") from exc
    if len(data) > maximum:
        raise ValueError("product tree member exceeds bounded read limit")
    if _identity(before) != _identity(after):
        raise ValueError("product tree member changed while being verified")
    if len(data) != before.st_size:
        raise ValueError("product tree member length changed while being verified")
    return data


def _file_prefix(
    path: Path,
    maximum: int,
    *,
    expected: os.stat_result | None = None,
) -> bytes:
    try:
        with _open_regular(path) as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("product tree member is not a regular file")
            if expected is not None and _identity(before) != _identity(expected):
                raise ValueError("product tree member changed before being verified")
            data = source.read(maximum)
            after = os.fstat(source.fileno())
    except OSError as exc:
        raise ValueError("product tree member cannot be read") from exc
    if _identity(before) != _identity(after):
        raise ValueError("product tree member changed while being verified")
    return data


def _top_level_allowed(relative: Path, profile: TreeProfile) -> bool:
    root = relative.parts[0]
    if profile == "container":
        return root in ALLOWED_CONTAINER_ROOTS or relative.as_posix() in (
            ALLOWED_CONTAINER_TOP_LEVEL_FILES
        )
    if root in ALLOWED_PACKAGE_ROOTS or root in ALLOWED_INSTALLED_AUXILIARY_ROOTS:
        return True
    if relative.as_posix() in ALLOWED_TOP_LEVEL_FILES:
        return True
    return root.casefold().startswith("simplwincli-") and root.casefold().endswith(
        ".dist-info"
    )


def _static_forbidden_imports(normalized_paths: set[str]) -> list[str]:
    present: list[str] = []
    for module in FORBIDDEN_IMPORTS:
        stem = unicodedata.normalize("NFC", module.replace(".", "/")).casefold()
        if stem in normalized_paths or f"{stem}.py" in normalized_paths:
            present.append(module)
    return present


def _metadata_findings(data: bytes, relative: str) -> list[str]:
    folded = data.decode("utf-8", "replace").casefold()
    return [
        f"installed METADATA advertises forbidden text {item!r}: {relative}"
        for item in FORBIDDEN_METADATA_SUBSTRINGS
        if item in folded
    ]


def verify_tree(
    root: Path,
    *,
    profile: TreeProfile = "container",
) -> dict[str, object]:
    root = root.expanduser().absolute()
    if root.is_symlink() or not root.is_dir():
        raise ValueError("product root must be a regular non-symlink directory")
    findings: list[str] = []
    for relative in FORBIDDEN_TREE_PATHS:
        candidate = root.joinpath(*relative.split("/"))
        if candidate.exists() or candidate.is_symlink():
            findings.append(f"forbidden product path present: {relative}")
    if profile not in {"container", "installed"}:
        raise ValueError("unknown product tree profile")
    normalized_paths: set[str] = set()
    regular_files = 0
    total_bytes = 0
    dist_info_roots: set[str] = set()
    dist_info_root_dirs: set[str] = set()
    try:
        for entry_number, candidate in enumerate(root.rglob("*"), start=1):
            if entry_number > MAX_PRODUCT_TREE_ENTRIES:
                findings.append(
                    "product tree exceeds entry limit "
                    f"(> {MAX_PRODUCT_TREE_ENTRIES})"
                )
                break
            relative = candidate.relative_to(root)
            relative_text = relative.as_posix()
            normalized = unicodedata.normalize("NFC", relative_text).casefold()
            if normalized in normalized_paths:
                findings.append("case/Unicode-colliding product tree paths")
            normalized_paths.add(normalized)
            try:
                metadata = candidate.lstat()
            except OSError:
                findings.append(f"unreadable product tree member: {relative_text}")
                continue
            mode = metadata.st_mode
            if stat.S_ISLNK(mode):
                findings.append(f"symlink present in product tree: {relative_text}")
                continue
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                findings.append(f"unexpected product tree member type: {relative_text}")
                continue
            if not _top_level_allowed(relative, profile):
                findings.append(f"unexpected top-level product member: {relative_text}")
            if any(_unsafe_component(part) for part in relative.parts):
                findings.append(f"unsafe product tree path: {relative_text}")
            folded_parts = {part.casefold() for part in relative.parts}
            if folded_parts & FORBIDDEN_PARTS:
                findings.append(f"oracle/test package present: {relative_text}")
            if relative.name.casefold() in FORBIDDEN_NAMES:
                findings.append(f"oracle transport present: {relative_text}")
            if relative.name.casefold().startswith("test_"):
                findings.append(f"test module present: {relative_text}")
            if relative_text.casefold() in FORBIDDEN_PATHS:
                findings.append(
                    f"quarantined reference-assisted module present: {relative_text}"
                )
            if relative.parts[0].casefold().endswith(".dist-info"):
                dist_info_roots.add(relative.parts[0])
                if len(relative.parts) == 1 and stat.S_ISDIR(mode):
                    dist_info_root_dirs.add(relative.parts[0])
            if not stat.S_ISREG(mode):
                continue
            regular_files += 1
            if regular_files > MAX_PRODUCT_TREE_FILES:
                findings.append(
                    "product tree exceeds file limit "
                    f"(> {MAX_PRODUCT_TREE_FILES})"
                )
                break
            size = metadata.st_size
            total_bytes += size
            if total_bytes > MAX_PRODUCT_TREE_TOTAL_BYTES:
                findings.append(
                    "product tree exceeds total byte limit "
                    f"(> {MAX_PRODUCT_TREE_TOTAL_BYTES})"
                )
                break
            if size > MAX_PRODUCT_TREE_FILE_BYTES:
                findings.append(f"product tree member exceeds byte limit: {relative_text}")
            suffix = candidate.suffix.casefold()
            if candidate.name.casefold().endswith(FORBIDDEN_SUFFIXES):
                findings.append(
                    f"forbidden executable/package payload present: {relative_text}"
                )
            try:
                prefix = _file_prefix(
                    candidate,
                    max(len(item) for item in FORBIDDEN_BINARY_PREFIXES),
                    expected=metadata,
                )
            except ValueError as exc:
                findings.append(f"{exc}: {relative_text}")
            else:
                if any(prefix.startswith(item) for item in FORBIDDEN_BINARY_PREFIXES):
                    findings.append(
                        f"renamed executable/archive payload present: {relative_text}"
                    )
            if suffix == ".py":
                try:
                    source = _bounded_file_bytes(
                        candidate,
                        MAX_PYTHON_SOURCE_BYTES,
                        expected=metadata,
                    )
                except ValueError as exc:
                    findings.append(f"{exc}: {relative_text}")
                else:
                    for marker in forbidden_python_markers(relative_text, source):
                        findings.append(
                            f"forbidden implementation marker {marker!r} present "
                            f"in shipped product source: {relative_text}"
                        )
                    # Installed roots and container-only extras have different publication boundaries.
                    if (
                        relative.parts
                        and relative.parts[0] in ALLOWED_PACKAGE_ROOTS
                        and FORBIDDEN_PATH_LEAK_PATTERN.search(source)
                    ):
                        findings.append(
                            "baked owner/host filesystem path present in shipped "
                            f"product source: {relative_text}"
                        )
    except OSError:
        findings.append("product tree cannot be enumerated safely")
    if profile == "installed":
        if len(dist_info_roots) != 1:
            findings.append("installed product tree must contain exactly one dist-info root")
        elif not next(iter(dist_info_roots)).casefold().startswith("simplwincli-"):
            findings.append("installed product dist-info root does not belong to simplwincli")
        else:
            dist_info_root = next(iter(dist_info_roots))
            if dist_info_root not in dist_info_root_dirs:
                findings.append("installed product dist-info root must be a directory")
            else:
                metadata_path = root / dist_info_root / "METADATA"
                try:
                    metadata_stat = metadata_path.lstat()
                    metadata = _bounded_file_bytes(
                        metadata_path,
                        MAX_METADATA_BYTES,
                        expected=metadata_stat,
                    )
                except (OSError, ValueError):
                    findings.append("installed product METADATA is absent or unreadable")
                else:
                    findings.extend(
                        _metadata_findings(
                            metadata,
                            f"{dist_info_root}/METADATA",
                        )
                    )
    for module in _static_forbidden_imports(normalized_paths):
        findings.append(f"forbidden product import resolves: {module}")
    findings = sorted(set(findings))
    report: dict[str, object] = {
        "schema_version": "simplwin.product-tree-verification/v1",
        "success": not findings,
        "findings": findings,
    }
    if findings:
        raise ValueError(json.dumps(report, sort_keys=True))
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument(
        "--profile",
        choices=("container", "installed"),
        default="container",
        help="select the exact allowed top-level tree shape",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            verify_tree(
                args.root,
                profile=args.profile,
            ),
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
