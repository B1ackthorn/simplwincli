from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import Sequence
import unicodedata

from simplwin_fsio import windows_cannot_store


@dataclass(frozen=True)
class ProgramInfoSpec:
    assembly_name: str
    compiler_revision: str
    include4_version: str
    compiled_on: str
    design_tool_id: int = 6
    program_tool_id: int = 6
    target_framework: str | None = None


def _single_line(value: object, label: str) -> str:
    text = str(value)
    if not text or any(character in text for character in "\r\n\0"):
        raise ValueError(f"{label} must be a non-empty single-line value")
    return text


def validate_assembly_name(value: object) -> str:
    text = _single_line(value, "assembly_name")
    if text != text.strip():
        raise ValueError("assembly_name must not have leading or trailing whitespace")
    if text != unicodedata.normalize("NFC", text):
        raise ValueError("assembly_name must use NFC Unicode normalization")
    invalid = '<>:"/\\|?*'
    if any(character in invalid or ord(character) < 32 for character in text):
        raise ValueError("assembly_name contains a non-portable filename character")
    if text in {".", ".."} or text.endswith("."):
        raise ValueError("assembly_name is not a portable filename")
    if windows_cannot_store(text):
        raise ValueError("assembly_name uses a reserved Windows filename")
    if len(f"{text}.dll".encode("utf-8")) > 255:
        raise ValueError("assembly_name exceeds the portable filename byte limit")
    return text


def build_program_info(spec: ProgramInfoSpec) -> bytes:
    # Deferred: the module loads urllib, which a SIMPL+ build never needs.
    from xml.sax.saxutils import escape

    raw_name = validate_assembly_name(spec.assembly_name)
    name = escape(raw_name)
    # The FriendlyName limit applies before XML escaping.
    friendly_name = escape(raw_name[:20])
    revision = escape(_single_line(spec.compiler_revision, "compiler_revision"))
    include4 = escape(_single_line(spec.include4_version, "include4_version"))
    compiled_on = escape(_single_line(spec.compiled_on, "compiled_on"))
    target_framework = (
        escape(_single_line(spec.target_framework, "target_framework"))
        if spec.target_framework is not None
        else None
    )
    if spec.design_tool_id < 0 or spec.program_tool_id < 0:
        raise ValueError("tool identifiers must be non-negative integers")
    required_lines = [
        "<ProgramInfo>",
        "  <RequiredInfo>",
        f"    <FriendlyName>{friendly_name}</FriendlyName>",
        f"    <SystemName>{name}</SystemName>",
        f"    <EntryPoint>{name}</EntryPoint>",
        f"    <DesignToolId>{spec.design_tool_id}</DesignToolId>",
        f"    <ProgramToolId>{spec.program_tool_id}</ProgramToolId>",
    ]
    if target_framework is not None:
        required_lines.append(f"    <TargetFramework>{target_framework}</TargetFramework>")
    lines = (
        *required_lines,
        "  </RequiredInfo>",
        "  <OptionalInfo>",
        f"    <CompiledOn>{compiled_on}</CompiledOn>",
        f"    <CompilerRev>{revision}</CompilerRev>",
        "  </OptionalInfo>",
        "  <Plugin>",
        f"    <Include4.dat>{include4}</Include4.dat>",
        "  </Plugin>",
        "</ProgramInfo>",
    )
    return "\r\n".join(lines).encode("utf-8")


def write_program_info(spec: ProgramInfoSpec, output: Path) -> dict[str, object]:
    from simplwin_fsio import canonical_directory, write_atomic

    destination = output.absolute()
    if destination.name.casefold() != "programinfo.config":
        raise ValueError("output must be named ProgramInfo.config")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("output already exists; overwrite is refused")
    payload = build_program_info(spec)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination = canonical_directory(destination.parent) / destination.name
    try:
        write_atomic(destination, payload, mode=0o666, expect_new=True)
    except FileExistsError as exc:
        raise FileExistsError("output already exists; overwrite is refused") from exc
    return {
        "schema_version": "simplwin.clz.program-info/v1",
        "success": True,
        "provider": "cleanroom-native-metadata",
        "output": destination.name,
        "bytes": len(payload),
        "sha256": sha256(payload).hexdigest(),
        "executed_proprietary_binaries": [],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m simplwin_clz.program_info",
        description="Generate byte-exact SIMPL# ProgramInfo.config metadata.",
    )
    parser.add_argument("--assembly-name", required=True)
    parser.add_argument("--compiler-revision", required=True)
    parser.add_argument("--include4-version", required=True)
    parser.add_argument("--compiled-on", required=True)
    parser.add_argument("--target-framework")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = write_program_info(
            ProgramInfoSpec(
                assembly_name=args.assembly_name,
                compiler_revision=args.compiler_revision,
                include4_version=args.include4_version,
                compiled_on=args.compiled_on,
                target_framework=args.target_framework,
            ),
            args.output,
        )
        code = 0
    except (OSError, ValueError, FileExistsError) as exc:
        report = {
            "schema_version": "simplwin.clz.program-info/v1",
            "success": False,
            "provider": "cleanroom-native-metadata",
            "reason": str(exc),
            "executed_proprietary_binaries": [],
        }
        code = 2
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return code


if __name__ == "__main__":
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    raise SystemExit(main())
