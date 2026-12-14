from __future__ import annotations

import io
from pathlib import Path
import zipfile

from simplwin_project import timer_test_system_name

MARKER = timer_test_system_name("5e" * 32)


def write_archive(
    path: Path,
    *,
    system_name: str | None = MARKER,
    compiled_on: str = "10/24/2026 12:30 AM",
    odd_offset: bool = False,
) -> Path:
    comments = (
        f"Source File:  /_/project/Program/chain-not-not\r\n"
        f"Program File: chain-not-not.smw\r\n"
        f"System Name:  {system_name or 'Corpus'}\r\n"
        f"Programmer:   Oracle Fixture\r\n"
        f"Compiled On:  {compiled_on}\r\n"
    )
    program = (b"\x00" if odd_offset else b"") + b"\x10\x00\x00\x00" + comments.encode(
        "utf-16-le"
    ) + b"\x00" * 64
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("chain-not-not.bin", program)
        archive.writestr(
            "boot.bt",
            f"[LG_BOOT_DATA]\r\nBinFileName=chain-not-not.bin\r\nCompileDateTime={compiled_on}\r\n",
        )
    path.write_bytes(buffer.getvalue())
    return path


def progcomments(system_name: str | None = MARKER, compiled_on: str = "10/24/2026 12:30 AM") -> str:
    return (
        "Program Boot Directory: /simpl/app01\r\n"
        f"System Name:  {system_name or 'Corpus'}\r\n"
        "Programmer:   Oracle Fixture\r\n"
        f"Compiled On:  {compiled_on}\r\n"
    )


__all__ = ["MARKER", "progcomments", "write_archive"]
