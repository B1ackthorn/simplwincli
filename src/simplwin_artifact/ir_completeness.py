from __future__ import annotations

import re

from .diff import _parse_key_values
from .hybrid_package import _sequence

MAX_IRD_BYTES = 32 * 1024 * 1024
MAX_IRD_COMMANDS = 65535


class IrCompletenessError(ValueError):
    code = "VA-IR-INCOMPLETE"


def parse_ird_records(blob: bytes) -> tuple[bytes, ...]:
    if not 1 <= len(blob) <= MAX_IRD_BYTES:
        raise IrCompletenessError("IRD is empty or exceeds the byte limit")
    offset = 0
    rows: list[bytes] = []
    while offset < len(blob):
        if offset + 5 > len(blob):
            raise IrCompletenessError("IRD record header is truncated")
        size = int.from_bytes(blob[offset : offset + 2], "little")
        end = offset + 2 + size
        if (
            size < 4
            or end > len(blob)
            or blob[offset + 2] != 0
            or blob[offset + 3] != size - 1
        ):
            raise IrCompletenessError("IRD record framing is unsupported")
        row = blob[offset + 3 : end]
        rows.append(row)
        if len(rows) > MAX_IRD_COMMANDS:
            raise IrCompletenessError("IRD exceeds the command limit")
        offset = end
    return tuple(rows)


def _check_boot(blob: bytes, name: str | None, count: int) -> None:
    values, _ = _parse_key_values(blob)
    if name is None:
        if ("LG_BOOT_DATA/IRResourceName" in values or values.get("LG_BOOT_DATA/NumIRData", "0") != "0"
                or any(v.casefold().endswith(".ird") for k, v in values.items() if k.startswith("LG_MANIFEST_INFO/ManifestEntry"))):
            raise IrCompletenessError("IR boot names data for an unwired program")
        return
    if values.get("LG_BOOT_DATA/IRResourceName") != name or values.get(
        "LG_BOOT_DATA/NumIRData"
    ) != str(count):
        raise IrCompletenessError(
            "IR boot fields do not match the source-derived command total and resource"
        )
    if any(
        key.startswith("LG_MANIFEST_INFO/ManifestEntry")
        and not re.fullmatch(r"LG_MANIFEST_INFO/ManifestEntry[1-9][0-9]*", key)
        for key in values
    ):
        raise IrCompletenessError("IR boot manifest has an unclassified entry ordinal")
    try:
        manifest = _sequence(
            values, "LG_MANIFEST_INFO", "ManifestEntry", "NumFilesInManifest"
        )
    except ValueError as exc:
        raise IrCompletenessError(f"IR boot manifest is inconsistent: {exc}") from exc
    if manifest.count(name) != 1:
        raise IrCompletenessError(
            "IR resource must occur exactly once in the boot manifest"
        )
