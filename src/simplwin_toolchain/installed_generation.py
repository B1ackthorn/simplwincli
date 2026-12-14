"""Bounded reads of an installation's symbol and device catalog releases."""

from __future__ import annotations

import io

from simpl_compiler.dataset.records import DatasetError, parse_records
from simpl_compiler.dataset.tio import TioSchema, find_signature


MAX_INSTALL_FILE_BYTES = 192 * 1024 * 1024
MAX_REGISTRY_BYTES = 32 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_RECORD_BYTES = 8 * 1024 * 1024


class ObservationError(ValueError):
    def __init__(self, state: str, reason: str):
        self.state = state
        super().__init__(reason)


def tio_release(payload: bytes, signature: str | None = None) -> str:
    selected = []
    record = []
    record_bytes = 0
    inside = relevant = False
    for number, raw in enumerate(io.BytesIO(payload), 1):
        if number > 8_000_000 or len(raw) > MAX_LINE_BYTES:
            raise ObservationError("malformed", "catalog line bounds exceeded")
        line = raw.rstrip(b"\r\n").lstrip(b" \t")
        if line == b"[BEGIN]":
            if inside:
                raise ObservationError("malformed", "nested catalog record")
            inside, relevant = True, False
            record, record_bytes = [raw], len(raw)
        elif line == b"[END]":
            if not inside:
                raise ObservationError("malformed", "unmatched catalog terminator")
            if relevant:
                if selected:
                    raise ObservationError(
                        "ambiguous", "catalog has multiple signatures"
                    )
                selected.append(b"".join((*record, raw)))
            inside = False
        elif inside:
            record_bytes += len(raw)
            if record_bytes > MAX_RECORD_BYTES:
                raise ObservationError("malformed", "catalog record bounds exceeded")
            record.append(raw)
            relevant |= line.startswith(b"RelVrs=") or line == b"ObjTp=FSgntr"
        elif line and not line.startswith((b";", b"#", b"//")):
            raise ObservationError("malformed", "unframed catalog declaration")
    if inside:
        raise ObservationError("malformed", "unterminated catalog record")
    if len(selected) != 1:
        raise ObservationError(
            "ambiguous" if selected else "absent", "catalog has no unique signature"
        )
    try:
        document = parse_records(selected[0])
        found = find_signature(document, TioSchema())
        record = document.records[found.record_index]
        expected = (signature,) if signature is not None else ("SYMTIO", "DVCTIO")
        if (
            found.object_type != "FSgntr"
            or record.count("Sgntr") != 1
            or record.required("Sgntr") not in expected
        ):
            raise ObservationError(
                "malformed", "catalog signature has the wrong declaration class"
            )
        return found.release
    except DatasetError as exc:
        raise ObservationError(
            "malformed", "catalog signature is malformed or repeated"
        ) from exc
