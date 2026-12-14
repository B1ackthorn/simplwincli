"""Match a function pin to the first case-insensitive name in the driver's ordered entry stream."""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256

HEADER_FIRST = 0xF0
END_OF_NAMES = 0xFF
# A record's infrared data entry: the code's length plus one, two zero bytes, then the code entry itself.
ENTRY_PADDING = b"\x00\x00"
ENTRY_LIMIT = 0xFF
# A code entry states its own length; one shorter than this holds no function data.
SHORTEST_CODE = 7


class DriverError(ValueError):
    pass


@dataclass(frozen=True)
class Driver:
    functions: tuple[int, ...]
    codes: dict[int, bytes]
    names: tuple[bytes, ...] = ()

    headers: tuple[tuple[int, bytes], ...] = ()
    directory: tuple[int, ...] = ()
    findings: tuple[str, ...] = ()

    @property
    def content_digest(self) -> str:
        digest = sha256()
        for identifier, name in zip(self.functions, self.names):
            code = self.codes.get(identifier, b"")
            digest.update(bytes((len(name),)) + name + bytes((len(code),)) + code)
        return digest.hexdigest()

    def code(self, name: str) -> bytes | None:
        """The code of the first function of this name, or ``None`` when the driver has no such function data."""

        wanted = name.encode("latin-1", "replace").lower()
        for identifier, held in zip(self.functions, self.names):
            if held.partition(b"\0")[0].lower() == wanted:
                code = self.codes.get(identifier, b"")
                return code if len(code) >= SHORTEST_CODE else None
        return None


def parse_driver(data: bytes) -> Driver:
    """The function order and codes of a driver file; :class:`DriverError` for a file not in this shape."""

    position = 0
    commands = False
    names: dict[int, bytes] = {}
    codes: dict[int, bytes] = {}
    headers = []
    directory = ()
    findings = []
    seen_names = set()
    while position < len(data) - 1:
        length = data[position]
        if length < 2 or position + length >= len(data):
            raise DriverError("entry overruns the file")
        row = data[position:position + length]
        identifier, payload = row[1], row[2:]
        position += length
        if commands:
            if not 1 <= identifier < HEADER_FIRST or identifier in codes:
                raise DriverError("unsupported or repeated code identifier")
            codes[identifier] = row
        elif identifier == END_OF_NAMES and not payload:
            commands = True
        elif 1 <= identifier < HEADER_FIRST:
            if identifier in names:
                raise DriverError("function named twice")
            names[identifier] = payload
            name = payload.partition(b"\0")[0].lower()
            if name in seen_names:
                findings.append(f"duplicate name at tag {identifier}; first match wins")
            if not name or name != payload.lower():
                findings.append(f"empty or NUL-terminated name at tag {identifier}")
            seen_names.add(name)
        elif HEADER_FIRST <= identifier < END_OF_NAMES:
            if identifier == 0xFD:
                if any(tag == identifier for tag, _ in headers):
                    findings.append("repeated function directory; last directory wins")
                if payload == b"\x01\x01":
                    directory = ()
                elif payload[:1] == b"\x01" and len(payload) % 2:
                    directory = tuple(int.from_bytes(payload[i:i + 2], "little") for i in range(1, len(payload), 2))
                else:
                    raise DriverError("unsupported function directory")
            headers.append((identifier, payload))
        else:
            raise DriverError("unsupported record tag")
    if data[position:] != b"\x00" or not commands:
        raise DriverError("missing name delimiter or file terminator")
    if any(entry >> 8 for entry in directory):
        findings.append("flagged function directory entries")
    if directory and tuple(entry & 255 for entry in directory) != tuple(names):
        findings.append("directory order differs from function order")
    for tag in sorted(names.keys() ^ codes.keys()):
        findings.append(f"function tag {tag} lacks a name or code")
    return Driver(tuple(names), codes, tuple(names.values()), tuple(headers), directory, tuple(findings))


@dataclass
class InfraredData:
    """The program's infrared data: each distinct code used, once, in first-use order."""

    codes: list[bytes] = field(default_factory=list)

    def index(self, code: bytes) -> int:
        if code not in self.codes:
            if len(code) + 1 > ENTRY_LIMIT:
                raise DriverError("a function code is longer than an entry states")
            self.codes.append(code)
        return self.codes.index(code)

    def resource(self) -> bytes:
        return b"".join(bytes([len(code) + 1]) + ENTRY_PADDING + code for code in self.codes)
