from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Any

from simplwin_fsio import windows_cannot_store
from smw_parser.parse_smw import RawBlock, RawDocument

GRAPHICS_INPUT_SCHEMA = "simplwin.graphics-inputs/v1"
MAX_GRAPHICS_BYTES = 64 * 1024 * 1024
MAX_GRAPHICS_REQUIREMENTS = 4096


class GraphicsInputError(ValueError):
    def __init__(
        self, message: str, *, code: str = "VL-GRAPHICS-INPUT-UNCLASSIFIED"
    ) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _flat_name(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or value != value.strip()
        or any(ord(c) < 32 or ord(c) > 126 for c in value)
        or windows_cannot_store(value)
    ):
        raise GraphicsInputError("graphics filename is not a safe flat ASCII name")
    return value


def graphics_filename(reference: str, *, source_reference: bool = False) -> str:
    """Map a declared name to its decoded sibling; never interpret it as a path."""
    if not isinstance(reference, str) or not reference or len(reference) > 512:
        raise GraphicsInputError("graphics reference must be a bounded name")
    parts = reference.replace("\\", "/").split("/")
    if any(not part for part in parts):
        raise GraphicsInputError("absolute or empty graphics path components are unsafe")
    for part in parts[:-1]:
        if source_reference and part in {".", ".."}:
            continue
        _flat_name(part)
    name = _flat_name(parts[-1])
    if name.lower().endswith(".sgd_") and not source_reference:
        return name
    if name.lower().endswith(".sgd"):
        return _flat_name(name + "_")
    raise GraphicsInputError("graphics reference must name an SGD definition")


def contains_graphics_declaration(source: bytes) -> bool:
    for raw in source.splitlines():
        key, separator, value = raw.strip().partition(b"=")
        if not separator:
            continue
        key = key.strip().lower()
        value = value.strip().strip(b"\"'").strip().lower()
        if (
            (key.startswith(b"sgd") and key != b"sgdsubfolder")
            or key == b"cedh"
            or (key == b"objtp" and value == b"ced")
            or (key == b"smc" and value == b"2942")
            or (key == b"guiexttype" and value == b"1")
        ):
            return True
    return False


def _field(block: RawBlock, name: str) -> str:
    values = [value for key, value in block.pairs if key.strip().casefold() == name.casefold()]
    if len(values) != 1 or block.get(name) != values[0]:
        raise GraphicsInputError(f"graphics source field {name} is absent or ambiguous")
    return values[0]


def _handle(block: RawBlock, name: str) -> int:
    value = _field(block, name)
    if not re.fullmatch(r"[1-9][0-9]{0,8}", value):
        raise GraphicsInputError("graphics source handle must be a positive decimal")
    return int(value)


@dataclass(frozen=True)
class GraphicsRequirement:
    vtp_handle: int
    device_handle: int
    reference_sha256: str
    filename: str

    def to_dict(self) -> dict[str, Any]:
        return dict(
            vtp_handle=self.vtp_handle, device_handle=self.device_handle,
            reference_sha256=self.reference_sha256, filename=self.filename,
        )


def discover_graphics_requirements(source: bytes) -> tuple[GraphicsRequirement, ...]:
    if not contains_graphics_declaration(source):
        return ()
    try:
        document = RawDocument.parse_bytes(source)
    except ValueError as exc:
        raise GraphicsInputError("graphics source must parse completely") from exc
    requirements: list[GraphicsRequirement] = []
    handles: set[int] = set()
    devices: set[int] = set()
    paths: dict[str, str] = {}
    for block in document.blocks:
        for key, value in block.pairs:
            normalized_key = key.strip().casefold()
            normalized_value = value.strip().strip("\"'").strip().casefold()
            if normalized_key.startswith("sgd") and normalized_key != "sgdsubfolder":
                if key != "SGDFile" or _field(block, "ObjTp") != "VTP":
                    raise GraphicsInputError("unclassified graphics field; only VTP/SGDFile is supported")
            if normalized_key == "guiexttype" and normalized_value == "1":
                if (
                    key != "GuiExtType" or _field(block, "ObjTp") != "VTP"
                    or _field(block, "GuiExtType") != "1"
                ):
                    raise GraphicsInputError("GuiExtType=1 must be a canonical VTP field")
            if normalized_key == "smc" and normalized_value == "2942":
                if _field(block, "ObjTp") != "Sm" or _field(block, "SmC") != "2942":
                    raise GraphicsInputError("graphics symbol must use a canonical identity")
            if normalized_key == "objtp" and normalized_value == "ced":
                if _field(block, "ObjTp") != "CED":
                    raise GraphicsInputError("CED must use a canonical object identity")
        is_vtp = any(
            key.strip().casefold() == "objtp" and value.strip().strip("\"'").casefold() == "vtp"
            for key, value in block.pairs
        )
        if not is_vtp:
            continue
        _field(block, "ObjTp")
        graphics = block.get("SGDFile") is not None or any(
            key.strip().casefold() == "guiexttype" and value.strip().strip("\"'") == "1"
            for key, value in block.pairs
        )
        if not graphics:
            continue
        if _field(block, "ObjTp") != "VTP" or _field(block, "GuiExtType") != "1":
            raise GraphicsInputError("unsupported graphics VTP declaration")
        handle, device = _handle(block, "H"), _handle(block, "DvH")
        if handle in handles or device in devices:
            raise GraphicsInputError("graphics VTP or device identity is ambiguous")
        handles.add(handle)
        devices.add(device)
        reference = _field(block, "SGDFile")
        filename = graphics_filename(reference, source_reference=True)
        normalized = reference.replace("\\", "/").casefold()
        prior = paths.setdefault(filename.casefold(), normalized)
        if prior != normalized:
            raise GraphicsInputError("distinct graphics paths collapse to one staged filename")
        requirements.append(GraphicsRequirement(
            handle, device, sha256(reference.encode("latin-1")).hexdigest(), filename,
        ))
        if len(requirements) > MAX_GRAPHICS_REQUIREMENTS:
            raise GraphicsInputError("graphics source exceeds the requirement limit")
    if not requirements:
        raise GraphicsInputError("graphics declarations lack a supported SGDFile binding")
    _verify_symbol_bindings(document, devices)
    return tuple(requirements)


def _verify_symbol_bindings(document: RawDocument, devices: set[int]) -> None:
    symbols: dict[int, RawBlock] = {}
    graphics: list[RawBlock] = []
    ceds: dict[int, int] = {}
    for block in document.blocks:
        marked = any(
            key.strip().casefold() == "cedh"
            or (key.strip().casefold() == "smc" and value.strip().strip("\"'") == "2942")
            for key, value in block.pairs
        )
        if marked:
            if _field(block, "ObjTp") != "Sm" or _field(block, "SmC") != "2942":
                raise GraphicsInputError("unsupported graphics symbol declaration")
            graphics.append(block)
            if any(key.strip().casefold() == "cedh" for key, _ in block.pairs):
                _handle(block, "CedH")
        if block.obj_type == "CED":
            handle, symbol = _handle(block, "H"), _handle(block, "SmH")
            if handle in ceds or symbol in ceds.values():
                raise GraphicsInputError("CED identities or symbol bindings are ambiguous")
            ceds[handle] = symbol
        if block.obj_type == "Sm":
            handle = _handle(block, "H")
            if handle in symbols:
                raise GraphicsInputError("symbol handles make graphics ancestry ambiguous")
            symbols[handle] = block
    for block in graphics:
        seen: set[int] = set()
        while True:
            handle = _handle(block, "H")
            if handle in seen or len(seen) >= 64:
                raise GraphicsInputError("graphics ancestry is cyclic or exceeds its limit")
            seen.add(handle)
            if block.get("DvH") is not None:
                if _handle(block, "DvH") not in devices:
                    raise GraphicsInputError("graphics symbol has no VTP/SGD device binding")
                break
            block = symbols.get(_handle(block, "PrH"))
            if block is None:
                raise GraphicsInputError("graphics symbol has an absent ancestor")
    for handle, symbol in ceds.items():
        block = symbols.get(symbol)
        if block is None or block not in graphics or _handle(block, "CedH") != handle:
            raise GraphicsInputError("CED has no matching graphics symbol binding")


def validate_definition(payload: bytes) -> None:
    if not 0 < len(payload) <= MAX_GRAPHICS_BYTES:
        raise GraphicsInputError("graphics definition size is outside the bounded domain")
    newline = b"\r\n" if b"\r\n" in payload else b"\n"
    end = payload.find(newline + b"]" + newline)
    if end < 0 or end > 4096:
        raise GraphicsInputError("graphics definition lacks a bounded decoded SGD signature")
    try:
        signature = RawDocument.parse_bytes(payload[:end + len(newline) * 2 + 1]).blocks
    except ValueError as exc:
        raise GraphicsInputError("graphics definition has an invalid SGD signature") from exc
    if len(signature) != 1 or any(
        _field(signature[0], key) != value
        for key, value in (("ObjTp", "FSgntr"), ("Sgntr", "SGD"), ("RelVrs", "3"), ("Schema", "1"))
    ):
        raise GraphicsInputError("graphics definition has an unsupported decoded SGD signature")


@dataclass(frozen=True)
class GraphicsAsset:
    filename: str
    asset_id: str
    version: str
    sha256: str
    size: int
    payload: bytes

    def to_dict(self) -> dict[str, Any]:
        return dict(
            filename=self.filename, asset_id=self.asset_id, version=self.version,
            sha256=self.sha256, bytes=self.size,
        )


@dataclass(frozen=True)
class ResolvedGraphicsInputs:
    source_sha256: str
    project_lock_sha256: str
    requirements: tuple[GraphicsRequirement, ...]
    assets: tuple[GraphicsAsset, ...]

    def validate(self, source: bytes) -> None:
        if sha256(source).hexdigest() != self.source_sha256:
            raise GraphicsInputError("graphics source differs from its lock", code="VL-GRAPHICS-INPUT-DRIFT")
        if not re.fullmatch(r"[0-9a-f]{64}", self.project_lock_sha256):
            raise GraphicsInputError("graphics inputs require a project lock digest")
        if discover_graphics_requirements(source) != self.requirements:
            raise GraphicsInputError("graphics requirements differ from the source", code="VL-GRAPHICS-INPUT-DRIFT")
        names: set[str] = set()
        for asset in self.assets:
            name = graphics_filename(asset.filename)
            if name != asset.filename or name.casefold() in names:
                raise GraphicsInputError("graphics staged filenames are ambiguous")
            names.add(name.casefold())
            if (
                type(asset.size) is not int
                or len(asset.payload) != asset.size
                or sha256(asset.payload).hexdigest() != asset.sha256
            ):
                raise GraphicsInputError("graphics asset differs from its lock", code="VL-GRAPHICS-INPUT-DRIFT")
            validate_definition(asset.payload)
        if names != {r.filename.casefold() for r in self.requirements}:
            raise GraphicsInputError("graphics assets do not exactly cover source requirements")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": GRAPHICS_INPUT_SCHEMA,
            "source_sha256": self.source_sha256,
            "project_lock_sha256": self.project_lock_sha256,
            "requirements": [r.to_dict() for r in self.requirements],
            "assets": [a.to_dict() for a in self.assets],
            "resolution": "locked-central-assets",
            "compiled_structure_verified": False,
            "visual_behavior_verified": False,
        }