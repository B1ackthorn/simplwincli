"""Derive expected IR commands independently of the compiler from connected pins and locked driver bytes."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from smw_parser.parse_smw import RawBlock, RawDocument
from simpl_compiler.confined_input import ConfinedInputLimitError, read_confined_regular_file
from simplwin_fsio import canonical_directory, windows_cannot_store
from simpl_compiler.table_route.ir_drivers import Driver, DriverError, parse_driver

IR_LOCK_SCHEMA = "simplwin.ir-input-lock/v1"
IR_LOCK_V2 = "simplwin.ir-input-lock/v2"
IR_LOCK_V3 = "simplwin.ir-input-lock/v3"
IR_EXPECTATION_SCHEMA = "simplwin.ir-expectation/v1"
MAX_DRIVER_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_COMMANDS = 65535


class IrInputError(ValueError):
    def __init__(self, message: str, *, code: str = "VL-IR-INPUT-UNCLASSIFIED") -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def contains_ir_declaration(source: bytes) -> bool:
    inside = database = infrared = False
    for raw in source.splitlines():
        line = raw.strip().lower()
        if line in (b"[", b"]"):
            if inside and database and infrared:
                return True
            inside, database, infrared = line == b"[", False, False
            continue
        key, separator, value = line.partition(b"=")
        key, value = key.strip(), value.strip().strip(b"\"'").strip()
        if separator and key == b"smc" and value == b"107":
            return True
        if inside and separator:
            database |= key == b"objtp" and value == b"db"
            infrared |= key == b"drf" and value.endswith(b".ir")
    return inside and database and infrared


def _sha(blob: bytes) -> str:
    return sha256(blob).hexdigest()


def _flat_name(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or value != value.strip()
        or not value.lower().endswith(".ir")
        or any(ord(c) < 32 or ord(c) > 126 for c in value)
        or windows_cannot_store(value)
    ):
        raise IrInputError(f"IR filename is not a safe flat ASCII filename: {value!r}")
    return value


def _identity(size: Any, digest: Any, *, maximum: int) -> None:
    if type(size) is not int or not 0 < size <= maximum:
        raise IrInputError("IR identity size is outside the bounded domain")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise IrInputError("IR identity must contain a lowercase SHA-256 digest")


def _read(path: Path, maximum: int) -> bytes:
    path = path.expanduser().absolute()
    try:
        item = read_confined_regular_file(path.parent, path.name, maximum=maximum)
    except ConfinedInputLimitError as exc:
        raise IrInputError("IR input exceeds the byte limit") from exc
    if item is None:
        raise IrInputError(f"IR input is not a stable regular non-symlink file: {path}")
    return item.payload


def _json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise IrInputError(f"duplicate IR lock key: {key}")
        result[key] = value
    return result


@dataclass(frozen=True)
class IrAsset:
    filename: str
    origin: str
    bytes: int
    sha256: str
    provenance: dict | None = None

    def to_dict(self) -> dict[str, Any]:
        return dict(
            filename=self.filename,
            origin=self.origin,
            bytes=self.bytes,
            sha256=self.sha256,
            **(self.provenance or {}),
        )


def validate_owner_decision(decision):
    if (not isinstance(decision, dict) or set(decision) != {"accepted_by", "accepted_utc", "note"}
            or any(not isinstance(v, str) or not v.strip() or len(v) > 1024 for v in decision.values())):
        raise IrInputError("owner acceptance requires a named owner, UTC timestamp and note")
    try:
        instant = datetime.fromisoformat(decision["accepted_utc"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise IrInputError("owner acceptance requires a UTC timestamp") from exc
    if instant.utcoffset() != timedelta(0):
        raise IrInputError("owner acceptance requires a UTC timestamp")


def _validate_provenance(row):
    location = {"stock": ("stock-member", "stock-loose"), "project": ("project", "archive-member"),
                "user": ("user-db", "archive-member")}
    origin = row["origin"]
    if (not isinstance(origin, str) or row["location"] not in location.get(origin, ())
            or row["effective_origin"] != origin or row["declared_origin"] not in ("stock", "user", "project")
            or (row["declared_origin"] == "stock") != (origin == "stock")):
        raise IrInputError("IR asset origin and location disagree")
    snapshot, catalog, verification = row["snapshot"], row["catalog"], row["verification"]
    if snapshot is not None:
        if (not isinstance(snapshot, dict) or set(snapshot) != {"asset_id", "version", "sha256"}
                or not all(isinstance(v, str) and v for v in snapshot.values())):
            raise IrInputError("invalid IR catalog snapshot")
        _identity(1, snapshot["sha256"], maximum=1)
    if (not isinstance(catalog, dict) or set(catalog) != {"cids", "filename"} or not isinstance(catalog["cids"], list)
            or any(not isinstance(cid, str) or not cid.isascii() or not cid.isdecimal() for cid in catalog["cids"])
            or catalog["cids"] != sorted(set(catalog["cids"]))):
        raise IrInputError("invalid IR control entry declaration")
    if catalog["filename"] is not None:
        _flat_name(catalog["filename"])
    if not isinstance(verification, dict) or not isinstance(verification.get("basis"), str) or not verification["basis"]:
        raise IrInputError("invalid IR verification basis")
    tier = verification.get("tier")
    if tier == "V3":
        validate_owner_decision({k: v for k, v in verification.items() if k not in {"tier", "basis"}})
    elif set(verification) != {"tier", "basis"} or tier not in ("V1", "V2", "V4", "unverified"):
        raise IrInputError("invalid IR verification tier or evidence")
    if tier in ("V3", "V4"):
        _identity(1, verification["basis"], maximum=1)
    if tier in ("V1", "V2") and (snapshot is None or Path(verification["basis"]).name != catalog["filename"]):
        raise IrInputError("IR verification lacks its pinned catalog entry")
    if tier == "V1" and (row["location"] != "stock-member" or not catalog["cids"]
                         or catalog["filename"].casefold() != _flat_name(row["filename"]).casefold()):
        raise IrInputError("stock IR verification lacks its matched member and CID")


@dataclass(frozen=True)
class IrAssetLock:
    source_sha256: str
    assets: tuple[IrAsset, ...]
    stock_archive_bytes: int | None = None
    stock_archive_sha256: str | None = None
    profile_sha256: str | None = None
    binding_sha256: str | None = None

    @classmethod
    def from_path(cls, path: str | Path) -> IrAssetLock:
        try:
            return cls.from_dict(
                json.loads(
                    _read(Path(path), MAX_DRIVER_BYTES), object_pairs_hook=_json_pairs
                )
            )
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError) as exc:
            raise IrInputError(f"cannot read IR lock: {exc}") from exc

    @classmethod
    def from_dict(cls, doc: Any) -> IrAssetLock:
        if not isinstance(doc, dict) or doc.get("schema_version") not in (IR_LOCK_SCHEMA, IR_LOCK_V2, IR_LOCK_V3):
            raise IrInputError("IR lock has an unsupported schema or fields")
        v2 = doc["schema_version"] != IR_LOCK_SCHEMA
        required = {"schema_version", "source_sha256", "assets"}
        if doc["schema_version"] == IR_LOCK_V3:
            required.add("binding_sha256")
            _identity(1, doc.get("binding_sha256"), maximum=1)
        if v2:
            required.add("profile_sha256")
            _identity(1, doc.get("profile_sha256"), maximum=1)
        if set(doc) not in (required, required | {"stock_archive"}):
            raise IrInputError("IR lock has unsupported fields")
        _identity(1, doc["source_sha256"], maximum=1)
        if not isinstance(doc["assets"], list) or not 0 < len(doc["assets"]) <= 1024:
            raise IrInputError("IR lock must contain 1..1024 assets")
        assets: list[IrAsset] = []
        seen: set[str] = set()
        for row in doc["assets"]:
            keys = {"filename", "origin", "bytes", "sha256"}
            extra = {"declared_origin", "effective_origin", "location", "snapshot", "content_sha256",
                     "catalog", "verification"} if v2 else set()
            if not isinstance(row, dict) or set(row) != keys | extra:
                raise IrInputError("IR asset has unsupported fields")
            if v2:
                _identity(1, row["content_sha256"], maximum=1)
                _validate_provenance(row)
            name = _flat_name(row["filename"])
            if (
                name.casefold() in seen
                or not isinstance(row["origin"], str)
                or row["origin"]
                not in {
                    "stock",
                    "user",
                    "project",
                }
            ):
                raise IrInputError(
                    "IR lock has ambiguous filenames or an unsupported origin"
                )
            seen.add(name.casefold())
            _identity(row["bytes"], row["sha256"], maximum=MAX_DRIVER_BYTES)
            assets.append(IrAsset(**{key: row[key] for key in keys},
                                  provenance={key: row[key] for key in extra} if v2 else None))
        archive = doc.get("stock_archive")
        if "stock_archive" in doc:
            if not isinstance(archive, dict) or set(archive) != {"bytes", "sha256"}:
                raise IrInputError("stock archive identity has unsupported fields")
            _identity(archive["bytes"], archive["sha256"], maximum=MAX_ARCHIVE_BYTES)
        return cls(
            doc["source_sha256"],
            tuple(assets),
            archive["bytes"] if archive else None,
            archive["sha256"] if archive else None,
            doc.get("profile_sha256"),
            doc.get("binding_sha256"),
        )

    def to_dict(self) -> dict[str, Any]:
        if (self.stock_archive_bytes is None) != (self.stock_archive_sha256 is None):
            raise IrInputError(
                "stock archive size and digest must be supplied together"
            )
        result = {
            "schema_version": IR_LOCK_V3 if self.binding_sha256 else IR_LOCK_V2 if self.profile_sha256 else IR_LOCK_SCHEMA,
            **({"binding_sha256": self.binding_sha256} if self.binding_sha256 else {}),
            **({"profile_sha256": self.profile_sha256} if self.profile_sha256 else {}),
            "source_sha256": self.source_sha256,
            "assets": [a.to_dict() for a in self.assets],
        }
        if self.stock_archive_sha256 is not None:
            result["stock_archive"] = {
                "bytes": self.stock_archive_bytes,
                "sha256": self.stock_archive_sha256,
            }
        return result

    @property
    def digest(self) -> str:
        return _sha(
            json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode()
        )


def read_driver(blob: bytes) -> Driver:
    if len(blob) > 100_000 or not blob.startswith(b"\x04\xf0IR"):
        raise IrInputError("invalid driver signature or size", code="IR-DRIVER-MALFORMED")
    try:
        return parse_driver(blob)
    except DriverError as exc:
        raise IrInputError(str(exc), code="IR-DRIVER-MALFORMED") from exc


def parse_ir_driver(blob: bytes) -> dict[str, bytes]:
    """The first command of each name, in the driver's function order."""
    driver = read_driver(blob)
    result = {}
    seen = set()
    for tag, raw in zip(driver.functions, driver.names):
        name = raw.partition(b"\0")[0]
        if name.lower() not in seen and tag in driver.codes:
            result[name.decode("latin-1")] = driver.codes[tag]
        seen.add(name.lower())
    return result


@dataclass(frozen=True)
class IrCommand:
    symbol_handle: int
    input_pin: int
    name: str
    filename: str
    payload: bytes

    def to_dict(self) -> dict[str, Any]:
        return dict(
            symbol_handle=self.symbol_handle,
            input_pin=self.input_pin,
            name=self.name,
            filename=self.filename,
            bytes=len(self.payload),
            sha256=_sha(self.payload),
        )


@dataclass(frozen=True)
class IrExpectation:
    source_sha256: str
    lock_sha256: str
    commands: tuple[IrCommand, ...]
    source: bytes = field(default=b"", repr=False)

    active_symbols: tuple[int, ...] = ()
    binding_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": IR_EXPECTATION_SCHEMA,
            "source_sha256": self.source_sha256,
            "lock_sha256": self.lock_sha256,
            "expected_commands": len(self.commands),
            "comparison": "exact-command-multiset",
            "routing_verified": False,
            "commands": [command.to_dict() for command in self.commands],
        }


def _fields(block: RawBlock) -> dict[str, str]:
    fields: dict[str, str] = {}
    for key, value in block.pairs:
        if key in fields:
            raise IrInputError(f"duplicate IR source field: {key}")
        fields[key] = value
    return fields


def _positive(value: str | None) -> int:
    if value is None or not re.fullmatch(r"[1-9][0-9]{0,8}", value):
        raise IrInputError("IR source requires a positive decimal handle/count")
    return int(value)


def derive_ir_expectation(
    source: bytes, lock: IrAssetLock, assets: Mapping[str, bytes], *, allow_logic_edit: bool = False
) -> IrExpectation:
    lock = IrAssetLock.from_dict(lock.to_dict())
    source_digest = _sha(source)
    if source_digest != lock.source_sha256 and not (allow_logic_edit and lock.binding_sha256):
        raise IrInputError(
            "entrypoint differs from the IR lock", code="VL-IR-INPUT-DRIFT"
        )
    try:
        document = RawDocument.parse_bytes(source)
    except ValueError as exc:
        raise IrInputError(f"IR source must parse completely: {exc}") from exc
    locked = {a.filename.casefold(): a for a in lock.assets}
    parsed: dict[str, Driver] = {}
    if set(assets) != {a.filename for a in lock.assets}:
        raise IrInputError("resolved IR asset names do not exactly match the lock")
    for asset in lock.assets:
        blob = assets[asset.filename]
        if len(blob) != asset.bytes or _sha(blob) != asset.sha256:
            raise IrInputError(
                f"locked driver drifted: {asset.filename}", code="VL-IR-INPUT-DRIFT"
            )
        driver = read_driver(blob)
        if asset.provenance and driver.content_digest != asset.provenance["content_sha256"]:
            raise IrInputError(f"IR content digest changed: {asset.filename}", code="VL-IR-INPUT-DRIFT")
        parsed[asset.filename.casefold()] = driver
    databases: dict[int, tuple[str, str]] = {}
    symbols: dict[int, RawBlock] = {}
    ir_symbols: list[RawBlock] = []
    for block in document.blocks:
        normalized = [
            (key.strip().casefold(), value.strip().strip("\"'").strip().casefold())
            for key, value in block.pairs
        ]
        if ("smc", "107") in normalized and (
            block.obj_type != "Sm" or block.get("SmC") != "107"
        ):
            raise IrInputError(
                "IR symbol identity must use canonical, unquoted source fields"
            )
        if ("objtp", "db") in normalized and any(
            key == "drf" and value.endswith(".ir") for key, value in normalized
        ):
            if block.obj_type != "Db" or block.get("DrF") is None:
                raise IrInputError(
                    "IR database identity must use canonical source fields"
                )
        if block.obj_type == "Sm":
            if any(len(block.get_all(key)) != 1 for key in ("ObjTp", "H", "SmC")):
                raise IrInputError("symbol identity fields are absent or ambiguous")
            handle = _positive(block.get("H"))
            if handle in symbols:
                raise IrInputError(
                    "duplicate symbol handle makes IR ancestry ambiguous"
                )
            symbols[handle] = block
            if block.get("SmC") == "107":
                ir_symbols.append(block)
        if block.obj_type != "Db" or not any(
            v.lower().strip('"').endswith(".ir") for v in block.get_all("DrF")
        ):
            continue
        f = _fields(block)
        if set(f) - {"ObjTp", "H", "DvH", "Whc", "Mnf", "Mdl", "Tpe", "DrF", "CID"}:
            raise IrInputError("IR database declaration has unclassified fields")
        name = _flat_name(f.get("DrF"))
        database_handle = _positive(f.get("H"))
        if (
            sum(
                str(database_handle) in other.get_all("H")
                for other in document.blocks
                if other.obj_type == "Db"
            )
            != 1
        ):
            raise IrInputError("IR database handle is ambiguous")
        handle = _positive(f.get("DvH"))
        if handle in databases or f.get("Whc") not in {"1", "2", "4"}:
            raise IrInputError("IR database origin or device binding is ambiguous")
        databases[handle] = (name, f["Whc"])
    commands: list[IrCommand] = []
    used_assets: set[str] = set()
    used_devices: set[int] = set()
    active_symbols = []
    ancestors = set()
    signals = set()
    for block in ir_symbols:
        f = _fields(block)
        known = {
            "ObjTp",
            "H",
            "SmC",
            "Nm",
            "ObjVer",
            "SmVr",
            "DvH",
            "PrH",
            "CF",
            "n1I",
            "mI",
            "mP",
            "OpF",
            "HandF",
        }
        if any(
            key not in known and not re.fullmatch(r"(?:[IP]|Cmn)[1-9][0-9]*", key)
            for key in f
        ):
            raise IrInputError("IR symbol has unclassified fields")
        handle = _positive(f.get("H"))
        device = _positive(f.get("DvH"))
        if device not in databases or device in used_devices:
            raise IrInputError("IR symbol does not have one unique declared driver")
        used_devices.add(device)
        name, whc = databases[device]
        key = name.casefold()
        asset = locked.get(key)
        allowed_origins = {"1": {"stock"}, "2": {"user", "project"}, "4": {"project"}}
        if lock.profile_sha256 and whc == "4":
            allowed_origins[whc].add("user")
        if asset is None or asset.origin not in allowed_origins[whc]:
            raise IrInputError(f"declared IR origin is not explicitly locked: {name}")
        if asset.provenance and asset.provenance["declared_origin"] != {"1": "stock", "2": "user", "4": "project"}[whc]:
            raise IrInputError(f"declared origin differs from the lock: {name}", code="VL-IR-INPUT-DRIFT")
        used_assets.add(key)
        count = _positive(f.get("mP"))
        if (
            count > 239
            or f.get("mI") != str(count + 1)
            or f.get("n1I") != str(count + 1)
        ):
            raise IrInputError(f"{name} H{handle}: IR pin/parameter count shape is unsupported", code="IR-SYMBOL-SHAPE-UNSUPPORTED")
        if (
            f.get("ObjVer") != "1"
            or f.get("CF") != "2"
            or f.get("HandF") not in {None, "1"}
            or any(k in f for k in ("I1", "n2I", "n3I", "mO", "mC"))
        ):
            raise IrInputError(f"{name} H{handle}: IR declaration flags or pin shape is unsupported", code="IR-SYMBOL-SHAPE-UNSUPPORTED")
        ancestor = block
        seen: set[int] = set()
        suppressed = False
        while True:
            parent_fields = _fields(ancestor)
            h = _positive(parent_fields.get("H"))
            if h in seen or len(seen) > 64:
                raise IrInputError(
                    "IR ancestry cycle or depth is unclassified"
                )
            if "OpF" in parent_fields:
                if parent_fields["OpF"] != "0":
                    raise IrInputError("IR ancestry suppression flag is unclassified")
                suppressed = True
            seen.add(h)
            ancestors.add(h)
            if "PrH" not in parent_fields:
                if h not in {1, 2, 3} or parent_fields.get("SmC") != "157":
                    raise IrInputError(
                        "IR declaration is not rooted in a supported device tree"
                    )
                break
            parent = symbols.get(_positive(parent_fields["PrH"]))
            if parent is None:
                raise IrInputError("IR ancestor is missing")
            parent_count = parent.get_int("mC") or 0
            if (
                parent_count > 65535
                or sum(
                    parent.get(f"C{i}") == str(h) for i in range(1, parent_count + 1)
                )
                != 1
            ):
                raise IrInputError("IR ancestor does not uniquely declare its child")
            ancestor = parent
        if not suppressed:
            active_symbols.append(handle)
        for slot in range(1, count + 1):
            command_name = f.get(f"P{slot}")
            if command_name is None:
                raise IrInputError(f"{name} H{handle} is missing P{slot}", code="IR-SYMBOL-SHAPE-UNSUPPORTED")
            signal = f.get(f"I{slot + 1}")
            if signal is None:
                continue
            _positive(signal)
            signals.add(signal)
            if suppressed:
                continue
            payload = parsed[key].code(command_name)
            if payload is None or len(payload) > 254:
                raise IrInputError(
                    f"{name} H{handle} I{slot + 1} P{slot} {command_name!r} has no usable command",
                    code="IR-WIRED-FUNCTION-MISSING",
                )
            commands.append(
                IrCommand(
                    handle,
                    slot + 1,
                    command_name,
                    asset.filename,
                    payload,
                )
            )
            if len(commands) > MAX_COMMANDS:
                raise IrInputError("IR expectation exceeds the command limit")
    if set(databases) != used_devices or used_assets != set(locked) or not active_symbols:
        raise IrInputError(
            "IR lock/source contains unused, unaccounted, or zero-command declarations"
        )
    ir_handles = {block.get_int("H") for block in ir_symbols}
    binding = []
    for block in document.blocks:
        if block.obj_type == "Sm" and block.get_int("H") not in ir_handles:
            if block.get_int("H") in ancestors:
                # A new sibling changes the child list; ancestry was checked above.
                binding.append([(k, v) for k, v in block.pairs if k != "mC" and not re.fullmatch(r"C[0-9]+", k)])
        elif block.obj_type == "Sg":
            if block.get("H") in signals:
                binding.append(block.pairs)
        elif block.obj_type in {"Sm", "Dv"} or (block.obj_type == "Db" and block.get_int("DvH") in used_devices):
            binding.append(block.pairs)
        elif block.obj_type == "Hd":
            binding.append([(k, v) for k, v in block.pairs if k in {"CnH", "CnC", "S0Nd", "S1Nd", "SLNd"}])
    digest = _sha(json.dumps(binding, separators=(",", ":")).encode())
    if lock.binding_sha256 and digest != lock.binding_sha256:
        raise IrInputError("source IR bindings differ from the lock", code="VL-IR-INPUT-DRIFT")
    if source_digest != lock.source_sha256 and any(
        a.provenance["verification"]["tier"] in {"V3", "V4"} for a in lock.assets
    ):
        raise IrInputError("renew the source-specific driver verification for the edited entrypoint",
                           code="IR-IDENTITY-UNVERIFIED")
    return IrExpectation(source_digest, lock.digest, tuple(commands), source, tuple(active_symbols), digest)


@dataclass(frozen=True)
class ResolvedIrInputs:
    lock: IrAssetLock
    assets: tuple[tuple[str, bytes], ...]
    expectation: IrExpectation
    observations: dict = field(default_factory=dict, compare=False)

    def with_binding(self) -> ResolvedIrInputs:
        lock = replace(self.lock, binding_sha256=self.expectation.binding_sha256)
        return replace(self, lock=lock, expectation=replace(self.expectation, lock_sha256=lock.digest))

    def validate(self, source: bytes) -> None:
        if len(self.assets) != len(self.lock.assets):
            raise IrInputError("resolved IR asset multiplicity differs from the lock")
        if (
            derive_ir_expectation(source, self.lock, dict(self.assets))
            != self.expectation
        ):
            raise IrInputError(
                "resolved IR expectation changed", code="VL-IR-INPUT-DRIFT"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "lock": self.lock.to_dict(),
            "lock_sha256": self.lock.digest,
            "expectation": self.expectation.to_dict(),
        }


def _loose_matches(filename: str, roots: Sequence[str | Path]) -> list[Path]:
    matches: list[Path] = []
    for root in roots:
        path = Path(root).expanduser().absolute()
        try:
            path = canonical_directory(path)
        except (OSError, RuntimeError) as exc:
            raise IrInputError(f"IR search root is not a regular directory: {path}") from exc
        matches.extend(p for p in path.iterdir() if p.name.casefold() == filename.casefold())
    return matches
