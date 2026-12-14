"""Scale selected test delays in one locked transaction and attest the resulting test build."""

from __future__ import annotations

from dataclasses import dataclass, replace
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tempfile
from typing import Any, Mapping

from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_assets.store import AssetNotFoundError, store_is_physically_writable
from simplwin_assets.models import require_digest, require_identifier, require_version
from simplwin_catalog import CatalogResolver
from simplwin_catalog.stock_symbols import StockSymbolCatalogError, StockSymbolCatalogResolver
from simplwin_project import (
    TIMER_PROFILE_ASSET_KIND,
    TIMER_PROFILE_ASSET_SUFFIX,
    TIMER_PROFILE_SNAPSHOT_ROLE,
    ProjectLock,
    ProjectManifest,
    ProjectResolver,
    lock_timer_profile,
    mark_test_source,
    source_timer_profile,
    timer_test_system_name,
)
from smw_parser.module_inline import expects_plaintext_logic, plaintext_region
from smw_parser.parse_smw import Program, RawDocument
from smw_parser.semantic_ir import SemanticIRError, SemanticProgramIR

from simpl_compiler.encoder_support import validate_duration_literal

from .contracts import (
    AuthoringContractError,
    EditPlanV6,
    EditPlanV10,
    EditPlanV12,
    ModuleSelector,
    StockSymbolSelector,
    _bounded_latin1,
    _exact,
    _mapping,
    _safe_entrypoint,
)
from .engine import (
    _new_output_path,
    AuthoringError,
    _finalize_publish,
    _fsync_directory,
    _fsync_staged_tree,
    _load_locked_source,
    _prepare_candidate,
    _write_staged,
    advance_primitive_step,
)
from .semantic import semantic_entity_sha256


TIMER_PROFILE_SCHEMA = "simplwin.timer-profile/v1"
TIMER_PROFILE_RESULT_SCHEMA = "simplwin.timer-profile-result/v1"
TIMER_PROFILE_ATTESTATION_SCHEMA = "simplwin.timer-profile-attestation/v1"

TIMER_PROFILE_LOGICAL_PATH = "timer-profile/attestation.json"

TIMER_PROFILE_MODES = ("test", "off")
DELAY_KINDS = ("stock-symbol-duration", "module-duration")

ATTESTATION_FILENAME = "timer-profile.json"
RESULT_FILENAME = "timer-profile-result.json"
EDIT_PLAN_FILENAME = "edit-plan.json"

MAX_DELAYS = 32
MAX_UNSCALED = 256
MAX_SCALE_DIVISOR = 100_000

TP_PROFILE_MALFORMED = "TP-PROFILE-MALFORMED"
TP_MODE_UNSUPPORTED = "TP-MODE-UNSUPPORTED"
TP_DUPLICATE_TARGET = "TP-DUPLICATE-TARGET"
TP_LITERAL_INVALID = "TP-LITERAL-INVALID"
TP_SCALE_INEXACT = "TP-SCALE-INEXACT"
TP_PRODUCTION_LITERAL_MISMATCH = "TP-PRODUCTION-LITERAL-MISMATCH"
TP_TARGET_UNSUPPORTED = "TP-TARGET-UNSUPPORTED"
TP_EDIT_REFUSED = "TP-EDIT-REFUSED"
TP_WRITE_UNAUTHORIZED = "TP-WRITE-UNAUTHORIZED"
TP_OUTPUT_UNAVAILABLE = "TP-OUTPUT-UNAVAILABLE"
TP_DELAY_UNNAMED = "TP-DELAY-UNNAMED"

MODULE_TIME_PARAMETER_TYPE = "Time"

_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_STOCK_DELAY_KEYS = {
    "name",
    "kind",
    "query",
    "symbol_handle",
    "parameter",
    "production_literal",
}
_MODULE_DELAY_KEYS = _STOCK_DELAY_KEYS | {"module_version"}
_UNSCALED_KEYS = {"symbol_handle", "parameter", "literal"}
#: Seconds, a time of day in seconds, or ticks: the forms with one reading.
_UNAMBIGUOUS_DURATION = re.compile(
    r"^(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+|[0-9]+(?::[0-9]+){1,2}(?:\.[0-9]+)?)[sS]$|^[0-9]+[tT]$"
)
_OBJECT = re.compile(r"^\[\n(.*?)^\]", re.DOTALL | re.MULTILINE)
_PARAM_SIG_TYPE = re.compile(r"^ParamSigType([1-9][0-9]*)=(.*)$", re.MULTILINE)


class TimerProfileError(AuthoringError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _malformed(message: str) -> TimerProfileError:
    return TimerProfileError(TP_PROFILE_MALFORMED, message)


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _malformed(f"{label} must be a positive integer")
    return value


def duration_ticks(literal: str, label: str) -> int:
    """Ticks (1/100 s) of one duration literal through the native encoder gate."""

    try:
        decoded = validate_duration_literal(literal)
    except ValueError as exc:
        raise TimerProfileError(
            TP_LITERAL_INVALID, f"{label} is not a duration literal: {exc}"
        ) from exc
    return int(decoded["ticks"])


def render_duration(ticks: int) -> str:
    """The one literal this module writes for ``ticks``: decimal seconds."""

    seconds = (Decimal(ticks) / Decimal(100)).normalize()
    text = format(seconds, "f")
    return f"{text}s"


@dataclass(frozen=True)
class TimerDelay:
    name: str
    kind: str
    query: str
    symbol_handle: int
    parameter: int
    production_literal: str
    module_version: str | None = None

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TimerDelay":
        try:
            value = _mapping(value, "timer delay")
            kind = value.get("kind")
            if kind == "stock-symbol-duration":
                _exact(value, _STOCK_DELAY_KEYS, "stock-symbol-duration delay")
                module_version = None
            elif kind == "module-duration":
                _exact(value, _MODULE_DELAY_KEYS, "module-duration delay")
                module_version = require_version(
                    value.get("module_version"), "module_version"
                )
            else:
                raise _malformed(f"delay kind must be one of {list(DELAY_KINDS)}")
            name = value.get("name")
            if not isinstance(name, str) or not _NAME.fullmatch(name):
                raise _malformed("delay name must be a lowercase token")
            return cls(
                name,
                kind,
                _bounded_latin1(value.get("query"), "delay query", maximum=512),
                _positive(value.get("symbol_handle"), "symbol_handle"),
                _positive(value.get("parameter"), "parameter"),
                _bounded_latin1(
                    value.get("production_literal"), "production_literal", maximum=128
                ),
                module_version,
            )
        except (AuthoringContractError, ValueError) as exc:
            if isinstance(exc, TimerProfileError):
                raise
            raise _malformed(str(exc)) from exc

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "query": self.query,
            "symbol_handle": self.symbol_handle,
            "parameter": self.parameter,
            "production_literal": self.production_literal,
        }
        if self.module_version is not None:
            document["module_version"] = self.module_version
        return document


@dataclass(frozen=True)
class UnscaledParameter:
    symbol_handle: int
    parameter: int
    literal: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "UnscaledParameter":
        value = _mapping(value, "unscaled parameter")
        _exact(value, _UNSCALED_KEYS, "unscaled parameter")
        return cls(
            _positive(value.get("symbol_handle"), "symbol_handle"),
            _positive(value.get("parameter"), "parameter"),
            _bounded_latin1(value.get("literal"), "unscaled literal", maximum=128),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol_handle": self.symbol_handle,
            "parameter": self.parameter,
            "literal": self.literal,
        }


@dataclass(frozen=True)
class TimerProfile:
    profile_id: str
    project_id: str
    expected_lock_sha256: str
    entrypoint: str
    expected_source_sha256: str
    scale_divisor: int
    delays: tuple[TimerDelay, ...]
    unscaled: tuple[UnscaledParameter, ...] = ()

    @property
    def sha256(self) -> str:
        return sha256(canonical_json(self.to_dict())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        document = {
            "schema_version": TIMER_PROFILE_SCHEMA,
            "profile_id": self.profile_id,
            "project_id": self.project_id,
            "expected_lock_sha256": self.expected_lock_sha256,
            "entrypoint": self.entrypoint,
            "expected_source_sha256": self.expected_source_sha256,
            "scale_divisor": self.scale_divisor,
            "delays": [delay.to_dict() for delay in self.delays],
        }
        if self.unscaled:
            document["unscaled"] = [item.to_dict() for item in self.unscaled]
        return document

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TimerProfile":
        try:
            value = _mapping(value, "timer profile")
            required = {
                "schema_version",
                "profile_id",
                "project_id",
                "expected_lock_sha256",
                "entrypoint",
                "expected_source_sha256",
                "scale_divisor",
                "delays",
            }
            _exact(
                value,
                required | ({"unscaled"} & set(value)),
                "timer profile",
            )
            if value.get("schema_version") != TIMER_PROFILE_SCHEMA:
                raise _malformed(f"schema_version must be {TIMER_PROFILE_SCHEMA}")
            divisor = value.get("scale_divisor")
            if (
                isinstance(divisor, bool)
                or not isinstance(divisor, int)
                or not 2 <= divisor <= MAX_SCALE_DIVISOR
            ):
                raise _malformed(
                    f"scale_divisor must be an integer from 2 through {MAX_SCALE_DIVISOR}"
                )
            raw_delays = value.get("delays")
            if not isinstance(raw_delays, list) or not 1 <= len(raw_delays) <= MAX_DELAYS:
                raise _malformed(f"delays must contain 1 through {MAX_DELAYS} entries")
            delays = tuple(TimerDelay.from_dict(item) for item in raw_delays)
            names = [delay.name for delay in delays]
            if len(names) != len(set(names)):
                raise TimerProfileError(TP_DUPLICATE_TARGET, "delay names must be unique")
            raw_unscaled = value.get("unscaled", [])
            if not isinstance(raw_unscaled, list) or (
                "unscaled" in value and not 1 <= len(raw_unscaled) <= MAX_UNSCALED
            ):
                raise _malformed(f"unscaled must contain 1 through {MAX_UNSCALED} entries")
            unscaled = tuple(UnscaledParameter.from_dict(item) for item in raw_unscaled)
            targets = [(delay.symbol_handle, delay.parameter) for delay in delays] + [
                (item.symbol_handle, item.parameter) for item in unscaled
            ]
            if len(targets) != len(set(targets)):
                raise TimerProfileError(
                    TP_DUPLICATE_TARGET,
                    "each symbol parameter may be named at most once, as a delay or "
                    "as unscaled",
                )
            return cls(
                require_identifier(value.get("profile_id"), "profile_id"),
                require_identifier(value.get("project_id"), "project_id"),
                require_digest(value.get("expected_lock_sha256"), "expected_lock_sha256"),
                _safe_entrypoint(value.get("entrypoint")),
                require_digest(
                    value.get("expected_source_sha256"), "expected_source_sha256"
                ),
                divisor,
                delays,
                unscaled,
            )
        except (AuthoringContractError, ValueError) as exc:
            if isinstance(exc, TimerProfileError):
                raise
            raise _malformed(str(exc)) from exc

    @classmethod
    def load(cls, value: "TimerProfile | str | Path | Mapping[str, Any]") -> "TimerProfile":
        if isinstance(value, TimerProfile):
            return value
        if isinstance(value, Mapping):
            return cls.from_dict(value)
        path = Path(value)
        if path.stat().st_size > 1024 * 1024:
            raise _malformed("timer profile exceeds 1 MiB")
        try:
            document = json.loads(path.read_bytes())
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise _malformed(f"timer profile is not valid JSON: {exc}") from exc
        return cls.from_dict(document)


@dataclass(frozen=True)
class TimerProfileOutcome:
    report: Mapping[str, Any]
    output: Path | None = None


def _scaled(delay: TimerDelay, divisor: int) -> dict[str, Any]:
    if not _UNAMBIGUOUS_DURATION.fullmatch(delay.production_literal):
        raise TimerProfileError(
            TP_LITERAL_INVALID,
            f"delay {delay.name}: production literal {delay.production_literal!r} is "
            "not in seconds (s) or ticks (t); d, h and bare forms are refused as "
            "ambiguous",
        )
    production_ticks = duration_ticks(
        delay.production_literal, f"delay {delay.name} production_literal"
    )
    if production_ticks <= 0:
        raise TimerProfileError(
            TP_LITERAL_INVALID, f"delay {delay.name}: production duration is zero"
        )
    if production_ticks % divisor:
        raise TimerProfileError(
            TP_SCALE_INEXACT,
            f"delay {delay.name}: {production_ticks} ticks is not divisible by "
            f"scale_divisor {divisor}",
        )
    test_ticks = production_ticks // divisor
    test_literal = render_duration(test_ticks)
    if duration_ticks(test_literal, f"delay {delay.name} test literal") != test_ticks:
        raise TimerProfileError(  # pragma: no cover - render/parse are inverses
            TP_SCALE_INEXACT, f"delay {delay.name}: scaled literal does not round-trip"
        )
    return {
        "production_ticks": production_ticks,
        "test_ticks": test_ticks,
        "test_literal": test_literal,
    }


def _stock_child(
    profile: TimerProfile,
    delay: TimerDelay,
    index: int,
    test_literal: str,
    *,
    store: AssetStore,
    loaded: Any,
    lock_sha256: str,
    source_sha256: str,
    semantic_sha256: str,
) -> EditPlanV10:
    try:
        resolution = StockSymbolCatalogResolver(store, loaded.context.lock).resolve(
            delay.query
        )
    except RuntimeError as exc:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED, f"delay {delay.name}: {exc}"
        ) from exc
    descriptor = resolution.descriptor
    entry = resolution.entry
    target = loaded.program.symbols.get(delay.symbol_handle)
    target_ir = next(
        (item for item in loaded.before_ir.symbols if item.handle == delay.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED, f"delay {delay.name}: target symbol is absent"
        )
    if target.smc != entry.code:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED,
            f"delay {delay.name}: target SmC={target.smc} is not {delay.query!r}",
        )
    matches = [item for item in entry.parameters if item.index == delay.parameter]
    if len(matches) != 1 or matches[0].domain != "duration-literal":
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED,
            f"delay {delay.name}: parameter {delay.parameter} is not a declared "
            "duration-literal parameter",
        )
    return EditPlanV10.from_dict(
        {
            "schema_version": "simplwin.program-edit/v10",
            "project_id": profile.project_id,
            "expected_lock_sha256": lock_sha256,
            "entrypoint": profile.entrypoint,
            "expected_source_sha256": source_sha256,
            "expected_semantic_ir_sha256": semantic_sha256,
            "operations": [
                {
                    "op": "edit-parameter-value",
                    "operation_id": f"scale-{delay.name}",
                    "stock_symbol": StockSymbolSelector(
                        query=delay.query,
                        version=descriptor.version,
                        expected_asset_id=descriptor.asset_id,
                        expected_sha256=descriptor.sha256,
                        expected_entry_digest=entry.entry_digest,
                        expected_shape_digest=entry.shape_digest,
                        code=entry.code,
                        encoder_profile=entry.encoder_profile,
                    ).to_dict(),
                    "symbol_handle": delay.symbol_handle,
                    "parent_handle": target.parent,
                    "expected_symbol_semantic_sha256": semantic_entity_sha256(
                        "symbol", target_ir.to_dict()
                    ),
                    "parameter": delay.parameter,
                    "cue": matches[0].cue,
                    "current_literal": delay.production_literal,
                    "new_literal": test_literal,
                }
            ],
        }
    )


def _module_child(
    profile: TimerProfile,
    delay: TimerDelay,
    index: int,
    test_literal: str,
    *,
    store: AssetStore,
    loaded: Any,
    lock_sha256: str,
    source_sha256: str,
    semantic_sha256: str,
) -> EditPlanV12:
    target = loaded.program.symbols.get(delay.symbol_handle)
    target_ir = next(
        (item for item in loaded.before_ir.symbols if item.handle == delay.symbol_handle),
        None,
    )
    if target is None or target_ir is None:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED, f"delay {delay.name}: target symbol is absent"
        )
    if target.smc != 155 or target.name != delay.query:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED,
            f"delay {delay.name}: target is not a {delay.query!r} module instance",
        )
    try:
        resolution = CatalogResolver(store, loaded.context.lock).resolve_module(
            delay.query, version=delay.module_version
        )
    except Exception as exc:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED, f"delay {delay.name}: {exc}"
        ) from exc
    interface = resolution.interface
    if interface is None or not 1 <= delay.parameter <= len(interface.parameters):
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED,
            f"delay {delay.name}: parameter {delay.parameter} is not declared by the "
            "locked module interface",
        )
    try:
        declared = module_parameter_types(store, resolution.descriptor).get(delay.parameter)
    except ValueError as exc:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED, f"delay {delay.name}: {exc}"
        ) from exc
    if declared != MODULE_TIME_PARAMETER_TYPE:
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED,
            f"delay {delay.name}: module parameter {delay.parameter} is declared "
            f"{declared!r}, not {MODULE_TIME_PARAMETER_TYPE!r}",
        )
    return EditPlanV12.from_dict(
        {
            "schema_version": "simplwin.program-edit/v12",
            "project_id": profile.project_id,
            "expected_lock_sha256": lock_sha256,
            "entrypoint": profile.entrypoint,
            "expected_source_sha256": source_sha256,
            "expected_semantic_ir_sha256": semantic_sha256,
            "operations": [
                {
                    "op": "edit-module-parameter-value",
                    "operation_id": f"scale-{delay.name}",
                    "module": ModuleSelector(
                        query=delay.query,
                        version=resolution.descriptor.version,
                        expected_asset_id=resolution.descriptor.asset_id,
                        expected_sha256=resolution.descriptor.sha256,
                        expected_interface_sha256=interface.interface_sha256,
                    ).to_dict(),
                    "symbol_handle": delay.symbol_handle,
                    "parent_handle": target.parent,
                    "expected_symbol_semantic_sha256": semantic_entity_sha256(
                        "symbol", target_ir.to_dict()
                    ),
                    "parameter": delay.parameter,
                    "cue": interface.parameters[delay.parameter - 1],
                    "domain": "text-literal",
                    "current_literal": delay.production_literal,
                    "new_value": {
                        "mode": "literal",
                        "literal": test_literal,
                        "bytes_hex": None,
                    },
                }
            ],
        }
    )


def module_parameter_types(store: AssetStore, descriptor: Any) -> dict[int, str]:
    """Read declared module parameter types only when the locked source has one unambiguous Symbol object."""

    name = PurePosixPath(descriptor.logical_path).name
    suffix = PurePosixPath(name).suffix.lower()
    if suffix not in {".umc", ".cmc"}:
        raise ValueError(f"a {suffix or 'suffixless'} module declares no parameter types")
    raw = store.blob_path(descriptor.sha256).read_bytes()
    if sha256(raw).hexdigest() != descriptor.sha256:
        raise ValueError("the locked module bytes do not match their digest")
    payload = plaintext_region(raw) if expects_plaintext_logic(suffix) else raw
    text = payload.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
    symbols = [
        body for body in _OBJECT.findall(text) if body.startswith("ObjTp=Symbol\n")
    ]
    if len(symbols) != 1:
        raise ValueError(f"module carries {len(symbols)} Symbol objects, not one")
    types: dict[int, str] = {}
    for index, value in _PARAM_SIG_TYPE.findall(symbols[0]):
        if int(index) in types:
            raise ValueError(f"module types parameter {index} more than once")
        types[int(index)] = value.strip()
    return types


def _module_types(
    store: AssetStore, lock: Any, symbol: Any, cache: dict[str, dict[int, str] | None]
) -> dict[int, str] | None:
    if symbol.name not in cache:
        try:
            resolution = CatalogResolver(store, lock).resolve_module(symbol.name)
            cache[symbol.name] = module_parameter_types(store, resolution.descriptor)
        except Exception:  # an unresolvable module is typed by its literals alone
            cache[symbol.name] = None
    return cache[symbol.name]


def _stock_durations(
    store: AssetStore, lock: Any, code: int, cache: dict[int, frozenset[int] | None]
) -> frozenset[int] | None:
    if code not in cache:
        try:
            entry = StockSymbolCatalogResolver(store, lock).resolve_by_code(code).entry
            cache[code] = frozenset(
                item.index
                for item in entry.parameters
                if getattr(item, "domain", None) == "duration-literal"
            )
        except StockSymbolCatalogError:
            cache[code] = None
    return cache[code]


def duration_inventory(
    profile: TimerProfile, program: Any, *, store: AssetStore, lock: Any
) -> list[dict[str, Any]]:
    """Distinguish declared durations from parameters recognized by their literal alone."""

    named = {(delay.symbol_handle, delay.parameter): delay.name for delay in profile.delays}
    unscaled = {(item.symbol_handle, item.parameter): item for item in profile.unscaled}
    stock: dict[int, frozenset[int] | None] = {}
    modules: dict[str, dict[int, str] | None] = {}
    inventory: list[dict[str, Any]] = []
    for handle in sorted(program.symbols):
        symbol = program.symbols[handle]
        if symbol.smc == 155:
            types = _module_types(store, lock, symbol, modules) or {}
            declared = {
                index for index, kind in types.items() if kind == MODULE_TIME_PARAMETER_TYPE
            }
            basis = "module-time-parameter"
        else:
            declared = _stock_durations(store, lock, symbol.smc, stock) or frozenset()
            basis = "stock-duration-literal"
        for parameter in sorted(symbol.params):
            literal = symbol.params[parameter]
            if parameter in declared:
                why = basis
            elif _UNAMBIGUOUS_DURATION.fullmatch(literal):
                why = "duration-literal-form"
            else:
                continue
            key = (handle, parameter)
            entry = {
                "symbol_handle": handle,
                "parameter": parameter,
                "literal": literal,
                "basis": why,
            }
            if key in named:
                entry["disposition"] = "scaled"
                entry["delay"] = named[key]
            elif key in unscaled:
                entry["disposition"] = "unscaled"
            else:
                raise TimerProfileError(
                    TP_DELAY_UNNAMED,
                    f"symbol {handle} parameter {parameter} ({literal!r}, {why}) is a "
                    "duration the profile neither names as a delay nor declares unscaled",
                )
            inventory.append(entry)
    found = {(item["symbol_handle"], item["parameter"]) for item in inventory}
    for key, item in unscaled.items():
        if key not in found:
            raise TimerProfileError(
                TP_DELAY_UNNAMED,
                f"unscaled symbol {key[0]} parameter {key[1]} is not a duration "
                "parameter of the program",
            )
        current = program.symbols[key[0]].params.get(key[1])
        if current != item.literal:
            raise TimerProfileError(
                TP_PRODUCTION_LITERAL_MISMATCH,
                f"unscaled symbol {key[0]} parameter {key[1]}: source carries "
                f"{current!r}, not the declared {item.literal!r}",
            )
    return inventory


def _check_production_literals(profile: TimerProfile, program: Any) -> None:
    for delay in profile.delays:
        target = program.symbols.get(delay.symbol_handle)
        current = None if target is None else target.params.get(delay.parameter)
        if current != delay.production_literal:
            raise TimerProfileError(
                TP_PRODUCTION_LITERAL_MISMATCH,
                f"delay {delay.name}: source carries {current!r}, not the declared "
                f"production literal {delay.production_literal!r}",
            )


def _lower(
    profile: TimerProfile,
    loaded: Any,
    scaled: list[dict[str, Any]],
) -> EditPlanV10 | EditPlanV12 | EditPlanV6:
    context = loaded.context
    store = loaded.store
    children: list[Any] = []
    steps: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="simplwin-timer-profile-") as raw:
        root = Path(raw)
        manifest_path = root / "simplwin.project.json"
        lock_path = root / "simplwin.lock.json"
        source_path = root.joinpath(*PurePosixPath(profile.entrypoint).parts)
        source_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_bytes(canonical_json(context.manifest.to_dict()))
        lock_path.write_bytes(canonical_json(context.lock.to_dict()))
        source_path.write_bytes(loaded.source_bytes)

        current = loaded
        lock_sha256 = profile.expected_lock_sha256
        source_sha256 = profile.expected_source_sha256
        semantic_sha256 = loaded.before_ir.model_sha256
        for index, (delay, values) in enumerate(zip(profile.delays, scaled)):
            build = _stock_child if delay.kind == "stock-symbol-duration" else _module_child
            child = build(
                profile,
                delay,
                index,
                values["test_literal"],
                store=store,
                loaded=current,
                lock_sha256=lock_sha256,
                source_sha256=source_sha256,
                semantic_sha256=semantic_sha256,
            )
            advance = advance_primitive_step(
                root,
                manifest_path,
                lock_path,
                source_path,
                store,
                context,
                child,
                label=f"delay {delay.name}",
            )
            children.append(child)
            steps.append(
                {
                    "step_id": f"scale-{delay.name}",
                    "depends_on": [] if index == 0 else [steps[-1]["step_id"]],
                    "edit_plan": child.to_dict(),
                    "expected_after_source_sha256": advance.after_source_sha256,
                    "expected_after_semantic_ir_sha256": advance.after_semantic_ir_sha256,
                }
            )
            lock_sha256 = advance.next_lock.sha256
            source_sha256 = advance.after_source_sha256
            semantic_sha256 = advance.after_semantic_ir_sha256
            current = _load_locked_source(
                manifest_path,
                lock_path,
                store.root,
                project_id=profile.project_id,
                entrypoint=profile.entrypoint,
                expected_lock_sha256=lock_sha256,
                expected_source_sha256=source_sha256,
                expected_semantic_ir_sha256=semantic_sha256,
                project_root=root,
            )
    if len(children) == 1:
        return children[0]
    return EditPlanV6.from_dict(
        {
            "schema_version": "simplwin.program-edit/v6",
            "project_id": profile.project_id,
            "expected_lock_sha256": profile.expected_lock_sha256,
            "entrypoint": profile.entrypoint,
            "expected_source_sha256": profile.expected_source_sha256,
            "expected_semantic_ir_sha256": loaded.before_ir.model_sha256,
            "steps": steps,
        }
    )


@dataclass(frozen=True)
class _Marked:
    source: bytes
    sha256: str
    semantic_ir_sha256: str
    system_name: str


@dataclass(frozen=True)
class _Prepared:
    profile: TimerProfile
    mode: str
    loaded: Any
    delays: list[dict[str, Any]]
    plan: Any | None
    candidate: Any | None
    marked: _Marked | None = None
    inventory: tuple[dict[str, Any], ...] = ()


def _semantic_ir(source: bytes, entrypoint: str) -> SemanticProgramIR:
    with tempfile.TemporaryDirectory(prefix="simplwin-timer-mark-") as raw:
        path = Path(raw) / PurePosixPath(entrypoint).name
        path.write_bytes(source)
        document = RawDocument.parse(path)
        if document.to_bytes() != source:
            raise TimerProfileError(
                TP_EDIT_REFUSED, "the marked source failed byte-faithful reparse"
            )
        try:
            return SemanticProgramIR.from_program(Program.from_raw(document, path=entrypoint))
        except SemanticIRError as exc:
            raise TimerProfileError(TP_EDIT_REFUSED, f"marked source: {exc}") from exc


def _without_client_name(ir: SemanticProgramIR) -> dict[str, Any]:
    """The IR with the header's CltNm, and the digests that cover it, left out."""

    document = ir.to_dict()
    for key in ("source_sha256", "model_sha256"):
        document.pop(key)
    document["header"] = [pair for pair in document["header"] if pair["key"] != "CltNm"]
    document["records"] = [
        {
            **record,
            "record_sha256": None,
            **{
                key: [field for field in record[key] if field != "CltNm"]
                for key in ("represented_fields", "opaque_fields", "duplicate_fields")
            },
        }
        if record["object_type"] == "Hd"
        else record
        for record in document["records"]
    ]
    return document


def _mark(profile: TimerProfile, candidate: Any) -> _Marked:
    """Stamp the reserved System Name, proving the header field is all that moved."""

    system_name = timer_test_system_name(profile.sha256)
    try:
        source = mark_test_source(candidate.candidate_source, system_name)
    except ValueError as exc:
        raise TimerProfileError(TP_EDIT_REFUSED, f"cannot mark the test source: {exc}") from exc
    marked_ir = _semantic_ir(source, profile.entrypoint)
    if _without_client_name(
        _semantic_ir(candidate.candidate_source, profile.entrypoint)
    ) != _without_client_name(marked_ir):
        raise TimerProfileError(
            TP_EDIT_REFUSED, "marking the test source changed more than its CltNm"
        )
    if source_timer_profile(source) != {"test_build": True, "system_name": system_name}:
        raise TimerProfileError(  # pragma: no cover - mark/read are inverses
            TP_EDIT_REFUSED, "the marked source does not read back as a test build"
        )
    return _Marked(source, sha256(source).hexdigest(), marked_ir.model_sha256, system_name)


def _prepare(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    profile_value: Any,
    *,
    mode: str,
    project_root: str | Path | None,
) -> _Prepared:
    if mode not in TIMER_PROFILE_MODES:
        raise TimerProfileError(
            TP_MODE_UNSUPPORTED, f"mode must be one of {list(TIMER_PROFILE_MODES)}"
        )
    profile = TimerProfile.load(profile_value)
    loaded = _load_locked_source(
        manifest_path,
        lock_path,
        asset_store,
        project_id=profile.project_id,
        entrypoint=profile.entrypoint,
        expected_lock_sha256=profile.expected_lock_sha256,
        expected_source_sha256=profile.expected_source_sha256,
        expected_semantic_ir_sha256=None,
        project_root=project_root,
    )
    if (
        lock_timer_profile(loaded.context.lock, store=loaded.store) is not None
        or _source_marker(loaded.source_bytes) is not None
    ):
        raise TimerProfileError(
            TP_TARGET_UNSUPPORTED,
            "the pinned project is already a timer-profile test build",
        )
    _check_production_literals(profile, loaded.program)
    scaled = [_scaled(delay, profile.scale_divisor) for delay in profile.delays]
    delays = [
        {
            **delay.to_dict(),
            "production_ticks": values["production_ticks"],
            "test_ticks": values["test_ticks"],
            "test_literal": values["test_literal"],
        }
        for delay, values in zip(profile.delays, scaled)
    ]
    if mode == "off":
        return _Prepared(
            profile, mode, loaded, delays, None, None, inventory=_inventory(profile, loaded)
        )
    try:
        plan = _lower(profile, loaded, scaled)
        candidate = _prepare_candidate(
            manifest_path,
            lock_path,
            asset_store,
            plan,
            project_root=project_root,
            native_build=False,
            allow_composite=True,
        )
    except TimerProfileError:
        raise
    except (AuthoringError, AuthoringContractError, ValueError) as exc:
        raise TimerProfileError(TP_EDIT_REFUSED, str(exc)) from exc
    inventory = _inventory(profile, loaded)
    return _Prepared(
        profile, mode, loaded, delays, plan, candidate, _mark(profile, candidate), inventory
    )


def _inventory(profile: TimerProfile, loaded: Any) -> tuple[dict[str, Any], ...]:
    return tuple(
        duration_inventory(profile, loaded.program, store=loaded.store, lock=loaded.context.lock)
    )


def _source_marker(source: bytes) -> dict[str, Any] | None:
    try:
        return source_timer_profile(source)
    except ValueError as exc:
        raise TimerProfileError(TP_TARGET_UNSUPPORTED, str(exc)) from exc


def _production_identity(prepared: _Prepared) -> dict[str, Any]:
    lock = prepared.loaded.context.lock
    return {
        "project_id": lock.project_id,
        "project_sha256": lock.project_sha256,
        "lock_sha256": lock.sha256,
        "entrypoint": prepared.profile.entrypoint,
        "source_sha256": prepared.profile.expected_source_sha256,
    }


def _test_identity(prepared: _Prepared) -> dict[str, Any]:
    marked = prepared.marked
    return {
        "source_sha256": marked.sha256,
        "semantic_ir_sha256": marked.semantic_ir_sha256,
        "system_name": marked.system_name,
        "scaled_source_sha256": prepared.candidate.proposed_sha256,
    }


def _attestation(prepared: _Prepared) -> dict[str, Any]:
    return {
        "schema_version": TIMER_PROFILE_ATTESTATION_SCHEMA,
        "test_build": True,
        "production_eligible": False,
        "profile_id": prepared.profile.profile_id,
        "profile_sha256": prepared.profile.sha256,
        "scale_divisor": prepared.profile.scale_divisor,
        "production": _production_identity(prepared),
        "test": _test_identity(prepared),
        "edit_plan": {
            "schema_version": prepared.plan.to_dict()["schema_version"],
            "sha256": prepared.plan.sha256,
        },
        "delays": prepared.delays,
        "unscaled": [item.to_dict() for item in prepared.profile.unscaled],
    }


def _report(
    prepared: _Prepared, *, published: bool, output_name: str | None
) -> dict[str, Any]:
    test = prepared.mode == "test"
    report: dict[str, Any] = {
        "schema_version": TIMER_PROFILE_RESULT_SCHEMA,
        "success": True,
        "mode": prepared.mode,
        "profile": {
            "profile_id": prepared.profile.profile_id,
            "sha256": prepared.profile.sha256,
            "scale_divisor": prepared.profile.scale_divisor,
        },
        "production": _production_identity(prepared),
        "delays": prepared.delays,
        "duration_parameters": list(prepared.inventory),
        "test_build": test,
        "production_eligible": not test,
        "edit_plan": None,
        "candidate": None,
        "attestation": None,
        "publication": {
            "performed": published,
            "root_name": output_name,
            "existing_source_modified": False,
        },
    }
    if test:
        attestation = _attestation(prepared)
        report["edit_plan"] = {
            "schema_version": prepared.plan.to_dict()["schema_version"],
            "sha256": prepared.plan.sha256,
        }
        report["candidate"] = {
            **_test_identity(prepared),
            "operations": len(prepared.delays),
            "native_build": "deferred",
        }
        report["attestation"] = {
            "schema_version": TIMER_PROFILE_ATTESTATION_SCHEMA,
            "sha256": sha256(canonical_json(attestation)).hexdigest(),
            "snapshot_role": TIMER_PROFILE_SNAPSHOT_ROLE,
        }
    return report


def plan_timer_profile(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    profile: Any,
    *,
    mode: str,
    project_root: str | Path | None = None,
) -> TimerProfileOutcome:
    """Validate a profile against its locked project and describe it. No writes."""

    prepared = _prepare(
        manifest_path,
        lock_path,
        asset_store,
        profile,
        mode=mode,
        project_root=project_root,
    )
    report = _report(prepared, published=False, output_name=None)
    if prepared.plan is not None:
        report["emitted_plan"] = prepared.plan.to_dict()
    return TimerProfileOutcome(report)


def _import_attestation(
    store: AssetStore, prepared: _Prepared, attestation_bytes: bytes
) -> AssetRef:
    project_id = prepared.profile.project_id
    version = f"a-{sha256(attestation_bytes).hexdigest()[:24]}"
    asset_id = f"{project_id}{TIMER_PROFILE_ASSET_SUFFIX}"
    try:
        descriptor = store.get_asset(asset_id, version)
    except AssetNotFoundError:
        descriptor = None
    if descriptor is None:
        descriptor = _import_attestation_bytes(store, asset_id, version, attestation_bytes)
    elif descriptor.sha256 != sha256(attestation_bytes).hexdigest():
        raise TimerProfileError(
            TP_EDIT_REFUSED, "the store holds a different attestation at this identity"
        )
    reference = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
    store.create_snapshot(
        AssetSnapshot(
            f"{project_id}/timer-profile",
            version,
            (reference,),
            state="validated",
            created_utc=prepared.loaded.context.lock.created_utc,
        )
    )
    return reference


def _import_attestation_bytes(
    store: AssetStore, asset_id: str, version: str, attestation_bytes: bytes
) -> Any:
    with tempfile.TemporaryDirectory(prefix="simplwin-timer-attestation-") as raw:
        source = Path(raw) / ATTESTATION_FILENAME
        source.write_bytes(attestation_bytes)
        return store.import_file(
            source,
            asset_id=asset_id,
            version=version,
            kind=TIMER_PROFILE_ASSET_KIND,
            logical_path=TIMER_PROFILE_LOGICAL_PATH,
            source_uri="simplwin://timer-profile",
            license_class="organization-licensed",
            distribution="full-mirror",
            media_type="application/json",
        )


def _test_manifest(prepared: _Prepared, reference: AssetRef) -> ProjectManifest:
    document = prepared.loaded.context.manifest.to_dict()
    document["asset_snapshots"] = [
        *document["asset_snapshots"],
        {
            "role": TIMER_PROFILE_SNAPSHOT_ROLE,
            "snapshot_id": f"{prepared.profile.project_id}/timer-profile",
            "version": reference.version,
        },
    ]
    try:
        return ProjectManifest.from_dict(document)
    except ValueError as exc:
        raise TimerProfileError(TP_EDIT_REFUSED, f"test manifest is invalid: {exc}") from exc


def apply_timer_profile(
    manifest_path: str | Path,
    lock_path: str | Path,
    asset_store: str | Path,
    profile: Any,
    output: str | Path,
    *,
    mode: str,
    project_root: str | Path | None = None,
    authorize_write: bool = False,
) -> TimerProfileOutcome:
    """Publish one new project root for ``mode``, or refuse having written none."""

    if not authorize_write:
        raise TimerProfileError(
            TP_WRITE_UNAUTHORIZED, "publishing a timer-profile root requires authorize_write"
        )
    try:
        destination = _new_output_path(output, "output must be a new directory inside an existing non-symlink directory")
    except AuthoringError as exc:
        raise TimerProfileError(TP_OUTPUT_UNAVAILABLE, str(exc)) from exc
    parent = destination.parent
    prepared = _prepare(
        manifest_path,
        lock_path,
        asset_store,
        profile,
        mode=mode,
        project_root=project_root,
    )
    context = prepared.loaded.context
    # Test mode needs a writable asset store to publish its attestation.
    store = AssetStore(
        asset_store,
        read_only=False if mode == "test" and store_is_physically_writable(asset_store) else None,
    )
    entrypoint_parts = PurePosixPath(prepared.profile.entrypoint).parts
    report = _report(prepared, published=True, output_name=destination.name)

    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.", dir=parent))
    try:
        if mode == "off":
            manifest_bytes = Path(manifest_path).expanduser().read_bytes()
            lock_bytes = Path(lock_path).expanduser().read_bytes()
            source_bytes = prepared.loaded.source_bytes
            if ProjectLock.load(lock_path).sha256 != context.lock.sha256:
                raise TimerProfileError(
                    TP_EDIT_REFUSED, "production lock changed during planning"
                )
        else:
            attestation = _attestation(prepared)
            attestation_bytes = canonical_json(attestation)
            reference = _import_attestation(store, prepared, attestation_bytes)
            manifest = _test_manifest(prepared, reference)
            manifest_bytes = canonical_json(manifest.to_dict())
            source_bytes = prepared.marked.source
            _write_staged(staging, entrypoint_parts, source_bytes)
            try:
                test_lock = replace(
                    ProjectResolver(store).resolve(manifest, project_root=staging),
                    created_utc=context.lock.created_utc,
                )
            except ValueError as exc:
                raise TimerProfileError(
                    TP_EDIT_REFUSED, f"test lock resolution failed: {exc}"
                ) from exc
            if test_lock.source_digests.get(prepared.profile.entrypoint) != (
                prepared.marked.sha256
            ):
                raise TimerProfileError(
                    TP_EDIT_REFUSED, "the test lock does not bind the scaled source"
                )
            lock_bytes = canonical_json(test_lock.to_dict())
            _write_staged(staging, (ATTESTATION_FILENAME,), attestation_bytes)
            _write_staged(
                staging, (EDIT_PLAN_FILENAME,), canonical_json(prepared.plan.to_dict())
            )
            report["candidate"]["lock_sha256"] = test_lock.sha256
            report["candidate"]["project_sha256"] = test_lock.project_sha256
            report["attestation"]["asset"] = reference.to_dict()
        _write_staged(staging, ("simplwin.project.json",), manifest_bytes)
        _write_staged(staging, ("simplwin.lock.json",), lock_bytes)
        _write_staged(staging, entrypoint_parts, source_bytes)
        _write_staged(staging, (RESULT_FILENAME,), canonical_json(report))
        _fsync_staged_tree(staging)
        _finalize_publish(staging, destination)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    _fsync_directory(parent)
    return TimerProfileOutcome(report, destination)


__all__ = [
    "DELAY_KINDS",
    "TIMER_PROFILE_ASSET_KIND",
    "TIMER_PROFILE_ATTESTATION_SCHEMA",
    "TIMER_PROFILE_MODES",
    "TIMER_PROFILE_RESULT_SCHEMA",
    "TIMER_PROFILE_SCHEMA",
    "TIMER_PROFILE_SNAPSHOT_ROLE",
    "TimerDelay",
    "TimerProfile",
    "TimerProfileError",
    "TimerProfileOutcome",
    "apply_timer_profile",
    "duration_ticks",
    "lock_timer_profile",
    "plan_timer_profile",
    "render_duration",
]
