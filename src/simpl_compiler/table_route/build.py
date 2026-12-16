from __future__ import annotations

import gc
import re
import struct
import threading
import zlib
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from simplwin_project.ide_archive import Preferences

from . import admission, classes, files, firmware, relocation
from . import splus_assemblies as assemblies
from . import splus_reuse
from . import image as imaging
from .blocks import Block
from .devices import UNCONVERTED_PARENT, device_instances, resolve_drivers
from .emit import PROBLEM_SERIAL_HELPER, PROBLEM_SERIAL_PORT, Unresolved, selected_method
from .flatten import (
    CLASS_KEY,
    Call,
    SELF_DESCRIBING_CLASS,
    FlattenError,
    HierarchyError,
    ModuleFinder,
    _logic_roots,
    document_from_blocks,
    document_from_bytes,
    flatten,
    tree_scoped,
)
from .tables import TableSet

ROUTE_ID = "table-route/v1"
LEDGER_SCHEMA = "simpl-compiler.table-route-closure/v1"
RESULT_SCHEMA = "simpl-compiler.table-route-result/v1"
_CLOCK = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4}) (\d{1,2}):(\d{2}) (AM|PM)$")
_LEDGER_DOMAIN = b"simplwin.table-route-ledger/v1"

CLOCK_UNREADABLE = "clock-unreadable"
SOURCE_UNREADABLE = "source-unreadable"
MODULE_MISSING = "module-missing"
MODULE_UNUSABLE = "module-unusable"
MODULE_NESTING = "module-nesting-too-deep"
COMPILED_MODULE = "compiled-module"
IMAGE_UNBUILT = "image-unbuilt"
TABLE_ROLE_MISSING = "table-role-missing"
DEVICE_VALUE = "device-value-underived"
DEVICE_RELOCATION = relocation.PROBLEM
DEVICE_VALUE_CODES = frozenset({
    DEVICE_VALUE, DEVICE_RELOCATION, UNCONVERTED_PARENT, PROBLEM_SERIAL_PORT, PROBLEM_SERIAL_HELPER,
})

# Definition keys that select a method in each table.
INPUT_METHOD_KEY = "CompilerInput"
OUTPUT_METHOD_KEY = "CompilerOutput"
PARAMETER_METHOD_KEY = "CompilerParamCode"


class TableRouteRefused(ValueError):
    def __init__(self, refusals: list[admission.Refusal]) -> None:
        self.refusals = refusals
        counts = Counter()
        for item in refusals:
            counts[item.code] += item.count
        self.report = {
            "schema_version": RESULT_SCHEMA,
            "success": False,
            "code": "table_route_refused",
            "route": ROUTE_ID,
            "fallback": "none",
            "finding_counts": dict(sorted(counts.items())),
            "findings": [item.to_dict() for item in refusals],
        }
        super().__init__(f"program is outside the table route: {self.report['finding_counts']}")


@dataclass(frozen=True)
class SplusSupply:
    runtime: tuple[assemblies.RuntimeFile, ...] = ()
    containers: dict[str, bytes] | None = None
    # The project's compiled-output folder, read only; ``None`` translates every compiled module.
    project_work: Path | None = None
    # The include-archive stamp of the runtime set; empty keeps the table set's and reuses no module.
    include_stamp: str = ""
    program_directory: str = ""
    source_directories: dict[Path, str] = field(default_factory=dict)
    source_copies: dict[str, Path] = field(default_factory=dict)
    stock: dict[str, splus_reuse.StockMember] = field(default_factory=dict)
    load_hosts: assemblies.HostLoader | None = None


@dataclass(frozen=True)
class TableRouteResult:
    artifacts: dict[str, bytes]
    report: dict


def parse_clock(text: str) -> datetime | None:
    match = _CLOCK.match(text)
    if match is None:
        return None
    month, day, year, hour, minute, half = match.groups()
    try:
        return datetime(int(year), int(month), int(day), int(hour) % 12 + (12 if half == "PM" else 0), int(minute))
    except ValueError:
        return None


_PAUSE_LOCK = threading.Lock()
_pauses = 0
_resume = False


@contextmanager
def _collection_paused():
    """Hold the cyclic collector off while a route builds, resuming it when the last build in the process returns.

    A build allocates millions of objects that it keeps until it returns and that form almost no cycles, so the
    collector's passes during it free next to nothing.
    """

    global _pauses, _resume
    with _PAUSE_LOCK:
        if _pauses == 0:
            _resume = gc.isenabled()
            gc.disable()
        _pauses += 1
    try:
        yield
    finally:
        with _PAUSE_LOCK:
            _pauses -= 1
            if _pauses == 0 and _resume:
                gc.enable()


@_collection_paused()
def build(
    source: Path,
    source_bytes: bytes | list[Block],
    module_dirs: list[Path],
    table_set: TableSet,
    *,
    compiled_on: str,
    event_sched_bit_mask: int | None,
    source_identity: str,
    splus: SplusSupply | None = None,
    source_archive: bytes | None = None,
    preferences: Preferences = Preferences(),
    auto_update: bool = False,
    installed_database_stamps: bool = False,
    crosspoint_inputs: tuple[dict[str, str], dict[str, str]] | None = None,
    module_steps=None,
) -> TableRouteResult:
    """Carry the caller's source archive verbatim when supplied."""

    refusals: list[admission.Refusal] = []
    moment = parse_clock(compiled_on)
    if moment is None or moment.year < 1980:
        refusals.append(admission.refusal(CLOCK_UNREADABLE, ["compiled_on"]))
    if table_set.converter_sig and preferences.sig_to_lpz:
        refusals.append(admission.refusal("duplicate-lpz-signature-options", ["SigToLpz", "NoSigFileInLPZ"]))
    try:
        document = (document_from_blocks(source, source_bytes) if isinstance(source_bytes, list)
                    else document_from_bytes(source, source_bytes))
    except HierarchyError as error:
        raise TableRouteRefused(refusals + [admission.refusal(error.code, [str(error.handle)])])
    except (OSError, ValueError) as error:
        raise TableRouteRefused(refusals + [admission.refusal(SOURCE_UNREADABLE, [type(error).__name__])])
    library, tables = table_set.library, table_set.tables
    environment = firmware.rack_environment(document, tables.io)
    if environment is not None:
        compiler = environment.get("CompilerType")
        generation = environment.get("CompilerRackType")
        if (compiler is not None and compiler != "3") or (compiler is None and generation in {"0", "4", "5"}):
            raise TableRouteRefused(refusals + [admission.refusal("target-compiler-class-unsupported", [compiler or generation])])
    update_manifest = None
    if auto_update:
        from .auto_update import manifest

        try:
            update_manifest = manifest(document, tables.io)
        except ValueError as error:
            raise TableRouteRefused([admission.refusal("auto-update-manifest-unclassified", [str(error)])]) from error
    try:
        finder = ModuleFinder(module_dirs, series=firmware.splus_series(document, tables.io))
        rack = tables.io.devices.get(document.header.number("CnC", -1)) if tables.io and document.header else None
        flat = flatten(document, library, finder, rack_class=rack.number("RackClass") if rack else 0)
        refusals += structural_refusals(document, flat, library, compiled_supported=splus is not None, devices_supported=True)
    except HierarchyError as error:
        raise TableRouteRefused(refusals + [admission.refusal(error.code, [str(error.handle)])])
    except FlattenError:
        raise TableRouteRefused(
            refusals
            + structural_refusals(document, None, library, devices_supported=True)
            + [admission.refusal(MODULE_NESTING, ["depth"])]
        )
    if refusals:
        raise TableRouteRefused(refusals)
    outputs = None
    measured_links = {}
    # The image places each module's stored data after the claims before it, so every claim is settled first.
    if splus is not None and any(instance.compiled for instance in flat.instances):
        if finder.series not in (3, 4):
            raise TableRouteRefused([admission.refusal(
                "splus-target-unknown", ["rack"],
                "The locked device table must identify a 3-Series or 4-Series control system to build SIMPL+.",
            )])
        outputs = (
            splus_reuse.ProjectOutputs(splus.project_work, splus.include_stamp, splus.program_directory, splus.source_directories, splus.source_copies, splus.stock)
            if splus.project_work is not None else None
        )
        unsettled = assemblies.settle_storage(flat, finder, splus.runtime, splus.containers or {}, outputs, measured_links, module_steps, splus.load_hosts)
        if unsettled:
            raise TableRouteRefused(unsettled)

    versions = table_set.versions if installed_database_stamps else files.stated_databases(table_set.versions, document)
    if splus is not None and splus.include_stamp:
        versions = replace(versions, include_dat=splus.include_stamp)
    run = files.Compilation(source_identity, moment, event_sched_bit_mask, source_name=source.name, compiled_text=compiled_on)
    device_symbols = device_instances(document, library, tables.io, set(_logic_roots(document, library)), table_set.given_names)
    selected_inputs = {}

    def read_driver(name):
        data = _read(finder.find(name))
        if data is not None:
            selected_inputs[input_identity(name)] = sha256(data).hexdigest()
        return data

    drivers, causes = resolve_drivers(document, device_symbols, library, read_driver)
    if causes:
        raise TableRouteRefused(_group(causes))
    try:
        built = imaging.build_image(
            flat,
            library,
            tables,
            header_text=files.header_text(document, versions, run, files.target_rack(document)),
            devices=device_symbols,
            drivers=drivers,
        )
    except (KeyError, ValueError, OverflowError, struct.error) as error:
        raise TableRouteRefused([admission.refusal(IMAGE_UNBUILT, [type(error).__name__])])
    local_scopes = {signal[1] for signal in built.numbers if signal[0] == "local" and tree_scoped(signal[1], flat.tree_names)}
    if local_scopes:
        refusals.append(admission.refusal(admission.TREE_NAME_IN_SIGNALS, sorted(local_scopes)))
    problems: dict[str, list[str]] = {}
    names_by_cause: dict[str, set[str]] = {}
    bacnet_roots = []
    for item in built.items:
        definition = item.instance.definition
        if definition is not None:
            if definition.number("IsRoomViewSymbolToCompiler"):
                problems.setdefault("roomview-rvi-unsupported", []).append(item.record.path)
            if definition.number("IsBacnetSymbolToCompiler"):
                bacnet_roots.append(item.instance)
        reasons = list(item.record.problems)
        reasons += [entry.reason for entry in item.record.fields if isinstance(entry, Unresolved)]
        for problem in reasons:
            code, _, detail = problem.partition(": ")
            if item.instance.device is not None and code not in DEVICE_VALUE_CODES and code != imaging.EXTENDED_IR_UNPROVEN:
                code, detail = DEVICE_VALUE, problem
            problems.setdefault(code, []).append(detail)
            names = names_by_cause.setdefault(code, set())
            if definition is not None and definition.get("Name"):
                names.add(definition.get("Name"))
            if detail:
                names.add(detail.rsplit(": ", 1)[-1])
    if bacnet_roots:
        root = bacnet_roots[0]
        device_handle = root.block.get("DvH")
        if (len(bacnet_roots) != 1 or root.device is None or not root.device.coded or not device_handle
                or root.definition.number("BacnetObectType") != 1
                or root.block.number("mP") or root.block.number("mC")
                or document.children(root.block.number("H"))
                or any(block.get("PrH") == device_handle for block in document.devices)):
            problems["bacnet-configuration-unsupported"] = [instance.path for instance in bacnet_roots]
    for code, details in problems.items():
        refusals.append(admission.refusal(code, details, details=tuple(sorted(names_by_cause.get(code, ())))))
    if refusals:
        raise TableRouteRefused(refusals)
    inputs = None
    if any(instance.compiled for instance in flat.instances):
        try:
            inputs = assemblies.build_inputs(flat, finder, splus.runtime, splus.containers or {}, outputs, measured_links, module_steps, splus.load_hosts)
        except assemblies.SplusRefused as error:
            raise TableRouteRefused(error.refusals)
    try:
        program = files.build_program_files(
            document,
            flat,
            library,
            tables,
            versions,
            run,
            source.stem,
            built=built,
            splus=inputs,
            devices=device_symbols,
            source_archive=source_archive,
            converter_sig=table_set.converter_sig,
            caller_sig=preferences.sig_to_lpz,
            generate_hash=preferences.generate_hash,
            empty_bacnet=bool(bacnet_roots),
        )
    except imaging.ImageBuildError as error:
        raise TableRouteRefused([admission.refusal(IMAGE_UNBUILT, [str(error)])])
    artifacts = {name: data for name, data in program.members.items()}
    if crosspoint_inputs is not None and preferences.crosspoint_file:
        from .crosspoints import listing

        try:
            diagnostic = listing(flat.instances, library, source_identity, *crosspoint_inputs)
        except (ValueError, UnicodeError) as error:
            raise TableRouteRefused([admission.refusal("crosspoint-listing-unclassified", [str(error)])]) from error
        if diagnostic is not None:
            artifacts[source.stem + "_CrosspointList.txt"] = diagnostic
    if update_manifest is not None:
        artifacts[source.stem + ".smft"] = update_manifest
    mask = run.event_sched_bit_mask if run.event_sched_bit_mask is not None else 0x4000 | (zlib.crc32(built.data) & 0x3FFF)
    module_names = {item.block.get("Nm") for item in flat.sequence if isinstance(item, Call) or item.compiled}
    for name in filter(None, module_names):
        if path := finder.find(name):
            selected_inputs[input_identity(name)] = sha256(path.read_bytes()).hexdigest()
    report = {
        "schema_version": RESULT_SCHEMA,
        "success": True,
        "provider": "cleanroom-native",
        "route": ROUTE_ID,
        "fallback": "none",
        "input_sha256": dict(sorted(selected_inputs.items())),
        "proprietary_binary_dependencies": [],
        "tables": {
            "table_set_sha256": table_set.identity_sha256(),
            "roles": [{"role": role, "sha256": content, "bytes": size} for role, content, size in table_set.identities],
        },
        "whole_document_closure": closure_ledger(built, library, tables),
        "expanded_umc_instances": sum(1 for entry in flat.sequence if isinstance(entry, Call)),
        "record_count": 1 + len(built.items),
        "record_smcs": [item.record.kind for item in built.items],
        "event_sched_bit_mask": mask,
    }
    if inputs is not None:
        decisions = [item.to_dict() for item in inputs.decisions]
        report["splus_modules"] = decisions
        report["splus_reuse"] = {
            "reused": sum(item["outcome"] == splus_reuse.REUSED for item in decisions),
            "relinked": sum(item["outcome"] == splus_reuse.RELINKED for item in decisions),
            "translated": sum(item["outcome"] == splus_reuse.TRANSLATED for item in decisions),
        }
    return TableRouteResult(artifacts, report)


def structural_refusals(
    document, flat, library, *, compiled_supported: bool = False, devices_supported: bool = False
) -> list[admission.Refusal]:
    """A non-folder root outside logic cannot become a device record even when child devices are supported."""

    causes = admission.device_causes(document, library)
    if devices_supported:
        tree = len(document.devices) > 1
        causes = [
            (code, subject)
            for code, subject in causes
            if not admission.device_record_cause(code, subject) and not (tree and code == admission.NOT_AT_ALL)
        ]
    refusals = _group(causes)
    if flat is None:
        return refusals
    if flat.tree_handles:
        refusals.append(admission.refusal(admission.TREE_HANDLE_SHAPE, flat.tree_handles))
    if flat.missing_modules:
        refusals.append(admission.refusal(MODULE_MISSING, [_module_identity(name) for name in flat.missing_modules],
                                          details=tuple(sorted(flat.missing_modules))))
    if flat.unusable_modules:
        refusals.append(admission.refusal(MODULE_UNUSABLE, [_module_identity(name) for name in flat.unusable_modules]))
    compiled = [
        instance.path
        for instance in flat.instances
        if instance.self_described or _symbol_class(library, instance) == SELF_DESCRIBING_CLASS
    ]
    if compiled and not compiled_supported:
        refusals.append(admission.refusal(COMPILED_MODULE, compiled))
    return refusals


def _read(path: Path | None) -> bytes | None:
    try:
        return path.read_bytes() if path is not None and path.is_file() else None
    except OSError:
        return None


def artifact_report(artifacts: dict[str, bytes]) -> list[dict]:
    return [
        {"name": name, "bytes": len(content), "sha256": sha256(content).hexdigest()}
        for name, content in sorted(artifacts.items())
    ]


def _group(causes: list[tuple[str, str]]) -> list[admission.Refusal]:
    grouped: dict[str, list[str]] = {}
    for code, subject in causes:
        grouped.setdefault(code, []).append(subject)
    return [admission.refusal(code, subjects) for code, subjects in grouped.items()]


def _module_identity(name: str) -> str:
    return sha256(b"simplwin.table-route-module/v1\x00" + name.casefold().encode("utf-8")).hexdigest()


def input_identity(name: str) -> str:
    return sha256(b"simplwin.table-route-input/v1\x00" + name.casefold().encode("utf-8")).hexdigest()


def _symbol_class(library, instance) -> str | None:
    definition = library.get(instance.code)
    return definition.get(CLASS_KEY) if definition is not None else None


def closure_ledger(built: imaging.BuiltImage, library, tables) -> dict:
    producers: dict[str, dict] = {}
    chain = sha256(_LEDGER_DOMAIN)
    for item in built.items:
        entry = _producer(item, library, tables)
        key = entry.pop("producer_sha256")
        producers.setdefault(key, {"producer_sha256": key, **entry, "records": 0})["records"] += 1
        chain.update(bytes.fromhex(key))
    ordered = sorted(producers.values(), key=lambda value: value["producer_sha256"])
    ledger_digest = sha256(_LEDGER_DOMAIN + b"\x00" + chain.digest())
    for entry in ordered:
        ledger_digest.update(entry["producer_sha256"].encode("ascii") + str(entry["records"]).encode("ascii"))
    return {
        "schema_version": LEDGER_SCHEMA,
        "profile": ROUTE_ID,
        "records": len(built.items),
        "producers": ordered,
        "record_chain_sha256": chain.hexdigest(),
        "ledger_sha256": ledger_digest.hexdigest(),
    }


def _producer(item, library, tables) -> dict:
    instance = item.instance
    definition = instance.definition
    methods = {}
    for label, (key, table) in (
        ("input_method_sha256", (INPUT_METHOD_KEY, tables.inputs)),
        ("output_method_sha256", (OUTPUT_METHOD_KEY, tables.outputs)),
        ("parameter_method_sha256", (PARAMETER_METHOD_KEY, tables.parameters)),
    ):
        method = selected_method(instance, library, table, key) if definition is not None else None
        methods[label] = method.identity() if method is not None else None
    rule = classes.RULES.get(definition.get(CLASS_KEY)) if definition is not None else None
    rule_digest = (
        sha256(b"simplwin.table-route-class-rule/v1\x00" + (definition.get(CLASS_KEY) or "").encode("ascii", "replace")).hexdigest()
        if rule is not None
        else None
    )
    kind = "class-rule" if rule is not None else ("table-method" if any(methods.values()) else "table-default")
    digest = sha256(b"simplwin.table-route-producer/v1")
    for value in (*methods.values(), rule_digest):
        digest.update(b"\x00" + (value or "-").encode("ascii"))
    return {"producer_sha256": digest.hexdigest(), "kind": kind, **methods, "class_rule_sha256": rule_digest}
