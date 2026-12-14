"""Derive archive members from common signal numbering and caller-supplied compile metadata."""

from __future__ import annotations

import re
import struct
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from io import BytesIO

from . import device_files as devicefiles
from . import emit
from . import image as imaging
from . import firmware
from . import splus as splusfiles
from .emit import Tables
from .flatten import Document, Flattened, signal_name
from .library import SymbolLibrary

SIG_MAGIC = b"[LOGOSSIG001.000]"
RESERVED_SIGNALS = 32
TYPE_DIGITAL, TYPE_ANALOG, TYPE_SERIAL = 0, 1, 2
DEFAULT_BIT = 0x80
ATTR_DRIVEN = 1
ATTR_SHARED = 2
ATTR_NUMERIC_OR_TEXT = 4
JAM_KEY = "SymJam"
JAM_SHARED = "nonexclusive"
# Header keys of the database versions the source was last saved under.
DATABASE_KEY = "DbVr"
DEVICE_DATABASE_KEY = "DvcDbVr"
# The compiler environment key naming the rack in the boot file, and the refusal when it is not stated.
RACK_SUFFIX_KEY = "OpsSuffix"
RACK_UNSTATED = "rack-suffix-unstated"
CONSTANT_ATTR = 1
PLACEHOLDER_TYPES = {"//__digital_reserved__": 0, "//__analog_reserved__": 1, "//__serial_reserved__": 2}
TAG_TEXT = imaging.TAG_TEXT
TAG_VALUE_BYTE, TAG_VALUE_WORD, TAG_VALUE_DWORD = 0, 1, 2
CROSSPOINT_COUNTERS = {446: "NumTriE", 447: "NumTriC"}
CONSOLE_SYMBOL = 412
MESSAGE_SYMBOL = 75
MEMBER_ORDER = ("bin", "rte", "cdm")
BOOT_MEMBER = "boot.bt"
INFRARED_SUFFIX = ".ird"
BACNET_SUFFIX = "_BacnetConfig.xml"
SOURCE_ARCHIVE_SUFFIX = "_archive.zip"
SNIPPET_LIBRARY = "Symlib2.Tio"
COMPILER_VERSION = "3.03"
CUZ = "1.000.0021"
# The compiler build stamps a program that links compiled modules differently.
CUZ_COMPILED = "1.007.0017"
PROGRAMS_SUPPORTED = 10
SOURCE_ENVIRONMENT = "SIMPL Windows v4.3000"
INCLUDE_DAT = "2.21.184"


@dataclass(frozen=True)
class Versions:
    """Version stamps of the installed tables, plus the two database versions only the host knows."""

    symbol_library: str
    io_library: str
    include_dat: str
    input_signals: str
    output_signals: str
    parameters: str
    config: str
    crestron_db: str = ""
    device_db: str = ""
    # The host hands the boot manifest its device database version; some hosts hand none.
    boot_device_db: str = ""
    source_environment: str = ""
    splus_minimum_firmware: str = CUZ_COMPILED
    snippets: tuple[str, ...] | None = None


def _leading_number(text: str) -> int:
    found = re.match(r"\s*([+-]?\d+)", text)
    return int(found.group(1)) if found else 0


def compare_dotted(first: str, second: str) -> int:
    """1 when ``second`` is the later version, -1 when ``first`` is, 0 when they count as equal."""

    def fields(text: str) -> list[str]:
        text = text.replace("p", "0")
        return (text[1:] if text.startswith("v") else text).split(".")

    left, right = fields(first), fields(second)
    for index in range(max(len(left), len(right))):
        if index >= len(left) or index >= len(right):
            # Only the next field of the longer version decides.
            rest = right if index >= len(left) else left
            if _leading_number(rest[index]) == 0:
                return 0
            return 1 if rest is right else -1
        a, b = left[index], right[index]
        if index == 1:
            a, b = (a[:2] if len(a) == 4 else a), (b[:2] if len(b) == 4 else b)
        if _leading_number(a) != _leading_number(b):
            return 1 if _leading_number(a) < _leading_number(b) else -1
    return 0


def stated_databases(versions: Versions, document: Document) -> Versions:
    """The database versions the program states: the installation's, or the header's where the vendor's loader takes it."""

    header = document.header
    crestron, device = versions.crestron_db, versions.device_db
    saved = header.get(DATABASE_KEY) if header is not None else None
    if saved is not None and (not crestron or compare_dotted(crestron, saved) > 0):
        crestron = saved
    saved = header.get(DEVICE_DATABASE_KEY) if header is not None else None
    if saved is not None and (not device or not saved or compare_dotted(device, saved) > 0):
        device = saved
    return replace(versions, crestron_db=crestron, device_db=device)


@dataclass(frozen=True)
class Compilation:
    source_path: str
    compiled_local: datetime
    # ``None`` derives the word from the image bytes.
    event_sched_bit_mask: int | None
    archived_local: datetime | None = None
    archived_utc: datetime | None = None
    # The source file's name when it was compiled; the copy beside an archive may have been renamed.
    source_name: str = ""
    compiled_text: str | None = None


@dataclass
class ProgramFiles:
    members: dict[str, bytes]
    stem: str
    unbuilt: list[str] = field(default_factory=list)

    def __getitem__(self, name: str) -> bytes:
        return self.members[name]


def stamp(text: str, pattern: str) -> str:
    match = re.search(pattern, text, re.M)
    return match.group(1).strip() if match else ""


def clock_text(moment: datetime, given: str | None = None) -> str:
    if given is not None:
        return given
    hour = moment.hour % 12 or 12
    return f"{moment.month}/{moment.day}/{moment.year} {hour}:{moment.minute:02d} {'AM' if moment.hour < 12 else 'PM'}"


def header_text(document: Document, versions: Versions, run: Compilation, rack: str) -> str:
    header = document.header

    def metadata(key: str) -> str:
        return header.get(key, "{Not Specified}") if header is not None else "{Not Specified}"

    lines = [
        ("Source File:  ", run.source_path),
        ("Program File: ", run.source_name or document.path.name),
        ("System Name:  ", metadata("CltNm")),
        ("Programmer:   ", metadata("PgmNm")),
        ("Compiled On:  ", clock_text(run.compiled_local, run.compiled_text)),
        ("Compiler Rev: ", COMPILER_VERSION),
        ("CrestronDB:   ", versions.crestron_db),
        ("DeviceDB:     ", versions.device_db),
        ("SYMLIB Rev:   ", versions.symbol_library),
        ("IOLIB Rev:    ", versions.io_library),
        ("IOPCFG Rev:   ", f"{versions.input_signals}.{versions.output_signals}.{versions.parameters}"),
        ("Source Env:   ", versions.source_environment),
        ("Target Rack:  ", rack),
        ("Config Rev:   ", versions.config),
        ("Include4.dat: ", versions.include_dat),
    ]
    return "".join(f"{label}{value}\r\n" for label, value in lines)


def target_rack(document: Document) -> str:
    return document.devices[0].get("Nm", "") or "" if document.devices else ""


def boot_rack(document: Document, io) -> str:
    """The boot file names the rack by the suffix its compiler environment states; the comment keeps the source's name."""

    environment = firmware.rack_environment(document, io)
    suffix = environment.get(RACK_SUFFIX_KEY) if environment is not None else None
    if not suffix:
        raise imaging.ImageBuildError(f"{RACK_UNSTATED}: the device library states no {RACK_SUFFIX_KEY} for the control system's rack")
    return suffix


@dataclass
class SignalFacts:
    type: dict[int, int]
    routes: Counter
    driven: set[int]
    shared: set[int]
    declared: dict[int, int] = field(default_factory=dict)
    # The signal table precedes the records compiled after the logic, so signals only they touch or first drive show in neither.
    late_only: set[int] = field(default_factory=set)
    late_driven: set[int] = field(default_factory=set)


def signal_facts(built: imaging.BuiltImage, flat: Flattened, document: Document) -> SignalFacts:
    """A declared signal absent from all records retains its declared type only in the signal table."""

    numbers = built.numbers
    types: dict[int, int] = {}
    owners = {id(item.instance): item for item in built.items}
    visited = getattr(built, "pin_entries", {})
    # Device records come first; their pins have the types the library declares, a pin's own signal included.
    for item in built.items:
        if item.instance.device is None:
            continue
        entries = visited.get(imaging.pin_entry_key(item.instance, None))
        if entries is None:
            entries = imaging.pin_entries(item.instance)
        for signal, rank, _, _, _ in entries:
            if rank < 3 and signal in numbers:
                types.setdefault(numbers[signal], rank)
        for signal in (*item.record.inputs, *item.record.outputs):
            if signal[0] == "anonymous" and len(signal) == 4 and signal in numbers:
                types.setdefault(numbers[signal], imaging._type_rank(item.instance, signal[2], signal[3]))
    # A pin that takes any of several types gives its signal a type only where no pin of one type does.
    either: list[tuple[int, int]] = []
    for entry in flat.sequence:
        owner = owners.get(id(entry))
        lists = imaging.first_lists(owner) if owner is not None else None
        entries = visited.get(imaging.pin_entry_key(entry, lists))
        if entries is None:
            entries = imaging.pin_entries(entry, lists)
        for signal, rank, _, prefix, index in entries:
            if rank < 3 and signal in numbers:
                number = numbers[signal]
                if number in types:
                    # Neither a typed pin nor a pin of any type changes a signal already typed.
                    continue
                if lists is None and imaging.pin_takes_any_type(entry, prefix, index):
                    either.append((number, rank))
                else:
                    types[number] = imaging.pin_type(entry, prefix, index, rank) if lists is None else rank
    for number, rank in either:
        types.setdefault(number, rank)
    for item in built.items:
        lists = imaging.first_lists(item)
        if lists is None:
            continue
        # A record entry has the type of the interface pin that carries it; the interface's lists are in pin numbers.
        block = item.instance.block
        bands = {prefix: block.number(f"n1{prefix}") or lists[prefix] for prefix in ("I", "O")}
        for prefix, pins in (("I", item.record.inputs), ("O", item.record.outputs)):
            carried = {}
            _, present = block.pin_numbers(prefix)
            if item.instance.device is None or not item.instance.device.stub:
                for index in present:
                    carried.setdefault(item.instance.pin(prefix, index), index)
            for index, signal in enumerate(pins, 1):
                if signal[0] == "anonymous" and len(signal) == 4 and signal[2] == prefix:
                    pin = signal[3]
                    # A pin left on a reserved placeholder has the type the placeholder's name gives.
                    reserved = item.instance.pin(prefix, pin)
                    if reserved is not None and signal_name(reserved).lower() in PLACEHOLDER_TYPES:
                        types.setdefault(numbers[signal], PLACEHOLDER_TYPES[signal_name(reserved).lower()])
                        continue
                else:
                    pin = carried.get(signal, index)
                number = numbers[signal]
                if number not in types:
                    types[number] = imaging._pin_rank(item.instance, prefix, pin, bands)
    for signal, number in numbers.items():
        if signal[0] == "phantom":
            types[number] = TYPE_ANALOG  # the pin table's only phantom operation adds an analog signal
    declared_types: dict[int, int] = {}
    numbered = getattr(built, "numbered", None)
    if not numbered or len(numbered) != len(built.items):
        numbered = [([numbers[s] for s in item.record.inputs], [numbers[s] for s in item.record.outputs]) for item in built.items]
    referenced = set()
    for inputs, outputs in numbered:
        referenced.update(inputs)
        referenced.update(outputs)
    sources = {scope.instance: scope.document for scope in flat.scopes}
    sources[""] = document
    types_by_document = {}
    for source in sources.values():
        if id(source) not in types_by_document:
            declared = {}
            for name, kind in source.signals.values():
                declared.setdefault(name, kind)
            types_by_document[id(source)] = declared
    scopes = {scope.instance: scope for scope in flat.scopes}
    for signal, number in numbers.items():
        if signal[0] == "anonymous" and len(signal) == 3 and (number in referenced or number not in types):
            # A module signal left without a name of its own keeps the type the module declares it with.
            declared = sources.get(signal[1])
            handle = signal[2]
            if isinstance(handle, int) and handle < 0:
                # An argument pin whose signal a later pin took over is the pin's place, and keeps its own signal's type.
                handle = scopes[signal[1]].argument_handle.get(-handle)
            entry = declared.signals.get(handle) if declared is not None and isinstance(handle, int) else None
            if entry is not None and entry[1] in (TYPE_DIGITAL, TYPE_ANALOG, TYPE_SERIAL):
                types[number] = entry[1]
        if signal[0] in ("top", "local"):
            declared = sources.get("" if signal[0] == "top" else signal[1])
            if declared is not None and (kind := types_by_document[id(declared)].get(signal_name(signal))) is not None:
                declared_types[number] = kind
                if number in referenced:
                    types[number] = kind
    routes: Counter = Counter()
    driven: set[int] = set()
    shared: set[int] = set()
    seen: set[int] = set()
    touched: set[int] = set()
    late_touched: set[int] = set()
    late_driven: set[int] = set()
    for item, (inputs, outputs) in zip(built.items, numbered):
        jam = (item.instance.definition.get(JAM_KEY) if item.instance.definition is not None else None) or ""
        late = item.deferred or (item.instance.device is not None and item.instance.device.late)
        reached = late_touched if late else touched
        reached.update(inputs)
        reached.update(outputs)
        doubled = emit.SERIAL_PORT_DOUBLED if emit.is_serial_port(item.instance.definition) else 0
        routes.update(inputs)
        for place, signal in enumerate(item.record.inputs[:doubled]):
            # A two-way port counts the signal wired to either of its leading inputs once more.
            if signal[0] not in ("anonymous", "const"):
                routes[inputs[place]] += 1
        for number in outputs:
            if late and number not in driven:
                late_driven.add(number)
            driven.add(number)
            # The first record to drive a signal decides whether it is shared; later drivers do not change that.
            if number not in seen and (jam.lower() == JAM_SHARED or item.instance.compiled):
                shared.add(number)
            seen.add(number)
    return SignalFacts(types, routes, driven, shared, declared_types, late_touched - touched, late_driven)


def build_rte(facts: SignalFacts, count: int) -> bytes:
    out = bytearray()
    for number in range(count):
        if number < 2:
            # An input left on the low constant is an unwired pin; only the high constant counts its consumers.
            out += struct.pack("<BBII", 9, DEFAULT_BIT, facts.routes.get(number, 0) if number else 0, number)
            continue
        kind = facts.type.get(number, TYPE_DIGITAL) if number >= RESERVED_SIGNALS else TYPE_DIGITAL
        out += struct.pack("<BBI", 5, kind, facts.routes.get(number, 0))
    return bytes(out)


def _sig_entry(name: str, number: int, kind: int, attr: int) -> bytes:
    encoded = name.encode("utf-16le")
    return struct.pack("<H", 2 + len(encoded) + 6) + encoded + struct.pack("<IBB", number, kind, attr)


def _sg_index(document: Document) -> dict[tuple[str, int], int]:
    found: dict[tuple[str, int], int] = {}
    for position, (handle, (name, _)) in enumerate(sorted(document.signals.items())):
        found.setdefault((name, document.namesake.get(handle, 0)), position)
    return found


def _declared_place(signal: tuple) -> tuple[str, int]:
    return signal_name(signal), signal[2] if signal[0] == "top" and len(signal) == 3 else 0


def named_signal_order(built: imaging.BuiltImage, document: Document, flat: Flattened) -> list[tuple]:
    """Emit inner module scopes first, preserving source handle order within each scope."""

    named = [s for s in built.numbers if s[0] in ("top", "local")]
    by_scope: dict[str, list[tuple]] = {}
    for signal in named:
        by_scope.setdefault("" if signal[0] == "top" else signal[1], []).append(signal)
    ordered: list[tuple] = []
    for scope, source in [(s.instance, s.document) for s in flat.scopes] + [("", document)]:
        index = _sg_index(source)
        members = by_scope.pop(scope, [])
        members.sort(key=lambda signal: index.get(_declared_place(signal), len(index)))
        ordered.extend(members)
    for leftover in by_scope.values():
        ordered.extend(leftover)
    return ordered


def build_sig(built: imaging.BuiltImage, document: Document, flat: Flattened, facts: SignalFacts) -> bytes:
    """Module signals first, then the two constants, then the program's own signals."""

    inside, outside = [], []
    for signal in named_signal_order(built, document, flat):
        number = built.numbers[signal]
        effective = facts.type.get(number, TYPE_DIGITAL)
        kind = facts.declared.get(number, effective)
        # The program's own entries are written before the moved devices are compiled.
        snapshot = signal[0] == "top"
        driven = number in facts.driven and not (snapshot and number in facts.late_driven)
        attr = ATTR_DRIVEN if driven else 0
        if driven and (effective != TYPE_DIGITAL or number in facts.shared):
            attr |= ATTR_SHARED
        if effective != TYPE_DIGITAL and not (snapshot and number in facts.late_only):
            attr |= ATTR_NUMERIC_OR_TEXT
        if signal[0] == "top":
            outside.append(_sig_entry(signal_name(signal), number, kind, attr))
        else:
            inside.append(_sig_entry(f"::{signal[2]}:{signal[1]}.{number:08X}", number, kind, attr))
    constants = [_sig_entry(str(n), n, DEFAULT_BIT, CONSTANT_ATTR) for n in (0, 1)]
    return SIG_MAGIC + b"".join(inside + constants + outside)


def build_cdm(built: imaging.BuiltImage) -> bytes:
    """Handle and record number of every symbol compiled directly in the program, not inside a module."""

    out = bytearray()
    for position, item in enumerate(built.items, 1):
        if not item.deferred and ":" not in item.record.path:
            out += struct.pack("<II", item.instance.block.number("H", -1), position)
    return bytes(out)


def _counts(built: imaging.BuiltImage) -> tuple[int, int, Counter]:
    integral = strings = 0
    named: Counter = Counter()
    for item in built.items:
        for tag, _ in item.record.fields:
            if tag in (TAG_VALUE_BYTE, TAG_VALUE_WORD, TAG_VALUE_DWORD):
                integral += 1
            elif tag == TAG_TEXT:
                strings += 1
        if counter := CROSSPOINT_COUNTERS.get(item.instance.code):
            named[counter] += 1
    # The header record carries the one text field every program has.
    return integral, strings + 1, named


def build_boot(
    built: imaging.BuiltImage,
    document: Document,
    versions: Versions,
    run: Compilation,
    stem: str,
    signal_count: int,
    type_counts: Counter,
    event_sched_bit_mask: int,
    plan: "ArchivePlan | None" = None,
    devices: "DeviceCounters | None" = None,
    minimum_firmware: str | None = None,
    *,
    rack: str,
    programs_supported: int = PROGRAMS_SUPPORTED,
    is_prodigy: bool = False,
    alternate_allowed_on: str | None = None,
    symbol_counts: Counter | None = None,
) -> bytes:
    plan = plan or ArchivePlan([], [], [], BOOT_MEMBER, 0)
    devices = devices or DeviceCounters()
    header = document.header
    integral, strings, named = _counts(built)
    if symbol_counts is None:
        symbol_counts = Counter(item.instance.code for item in built.items)
    cuz = minimum_firmware or (versions.splus_minimum_firmware if plan.linked else CUZ)
    lines = [
        "[LG_BOOT_DATA]",
        f"BinFileName={stem}.bin",
        f"SMWFileName={run.source_name or document.path.name}",
        f"NumberSymbols={1 + len(built.items)}",
        f"NumberSignals={signal_count}",
        f"RouteFileName={stem}.rte",
        f"CUZ={cuz}",
        f"RackType={rack}",
        f"SymParamVersion=2{cuz}",
        f"NumberParameters={integral + strings}",
        f"NumRealIntegralParams={integral}",
        f"NumRealStringParams={strings}",
    ]
    if plan.infrared:
        lines += [f"IRResourceName={stem}{INFRARED_SUFFIX}", f"NumIRData={len(built.infrared.codes)}"]
    lines += [f"{key}={named[key]}" for key in CROSSPOINT_COUNTERS.values() if named[key]]
    if devices.analyzable:
        lines.append(f"NumAnalyzable={devices.analyzable}")
    lines += [
        f"NVRAMUsed={built.storage_used}",
        f"SplusNVRAMUsed={plan.splus_storage}",
        f"CompileDateTime={clock_text(run.compiled_local, run.compiled_text)}",
        f"EventSchedBitMask={event_sched_bit_mask}",
        f"NumberDigitalSigs={type_counts[TYPE_DIGITAL]}",
        f"NumberAnalogSigs={type_counts[TYPE_ANALOG]}",
        f"NumberSerialSigs={type_counts[TYPE_SERIAL]}",
        f"CompilerVersion={COMPILER_VERSION}",
        f"SourceEnvironmentVersion={versions.source_environment}",
        f"SymbolLibraryVersion={versions.symbol_library}",
        f"IOLibraryVersion={versions.io_library}",
        f"CmcvtbinCfgVersion={versions.config}",
        f"InputSigFileVersion={versions.input_signals}",
        f"OutputSigFileVersion={versions.output_signals}",
        f"ParamFileVersion={versions.parameters}",
        f"CresDBVersion={versions.crestron_db}",
        f"DeviceDBVersion={versions.boot_device_db}",
        "IllegalJamStatus=0",
        "AccurateSigCounts=True",
        f"IncludeDatVersion={versions.include_dat}",
        f"HighestNodeType={devices.highest_node_type}",
        f"NumActiveNodes={len(devices.nodes)}",
        *[
            line
            for ordinal, (node, highest) in enumerate(devices.nodes, 1)
            for line in (f"NodeType{ordinal}={node}", f"HighestIDAtNodeType{ordinal}={highest}")
        ],
        f"NumConsoleSyms={symbol_counts[CONSOLE_SYMBOL]}",
        f"NumTmsgSyms={symbol_counts[MESSAGE_SYMBOL]}",
        f"LogosSPlusExists={'True' if plan.linked else 'False'}",
        f"NumDevicesToRegister={devices.registering}",
        f"FriendlyName={header.get('PIT', '') if header is not None else ''}",
        f"IsProdigy={'TRUE' if is_prodigy else 'FALSE'}",
        f"NumProgramsSupported={programs_supported}",
        *([f"AlternateAllowedOn={alternate_allowed_on}"] if alternate_allowed_on else []),
        *([f"BacnetConfigurationFile={stem}{BACNET_SUFFIX}", "NumBacnetHostedObjects=0",
           "NumBacnetRemoteObjects=0"] if plan.empty_bacnet else []),
        "ProductID=1",
        "DevelopmentToolID=1",
        *([f"CloudInfo={stem}{devicefiles.CLOUD_SUFFIX}"] if plan.devices else []),
        *([f"SourceArchive={stem}{SOURCE_ARCHIVE_SUFFIX}"] if plan.source_archive else []),
        "",
        "[LG_SLAVE_INFO]",
        f"LogosNumSlaveEntries={len(devices.slaves)}",
    ]
    for number, (index, registrations) in enumerate(devices.slaves, 1):
        lines.extend((f"LogosSlaveIndex{number}={index}", f"LogosSlaveNumRegistered{number}={registrations}"))
    lines += [
        "",
        "[LG_MANIFEST_INFO]",
    ]
    manifest = plan.manifest(stem)
    lines.append(f"NumFilesInManifest={len(manifest)}")
    lines += [f"ManifestEntry{i}={name}" for i, name in enumerate(manifest, 1)]
    lines += [
        "",
        "[LG_SPLUS_INFO]",
        "SPlusWriteParamsToBinFile=TRUE",
        "SPlusWriteParamsToExternalFile=TRUE",
        f"SPlusParametersFile={stem}.spp",
        f"LogosNumSplusFiles={len(plan.linked)}",
        *[f"LogosSplusFilename{i}={name}" for i, name in enumerate(plan.linked, 1)],
        "",
        "[SNIPPET_INFO]",
    ]
    snippets = versions.snippets
    if snippets is None:
        snippets = (f"{SNIPPET_LIBRARY} {versions.symbol_library}",) * 2
    lines.append(f"NumSnippets={len(snippets)}")
    entries = "".join(f"SnippetInfo{i}={entry}\n" for i, entry in enumerate(snippets, 1))
    return ("\r\n".join(lines) + "\r\n" + entries).encode("latin-1")


@dataclass(frozen=True)
class DeviceCounters:
    """The device counters of the boot data: node types in use with their highest address, and devices that register."""

    highest_node_type: int = 0
    nodes: tuple[tuple[int, int], ...] = ()
    registering: int = 0
    analyzable: int = 0
    slaves: tuple[tuple[int, int], ...] = ()


ANALYZABLE_KEY = "Analyzable"


def device_counters(devices: list, library: SymbolLibrary, tables: Tables) -> DeviceCounters:
    summary = imaging.device_summary(devices, library, tables)
    analyzable = sum(
        1
        for instance in devices
        if instance.definition is not None and (library.generation_value(instance.definition, ANALYZABLE_KEY) or "").lower() == "true"
    )
    return DeviceCounters(summary["highest_node_type"], tuple(summary["nodes"]), summary["registering"], analyzable, summary["slaves"])


@dataclass
class ArchivePlan:
    """Archive members that are not the program's own files, in archive order."""

    linked: list[str]
    runtime: list[str]
    spare: list[str]
    last: str
    splus_storage: int
    parameters: bool = False
    # Address table first, description after the linked assemblies, cloud listing just before the boot data.
    devices: bool = False
    # The program's infrared data follows its own files.
    infrared: bool = False
    # The caller's source archive follows every other file but the cloud listing and the boot data.
    source_archive: bool = False
    address_table: bool = False
    converter_sig: bool = False
    caller_sig: bool = False
    empty_bacnet: bool = False
    include_description: bool = True
    # A description listing only cards replayed from the control system's own cage, with no network devices.
    described: bool = False

    def names(self, stem: str) -> list[str]:
        own = [f"{stem}.{ext}" for ext in MEMBER_ORDER]
        signature = [f"{stem}.sig"]
        if self.converter_sig:
            own[1:1] = signature
        parameters = [f"{stem}{splusfiles.PARAMETER_FILE_SUFFIX}"] if self.parameters else []
        infrared = [f"{stem}{INFRARED_SUFFIX}"] if self.infrared else []
        sources = [f"{stem}{SOURCE_ARCHIVE_SUFFIX}"] if self.source_archive else []
        return (
            ([f"{stem}{devicefiles.ADDRESS_SUFFIX}"] if self.devices and self.address_table else [])
            + own
            + infrared
            + self.linked
            + ([f"{stem}{devicefiles.DESCRIPTION_SUFFIX}"] if (self.devices or self.described) and self.include_description else [])
            + (signature if self.caller_sig else [])
            + parameters
            + self.runtime
            + self.spare
            + ([f"{stem}{BACNET_SUFFIX}"] if self.empty_bacnet else [])
            + sources
            + ([f"{stem}{devicefiles.CLOUD_SUFFIX}"] if self.devices else [])
            + [self.last]
        )

    def manifest(self, stem: str) -> list[str]:
        """The members the boot data lists: all but one whose name the source archive's path holds, the archive itself."""

        return [name for name in self.names(stem) if name != f"{stem}{SOURCE_ARCHIVE_SUFFIX}"]


def archive_stamp(utc: datetime) -> bytes:
    """The 20-byte companion of an archive: when it was written, in UTC, as ISO 8601 text."""

    return utc.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ").encode("ascii")


def build_archive(names: list[str], members: dict[str, bytes], when: datetime) -> bytes:
    out = BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in names:
            info = zipfile.ZipInfo(name, (when.year, when.month, when.day, when.hour, when.minute, when.second))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = info.create_version = 0
            info.external_attr = 0x20
            info.internal_attr = int(name == BOOT_MEMBER or name.endswith((
                devicefiles.ADDRESS_SUFFIX, devicefiles.DESCRIPTION_SUFFIX, devicefiles.CLOUD_SUFFIX, BACNET_SUFFIX)))
            archive.writestr(info, members[name])
    return out.getvalue()


def build_program_files(
    document: Document,
    flat: Flattened,
    library: SymbolLibrary,
    tables: Tables,
    versions: Versions,
    run: Compilation,
    stem: str | None = None,
    built: imaging.BuiltImage | None = None,
    splus: splusfiles.SplusInputs | None = None,
    devices: list | None = None,
    drivers: dict | None = None,
    source_archive: bytes | None = None,
    converter_sig: bool = False,
    caller_sig: bool = False,
    generate_hash: bool = True,
    empty_bacnet: bool = False,
) -> ProgramFiles:
    """Include the source archive verbatim when the boot manifest names it."""

    stem = stem or document.path.stem
    if flat.missing_modules:
        raise imaging.ImageBuildError("module files missing: " + ", ".join(sorted(flat.missing_modules)))
    compiled = any(entry.compiled for entry in flat.instances)
    if compiled and splus is None:
        raise imaging.ImageBuildError("a compiled module is called; its assemblies are not supplied")
    if built is None:
        text = header_text(document, versions, run, target_rack(document))
        built = imaging.build_image(flat, library, tables, header_text=text, devices=devices, drivers=drivers)
    if built.unbuilt:
        raise imaging.ImageBuildError(built.unbuilt[0])
    facts = signal_facts(built, flat, document)
    signal_count = max(max(built.numbers.values(), default=1) + 1, RESERVED_SIGNALS)
    rte = build_rte(facts, signal_count)
    kinds = Counter(
        TYPE_DIGITAL if n < RESERVED_SIGNALS else facts.type.get(n, TYPE_DIGITAL) for n in range(signal_count)
    )
    mask = run.event_sched_bit_mask
    if mask is None:
        mask = 0x4000 | (zlib.crc32(built.data) & 0x3FFF)
    plan = ArchivePlan([], [], [], BOOT_MEMBER, 0)
    extra: dict[str, bytes] = {}
    if compiled:
        order = splusfiles.layout(built, splus)
        parameters = splusfiles.parameter_file(built)
        plan = ArchivePlan(order.linked, list(splus.runtime), order.spare, BOOT_MEMBER, built.splus_storage, bool(parameters))
        extra = {name: splus.members[name] for name in (*order.linked, *plan.runtime, *order.spare)}
        if parameters:
            extra[f"{stem}{splusfiles.PARAMETER_FILE_SUFFIX}"] = parameters
    if empty_bacnet:
        plan.empty_bacnet = True
        extra[f"{stem}{BACNET_SUFFIX}"] = b'<?xml version="1.0"?>\r\n<bacnet-config>\r\n\r\n</bacnet-config>\r\n'
    counters = None
    if devices:
        counters = device_counters(devices, library, tables)
        operations = {id(item.instance): item.record.kind for item in built.items if item.instance.device is not None}
        kinds_of = [operations[id(instance)] for instance in devices]
        found = devicefiles.network_devices(document, tables.io, devices, kinds_of)
        caged = devicefiles.caged_cards(document, tables.io, devices, kinds_of)
    if built.infrared.codes:
        plan.infrared = True
        extra[f"{stem}{INFRARED_SUFFIX}"] = built.infrared.resource()
    if devices and found:
        plan.devices = True
        address_table = devicefiles.address_table(found)
        if address_table is not None:
            plan.address_table = True
            extra[f"{stem}{devicefiles.ADDRESS_SUFFIX}"] = address_table
        description = devicefiles.description(found, caged)
        plan.include_description = description is not None
        if description is not None:
            extra[f"{stem}{devicefiles.DESCRIPTION_SUFFIX}"] = description
        extra[f"{stem}{devicefiles.CLOUD_SUFFIX}"] = devicefiles.cloud_listing(found)
    elif devices and caged:
        plan.described = True
        extra[f"{stem}{devicefiles.DESCRIPTION_SUFFIX}"] = devicefiles.description([], caged)
    if source_archive is not None:
        plan.source_archive = True
        extra[f"{stem}{SOURCE_ARCHIVE_SUFFIX}"] = source_archive
    if converter_sig and caller_sig:
        raise imaging.ImageBuildError("both signature options request the same LPZ member")
    plan.converter_sig, plan.caller_sig = converter_sig, caller_sig
    runtime_minimum = (splus.minimum_firmware or versions.splus_minimum_firmware) if compiled else None
    environment = firmware.rack_environment(document, tables.io)
    members = {
        f"{stem}.bin": built.data,
        f"{stem}.rte": rte,
        f"{stem}.cdm": build_cdm(built),
        **extra,
        BOOT_MEMBER: build_boot(
            built, document, versions, run, stem, signal_count, kinds, mask, plan, counters,
            firmware.minimum(built, document, tables.io, base=CUZ, runtime=runtime_minimum),
            rack=boot_rack(document, tables.io),
            programs_supported=environment.number("NumProgramsSupported", PROGRAMS_SUPPORTED) if environment else PROGRAMS_SUPPORTED,
            is_prodigy=bool(environment and (environment.get("IsProdigy") or "").casefold() == "true"),
            alternate_allowed_on=environment.get("AlternateAllowedOn") if environment else None,
            symbol_counts=Counter(instance.code for instance in flat.instances),
        ),
    }
    files = dict(members)
    files[f"{stem}.sig"] = build_sig(built, document, flat, facts)
    local = run.archived_local or run.compiled_local
    files[f"{stem}.lpz"] = build_archive(plan.names(stem), files, local)
    if generate_hash:
        files[f"{stem}.lpz.hash"] = archive_stamp(run.archived_utc or local.replace(tzinfo=timezone.utc))
    return ProgramFiles(files, stem)
