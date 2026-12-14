from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from simplwin_assets.models import AssetDescriptor, AssetRef, canonical_json
from simplwin_assets.module_paths import MODULE_DIRECTORY_POLICY, asset_module_directory_error
from simplwin_assets.store import AssetStore
from smw_parser.bounded_io import BoundedReadError, read_bounded, read_verified
from smw_parser.module_inline import (
    MAX_MODULE_SOURCE_BYTES,
    MODULE_SOURCE_DISPOSITIONS,
    ModuleCandidate,
    ModuleIdentityError,
    ModuleLookupKey,
    ModuleSourceFacts,
    classify_module_source,
    expects_plaintext_logic,
    module_identity_digest,
    module_lookup_key,
    plaintext_region,
    reduce_module_candidates,
)

if TYPE_CHECKING:
    from smw_parser.parse_smw import RawDocument
    from simplwin_project.contracts import ProjectLock


MODULE_KINDS = frozenset(
    {"stock-module", "user-module", "simplplus-module", "simplsharp-module"}
)
ORIGIN_ROLE_ORDER = ("override", "user", "official")

#: Without the macro's public argument graph, every pin type is a cue-family fallback.
UNPARSEABLE_PUBLIC_GRAPH_ISSUE = "plaintext public argument graph could not be parsed"


def untyped_public_cue_issue(direction: str, cue: str) -> str:
    return f"{direction} cue {cue!r} has no supported public signal type"


def public_cue_binding_disagreement_issue(
    direction: str, cues: Iterable[int], bindings: Iterable[int]
) -> str:
    return (
        f"{direction} public cue/binding indexes disagree: "
        f"cues={sorted(cues)}, bindings={sorted(bindings)}"
    )


def public_argument_definition_issue(observed: int) -> str:
    return f"expected one SmC=55 public argument definition, observed {observed}"


def ambiguous_public_cue_names_issue(label: str) -> str:
    return f"{label} public cue names are blank or ambiguous"


def localizable_interface_issues(interface: "ModuleInterface") -> frozenset[str]:
    localized = {
        ambiguous_public_cue_names_issue(label)
        for label in ("input", "output", "parameter")
    }
    for direction, pins in (
        ("input", interface.input_pins),
        ("output", interface.output_pins),
    ):
        localized.update(untyped_public_cue_issue(direction, pin.cue) for pin in pins)
    return frozenset(localized)


def structural_interface_issues(interface: "ModuleInterface") -> tuple[str, ...]:
    localized = localizable_interface_issues(interface)
    return tuple(issue for issue in interface.issues if issue not in localized)


class CatalogError(RuntimeError):
    pass


class CatalogNotFoundError(CatalogError):
    pass


class CatalogAmbiguityError(CatalogError):
    pass


class CatalogIdentityMismatchError(CatalogError):
    """Raised for the ``identity_mismatch`` module disposition."""


class CatalogCompiledOnlyError(CatalogError):
    """The selected asset has no indexable plaintext logic."""


class CatalogUnreadableSourceError(CatalogError):
    """The selected asset is empty, oversize, or otherwise unreadable."""


MODULE_FILENAME_DISPOSITIONS = MODULE_SOURCE_DISPOSITIONS

_RESOLUTION_ERRORS: dict[str, tuple[type[CatalogError], str]] = {
    "ambiguous": (
        CatalogAmbiguityError,
        "is ambiguous: more than one usable module source answers it in one role",
    ),
    "compiled_only": (
        CatalogCompiledOnlyError,
        "has no plaintext logic (a protected or compiled-only module body)",
    ),
    "identity_mismatch": (
        CatalogIdentityMismatchError,
        "reported the identity-mismatch disposition",
    ),
    "unreadable": (
        CatalogUnreadableSourceError,
        "is empty, oversize, or otherwise unreadable",
    ),
}


@dataclass(frozen=True)
class ModulePin:
    index: int
    cue: str
    signal_type: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "cue": self.cue,
            "signal_type": self.signal_type,
        }


@dataclass(frozen=True)
class ModuleInterface:
    name: str
    format: str
    inputs_digital: tuple[str, ...]
    inputs_analog: tuple[str, ...]
    inputs_serial: tuple[str, ...]
    outputs_digital: tuple[str, ...]
    outputs_analog: tuple[str, ...]
    outputs_serial: tuple[str, ...]
    input_pins: tuple[ModulePin, ...]
    output_pins: tuple[ModulePin, ...]
    parameters: tuple[str, ...]
    fixed_inputs: int | None
    fixed_outputs: int | None
    fixed_parameters: int | None
    minimum_variable_inputs: tuple[int | None, int | None, int | None]
    minimum_variable_outputs: tuple[int | None, int | None, int | None]
    minimum_variable_parameters: int | None
    fixed_shape: bool
    dependencies: tuple[str, ...]
    database_version: str | None
    device_database_version: str | None
    complete: bool
    issues: tuple[str, ...]
    interface_sha256: str
    module_identity_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "format": self.format,
            "pins": {
                "input_digital": list(self.inputs_digital),
                "input_analog": list(self.inputs_analog),
                "input_serial": list(self.inputs_serial),
                "output_digital": list(self.outputs_digital),
                "output_analog": list(self.outputs_analog),
                "output_serial": list(self.outputs_serial),
            },
            "ordered_pins": {
                "inputs": [pin.to_dict() for pin in self.input_pins],
                "outputs": [pin.to_dict() for pin in self.output_pins],
            },
            "parameters": list(self.parameters),
            "shape": {
                "fixed_inputs": self.fixed_inputs,
                "fixed_outputs": self.fixed_outputs,
                "fixed_parameters": self.fixed_parameters,
                "minimum_variable_inputs": list(self.minimum_variable_inputs),
                "minimum_variable_outputs": list(self.minimum_variable_outputs),
                "minimum_variable_parameters": self.minimum_variable_parameters,
                "fixed_shape": self.fixed_shape,
            },
            "dependencies": list(self.dependencies),
            "database_version": self.database_version,
            "device_database_version": self.device_database_version,
            "complete": self.complete,
            "issues": list(self.issues),
            "interface_sha256": self.interface_sha256,
            "module_identity_sha256": self.module_identity_sha256,
        }


@dataclass(frozen=True)
class CatalogResolution:
    query: str
    role: str
    descriptor: AssetDescriptor
    interface: ModuleInterface | None
    searched_roles: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "simplwin.catalog-resolution/v1",
            "query": self.query,
            "role": self.role,
            "asset": self.descriptor.to_dict(),
            "interface": self.interface.to_dict() if self.interface else None,
            "searched_roles": list(self.searched_roles),
            "source_directory_policy": MODULE_DIRECTORY_POLICY,
            "donor_program_consulted": False,
        }


@dataclass(frozen=True)
class ModuleFilenameClassification:
    status: str
    role: str | None
    searched_roles: tuple[str, ...]
    resolution: CatalogResolution | None = None
    advisory_name_drift: bool = False

    def __post_init__(self) -> None:
        if self.status not in MODULE_FILENAME_DISPOSITIONS:
            raise CatalogError(f"unrecognized module filename disposition: {self.status!r}")
        if (self.status == "resolved") != (self.resolution is not None):
            raise CatalogError("a resolved disposition requires exactly one resolution")


def scan_module_source(
    path: str | Path, *, format_hint: str | Path | None = None
) -> ModuleInterface:
    source = Path(path).expanduser().absolute()
    if source.is_symlink() or not source.is_file():
        raise CatalogError("module source must be a regular non-symlink file")
    size = source.stat().st_size
    if size > MAX_MODULE_SOURCE_BYTES:
        raise CatalogError("module source exceeds the 4 MiB indexing limit")
    identity_path = Path(str(format_hint)) if format_hint is not None else source
    try:
        raw = read_bounded(source, maximum=MAX_MODULE_SOURCE_BYTES)
    except (OSError, BoundedReadError) as exc:
        raise CatalogError("module source could not be read within its indexing limit") from exc
    return scan_module_bytes(raw, source_name=str(identity_path))


def scan_module_bytes(raw: bytes, *, source_name: str, document: RawDocument | None = None) -> ModuleInterface:
    if len(raw) > MAX_MODULE_SOURCE_BYTES:
        raise CatalogError("module source exceeds the 4 MiB indexing limit")
    identity_path = Path(source_name)
    try:
        identity_key = module_lookup_key(identity_path.name)
    except ModuleIdentityError as error:
        raise CatalogError("module source name cannot address a module") from error
    if not identity_key.source_format:
        raise CatalogError("unsupported module source format")
    suffix = f".{identity_key.source_format}"
    # Some macros append a compiled body. Index the same plaintext region the expander grades.
    payload = plaintext_region(raw) if expects_plaintext_logic(suffix) else raw
    if b"\x00" in payload or (raw and not payload):
        raise CatalogError("module source is binary/compiled and has no indexable public text")
    text = payload.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
    fields: dict[str, list[str]] = {}
    for line in text.split("\n"):
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'").strip('"')
        if not key or len(key) > 128 or len(value) > 4096:
            continue
        fields.setdefault(key, []).append(value)

    name = _first(fields, "McNm", "Name", "ModuleName", "PrNm") or identity_path.stem
    if name.casefold().endswith(suffix):
        name = name[: -len(suffix)]
    if not name or any(character in name for character in "\x00\r\n"):
        raise CatalogError("module identity is invalid")

    input_entries = _ordered_cues(
        fields,
        (
            (("InputCue", "DigitalInputCue"), "digital"),
            (("InputList2Cue", "AnalogInputCue"), "analog"),
            (("InputList3Cue", "SerialInputCue"), "serial"),
        ),
    )
    output_entries = _ordered_cues(
        fields,
        (
            (("OutputCue", "DigitalOutputCue"), "digital"),
            (("OutputList2Cue", "AnalogOutputCue"), "analog"),
            (("OutputList3Cue", "SerialOutputCue"), "serial"),
        ),
    )
    issues: list[str] = []
    input_pins = tuple(
        ModulePin(index, cue, signal_type)
        for index, (cue, signal_type) in enumerate(input_entries, start=1)
    )
    output_pins = tuple(
        ModulePin(index, cue, signal_type)
        for index, (cue, signal_type) in enumerate(output_entries, start=1)
    )
    if suffix in {".umc", ".cmc"}:
        input_pins, output_pins, type_issues = _plaintext_pin_types(
            raw, input_pins, output_pins, document
        )
        issues.extend(type_issues)
    pins = {
        "input_digital": tuple(pin.cue for pin in input_pins if pin.signal_type == "digital"),
        "input_analog": tuple(pin.cue for pin in input_pins if pin.signal_type == "analog"),
        "input_serial": tuple(pin.cue for pin in input_pins if pin.signal_type == "serial"),
        "output_digital": tuple(pin.cue for pin in output_pins if pin.signal_type == "digital"),
        "output_analog": tuple(pin.cue for pin in output_pins if pin.signal_type == "analog"),
        "output_serial": tuple(pin.cue for pin in output_pins if pin.signal_type == "serial"),
    }
    parameters = _numbered(fields, ("ParameterCue", "ParamCue"))
    fixed_inputs = _optional_nonnegative(fields, "NumFixedInputs")
    fixed_outputs = _optional_nonnegative(fields, "NumFixedOutputs")
    fixed_parameters = _optional_nonnegative(fields, "NumFixedParams")
    minimum_variable_inputs = tuple(
        _optional_nonnegative(fields, key)
        for key in (
            "MinVariableInputs",
            "MinVariableInputsList2",
            "MinVariableInputsList3",
        )
    )
    minimum_variable_outputs = tuple(
        _optional_nonnegative(fields, key)
        for key in (
            "MinVariableOutputs",
            "MinVariableOutputsList2",
            "MinVariableOutputsList3",
        )
    )
    minimum_variable_parameters = _optional_nonnegative(fields, "MinVariableParams")
    fixed_shape = (
        fixed_inputs == len(input_pins)
        and fixed_outputs == len(output_pins)
        and fixed_parameters == len(parameters)
        and all(value == 0 for value in minimum_variable_inputs)
        and all(value == 0 for value in minimum_variable_outputs)
        and minimum_variable_parameters == 0
    )
    for label, values in (
        ("input", tuple(pin.cue for pin in input_pins)),
        ("output", tuple(pin.cue for pin in output_pins)),
        ("parameter", parameters),
    ):
        normalized = [value.casefold().strip() for value in values]
        if any(not value for value in normalized) or len(normalized) != len(set(normalized)):
            issues.append(ambiguous_public_cue_names_issue(label))
    dependencies: list[str] = []
    for raw in fields.get("Incl", []):
        dependencies.extend(
            item.strip() for item in re.split(r"[,;]", raw) if item.strip()
        )
    public = {
        "name": name,
        "format": suffix[1:],
        "pins": pins,
        "ordered_pins": {
            "inputs": [pin.to_dict() for pin in input_pins],
            "outputs": [pin.to_dict() for pin in output_pins],
        },
        "parameters": list(parameters),
        "shape": {
            "fixed_inputs": fixed_inputs,
            "fixed_outputs": fixed_outputs,
            "fixed_parameters": fixed_parameters,
            "minimum_variable_inputs": list(minimum_variable_inputs),
            "minimum_variable_outputs": list(minimum_variable_outputs),
            "minimum_variable_parameters": minimum_variable_parameters,
            "fixed_shape": fixed_shape,
        },
        "dependencies": sorted(set(dependencies)),
        "database_version": _first(fields, "DbVr"),
        "device_database_version": _first(fields, "DvcDbVr"),
        "complete": not issues,
        "issues": issues,
    }
    interface_digest = sha256(canonical_json(public)).hexdigest()
    return ModuleInterface(
        name=name,
        format=suffix[1:],
        inputs_digital=pins["input_digital"],
        inputs_analog=pins["input_analog"],
        inputs_serial=pins["input_serial"],
        outputs_digital=pins["output_digital"],
        outputs_analog=pins["output_analog"],
        outputs_serial=pins["output_serial"],
        input_pins=input_pins,
        output_pins=output_pins,
        parameters=parameters,
        fixed_inputs=fixed_inputs,
        fixed_outputs=fixed_outputs,
        fixed_parameters=fixed_parameters,
        minimum_variable_inputs=minimum_variable_inputs,
        minimum_variable_outputs=minimum_variable_outputs,
        minimum_variable_parameters=minimum_variable_parameters,
        fixed_shape=fixed_shape,
        dependencies=tuple(sorted(set(dependencies))),
        database_version=public["database_version"],
        device_database_version=public["device_database_version"],
        complete=not issues,
        issues=tuple(issues),
        interface_sha256=interface_digest,
        module_identity_sha256=identity_key.identity_digest,
    )


LIBRARY_SIMPLPLUS_SUFFIX = ".csp"


def is_library_simplplus(name: str) -> bool:
    return name.casefold().endswith(LIBRARY_SIMPLPLUS_SUFFIX) and len(name) > len(LIBRARY_SIMPLPLUS_SUFFIX)


def scan_simplplus_header(header: bytes, *, source_name: str, header_sha256: str) -> ModuleInterface:
    """Derive the smallest SIMPL+ shape from the paired header's bytes."""

    from .construction import ConstructionError
    from .simplplus_header import read_simplplus_header, simplplus_instance_contract

    name = PurePosixPath(source_name).name
    issues: list[str] = []
    inputs: tuple[ModulePin, ...] = ()
    outputs: tuple[ModulePin, ...] = ()
    parameters: tuple[str, ...] = ()
    fixed = False
    try:
        declared = read_simplplus_header(name, header)
        contract = simplplus_instance_contract(declared)
        inputs, outputs = (tuple(ModulePin(pin.index, pin.cue, pin.signal_types[0]) for pin in pins if pin.policy != "absent")
                           for pins in (contract.inputs, contract.outputs))
        parameters = tuple(parameter.cue for parameter in contract.parameters)
        fixed = declared.fixed_shape
    except ConstructionError as exc:
        issues.append(str(exc))

    def cues(pins: tuple[ModulePin, ...], kind: str) -> tuple[str, ...]:
        return tuple(pin.cue for pin in pins if pin.signal_type == kind)

    public = {"name": name, "format": "csp", "header_sha256": header_sha256, "issues": issues}
    return ModuleInterface(
        name=name[: -len(LIBRARY_SIMPLPLUS_SUFFIX)], format="csp",
        inputs_digital=cues(inputs, "digital"), inputs_analog=cues(inputs, "analog"), inputs_serial=cues(inputs, "serial"),
        outputs_digital=cues(outputs, "digital"), outputs_analog=cues(outputs, "analog"), outputs_serial=cues(outputs, "serial"),
        input_pins=inputs, output_pins=outputs, parameters=parameters,
        fixed_inputs=None, fixed_outputs=None, fixed_parameters=None,
        minimum_variable_inputs=(None, None, None), minimum_variable_outputs=(None, None, None),
        minimum_variable_parameters=None, fixed_shape=fixed, dependencies=(), database_version=None,
        device_database_version=None, complete=not issues, issues=tuple(issues),
        interface_sha256=sha256(canonical_json(public)).hexdigest(),
        module_identity_sha256=module_identity_digest(name),
    )


@dataclass(frozen=True)
class LibrarySimplPlusResolution:
    resolution: CatalogResolution
    header: AssetDescriptor
    header_bytes: bytes


class CatalogResolver:
    def __init__(self, store: AssetStore, lock: ProjectLock) -> None:
        self.store = store
        self.lock = lock
        self._filename_indexes: dict[
            str, Mapping[ModuleLookupKey, tuple[AssetRef, ...]]
        ] = {}
        self._directory_exclusions: dict[str, list[tuple[ModuleLookupKey, AssetDescriptor, str]]] = {}

    def resolve_module(
        self, query: str | ModuleLookupKey, *, version: str | None = None
    ) -> CatalogResolution:
        classification = self.classify_module(query, version=version)
        if classification.status == "resolved":
            assert classification.resolution is not None
            return classification.resolution
        # Report a digest because module filenames can identify a job.
        subject = f"module {_query_key(query).identity_digest}"
        if classification.status == "not_found":
            raise CatalogNotFoundError(self._absent(subject, _query_key(query), version))
        where = f" in the {classification.role} catalog" if classification.role else ""
        error = _RESOLUTION_ERRORS.get(classification.status)
        if error is None:
            raise CatalogError(
                f"unrecognized module filename disposition: {classification.status!r}"
            )
        exception, detail = error
        raise exception(f"{subject}{where} {detail}")

    def _absent(self, subject: str, key: ModuleLookupKey, version: str | None) -> str:
        held = sorted({reference.version for role in ORIGIN_ROLE_ORDER for found in self._matching_keys(role, key, None)
                       for reference in self.role_filename_index(role)[found]})
        asked = subject if version is None else f"{subject} version {version!r}"
        if held:
            return f"{asked} is absent from the locked snapshots, which hold that module at version {', '.join(held)}"
        return (f"{asked} is absent from the locked snapshots, which hold no module of that name; "
                "catalog_library_search finds it and adopt_program_project(library_entries=[...]) locks it")

    def resolve_library_simplplus(self, query: str, *, version: str | None = None) -> "LibrarySimplPlusResolution":
        name = PurePosixPath(query.replace("\\", "/")).name.casefold() if isinstance(query, str) else ""
        if not is_library_simplplus(name) or any(character in name for character in "\x00\r\n"):
            raise CatalogError("library SIMPL+ query must be a one-line source filename")
        subject = f"module {module_identity_digest(name)}"
        selected = next((item for item in self.lock.snapshots if item.role == "official"), None)
        sources: dict[tuple[str, str], AssetDescriptor] = {}
        headers: dict[tuple[str, str], AssetDescriptor] = {}
        header_name = name[: -len(LIBRARY_SIMPLPLUS_SUFFIX)] + ".csh"
        if selected is not None:
            for reference in self.store.get_snapshot(selected.snapshot_id, selected.version).assets:
                descriptor = self.store.get_asset(reference.asset_id, reference.version)
                found = authoritative_source_name(descriptor).casefold()
                if descriptor.kind == "crestron-simplplus-source" and found == name:
                    if version is None or descriptor.version == version:
                        sources[_asset_key(descriptor)] = descriptor
                elif descriptor.kind == "crestron-simplplus-interface" and found == header_name:
                    headers[_asset_key(descriptor)] = descriptor
        if not sources:
            raise CatalogNotFoundError(f"{subject} is absent from the locked official snapshot")
        if len({item.sha256 for item in sources.values()}) != 1 or len({item.sha256 for item in headers.values()}) > 1:
            raise CatalogAmbiguityError(f"{subject} is ambiguous in the locked official snapshot")
        if not headers:
            raise CatalogUnreadableSourceError(f"{subject} has no interface header in the locked official snapshot")
        source, header = sources[min(sources)], headers[min(headers)]
        try:
            payload = read_verified(self.store.blob_path(header.sha256), expected_bytes=header.size,
                                    expected_sha256=header.sha256, maximum=MAX_MODULE_SOURCE_BYTES)
        except (OSError, ValueError) as exc:
            raise CatalogUnreadableSourceError(f"{subject} has an unreadable interface header") from exc
        interface = scan_simplplus_header(payload, source_name=authoritative_source_name(source), header_sha256=header.sha256)
        return LibrarySimplPlusResolution(CatalogResolution(query, "official", source, interface, ("official",)), header, payload)

    def classify_module(
        self, query: str | ModuleLookupKey, *, version: str | None = None
    ) -> ModuleFilenameClassification:
        key = _query_key(query)
        searched: list[str] = []
        for role in ORIGIN_ROLE_ORDER:
            searched.append(role)
            matched = self._matching_keys(role, key, version)
            if len(matched) > 1:
                return ModuleFilenameClassification("ambiguous", role, tuple(searched))
            if matched:
                return self._classify_candidates(
                    query,
                    matched[0],
                    role,
                    self.role_filename_index(role)[matched[0]],
                    searched,
                    version,
                )
        return ModuleFilenameClassification("not_found", None, tuple(searched))

    def classify_module_in_role(
        self, role: str, query: str | ModuleLookupKey, *, version: str | None = None
    ) -> ModuleFilenameClassification:
        if role not in ORIGIN_ROLE_ORDER:
            raise CatalogError(f"unrecognized catalog role: {role!r}")
        matched = self._matching_keys(role, _query_key(query), version)
        if len(matched) > 1:
            return ModuleFilenameClassification("ambiguous", role, (role,))
        if not matched:
            return ModuleFilenameClassification("not_found", None, (role,))
        return self._classify_candidates(
            query,
            matched[0],
            role,
            self.role_filename_index(role)[matched[0]],
            [role],
            version,
        )

    def _matching_keys(
        self, role: str, key: ModuleLookupKey, version: str | None
    ) -> list[ModuleLookupKey]:
        index = self.role_filename_index(role)
        return [
            candidate
            for candidate in sorted(index)
            if candidate.stem == key.stem
            and (
                not key.source_format
                or candidate.source_format == key.source_format
                or (
                    role == "override"
                    and not candidate.source_format
                    and key.source_format == "umc"
                )
            )
            and any(
                version is None or reference.version == version
                for reference in index[candidate]
            )
        ]

    def role_filename_index(
        self, role: str
    ) -> Mapping[ModuleLookupKey, tuple[AssetRef, ...]]:
        cached = self._filename_indexes.get(role)
        if cached is not None:
            return cached
        index: dict[ModuleLookupKey, list[AssetRef]] = {}
        excluded: list[tuple[ModuleLookupKey, AssetDescriptor, str]] = []
        if role == "override":
            for identity, reference in self.lock.overrides.items():
                index.setdefault(_normalize_query(identity), []).append(reference)
        else:
            resolved = next(
                (item for item in self.lock.snapshots if item.role == role), None
            )
            references: Iterable[AssetRef] = (
                self.store.get_snapshot(resolved.snapshot_id, resolved.version).assets
                if resolved is not None
                else ()
            )
            for reference in references:
                descriptor = self.store.get_asset(reference.asset_id, reference.version)
                if descriptor.kind not in MODULE_KINDS:
                    continue
                directory_error = asset_module_directory_error(descriptor)
                if directory_error:
                    excluded.append((_lookup_key(descriptor), descriptor, directory_error))
                    continue
                index.setdefault(_lookup_key(descriptor), []).append(reference)
        built = {identity: tuple(items) for identity, items in index.items()}
        self._filename_indexes[role] = built
        self._directory_exclusions[role] = excluded
        return built

    def excluded_module_sources(self, query: str, *, limit: int = 8) -> list[dict[str, str]]:
        key = _query_key(query)
        matches: list[dict[str, str]] = []
        for role in ("user", "official"):
            self.role_filename_index(role)
            for candidate, descriptor, reason in self._directory_exclusions[role]:
                if candidate.stem != key.stem or (key.source_format and candidate.source_format != key.source_format):
                    continue
                matches.append({
                    "role": role, "asset_id": descriptor.asset_id, "version": descriptor.version,
                    "sha256": descriptor.sha256,
                    "source_relative_path": descriptor.metadata.get("source_relative_path") or descriptor.logical_path,
                    "reason": reason,
                })
                if len(matches) >= limit:
                    return matches
        return matches

    def search_modules(self, text: str = "") -> tuple[CatalogResolution, ...]:
        needle = text.casefold().strip()
        results: list[CatalogResolution] = []
        seen: set[tuple[str, str]] = set()
        for role in ("user", "official"):
            resolved = next((item for item in self.lock.snapshots if item.role == role), None)
            if resolved is None:
                continue
            snapshot = self.store.get_snapshot(resolved.snapshot_id, resolved.version)
            for reference in snapshot.assets:
                if (reference.asset_id, reference.version) in seen:
                    continue
                descriptor = self.store.get_asset(reference.asset_id, reference.version)
                if descriptor.kind not in MODULE_KINDS:
                    continue
                if asset_module_directory_error(descriptor):
                    continue
                try:
                    interface = self._interface(descriptor)
                except CatalogError:
                    interface = None
                haystack = " ".join(
                    (
                        descriptor.asset_id,
                        descriptor.version,
                        _filename_identity(descriptor),
                        interface.name if interface is not None else "",
                    )
                ).casefold()
                if needle and needle not in haystack:
                    continue
                seen.add((reference.asset_id, reference.version))
                results.append(
                    CatalogResolution(text, role, descriptor, interface, (role,))
                )
        return tuple(
            sorted(
                results,
                key=lambda item: (
                    _filename_identity(item.descriptor),
                    item.descriptor.version,
                    item.descriptor.asset_id,
                ),
            )
        )

    def _interface(self, descriptor: AssetDescriptor) -> ModuleInterface:
        return scan_module_source(
            self.store.blob_path(descriptor.sha256),
            format_hint=authoritative_source_name(descriptor),
        )

    def _classify_candidates(
        self,
        query: str | ModuleLookupKey,
        matched: ModuleLookupKey,
        role: str,
        references: Iterable[AssetRef],
        searched: list[str],
        version: str | None,
    ) -> ModuleFilenameClassification:
        descriptors = [
            self.store.get_asset(reference.asset_id, reference.version)
            for reference in references
            if version is None or reference.version == version
        ]
        # An alias may change the stem but cannot change the module's source format.
        query_key = _query_key(query)
        required_format = query_key.source_format or matched.source_format
        if required_format:
            descriptors = [
                descriptor
                for descriptor in descriptors
                if _lookup_key(descriptor).source_format == required_format
            ]
        if not descriptors:
            return ModuleFilenameClassification("not_found", None, tuple(searched))
        by_key = {_asset_key(item): item for item in descriptors}
        expected_identity = matched.filename() if role == "override" else None
        graded = [
            ModuleCandidate(
                key,
                item.sha256,
                self._source_facts(item, expected_identity=expected_identity),
            )
            for key, item in by_key.items()
        ]
        status, chosen = reduce_module_candidates(graded)
        if chosen is None:
            return ModuleFilenameClassification(status, role, tuple(searched))
        descriptor = by_key[chosen.key]
        try:
            interface = self._interface(descriptor)
        except CatalogError:
            return ModuleFilenameClassification("unreadable", role, tuple(searched))
        resolution = CatalogResolution(
            _query_text(query), role, descriptor, interface, tuple(searched)
        )
        return ModuleFilenameClassification(
            "resolved",
            role,
            tuple(searched),
            resolution,
            chosen.facts.advisory_name_drift,
        )

    def _source_facts(
        self,
        descriptor: AssetDescriptor,
        *,
        expected_identity: str | None = None,
    ) -> ModuleSourceFacts:
        try:
            payload = read_bounded(
                self.store.blob_path(descriptor.sha256), maximum=MAX_MODULE_SOURCE_BYTES
            )
        except (OSError, BoundedReadError):
            return ModuleSourceFacts("unreadable")
        return classify_module_source(
            payload,
            expected_identity or _filename_identity(descriptor),
            source_name=authoritative_source_name(descriptor),
        )


def _first(fields: Mapping[str, list[str]], *names: str) -> str | None:
    for name in names:
        values = fields.get(name)
        if values:
            return values[0]
    return None


@cache
def _numbered_pattern(prefixes: tuple[str, ...]) -> re.Pattern:
    return re.compile("(?:" + "|".join(map(re.escape, prefixes)) + r")(\d+)")


def _numbered(fields: Mapping[str, list[str]], prefixes: tuple[str, ...]) -> tuple[str, ...]:
    values: list[tuple[int, str]] = []
    match_key = _numbered_pattern(prefixes).fullmatch
    for key, entries in fields.items():
        match = match_key(key)
        if match:
            values.extend((int(match[1]), entry) for entry in entries)
    return tuple(value for _, value in sorted(values, key=lambda item: item[0]))


def _optional_nonnegative(
    fields: Mapping[str, list[str]], key: str
) -> int | None:
    raw = _first(fields, key)
    if raw is None:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value >= 0 else None


def _ordered_cues(
    fields: Mapping[str, list[str]],
    families: tuple[tuple[tuple[str, ...], str], ...],
) -> tuple[tuple[str, str], ...]:
    result: list[tuple[str, str]] = []
    for prefixes, signal_type in families:
        result.extend((cue, signal_type) for cue in _numbered(fields, prefixes))
    return tuple(result)


def _plaintext_pin_types(
    source: bytes,
    inputs: tuple[ModulePin, ...],
    outputs: tuple[ModulePin, ...],
    document: RawDocument | None = None,
) -> tuple[tuple[ModulePin, ...], tuple[ModulePin, ...], tuple[str, ...]]:
    try:
        from smw_parser.parse_smw import Program, RawDocument

        program = Program.from_raw(document if document is not None else RawDocument.parse_bytes(source, tolerant=True))
    except (ImportError, OSError, ValueError):
        return inputs, outputs, (UNPARSEABLE_PUBLIC_GRAPH_ISSUE,)
    definitions = [symbol for symbol in program.symbols.values() if symbol.smc == 55]
    if len(definitions) != 1:
        return inputs, outputs, (
            public_argument_definition_issue(len(definitions)),
        )
    definition = definitions[0]
    issues: list[str] = []

    def typed(
        pins: tuple[ModulePin, ...], bindings: Mapping[int, int], direction: str
    ) -> tuple[ModulePin, ...]:
        result: list[ModulePin] = []
        expected = set(range(1, len(pins) + 1))
        if set(bindings) != expected:
            issues.append(
                public_cue_binding_disagreement_issue(direction, expected, bindings)
            )
        for pin in pins:
            handle = bindings.get(pin.index)
            signal = program.signals.get(handle) if handle is not None else None
            signal_type = signal.sig_type if signal is not None else pin.signal_type
            if signal is None or signal_type not in {"digital", "analog", "serial"}:
                issues.append(untyped_public_cue_issue(direction, pin.cue))
                signal_type = pin.signal_type
            result.append(ModulePin(pin.index, pin.cue, signal_type))
        return tuple(result)

    return (
        typed(inputs, definition.inputs, "input"),
        typed(outputs, definition.outputs, "output"),
        tuple(issues),
    )


def _normalize_query(value: str) -> ModuleLookupKey:
    if not isinstance(value, str):
        raise CatalogError("catalog query must be a non-empty one-line string")
    try:
        return module_lookup_key(value)
    except ModuleIdentityError as error:
        raise CatalogError("catalog query must be a non-empty one-line string") from error


def _query_key(query: str | ModuleLookupKey) -> ModuleLookupKey:
    return query if isinstance(query, ModuleLookupKey) else _normalize_query(query)


def _query_text(query: str | ModuleLookupKey) -> str:
    return query.filename() if isinstance(query, ModuleLookupKey) else query


def _asset_key(descriptor: AssetDescriptor) -> tuple[str, str]:
    return (descriptor.asset_id, descriptor.version)


def _lookup_key(descriptor: AssetDescriptor) -> ModuleLookupKey:
    try:
        return module_lookup_key(authoritative_source_name(descriptor))
    except ModuleIdentityError as error:
        # The content digest identifies the asset without echoing its filename.
        raise CatalogError(
            "locked module asset carries no addressable filename: "
            f"{descriptor.sha256}"
        ) from error


def _filename_identity(descriptor: AssetDescriptor) -> str:
    return _lookup_key(descriptor).filename()


def authoritative_source_name(descriptor: AssetDescriptor) -> str:
    source = descriptor.metadata.get("source_relative_path") or descriptor.logical_path
    return PurePosixPath(source.replace("\\", "/")).name
