"""Compare declared build generations and attribute package changes by stage."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from simplwin_assets.models import canonical_json
from smw_parser.bounded_io import MAX_SOURCE_BYTES, BoundedReadError, read_bounded
from smw_parser.parse_smw import RawDocument, SmwParseError

from .diff import (
    ArtifactDiffError,
    _leading_facts,
    _parse_bin,
    _parse_key_values,
    load_lpz,
)


GENERATION_SCHEMA = "simplwin.build-generation/v1"
ATTRIBUTION_SCHEMA = "simplwin.build-attribution/v1"

BOOT_ENTRY_NAME = "boot.bt"

#: Archive-level bounds are enforced upstream by ``load_lpz``.
MAX_DECLARATION_BYTES = 64
MAX_DECLARATIONS = 64
MAX_REPORTED_DELTAS = 512
MAX_KNOWN_MISSING_STAGES = 64
MAX_LABEL_BYTES = 128

_VERSION_CHARACTERS = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._- +/():"
)

DECLARED = "declared"
DECLARED_EMPTY = "declared-empty"
ABSENT = "absent"
AMBIGUOUS = "ambiguous"
MALFORMED = "malformed"
UNREADABLE = "unreadable"

#: Axis and report statuses, most severe first.
STATUS_UNCLASSIFIED = "unclassified"
STATUS_DRIFT = "drift"
STATUS_EMPTY_DECLARATION = "empty-declaration"
STATUS_INCOMPARABLE = "incomparable"
STATUS_AGREE = "agree"

_STATUS_ORDER = (
    STATUS_UNCLASSIFIED,
    STATUS_DRIFT,
    STATUS_EMPTY_DECLARATION,
    STATUS_INCOMPARABLE,
    STATUS_AGREE,
)

CONTROL_ASSOCIATED = "control-associated"
EDIT_ASSOCIATED = "edit-associated"
AMBIGUOUS_CONTROL_AND_EDIT = "ambiguous-control-and-edit"
KNOWN_MISSING_STAGE = "known-missing-stage"
UNATTRIBUTED = "unattributed"

CLASSIFICATIONS = (
    CONTROL_ASSOCIATED,
    EDIT_ASSOCIATED,
    AMBIGUOUS_CONTROL_AND_EDIT,
    KNOWN_MISSING_STAGE,
    UNATTRIBUTED,
)

_SOURCES = ("installed", "source_smw", "prior_lpz")
_STAGES = ("baseline", "control", "edited")


class BuildGenerationError(ValueError):
    """An input is unknown, malformed, unsafe, or exceeds a hard bound."""


@dataclass(frozen=True)
class _Axis:
    name: str
    smw_key: str | None
    boot_key: str
    leading_key: str
    smw_block: str = "Hd"


GENERATION_AXES: tuple[_Axis, ...] = (
    _Axis("compiler", "CmVr", "CompilerVersion", "Compiler Rev"),
    _Axis("crestron_database", "DbVr", "CresDBVersion", "CrestronDB"),
    _Axis("device_database", "DvcDbVr", "DeviceDBVersion", "DeviceDB"),
    _Axis("symbol_library", "SmVr", "SymbolLibraryVersion", "SYMLIB Rev"),
    _Axis("io_library", "DvVr", "IOLibraryVersion", "IOLIB Rev"),
    _Axis(
        "source_environment",
        "SavedBy",
        "SourceEnvironmentVersion",
        "Source Env",
        "FSgntr",
    ),
    _Axis("include_dat", None, "IncludeDatVersion", "Include4.dat"),
)

AXIS_NAMES: tuple[str, ...] = tuple(axis.name for axis in GENERATION_AXES)

_GENERATION_CLAIMS: Mapping[str, Any] = {
    "compares_declarations_only": True,
    "toolchain_executed": False,
    "declaration_drift_proves_output_difference": False,
    "declaration_agreement_proves_reproducibility": False,
    "empty_and_absent_declarations_are_never_normalized": True,
}

_ATTRIBUTION_CLAIMS: Mapping[str, Any] = {
    "classification_is_co_observation_not_causation": True,
    "causal_mechanism_proven": False,
    "control_source_equality_is_a_caller_assertion": True,
    "semantic_equivalence_proven": False,
    "runtime_equivalence_proven": False,
    "unclassified_and_unattributed_deltas_are_never_normalized": True,
}


def _digest(payload: bytes) -> str:
    return sha256(payload).hexdigest()


def _utf8(value: str) -> bytes:
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BuildGenerationError("declaration or label is not valid Unicode") from exc


def _bind(value: Mapping[str, Any]) -> str:
    return _digest(canonical_json(value))


def _observation(
    state: str, value: str | None = None, *, reason: str | None = None
) -> dict[str, Any]:
    return {"state": state, "value": value, "reason": reason}


def _classify_declared_value(raw: str) -> dict[str, Any]:
    """A present but empty DeviceDBVersion field is a distinct observation from a missing key."""

    if len(_utf8(raw)) > MAX_DECLARATION_BYTES:
        return _observation(
            MALFORMED, None, reason="declaration exceeds the size bound"
        )
    if any(character not in _VERSION_CHARACTERS for character in raw):
        return _observation(
            MALFORMED, None, reason="declaration contains unsupported characters"
        )
    if not raw:
        return _observation(DECLARED_EMPTY, "", reason="key present with no value")
    return _observation(DECLARED, raw)


def _fold(values: Sequence[str], *, reason_absent: str) -> dict[str, Any]:
    if not values:
        return _observation(ABSENT, None, reason=reason_absent)
    if len(values) > MAX_DECLARATIONS:
        raise BuildGenerationError("generation declaration count exceeds the bound")
    observations = [_classify_declared_value(value) for value in values]
    if len(observations) > 1:
        distinct = {(item["state"], item["value"]) for item in observations}
        if len(distinct) > 1:
            return _observation(
                AMBIGUOUS,
                None,
                reason="input declares conflicting values for this axis",
            )
    return observations[0]


def _validate_installed(
    installed: Mapping[str, str] | None,
) -> dict[str, dict[str, Any]]:
    if installed is None:
        return {}
    if not isinstance(installed, Mapping):
        raise BuildGenerationError("installed generations must be a mapping")
    if not all(isinstance(key, str) for key in installed):
        raise BuildGenerationError("installed generation axis names must be strings")
    unknown = sorted(set(installed) - set(AXIS_NAMES))
    if unknown:
        raise BuildGenerationError(
            f"installed generations declare unknown axes: {', '.join(unknown)}"
        )
    resolved: dict[str, dict[str, Any]] = {}
    for name, value in installed.items():
        if not isinstance(value, str):
            raise BuildGenerationError(
                f"installed generation {name!r} is not a string declaration"
            )
        resolved[name] = _fold_axis(name, [value], reason_absent="axis not supplied")
    return resolved


def _fold_axis(
    name: str, values: Sequence[str], *, reason_absent: str
) -> dict[str, Any]:
    if name != "source_environment":
        return _fold(values, reason_absent=reason_absent)
    versions = []
    for raw in values:
        value = raw
        if _classify_declared_value(raw)["state"] == DECLARED:
            for prefix in ("SIMPL Windows v", "SMW"):
                if value.startswith(prefix) and len(value) > len(prefix):
                    value = value[len(prefix) :]
                    break
        versions.append(value)
    observation = _fold(versions, reason_absent=reason_absent)
    observation["raw_declarations"] = [
        raw if len(_utf8(raw)) <= MAX_DECLARATION_BYTES else None for raw in values
    ]
    return observation


def _read_smw_declarations(
    path: str | Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    try:
        payload = read_bounded(path, maximum=MAX_SOURCE_BYTES)
    except BoundedReadError as exc:
        raise BuildGenerationError(
            f"SMW source is unreadable or oversized: {exc}"
        ) from exc
    except OSError as exc:
        raise BuildGenerationError(
            f"SMW source is not a readable file: {type(exc).__name__}"
        ) from exc
    return _smw_declarations(payload)


def _smw_declarations(
    payload: bytes,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    if not isinstance(payload, bytes) or len(payload) > MAX_SOURCE_BYTES:
        raise BuildGenerationError("SMW source must be bounded immutable bytes")
    try:
        document = RawDocument.parse_bytes(payload, label="<smw>")
    except SmwParseError as exc:
        raise BuildGenerationError(f"SMW source is malformed: {exc}") from exc
    if any(len(block.get_all("ObjTp")) > 1 for block in document.blocks):
        raise BuildGenerationError("SMW block has ambiguous carrier identity")
    headers = [block for block in document.blocks if block.obj_type == "Hd"]
    facts = {
        "sha256": _digest(payload),
        "bytes": len(payload),
        "header_blocks": len(headers),
    }
    observations: dict[str, dict[str, Any]] = {}
    for axis in GENERATION_AXES:
        declarations: list[str] = []
        blocks = [
            block for block in document.blocks if block.obj_type == axis.smw_block
        ]
        if axis.smw_key is not None and not blocks:
            observations[axis.name] = _observation(
                UNREADABLE, None, reason=f"SMW declares no {axis.smw_block} block"
            )
            continue
        for block in blocks:
            if axis.smw_key is not None:
                declarations.extend(block.get_all(axis.smw_key))
        observations[axis.name] = _fold_axis(
            axis.name, declarations, reason_absent="SMW does not declare this axis"
        )
    return observations, facts


DATABASE_AXES: tuple[str, ...] = (
    "crestron_database",
    "device_database",
    "symbol_library",
    "io_library",
)

# Library axes are also declared per symbol and per device, and an imported block keeps its own.
_BLOCK_DECLARATIONS: Mapping[str, tuple[str, str]] = {
    "symbol_library": ("Sm", "SmVr"),
    "io_library": ("Dv", "DvVr"),
}


_MAX_RELEASE_PART_DIGITS = 18
_PLACEHOLDER = re.compile(r"<[A-Za-z][A-Za-z0-9_]*>")


def release_key(value: str | None) -> tuple[int, ...] | None:
    if not isinstance(value, str):
        return None
    parts = value.split(".")
    if not all(
        part.isascii() and part.isdigit() and len(part) <= _MAX_RELEASE_PART_DIGITS for part in parts
    ):
        return None
    return tuple(int(part) for part in parts)


def block_release_declarations(blocks: Sequence[Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for axis, (obj_type, key) in _BLOCK_DECLARATIONS.items():
        releases: dict[str, int] = {}
        unclassified = 0
        malformed: list[str] = []
        for block in blocks:
            if block.obj_type != obj_type:
                continue
            for value in block.get_all(key):
                if release_key(value) is not None:
                    releases[value] = releases.get(value, 0) + 1
                elif _PLACEHOLDER.fullmatch(value):
                    unclassified += 1
                else:
                    malformed.append(value)
        result[axis] = {
            "block_type": obj_type,
            "newest": max(releases, key=release_key, default=None),
            "releases": releases,
            "unclassified": unclassified,
            "malformed": malformed,
        }
    return result


def _examples(values: Sequence[str]) -> list[str]:
    return [ascii(value[:40]) for value in values[:3]]


def malformed_block_versions(blocks: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "axis": axis,
            "block_type": item["block_type"],
            "count": len(item["malformed"]),
            "examples": _examples(item["malformed"]),
        }
        for axis, item in blocks.items()
        if item["malformed"]
    ]


def program_database_requirements(payload: bytes) -> dict[str, dict[str, Any]]:
    """Without a numeric header release, block declarations give only a lower bound."""

    header, _facts = _smw_declarations(payload)
    try:
        document = RawDocument.parse_bytes(payload, label="<smw>")
    except SmwParseError as exc:
        raise BuildGenerationError(f"SMW source is malformed: {exc}") from exc
    blocks = block_release_declarations(document.blocks)
    requirements: dict[str, dict[str, Any]] = {}
    for axis in DATABASE_AXES:
        declared = header.get(axis) or {}
        header_value = declared.get("value") if declared.get("state") == DECLARED else None
        header_classified = release_key(header_value) is not None
        block = blocks.get(axis)
        newest_block = block["newest"] if block else None
        candidates = [value for value in (header_value, newest_block) if release_key(value) is not None]
        required = max(candidates, key=release_key, default=None)
        entry: dict[str, Any] = {
            "required": required,
            "header": declared.get("value"),
            "header_classified": header_classified,
            "required_by": (
                None if required is None
                else "header" if header_classified and release_key(required) == release_key(header_value)
                else block["block_type"]
            ),
        }
        if block is not None:
            entry["blocks"] = {
                "type": block["block_type"],
                "newest": newest_block,
                "newer_than_header": sum(
                    count
                    for value, count in block["releases"].items()
                    if not header_classified or release_key(value) > release_key(header_value)
                ),
                "unclassified": block["unclassified"],
                "malformed": len(block["malformed"]),
                "malformed_examples": _examples(block["malformed"]),
            }
        requirements[axis] = entry
    return requirements


def _boot_payload(snapshot: Any) -> bytes | None:
    for entry in snapshot.entries:
        if entry.name.casefold() == BOOT_ENTRY_NAME:
            return entry.data
    return None


def _boot_declarations(payload: bytes | None) -> dict[str, dict[str, Any]] | str:
    if payload is None:
        return "package contains no boot.bt"
    try:
        values, _order = _parse_key_values(payload)
    except ArtifactDiffError as exc:
        return f"boot.bt is unclassified: {exc}"
    observations: dict[str, dict[str, Any]] = {}
    for axis in GENERATION_AXES:
        matches = [
            value
            for identity, value in values.items()
            if identity == "LG_BOOT_DATA/" + axis.boot_key
        ]
        observations[axis.name] = _fold_axis(
            axis.name, matches, reason_absent="boot.bt does not declare this axis"
        )
    return observations


def _leading_declarations(snapshot: Any) -> dict[str, dict[str, Any]] | str:
    payloads = [
        entry.data
        for entry in snapshot.entries
        if entry.name.casefold().endswith(".bin")
    ]
    if not payloads:
        return "package contains no .bin member"
    if len(payloads) > 1:
        return "package contains more than one .bin member"
    try:
        metadata, _raw, _structure = _leading_facts(_parse_bin(payloads[0])[0])
    except ArtifactDiffError as exc:
        return f"LeadingREM is unclassified: {exc}"
    return {
        axis.name: _fold_axis(
            axis.name,
            [metadata[axis.leading_key]] if axis.leading_key in metadata else [],
            reason_absent="LeadingREM does not declare this axis",
        )
        for axis in GENERATION_AXES
    }


def _merge_package_observations(
    boot: dict[str, dict[str, Any]] | str,
    leading: dict[str, dict[str, Any]] | str,
) -> dict[str, dict[str, Any]]:
    """Conflicting boot.bt and LeadingREM declarations make the package's generation ambiguous."""

    merged: dict[str, dict[str, Any]] = {}
    for axis in GENERATION_AXES:
        candidates: list[tuple[str, dict[str, Any]]] = []
        for label, source in (("boot.bt", boot), ("LeadingREM", leading)):
            if isinstance(source, str):
                state = (
                    ABSENT
                    if source
                    in {
                        "package contains no boot.bt",
                        "package contains no .bin member",
                    }
                    else UNREADABLE
                )
                candidates.append((label, _observation(state, None, reason=source)))
            else:
                candidates.append((label, source[axis.name]))
        severe = next(
            (
                item
                for _label, item in candidates
                if item["state"] in {MALFORMED, AMBIGUOUS, UNREADABLE}
            ),
            None,
        )
        if severe is not None:
            merged[axis.name] = dict(severe)
            continue
        usable = [
            (label, item)
            for label, item in candidates
            if item["state"] in {DECLARED, DECLARED_EMPTY}
        ]
        if len(usable) == 2 and usable[0][1]["value"] != usable[1][1]["value"]:
            merged[axis.name] = _observation(
                AMBIGUOUS,
                None,
                reason="package boot.bt and LeadingREM declare different values",
            )
            continue
        if usable:
            merged[axis.name] = dict(usable[0][1])
            continue
        merged[axis.name] = dict(candidates[0][1])
    return merged


def _axis_status(observations: Mapping[str, dict[str, Any]]) -> str:
    states = {item["state"] for item in observations.values()}
    declared = [
        item["value"] for item in observations.values() if item["state"] == DECLARED
    ]
    unclassified = states & {AMBIGUOUS, MALFORMED, UNREADABLE}
    drift = len(set(declared)) > 1
    empty = DECLARED_EMPTY in states
    if unclassified and not drift:
        return STATUS_UNCLASSIFIED
    if drift:
        return STATUS_DRIFT
    if empty:
        return STATUS_EMPTY_DECLARATION
    if len(declared) < 2:
        return STATUS_INCOMPARABLE
    return STATUS_AGREE


def compare_build_generations(
    *,
    installed: Mapping[str, str] | None = None,
    source_smw: str | Path | None = None,
    source_smw_bytes: bytes | None = None,
    prior_lpz: str | Path | None = None,
    installed_label: str | None = None,
) -> dict[str, Any]:
    """Report generation disagreements as nonfatal pre-output observations."""

    if source_smw is not None and source_smw_bytes is not None:
        raise BuildGenerationError("supply one source path or byte snapshot, not both")
    if installed_label is not None:
        if (
            not isinstance(installed_label, str)
            or len(_utf8(installed_label)) > MAX_LABEL_BYTES
        ):
            raise BuildGenerationError("installed label is not a bounded string")

    installed_observations = _validate_installed(installed)
    smw_observations: dict[str, dict[str, Any]] = {}
    smw_facts: dict[str, Any] | None = None
    if source_smw is not None:
        smw_observations, smw_facts = _read_smw_declarations(source_smw)
    elif source_smw_bytes is not None:
        smw_observations, smw_facts = _smw_declarations(source_smw_bytes)

    lpz_observations: dict[str, dict[str, Any]] = {}
    lpz_facts: dict[str, Any] | None = None
    carriers: dict[str, Any] = {}
    if prior_lpz is not None:
        try:
            snapshot = load_lpz(prior_lpz)
        except ArtifactDiffError as exc:
            raise BuildGenerationError(f"prior LPZ refused: {exc}") from exc
        boot = _boot_declarations(_boot_payload(snapshot))
        leading = _leading_declarations(snapshot)
        carriers = {"boot.bt": boot, "LeadingREM": leading}
        lpz_observations = _merge_package_observations(boot, leading)
        lpz_facts = {
            "sha256": snapshot.sha256,
            "bytes": snapshot.bytes,
            "entry_count": len(snapshot.entries),
            "boot_bt_readable": not isinstance(boot, str),
            "leading_rem_readable": not isinstance(leading, str),
        }

    missing_input = _observation(ABSENT, None, reason="input was not supplied")
    axes: list[dict[str, Any]] = []
    for axis in GENERATION_AXES:
        observations = {
            "installed": dict(installed_observations.get(axis.name, missing_input)),
            "source_smw": dict(smw_observations.get(axis.name, missing_input)),
            "prior_lpz": dict(lpz_observations.get(axis.name, missing_input)),
        }
        axes.append(
            {
                "name": axis.name,
                "status": _axis_status(observations),
                "declared_by": {
                    "source_smw_key": axis.smw_key,
                    "source_smw_block": axis.smw_block
                    if axis.smw_key is not None
                    else None,
                    "prior_lpz_boot_key": axis.boot_key,
                    "prior_lpz_leading_key": axis.leading_key,
                },
                "observations": observations,
                "package_carriers": {
                    name: dict(carrier[axis.name])
                    if isinstance(carrier, dict)
                    else _observation(
                        ABSENT
                        if carrier
                        in {
                            "package contains no boot.bt",
                            "package contains no .bin member",
                        }
                        else UNREADABLE,
                        reason=carrier,
                    )
                    for name, carrier in carriers.items()
                },
            }
        )

    inputs = {
        "installed": {
            "supplied": installed is not None,
            "label": installed_label,
            "declaration_sha256": _bind(dict(sorted(installed.items())))
            if installed is not None
            else None,
            "declared_axis_count": len(installed_observations),
        },
        "source_smw": {
            "supplied": source_smw is not None or source_smw_bytes is not None,
            **(smw_facts or {}),
        },
        "prior_lpz": {"supplied": prior_lpz is not None, **(lpz_facts or {})},
    }
    statuses = {item["status"] for item in axes}
    status = next(item for item in _STATUS_ORDER if item in statuses)
    return {
        "schema_version": GENERATION_SCHEMA,
        "status": status,
        "drift_axes": sorted(a["name"] for a in axes if a["status"] == STATUS_DRIFT),
        "empty_declaration_axes": sorted(
            a["name"]
            for a in axes
            if any(
                o["state"] == DECLARED_EMPTY
                for o in (*a["observations"].values(), *a["package_carriers"].values())
            )
        ),
        "unclassified_axes": sorted(
            a["name"]
            for a in axes
            if any(
                o["state"] in {MALFORMED, AMBIGUOUS, UNREADABLE}
                for o in (*a["observations"].values(), *a["package_carriers"].values())
            )
        ),
        "incomparable_axes": sorted(
            a["name"] for a in axes if a["status"] == STATUS_INCOMPARABLE
        ),
        "axes": axes,
        "inputs": inputs,
        "inputs_sha256": _bind(inputs),
        "claims": dict(_GENERATION_CLAIMS),
    }


def format_generation_warning(report: Mapping[str, Any]) -> tuple[str, ...]:
    if report.get("schema_version") != GENERATION_SCHEMA:
        raise BuildGenerationError("warning input is not a build-generation report")
    if report.get("status") == STATUS_AGREE:
        return ()
    lines = [f"build-generation: {report['status']} against the installed toolchain."]
    for axis in report["axes"]:
        if axis["status"] == STATUS_AGREE:
            continue
        rendered = ", ".join(
            f"{source}={_render_observation(axis['observations'][source])}"
            for source in _SOURCES
        )
        lines.append(f"  {axis['name']} [{axis['status']}]: {rendered}")
    lines.append(
        "  Declaration differences are observations, not proof that any output "
        "difference was caused by them."
    )
    return tuple(lines)


def _render_observation(observation: Mapping[str, Any]) -> str:
    state = observation["state"]
    if state == DECLARED:
        return str(observation["value"])
    if state == DECLARED_EMPTY:
        return "<declared-empty>"
    return f"<{state}>"


@dataclass(frozen=True)
class _Unit:
    kind: str
    key: str
    values: tuple[str | None, str | None, str | None]


def _validate_known_missing_stages(
    stages: Sequence[Mapping[str, Any]] | None,
) -> tuple[dict[str, Any], ...]:
    if stages is None:
        return DEFAULT_KNOWN_MISSING_STAGES
    if isinstance(stages, (str, bytes, Mapping)):
        raise BuildGenerationError(
            "known missing stages must be a sequence of mappings"
        )
    if len(stages) > MAX_KNOWN_MISSING_STAGES:
        raise BuildGenerationError(
            "known missing stage count exceeds the supported bound"
        )
    resolved: list[dict[str, Any]] = []
    seen: set[str] = set()
    for rule in stages:
        if not isinstance(rule, Mapping) or set(rule) != {
            "id",
            "unit_kind",
            "key",
            "expect",
        }:
            raise BuildGenerationError("known missing stage has unknown/missing keys")
        identifier, unit_kind, key, expect = (
            rule["id"],
            rule["unit_kind"],
            rule["key"],
            rule["expect"],
        )
        if not all(
            isinstance(item, str) for item in (identifier, unit_kind, key, expect)
        ):
            raise BuildGenerationError("known missing stage fields must be strings")
        if any(
            not item or len(_utf8(item)) > MAX_LABEL_BYTES for item in (identifier, key)
        ):
            raise BuildGenerationError(
                "known missing stage labels must be nonempty bounded strings"
            )
        if unit_kind not in {"boot-scalar", "manifest"}:
            raise BuildGenerationError(
                f"known missing stage unit_kind {unit_kind!r} is unknown"
            )
        if expect not in {"empty", "absent"}:
            raise BuildGenerationError(
                f"known missing stage expect {expect!r} is unknown"
            )
        if unit_kind == "manifest" and expect != "absent":
            raise BuildGenerationError(
                "a manifest known missing stage can only expect absence"
            )
        if not identifier or identifier in seen:
            raise BuildGenerationError(
                "known missing stage ids must be unique and non-empty"
            )
        seen.add(identifier)
        resolved.append(
            {"id": identifier, "unit_kind": unit_kind, "key": key, "expect": expect}
        )
    return tuple(resolved)


DEFAULT_KNOWN_MISSING_STAGES: tuple[dict[str, Any], ...] = (
    {
        "id": "device-db-version-unpopulated",
        "unit_kind": "boot-scalar",
        "key": "DeviceDBVersion",
        "expect": "empty",
    },
)


def _manifest_units(snapshots: Sequence[Any]) -> list[_Unit]:
    names = sorted({entry.name for snapshot in snapshots for entry in snapshot.entries})
    units: list[_Unit] = []
    for name in names:
        values: list[str | None] = []
        for snapshot in snapshots:
            match = next(
                (entry for entry in snapshot.entries if entry.name == name), None
            )
            values.append(None if match is None else match.sha256)
        units.append(_Unit("manifest", name, (values[0], values[1], values[2])))
    return units


def _boot_units(snapshots: Sequence[Any]) -> tuple[list[_Unit], dict[str, Any]]:
    parsed: list[dict[str, str]] = []
    for stage, snapshot in zip(_STAGES, snapshots):
        payload = _boot_payload(snapshot)
        if payload is None:
            return [], {
                "status": STATUS_UNCLASSIFIED,
                "reason": f"{stage} package contains no boot.bt",
            }
        try:
            values, _order = _parse_key_values(payload)
        except ArtifactDiffError as exc:
            return [], {
                "status": STATUS_UNCLASSIFIED,
                "reason": f"{stage} boot.bt is unclassified: {exc}",
            }
        parsed.append(values)
    keys = sorted(set().union(*(set(item) for item in parsed)))
    units = [
        _Unit(
            "boot-scalar",
            key,
            (parsed[0].get(key), parsed[1].get(key), parsed[2].get(key)),
        )
        for key in keys
    ]
    return units, {"status": "classified", "reason": None}


def _shape(value: str | None) -> str:
    if value is None:
        return "absent"
    if value == "":
        return "empty"
    return "present"


def _matched_rule(
    unit: _Unit, rules: Sequence[Mapping[str, Any]]
) -> Mapping[str, Any] | None:
    baseline, control, edited = unit.values
    for rule in rules:
        if rule["unit_kind"] != unit.kind:
            continue
        if unit.key != rule["key"] and unit.key.rsplit("/", 1)[-1] != rule["key"]:
            continue
        if rule["expect"] == "empty":
            if control == "" and edited == "" and baseline != "":
                return rule
        elif control is None and edited is None and baseline is not None:
            return rule
    return None


def _classify_unit(unit: _Unit) -> str | None:
    baseline, control, edited = unit.values
    if baseline == control == edited:
        return None
    if baseline != control and control == edited:
        return CONTROL_ASSOCIATED
    if baseline == control and control != edited:
        return EDIT_ASSOCIATED
    return AMBIGUOUS_CONTROL_AND_EDIT


def _delta_row(unit: _Unit, classification: str, rule_id: str | None) -> dict[str, Any]:
    row: dict[str, Any] = {
        "unit": f"{unit.kind}:{unit.key}",
        "kind": unit.kind,
        "key": unit.key,
        "classification": classification,
        "known_missing_stage_id": rule_id,
        "shape": {stage: _shape(value) for stage, value in zip(_STAGES, unit.values)},
    }
    if unit.kind == "manifest":
        row["content_sha256"] = dict(zip(_STAGES, unit.values))
    else:
        # Boot values can identify the program. Publish their digests and shapes.
        row["value_sha256"] = {
            stage: None if value is None else _digest(value.encode("utf-8"))
            for stage, value in zip(_STAGES, unit.values)
        }
    return row


def attribute_build_changes(
    *,
    baseline_lpz: str | Path,
    control_lpz: str | Path,
    edited_lpz: str | Path,
    known_missing_stages: Sequence[Mapping[str, Any]] | None = None,
    control_source_unchanged: bool = False,
) -> dict[str, Any]:
    """Stage attribution requires the caller to establish source equality independently."""

    if not isinstance(control_source_unchanged, bool):
        raise BuildGenerationError("control_source_unchanged must be a boolean")
    rules = _validate_known_missing_stages(known_missing_stages)
    snapshots = []
    for stage, path in zip(_STAGES, (baseline_lpz, control_lpz, edited_lpz)):
        try:
            snapshots.append(load_lpz(path))
        except ArtifactDiffError as exc:
            raise BuildGenerationError(f"{stage} LPZ refused: {exc}") from exc

    units = _manifest_units(snapshots)
    boot_units, boot_state = _boot_units(snapshots)
    units.extend(boot_units)

    deltas: dict[str, list[dict[str, Any]]] = {"manifest": [], "boot_scalars": []}
    counts = {name: 0 for name in CLASSIFICATIONS}
    matched_rules: set[str] = set()
    truncated = {"manifest": False, "boot_scalars": False}
    for unit in units:
        rule = _matched_rule(unit, rules)
        if rule is not None:
            classification, rule_id = KNOWN_MISSING_STAGE, str(rule["id"])
        else:
            classification = _classify_unit(unit)
            if classification is None:
                continue
            rule_id = None
        if not control_source_unchanged:
            classification, rule_id = UNATTRIBUTED, None
        counts[classification] += 1
        if rule_id is not None:
            matched_rules.add(rule_id)
        bucket = "manifest" if unit.kind == "manifest" else "boot_scalars"
        if len(deltas[bucket]) >= MAX_REPORTED_DELTAS:
            truncated[bucket] = True
            continue
        deltas[bucket].append(_delta_row(unit, classification, rule_id))

    manifest_names = [
        {entry.name for entry in snapshot.entries} for snapshot in snapshots
    ]
    inputs = {
        stage: {
            "sha256": snapshot.sha256,
            "bytes": snapshot.bytes,
            "entry_count": len(snapshot.entries),
        }
        for stage, snapshot in zip(_STAGES, snapshots)
    }
    inputs["known_missing_stages_sha256"] = _bind({"rules": [dict(r) for r in rules]})
    inputs["control_source_unchanged"] = control_source_unchanged

    if boot_state["status"] == STATUS_UNCLASSIFIED or counts[UNATTRIBUTED]:
        status = STATUS_UNCLASSIFIED
    elif counts[AMBIGUOUS_CONTROL_AND_EDIT]:
        status = "partially-attributed"
    elif any(counts[name] for name in CLASSIFICATIONS):
        status = "attributed"
    else:
        status = "no-observed-deltas"

    return {
        "schema_version": ATTRIBUTION_SCHEMA,
        "status": status,
        "counts": counts,
        "deltas": deltas,
        "deltas_truncated": truncated,
        "manifest": {
            "added_by_control": sorted(manifest_names[1] - manifest_names[0]),
            "removed_by_control": sorted(manifest_names[0] - manifest_names[1]),
            "added_by_edit": sorted(manifest_names[2] - manifest_names[1]),
            "removed_by_edit": sorted(manifest_names[1] - manifest_names[2]),
        },
        "boot_scalars": boot_state,
        "known_missing_stages": {
            "declared": [dict(rule) for rule in rules],
            "matched_ids": sorted(matched_rules),
        },
        "inputs": inputs,
        "inputs_sha256": _bind(inputs),
        "claims": dict(_ATTRIBUTION_CLAIMS),
    }


__all__ = [
    "ATTRIBUTION_SCHEMA",
    "AXIS_NAMES",
    "AMBIGUOUS_CONTROL_AND_EDIT",
    "BuildGenerationError",
    "CLASSIFICATIONS",
    "CONTROL_ASSOCIATED",
    "DEFAULT_KNOWN_MISSING_STAGES",
    "EDIT_ASSOCIATED",
    "GENERATION_AXES",
    "GENERATION_SCHEMA",
    "KNOWN_MISSING_STAGE",
    "UNATTRIBUTED",
    "DATABASE_AXES",
    "attribute_build_changes",
    "block_release_declarations",
    "compare_build_generations",
    "format_generation_warning",
    "malformed_block_versions",
    "program_database_requirements",
    "release_key",
]
