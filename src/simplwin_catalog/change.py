"""Conservative change classification for immutable central module assets."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
from typing import Any, Mapping

from simplwin_assets import AssetStore
from simplwin_assets.models import AssetDescriptor, canonical_json

from .catalog import (
    MAX_MODULE_SOURCE_BYTES,
    MODULE_KINDS,
    CatalogError,
    ModuleInterface,
    authoritative_source_name,
    scan_module_source,
)


MODULE_CHANGE_SCHEMA = "simplwin.module-change/v1"
MODULE_CHANGE_CLASSES = frozenset(
    {
        "content-identical",
        "implementation-only",
        "positional-pin-cue-change",
        "migration-required",
        "unverifiable",
    }
)
_CHANGE_ORDER = (
    "asset-reference",
    "content",
    "asset-kind",
    "format",
    "descriptor-policy",
    "interface-unavailable",
    "interface-completeness",
    "module-identity",
    "input-count",
    "output-count",
    "input-order-or-type",
    "output-order-or-type",
    "input-cue",
    "output-cue",
    "parameter-cue-or-count",
    "shape",
    "dependencies",
    "database-profile",
    "interface-issues",
)


class ModuleChangeError(CatalogError):
    """The requested immutable asset comparison cannot be trusted."""


@dataclass(frozen=True)
class _InspectedAsset:
    descriptor: AssetDescriptor
    interface: ModuleInterface | None

    def public_identity(self) -> dict[str, Any]:
        interface = self.interface
        return {
            "asset_id": self.descriptor.asset_id,
            "version": self.descriptor.version,
            "kind": self.descriptor.kind,
            "content_sha256": self.descriptor.sha256,
            "content_bytes": self.descriptor.size,
            "interface_sha256": (
                interface.interface_sha256 if interface is not None else None
            ),
            "module_identity_sha256": (
                interface.module_identity_sha256 if interface is not None else None
            ),
            "interface_complete": (
                interface.complete if interface is not None else False
            ),
        }


@dataclass(frozen=True)
class ModuleChangeResult:
    before: Mapping[str, Any]
    after: Mapping[str, Any]
    classification: str
    binding_compatibility: str
    changes: tuple[str, ...]
    requires_lock_update: bool
    requires_native_rebuild: bool
    requires_instance_migration: bool
    requires_explicit_review: bool

    def __post_init__(self) -> None:
        if self.classification not in MODULE_CHANGE_CLASSES:
            raise ValueError("module change classification is unsupported")
        if self.binding_compatibility not in {
            "exact",
            "positional",
            "requires-migration",
            "unverifiable",
        }:
            raise ValueError("module binding compatibility is unsupported")
        if tuple(item for item in _CHANGE_ORDER if item in self.changes) != self.changes:
            raise ValueError("module changes must be unique and canonically ordered")
        if any(not isinstance(value, bool) for value in self.requirements().values()):
            raise ValueError("module change requirements must be boolean")

    def requirements(self) -> dict[str, bool]:
        return {
            "lock_update": self.requires_lock_update,
            "native_rebuild": self.requires_native_rebuild,
            "instance_migration": self.requires_instance_migration,
            "explicit_review": self.requires_explicit_review,
        }

    def to_dict(self) -> dict[str, Any]:
        identity = {
            "before": dict(self.before),
            "after": dict(self.after),
            "classification": self.classification,
            "binding_compatibility": self.binding_compatibility,
            "changes": list(self.changes),
            "requirements": self.requirements(),
            "claims": {
                "positional_binding_preserved": self.binding_compatibility
                in {"exact", "positional"},
                "behavioral_equivalence_proven": False,
                "runtime_equivalence_proven": False,
                "automatic_promotion_allowed": False,
            },
            "donor_program_consulted": False,
        }
        return {
            "schema_version": MODULE_CHANGE_SCHEMA,
            "comparison_sha256": sha256(canonical_json(identity)).hexdigest(),
            **identity,
        }


def classify_module_change(
    store: AssetStore,
    *,
    before_asset_id: str,
    before_version: str,
    after_asset_id: str,
    after_version: str,
) -> ModuleChangeResult:
    if not isinstance(store, AssetStore):
        raise ModuleChangeError("module change requires an AssetStore")
    before = _inspect(store, before_asset_id, before_version)
    after = _inspect(store, after_asset_id, after_version)
    changes = _changes(before, after)
    same_reference = (
        before.descriptor.asset_id,
        before.descriptor.version,
        before.descriptor.sha256,
    ) == (
        after.descriptor.asset_id,
        after.descriptor.version,
        after.descriptor.sha256,
    )
    lock_update = not same_reference
    rebuild = lock_update or before.descriptor.sha256 != after.descriptor.sha256

    if (
        before.descriptor.sha256 == after.descriptor.sha256
        and _descriptor_policy(before.descriptor) == _descriptor_policy(after.descriptor)
    ):
        classification = "content-identical"
        binding = "exact"
    elif before.interface is None or after.interface is None:
        classification = "unverifiable"
        binding = "unverifiable"
    elif not before.interface.complete or not after.interface.complete:
        classification = "unverifiable"
        binding = "unverifiable"
    elif _descriptor_policy(before.descriptor) != _descriptor_policy(after.descriptor):
        classification = "migration-required"
        binding = "requires-migration"
    elif before.interface.interface_sha256 == after.interface.interface_sha256:
        classification = "implementation-only"
        binding = "exact"
    elif _supports_proven_positional_cue_binding(before.interface, after.interface) and (
        _cue_elided_interface(before.interface)
        == _cue_elided_interface(after.interface)
    ):
        classification = "positional-pin-cue-change"
        binding = "positional"
    else:
        classification = "migration-required"
        binding = "requires-migration"

    migration = classification in {"migration-required", "unverifiable"}
    review = not same_reference or classification != "content-identical"
    return ModuleChangeResult(
        before.public_identity(),
        after.public_identity(),
        classification,
        binding,
        changes,
        lock_update,
        rebuild,
        migration,
        review,
    )


def _inspect(store: AssetStore, asset_id: str, version: str) -> _InspectedAsset:
    try:
        descriptor = store.get_asset(asset_id, version)
    except (OSError, ValueError, RuntimeError) as exc:
        raise ModuleChangeError("module asset descriptor is unavailable") from exc
    if descriptor.kind not in MODULE_KINDS:
        raise ModuleChangeError("asset is not a supported module kind")
    blob = store.blob_path(descriptor.sha256)
    _verify_blob(blob, descriptor)
    try:
        interface = scan_module_source(
            blob, format_hint=authoritative_source_name(descriptor)
        )
    except (OSError, UnicodeError, ValueError, CatalogError):
        interface = None
    _verify_blob(blob, descriptor)
    return _InspectedAsset(descriptor, interface)


def _verify_blob(path: Path, descriptor: AssetDescriptor) -> None:
    try:
        details = path.lstat()
    except OSError as exc:
        raise ModuleChangeError("module asset blob is unavailable") from exc
    if path.is_symlink() or not stat.S_ISREG(details.st_mode):
        raise ModuleChangeError("module asset blob must be a regular non-symlink file")
    if details.st_size != descriptor.size:
        raise ModuleChangeError("module asset blob size disagrees with its descriptor")
    if details.st_size > MAX_MODULE_SOURCE_BYTES:
        raise ModuleChangeError("module asset exceeds the public-interface scan limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor_fd = os.open(path, flags)
    except OSError as exc:
        raise ModuleChangeError("module asset blob cannot be opened safely") from exc
    try:
        opened = os.fstat(descriptor_fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_size != descriptor.size:
            raise ModuleChangeError("module asset blob changed during inspection")
        payload = bytearray()
        while len(payload) <= MAX_MODULE_SOURCE_BYTES:
            chunk = os.read(
                descriptor_fd,
                min(1024 * 1024, MAX_MODULE_SOURCE_BYTES + 1 - len(payload)),
            )
            if not chunk:
                break
            payload.extend(chunk)
        after = os.fstat(descriptor_fd)
    except OSError as exc:
        raise ModuleChangeError("module asset blob read failed") from exc
    finally:
        os.close(descriptor_fd)
    if (
        len(payload) != descriptor.size
        or opened.st_dev != after.st_dev
        or opened.st_ino != after.st_ino
        or opened.st_size != after.st_size
        or sha256(payload).hexdigest() != descriptor.sha256
    ):
        raise ModuleChangeError("module asset blob integrity disagrees")


def _descriptor_policy(descriptor: AssetDescriptor) -> tuple[Any, ...]:
    return (
        descriptor.kind,
        Path(authoritative_source_name(descriptor)).suffix.casefold(),
        descriptor.license_class,
        descriptor.distribution,
        descriptor.media_type,
        tuple(sorted(descriptor.compatibility.items())),
        tuple(sorted(descriptor.metadata.items())),
    )


def _pin_structure(interface: ModuleInterface, direction: str) -> tuple[tuple[int, str], ...]:
    pins = interface.input_pins if direction == "input" else interface.output_pins
    return tuple((pin.index, pin.signal_type) for pin in pins)


def _pin_cues(interface: ModuleInterface, direction: str) -> tuple[str, ...]:
    pins = interface.input_pins if direction == "input" else interface.output_pins
    return tuple(pin.cue for pin in pins)


def _shape(interface: ModuleInterface) -> tuple[Any, ...]:
    return (
        interface.fixed_inputs,
        interface.fixed_outputs,
        interface.fixed_parameters,
        interface.minimum_variable_inputs,
        interface.minimum_variable_outputs,
        interface.minimum_variable_parameters,
        interface.fixed_shape,
    )


def _cue_elided_interface(interface: ModuleInterface) -> tuple[Any, ...]:
    return (
        interface.name,
        interface.format,
        _pin_structure(interface, "input"),
        _pin_structure(interface, "output"),
        interface.parameters,
        _shape(interface),
        interface.dependencies,
        interface.database_version,
        interface.device_database_version,
        interface.complete,
        interface.issues,
        interface.module_identity_sha256,
    )


def _supports_proven_positional_cue_binding(
    before: ModuleInterface, after: ModuleInterface
) -> bool:
    return before.format == after.format == "umc"


def _changes(
    before: _InspectedAsset, after: _InspectedAsset
) -> tuple[str, ...]:
    observed: set[str] = set()
    left_descriptor = before.descriptor
    right_descriptor = after.descriptor
    if (left_descriptor.asset_id, left_descriptor.version) != (
        right_descriptor.asset_id,
        right_descriptor.version,
    ):
        observed.add("asset-reference")
    if left_descriptor.sha256 != right_descriptor.sha256:
        observed.add("content")
    if left_descriptor.kind != right_descriptor.kind:
        observed.add("asset-kind")
    if Path(authoritative_source_name(left_descriptor)).suffix.casefold() != Path(
        authoritative_source_name(right_descriptor)
    ).suffix.casefold():
        observed.add("format")
    if _descriptor_policy(left_descriptor) != _descriptor_policy(right_descriptor):
        observed.add("descriptor-policy")

    left = before.interface
    right = after.interface
    if left is None or right is None:
        observed.add("interface-unavailable")
        return tuple(item for item in _CHANGE_ORDER if item in observed)
    if left.complete != right.complete:
        observed.add("interface-completeness")
    if left.module_identity_sha256 != right.module_identity_sha256:
        observed.add("module-identity")
    if len(left.input_pins) != len(right.input_pins):
        observed.add("input-count")
    if len(left.output_pins) != len(right.output_pins):
        observed.add("output-count")
    if _pin_structure(left, "input") != _pin_structure(right, "input"):
        observed.add("input-order-or-type")
    if _pin_structure(left, "output") != _pin_structure(right, "output"):
        observed.add("output-order-or-type")
    if _pin_cues(left, "input") != _pin_cues(right, "input"):
        observed.add("input-cue")
    if _pin_cues(left, "output") != _pin_cues(right, "output"):
        observed.add("output-cue")
    if left.parameters != right.parameters:
        observed.add("parameter-cue-or-count")
    if _shape(left) != _shape(right):
        observed.add("shape")
    if left.dependencies != right.dependencies:
        observed.add("dependencies")
    if (left.database_version, left.device_database_version) != (
        right.database_version,
        right.device_database_version,
    ):
        observed.add("database-profile")
    if left.issues != right.issues:
        observed.add("interface-issues")
    return tuple(item for item in _CHANGE_ORDER if item in observed)
