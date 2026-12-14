from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping

from simplwin_catalog import (
    CatalogError,
    CatalogResolver,
    ModuleInterface,
    ModulePin,
    authoritative_source_name,
    structural_interface_issues,
    untyped_public_cue_issue,
)
from simplwin_authoring.group_state import (
    GROUP_STATE_COUNT_FIELDS,
    GROUP_STATE_SLOT_PREFIX,
    ModuleGroupState,
    ModuleGroupStateError,
    public_cue_group_marker,
    validate_group_state_carriage,
)
from smw_parser.module_inline import ModuleIdentityError, module_lookup_key
from smw_parser.parse_smw import RawBlock

#: Only a plaintext public-argument graph establishes pin types independently of cue-family guesses.
SUPPORTED_MODULE_FORMAT = "umc"

#: An unmodeled instance field could carry a per-pin qualifier.
_ALLOWED_MODULE_FIELDS = frozenset(
    {
        "ObjTp",
        "H",
        "SmC",
        "Nm",
        "ObjVer",
        "SmVr",
        "PrH",
        "CF",
        "n1I",
        "n1O",
        "mI",
        "mO",
        "tO",
        "mP",
        "HandF",
        "PropF",
        *GROUP_STATE_COUNT_FIELDS,
    }
)
_ALLOWED_MODULE_FIELD_FAMILIES = (
    "I",
    "O",
    "P",
    "Cmn",
    "Plb",
    f"{GROUP_STATE_SLOT_PREFIX}I",
    f"{GROUP_STATE_SLOT_PREFIX}O",
)
_NUMBERED_FIELD = re.compile(r"([A-Za-z]+)([1-9][0-9]*)")

#: OpF=0 suppresses the declaration and its descendants from the compiled program.
_SUPPRESSION_FIELD = "OpF"


class ModulePinContractError(ValueError):
    """One locked module instance cannot supply a rebindable pin contract."""


@dataclass(frozen=True)
class ModulePinContract:
    role: str
    asset_id: str
    asset_version: str
    asset_sha256: str
    interface_sha256: str
    module_identity_sha256: str
    module_format: str
    declared_input_pins: int
    declared_output_pins: int
    declared_parameters: int
    direction: str
    pin: int
    cue: str
    signal_type: str
    group_state: ModuleGroupState | None = None

    def to_evidence(self) -> dict[str, Any]:
        """Omitting absent pin-group state preserves the evidence shape of ungrouped instances."""

        evidence = {
            "role": self.role,
            "asset_id": self.asset_id,
            "version": self.asset_version,
            "sha256": self.asset_sha256,
            "interface_sha256": self.interface_sha256,
            "module_identity_sha256": self.module_identity_sha256,
            "format": self.module_format,
            "declared_input_pins": self.declared_input_pins,
            "declared_output_pins": self.declared_output_pins,
            "declared_parameters": self.declared_parameters,
        }
        pin_groups = self.group_state.to_evidence() if self.group_state else None
        if pin_groups is not None:
            evidence["pin_groups"] = pin_groups
        return evidence


def module_query_identity(query: str) -> str:
    """Hash the query because a logical module filename can identify a customer."""

    try:
        return module_lookup_key(query).identity_digest
    except ModuleIdentityError:
        return "unaddressable"


def resolve_locked_module_interface(
    resolver: CatalogResolver,
    *,
    query: str,
    version: str,
    expected_asset_id: str,
    expected_sha256: str,
    expected_interface_sha256: str,
) -> tuple[Any, ModuleInterface]:
    subject = f"module {module_query_identity(query)}"
    try:
        resolution = resolver.resolve_module(query, version=version)
    except CatalogError as exc:
        raise ModulePinContractError(str(exc)) from exc
    descriptor = resolution.descriptor
    interface = resolution.interface
    if (
        descriptor.asset_id != expected_asset_id
        or descriptor.version != version
        or descriptor.sha256 != expected_sha256
    ):
        raise ModulePinContractError(
            f"{subject}: resolved module asset identity disagrees"
        )
    if interface is None or interface.interface_sha256 != expected_interface_sha256:
        raise ModulePinContractError(f"{subject}: module interface identity disagrees")
    filename = authoritative_source_name(descriptor)
    if filename.casefold() != query.casefold():
        raise ModulePinContractError(
            f"{subject}: resolved authoritative filename is not the queried one"
        )
    if interface.format != SUPPORTED_MODULE_FORMAT:
        raise ModulePinContractError(
            f"{subject}: a module pin contract requires a plaintext "
            f"{SUPPORTED_MODULE_FORMAT} interface"
        )
    if not interface.fixed_shape:
        raise ModulePinContractError(
            f"{subject}: a module pin contract requires a fixed-shape interface"
        )
    structural = structural_interface_issues(interface)
    if structural:
        raise ModulePinContractError(
            f"{subject}: module interface is structurally incomplete; "
            + "; ".join(structural)
        )
    return resolution, interface


def validate_module_instance_carriage(
    block: RawBlock, interface: ModuleInterface, *, subject: str
) -> ModuleGroupState:
    """Sparse instance fields establish pin indices only when declared counts match the locked interface."""

    singletons = ("ObjTp", "H", "SmC", "Nm", "PrH", "n1I", "n1O", "mI", "mO", "tO")
    if any(len(block.get_all(key)) != 1 for key in singletons):
        raise ModulePinContractError(
            f"{subject}: module singleton fields are malformed"
        )
    if block.get_int("SmC") != 155:
        raise ModulePinContractError(f"{subject}: target raw block is not SmC=155")
    if block.get(_SUPPRESSION_FIELD) is not None:
        raise ModulePinContractError(
            f"{subject}: declaration carries the suppression flag "
            f"{_SUPPRESSION_FIELD}, whose only understood value emits no record"
        )
    for key, _value in block.pairs:
        if key in _ALLOWED_MODULE_FIELDS:
            continue
        match = _NUMBERED_FIELD.fullmatch(key)
        if match is not None and match.group(1) in _ALLOWED_MODULE_FIELD_FAMILIES:
            continue
        raise ModulePinContractError(
            f"{subject}: module raw carriage carries an unmodeled field {key!r}"
        )
    declared = {
        "n1I": len(interface.input_pins),
        "n1O": len(interface.output_pins),
        "mI": len(interface.input_pins),
        "mO": len(interface.output_pins),
        "tO": len(interface.output_pins),
        "mP": len(interface.parameters),
    }
    for key, expected in declared.items():
        observed = block.get_int(key)
        if observed is None and key == "mP" and expected == 0:
            continue
        if observed != expected:
            raise ModulePinContractError(
                f"{subject}: declared {key} disagrees with the locked interface"
            )
    for prefix, count in (("I", declared["n1I"]), ("O", declared["n1O"])):
        indexes = [
            int(key[1:])
            for key, _value in block.pairs
            if re.fullmatch(rf"{prefix}[1-9][0-9]*", key)
        ]
        if len(indexes) != len(set(indexes)):
            raise ModulePinContractError(f"{subject}: duplicate raw {prefix} pin field")
        if any(not 1 <= index <= count for index in indexes):
            raise ModulePinContractError(
                f"{subject}: raw {prefix} pin field outside the declared range"
            )
    parameters = [
        int(key[1:])
        for key, _value in block.pairs
        if re.fullmatch(r"P[1-9][0-9]*", key)
    ]
    if sorted(parameters) != list(range(1, declared["mP"] + 1)):
        raise ModulePinContractError(
            f"{subject}: declared parameter fields disagree with the interface"
        )
    try:
        return validate_group_state_carriage(block, interface, subject=subject)
    except ModuleGroupStateError as exc:
        raise ModulePinContractError(str(exc)) from exc


def select_module_pin(
    interface: ModuleInterface, *, direction: str, pin: int, cue: str, subject: str
) -> ModulePin:
    pins = interface.input_pins if direction == "input" else interface.output_pins
    selected = [item for item in pins if item.index == pin]
    if len(selected) != 1:
        raise ModulePinContractError(
            f"{subject}: {direction} pin {pin} is not declared by the interface"
        )
    target = selected[0]
    if target.cue != cue:
        raise ModulePinContractError(
            f"{subject}: {direction} pin {pin} cue disagrees with the interface"
        )
    if public_cue_group_marker(target.cue) is not None:
        raise ModulePinContractError(
            f"{subject}: {direction} pin {pin} is a pin-group marker, not a "
            "wireable pin"
        )
    if sum(1 for item in pins if item.cue == cue) != 1:
        raise ModulePinContractError(
            f"{subject}: {direction} pin cue is ambiguous in the locked interface"
        )
    if untyped_public_cue_issue(direction, cue) in interface.issues:
        raise ModulePinContractError(
            f"{subject}: {direction} pin is reserved or untyped by the module itself"
        )
    return target


def unverifiable_module_pins(
    interface: ModuleInterface, direction: str
) -> frozenset[int]:
    """Localized type gaps disqualify only their own pins from the instance-wide check."""

    pins = interface.input_pins if direction == "input" else interface.output_pins
    return frozenset(
        pin.index
        for pin in pins
        if untyped_public_cue_issue(direction, pin.cue) in interface.issues
    )


def module_pin_contract(
    resolver: CatalogResolver,
    block: RawBlock,
    *,
    query: str,
    version: str,
    expected_asset_id: str,
    expected_sha256: str,
    expected_interface_sha256: str,
    direction: str,
    pin: int,
    cue: str,
) -> tuple[ModulePinContract, ModuleInterface]:
    subject = f"module {module_query_identity(query)}"
    resolution, interface = resolve_locked_module_interface(
        resolver,
        query=query,
        version=version,
        expected_asset_id=expected_asset_id,
        expected_sha256=expected_sha256,
        expected_interface_sha256=expected_interface_sha256,
    )
    group_state = validate_module_instance_carriage(block, interface, subject=subject)
    selected = select_module_pin(
        interface, direction=direction, pin=pin, cue=cue, subject=subject
    )
    descriptor = resolution.descriptor
    contract = ModulePinContract(
        role=resolution.role,
        asset_id=descriptor.asset_id,
        asset_version=descriptor.version,
        asset_sha256=descriptor.sha256,
        interface_sha256=interface.interface_sha256,
        module_identity_sha256=interface.module_identity_sha256,
        module_format=interface.format,
        declared_input_pins=len(interface.input_pins),
        declared_output_pins=len(interface.output_pins),
        declared_parameters=len(interface.parameters),
        direction=direction,
        pin=pin,
        cue=cue,
        signal_type=selected.signal_type,
        group_state=group_state,
    )
    return contract, interface


def module_instance_type_agreement(
    interface: ModuleInterface,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    signal_types: Mapping[int, str],
) -> tuple[int, int]:
    """A type contradiction anywhere in the modeled wiring invalidates the pin correspondence."""

    checked = 0
    skipped = 0
    for direction, bindings in (("input", inputs), ("output", outputs)):
        pins = interface.input_pins if direction == "input" else interface.output_pins
        by_index = {pin.index: pin for pin in pins}
        unverifiable = unverifiable_module_pins(interface, direction)
        for index, handle in sorted(bindings.items()):
            declared = by_index.get(index)
            if declared is None:
                raise ModulePinContractError(
                    f"materialized {direction} pin {index} is not declared by the "
                    "locked interface"
                )
            if public_cue_group_marker(declared.cue) is not None:
                raise ModulePinContractError(
                    f"materialized {direction} pin {index} binds a signal to a "
                    "pin-group marker, which no real instance does"
                )
            observed = signal_types.get(handle)
            if index in unverifiable or observed is None:
                skipped += 1
                continue
            if observed != declared.signal_type:
                raise ModulePinContractError(
                    f"materialized {direction} pin {index} binds a {observed} signal "
                    f"where the locked interface declares {declared.signal_type}"
                )
            checked += 1
    return checked, skipped


__all__ = [
    "SUPPORTED_MODULE_FORMAT",
    "ModuleGroupState",
    "ModuleGroupStateError",
    "ModulePinContract",
    "ModulePinContractError",
    "module_instance_type_agreement",
    "module_pin_contract",
    "module_query_identity",
    "resolve_locked_module_interface",
    "select_module_pin",
    "unverifiable_module_pins",
    "validate_module_instance_carriage",
]
