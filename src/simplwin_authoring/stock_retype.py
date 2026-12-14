from __future__ import annotations

from hashlib import sha256
from typing import Any, Mapping

from simpl_compiler.encoder_support import stock_symbol_encoder_support
from simplwin_assets import canonical_json
from simplwin_catalog import StockSymbolEntryV2

from .group_state import public_cue_group_marker


STOCK_RETYPE_REASON_CODES = (
    "catalog-schema-unsupported",
    "catalog-asset-disagreement",
    "identical-class",
    "parameterized-entry",
    "pin-policy-unsupported",
    "pin-index-noncontiguous",
    "group-marker-cue",
    "pin-contract-mismatch",
    "catalog-version-mismatch",
    "encoder-profile-mismatch",
    "not-natively-encodable",
)

#: Class identity is deliberately excluded from the interface comparison because the edit changes it.
STOCK_RETYPE_CONTRACT_SCHEMA = "simplwin.stock-symbol-retype-contract/v1"


class StockRetypeError(ValueError):
    """Only the refusal code is safe for publication."""

    def __init__(self, code: str, message: str) -> None:
        if code not in STOCK_RETYPE_REASON_CODES:
            raise ValueError("stock-retype refusal carries an unregistered reason code")
        super().__init__(message)
        self.code = code


def materialized_interface_contract(entry: Any, *, label: str) -> dict[str, Any]:
    """Compare only contiguous required pins with no parameters, where insertion has one canonical shape."""

    if not isinstance(entry, StockSymbolEntryV2):
        raise StockRetypeError(
            "catalog-schema-unsupported",
            f"{label} stock-symbol entry is not a v2 catalog entry",
        )
    if entry.parameters:
        raise StockRetypeError(
            "parameterized-entry",
            f"{label} stock-symbol entry declares parameters; a retype carries "
            "no evidence that a parameter value means the same thing to a "
            "different class",
        )
    for direction, pins in (("input", entry.input_pins), ("output", entry.output_pins)):
        if [pin.index for pin in pins] != list(range(1, len(pins) + 1)):
            raise StockRetypeError(
                "pin-index-noncontiguous",
                f"{label} stock-symbol entry declares non-contiguous {direction} "
                "pin indices",
            )
        for pin in pins:
            if pin.binding_policy != "required":
                raise StockRetypeError(
                    "pin-policy-unsupported",
                    f"{label} stock-symbol entry declares a non-required "
                    f"{direction} pin binding policy",
                )
            if public_cue_group_marker(pin.cue) is not None:
                raise StockRetypeError(
                    "group-marker-cue",
                    f"{label} stock-symbol entry declares a grouped {direction} "
                    "pin cue",
                )
    return {
        "schema_version": STOCK_RETYPE_CONTRACT_SCHEMA,
        "database_version": entry.database_version,
        "device_database_version": entry.device_database_version,
        "encoder_profile": entry.encoder_profile,
        "inputs": [pin.to_dict() for pin in entry.input_pins],
        "outputs": [pin.to_dict() for pin in entry.output_pins],
        "parameters": [],
    }


def validate_retype_contract(
    current: Any,
    replacement: Any,
    *,
    current_catalog: Mapping[str, Any],
    replacement_catalog: Mapping[str, Any],
) -> dict[str, Any]:
    """Both source and destination must come from the same locked catalog asset."""

    current_contract = materialized_interface_contract(current, label="current")
    replacement_contract = materialized_interface_contract(
        replacement, label="replacement"
    )
    if dict(current_catalog) != dict(replacement_catalog):
        raise StockRetypeError(
            "catalog-asset-disagreement",
            "a retype compares two entries of one locked catalog document, not "
            "two separately resolved catalog assets",
        )
    if current.code == replacement.code:
        raise StockRetypeError(
            "identical-class",
            "the requested stock-symbol class is the class already carried",
        )
    if current_contract["encoder_profile"] != replacement_contract["encoder_profile"]:
        raise StockRetypeError(
            "encoder-profile-mismatch",
            "the two stock-symbol classes declare different encoder profiles",
        )
    for field, code in (
        ("database_version", "catalog-version-mismatch"),
        ("device_database_version", "catalog-version-mismatch"),
    ):
        if current_contract[field] != replacement_contract[field]:
            raise StockRetypeError(
                code,
                f"the two stock-symbol classes declare a different {field}",
            )
    if current_contract != replacement_contract:
        raise StockRetypeError(
            "pin-contract-mismatch",
            "the two stock-symbol classes do not declare exactly the same pin, "
            "signal-type, binding-policy and parameter contract",
        )
    for label, entry in (("current", current), ("replacement", replacement)):
        assert_natively_encodable(entry, label=label)
    return {
        "schema_version": STOCK_RETYPE_CONTRACT_SCHEMA,
        "contract": current_contract,
        "contract_sha256": sha256(canonical_json(current_contract)).hexdigest(),
        "declared_input_count": len(current_contract["inputs"]),
        "declared_output_count": len(current_contract["outputs"]),
    }


def assert_natively_encodable(entry: Any, *, label: str) -> dict[str, Any]:
    support = stock_symbol_encoder_support(
        entry.code,
        input_count=len(entry.input_pins),
        output_count=len(entry.output_pins),
        parameter_count=len(entry.parameters),
        input_types=tuple(pin.signal_type for pin in entry.input_pins),
        output_types=tuple(pin.signal_type for pin in entry.output_pins),
    )
    if not support["eligible"] or support["profile"] != entry.encoder_profile:
        raise StockRetypeError(
            "not-natively-encodable",
            f"the {label} stock-symbol code/shape/profile is not natively "
            "encodable",
        )
    return support
