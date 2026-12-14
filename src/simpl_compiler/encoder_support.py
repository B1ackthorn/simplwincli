"""Native encoder eligibility depends on the declared shape as well as the catalog symbol code."""

from __future__ import annotations

from collections.abc import Sequence
import re
from typing import Any

from .codegen.bin_gen import (
    SMC_TO_ANALOG_RECORD_KIND,
    SMC_TO_DIGITAL_RECORD_KIND,
    SMC_TO_TIMED_RECORD_KIND,
    digital_primitive_shape_ok,
    parse_analog_value,
    parse_duration_ticks,
)
from .ir_selection import SELECTION_PROFILE

ENCODER_SUPPORT_SCHEMA = "simpl-compiler.stock-symbol-encoder-support/v1"
ENCODER_PROFILE = SELECTION_PROFILE
DURATION_LITERAL_SCHEMA = "simpl-compiler.stock-symbol-duration-literal/v1"
POLICY_ENCODER_SUPPORT_SCHEMA = "simpl-compiler.stock-symbol-policy-support/v1"
CONSTANT_LITERAL_SCHEMA = "simpl-compiler.constant-literal/v1"
MAX_DURATION_LITERAL_LENGTH = 128

_CONSTANT_LITERAL = re.compile(
    r"(?:0|[1-9][0-9]*)[dD]|[0-9A-Fa-f]+[hH]|(?:0|[1-9][0-9]*)(?:\.[0-9]+)?%"
)

FAMILY_DIGITAL_PRIMITIVE = "digital-primitive"
FAMILY_TIMED_OR_ANALOG_PRIMITIVE = "timed-or-analog-primitive"
FAMILY_UNSUPPORTED = "unsupported-symbol-class"


# Eligible (inputs, outputs) shapes, each backed by retained byte evidence; no arity is inferred between rows.
_ELIGIBLE_DIGITAL_PRIMITIVE_SHAPES = {
    1: frozenset({(2, 1), (3, 1)}),  # AND
    3: frozenset({(1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1), (7, 1)}),  # OR
    4: frozenset({(1, 1), (2, 1), (3, 1), (4, 1), (5, 1)}),  # NOR
    12: frozenset({(2, 2)}),  # Set/Reset Latch (2x1 needs sparse declaration)
    13: frozenset({(3, 2)}),  # Toggle (full connected form only)
    20: frozenset({(2, 1), (3, 2), (4, 3), (6, 5), (8, 7)}),  # Buffer
    99: frozenset({(1, 1), (1, 6)}),  # Button Presser
    205: frozenset({(1, 1)}),  # NOT
}

# Serial Buffer (SmC=56) with mixed signal types: type-permissive in the private encoder, not at this boundary.
_ELIGIBLE_TYPED_DIGITAL_PRIMITIVE_SHAPES = {
    56: frozenset(
        {
            (("digital", "digital"), ("digital",), 0),
            (("digital", "analog"), ("analog",), 0),
            (("digital", "serial"), ("serial",), 0),
        }
    )
}

# (inputs, outputs, parameters); the Stepper (SmC=98) rows are a retained list, not a P=2*(O-1) formula.
_ELIGIBLE_TIMED_PRIMITIVE_SHAPES = {
    11: frozenset({(1, 2, 1)}),  # Pulse Stretcher: I1 / O1,O2 / P1 (extend_time)
    21: frozenset({(5, 4, 1)}),  # Multiple One Shots: I1 absent, I2..I5/O1..O4/P1
    98: frozenset(
        {
            (1, 2, 2),
            (1, 2, 4),
            (1, 4, 6),
            (1, 5, 8),
            (1, 6, 10),
            (1, 7, 12),
            (1, 11, 20),
        }
    ),
}

# A catalog policy label is never self-authorizing: it must match one of these retained-evidence rows.
_ELIGIBLE_POLICY_SHAPES = {
    11: frozenset(
        {
            (
                ("required",),
                ("required", "optional-dummy"),
                1,
            )
        }
    ),
    12: frozenset(
        {
            (
                ("required", "required"),
                ("required", "absent"),
                0,
            )
        }
    ),
    13: frozenset(
        {
            (
                ("absent", "absent", "required"),
                ("required", "absent"),
                0,
            ),
            (
                ("absent", "absent", "required"),
                ("required", "required"),
                0,
            ),
        }
    ),
    19: frozenset(
        {
            (
                ("required", "absent", "required", "required"),
                ("required", "required"),
                0,
            )
        }
    ),
    21: frozenset(
        {
            (
                ("absent", "required", "required", "required", "required"),
                ("required", "required", "required", "required"),
                1,
            ),
            (
                ("absent", "required"),
                ("required",),
                1,
            ),
            (
                (
                    "absent",
                    "required",
                    "required",
                    "required",
                    "required",
                    "required",
                ),
                (
                    "required",
                    "required",
                    "required",
                    "required",
                    "required",
                ),
                1,
            ),
        }
    ),
    98: frozenset(
        {
            (("required",), ("required",) * 2, 2),
            (("required",), ("required",) * 2, 4),
            (("required",), ("required",) * 4, 6),
            (("required",), ("required",) * 5, 8),
            (("required",), ("required",) * 6, 10),
            (("required",), ("required",) * 7, 12),
            (("required",), ("required",) * 11, 20),
        }
    ),
}


def stock_symbol_policy_encoder_support(
    code: int,
    *,
    input_types: Sequence[str],
    output_types: Sequence[str],
    input_policies: Sequence[str],
    output_policies: Sequence[str],
    parameter_count: int,
) -> dict[str, Any]:
    input_types_tuple = tuple(input_types)
    output_types_tuple = tuple(output_types)
    input_policy_tuple = tuple(input_policies)
    output_policy_tuple = tuple(output_policies)
    framing_valid = (
        len(input_types_tuple) == len(input_policy_tuple)
        and len(output_types_tuple) == len(output_policy_tuple)
        and all(policy in {"required", "absent"} for policy in input_policy_tuple)
        and all(
            policy in {"required", "absent", "optional-dummy"}
            for policy in output_policy_tuple
        )
    )
    materialized_input_count = sum(policy != "absent" for policy in input_policy_tuple)
    materialized_output_count = sum(
        policy != "absent" for policy in output_policy_tuple
    )
    exact_row = (input_policy_tuple, output_policy_tuple, parameter_count)
    eligible = (
        framing_valid
        and exact_row in _ELIGIBLE_POLICY_SHAPES.get(code, frozenset())
        and input_types_tuple == ("digital",) * len(input_types_tuple)
        and output_types_tuple == ("digital",) * len(output_types_tuple)
    )
    if eligible and code in SMC_TO_DIGITAL_RECORD_KIND:
        eligible = digital_primitive_shape_ok(
            code,
            materialized_input_count,
            materialized_output_count,
        )
    return {
        "schema_version": POLICY_ENCODER_SUPPORT_SCHEMA,
        "profile": ENCODER_PROFILE,
        "code": code,
        "input_types": list(input_types_tuple),
        "output_types": list(output_types_tuple),
        "input_policies": list(input_policy_tuple),
        "output_policies": list(output_policy_tuple),
        "parameter_count": parameter_count,
        "declared_input_count": len(input_policy_tuple),
        "declared_output_count": len(output_policy_tuple),
        "materialized_input_count": materialized_input_count,
        "materialized_output_count": materialized_output_count,
        "eligible": eligible,
    }


def validate_duration_literal(literal: str) -> dict[str, Any]:
    """Return native duration ticks only for values the record can encode."""

    if (
        not isinstance(literal, str)
        or not literal
        or len(literal) > MAX_DURATION_LITERAL_LENGTH
        or literal != literal.strip()
        or not literal.isascii()
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in literal)
    ):
        raise ValueError(
            "duration literal must be a bounded, single-line, unpadded string"
        )
    try:
        ticks = parse_duration_ticks(literal)
    except (ValueError, ArithmeticError) as exc:
        raise ValueError(f"duration literal does not parse: {exc}") from exc
    if not 0 <= ticks <= 0xFFFFFFFF:
        raise ValueError(
            f"duration literal ticks are outside the encodable u32 range: {ticks}"
        )
    return {
        "schema_version": DURATION_LITERAL_SCHEMA,
        "literal": literal,
        "ticks": ticks,
    }


def validate_constant_literal(literal: str) -> dict[str, Any]:
    """Require an explicit base or percent suffix because SIMPL interprets bare numbers as hexadecimal."""

    if (
        not isinstance(literal, str)
        or not literal
        or len(literal) > MAX_DURATION_LITERAL_LENGTH
        or literal != literal.strip()
        or _CONSTANT_LITERAL.fullmatch(literal) is None
    ):
        raise ValueError(
            "constant literal must be <decimal>d, <hex>h or <percent>%, unpadded"
        )
    try:
        value = parse_analog_value(literal)
    except (ValueError, ArithmeticError) as exc:
        raise ValueError(f"constant literal does not parse: {exc}") from exc
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"constant literal is outside the 16-bit range: {literal}")
    return {
        "schema_version": CONSTANT_LITERAL_SCHEMA,
        "literal": literal,
        "value": value,
    }


def stock_symbol_encoder_support(
    code: int,
    *,
    input_count: int,
    output_count: int,
    parameter_count: int,
    input_types: Sequence[str],
    output_types: Sequence[str],
) -> dict[str, Any]:
    input_types_tuple = tuple(input_types)
    output_types_tuple = tuple(output_types)
    if code in SMC_TO_DIGITAL_RECORD_KIND:
        family = FAMILY_DIGITAL_PRIMITIVE
        expected_shapes = _ELIGIBLE_DIGITAL_PRIMITIVE_SHAPES.get(code, frozenset())
        all_digital_eligible = (
            parameter_count == 0
            and (input_count, output_count) in expected_shapes
            and input_types_tuple == ("digital",) * input_count
            and output_types_tuple == ("digital",) * output_count
        )
        typed_eligible = (
            len(input_types_tuple) == input_count
            and len(output_types_tuple) == output_count
            and (input_types_tuple, output_types_tuple, parameter_count)
            in _ELIGIBLE_TYPED_DIGITAL_PRIMITIVE_SHAPES.get(code, frozenset())
        )
        eligible = (
            all_digital_eligible or typed_eligible
        ) and digital_primitive_shape_ok(code, input_count, output_count)
    elif code in SMC_TO_TIMED_RECORD_KIND or code in SMC_TO_ANALOG_RECORD_KIND:
        family = FAMILY_TIMED_OR_ANALOG_PRIMITIVE
        expected_timed_shapes = _ELIGIBLE_TIMED_PRIMITIVE_SHAPES.get(code, frozenset())
        eligible = (
            (input_count, output_count, parameter_count) in expected_timed_shapes
            and input_types_tuple == ("digital",) * input_count
            and output_types_tuple == ("digital",) * output_count
        )
    else:
        family = FAMILY_UNSUPPORTED
        eligible = False
    return {
        "schema_version": ENCODER_SUPPORT_SCHEMA,
        "profile": ENCODER_PROFILE,
        "code": code,
        "family": family,
        "input_count": input_count,
        "output_count": output_count,
        "parameter_count": parameter_count,
        "input_types": list(input_types_tuple),
        "output_types": list(output_types_tuple),
        "eligible": eligible,
    }
