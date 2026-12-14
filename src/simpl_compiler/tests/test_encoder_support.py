"""Authoring asks this contract, never a private codegen table or a catalog's own claim, whether a shape is encodable."""

from __future__ import annotations

import pytest

from simpl_compiler.codegen.bin_gen import digital_primitive_shape_ok
from simpl_compiler.encoder_support import (
    DURATION_LITERAL_SCHEMA,
    ENCODER_SUPPORT_SCHEMA,
    MAX_DURATION_LITERAL_LENGTH,
    POLICY_ENCODER_SUPPORT_SCHEMA,
    stock_symbol_encoder_support,
    stock_symbol_policy_encoder_support,
    validate_duration_literal,
)


def _support(
    code: int,
    *,
    input_count: int,
    output_count: int,
    parameter_count: int,
    input_type: str = "digital",
    output_type: str = "digital",
):
    return stock_symbol_encoder_support(
        code,
        input_count=input_count,
        output_count=output_count,
        parameter_count=parameter_count,
        input_types=(input_type,) * input_count,
        output_types=(output_type,) * output_count,
    )


def _policy_support(
    code: int,
    input_policies: tuple[str, ...],
    output_policies: tuple[str, ...],
    parameter_count: int,
):
    return stock_symbol_policy_encoder_support(
        code,
        input_types=("digital",) * len(input_policies),
        output_types=("digital",) * len(output_policies),
        input_policies=input_policies,
        output_policies=output_policies,
        parameter_count=parameter_count,
    )


def test_or_smc3_four_input_one_output_is_eligible() -> None:
    report = _support(3, input_count=4, output_count=1, parameter_count=0)
    assert report["schema_version"] == ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_or_smc3_one_input_one_output_is_eligible() -> None:
    report = _support(3, input_count=1, output_count=1, parameter_count=0)
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


@pytest.mark.parametrize("input_count", (2, 3, 5, 6, 7))
def test_retained_wide_or_shapes_are_eligible(input_count: int) -> None:
    report = _support(3, input_count=input_count, output_count=1, parameter_count=0)
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_or2_or3_exact_retained_shapes_are_eligible() -> None:
    for input_count in (2, 3):
        report = _support(3, input_count=input_count, output_count=1, parameter_count=0)
        assert report["eligible"] is True
        assert report["family"] == "digital-primitive"


@pytest.mark.parametrize("input_count", (2, 3))
def test_or2_or3_neighboring_shapes_remain_ineligible(input_count: int) -> None:
    assert (
        _support(3, input_count=input_count, output_count=2, parameter_count=0)[
            "eligible"
        ]
        is False
    )
    assert (
        _support(3, input_count=input_count, output_count=1, parameter_count=1)[
            "eligible"
        ]
        is False
    )
    assert (
        _support(
            3,
            input_count=input_count,
            output_count=1,
            parameter_count=0,
            input_type="analog",
        )["eligible"]
        is False
    )
    assert (
        _support(
            3,
            input_count=input_count,
            output_count=1,
            parameter_count=0,
            output_type="serial",
        )["eligible"]
        is False
    )


def test_or_with_a_parameter_is_not_eligible() -> None:
    report = _support(3, input_count=4, output_count=1, parameter_count=1)
    assert report["eligible"] is False


def test_unsupported_symbol_class_is_not_eligible() -> None:
    report = _support(999999, input_count=1, output_count=1, parameter_count=0)
    assert report["eligible"] is False
    assert report["family"] == "unsupported-symbol-class"


def test_timed_and_analog_primitives_are_not_yet_exposed_as_eligible() -> None:
    # One Shot (SmC=9) is internally encodable, but this query does not expose its duration and shape rules.
    report = _support(9, input_count=1, output_count=1, parameter_count=1)
    assert report["eligible"] is False
    assert report["family"] == "timed-or-analog-primitive"


@pytest.mark.parametrize("input_count", (2, 3))
def test_exact_retained_and_shapes_are_eligible(input_count: int) -> None:
    report = _support(1, input_count=input_count, output_count=1, parameter_count=0)
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_unreviewed_and_shapes_remain_ineligible() -> None:
    for input_count in (1, 4, 8):
        assert digital_primitive_shape_ok(1, input_count, 1) is True
        assert (
            _support(1, input_count=input_count, output_count=1, parameter_count=0)[
                "eligible"
            ]
            is False
        )
    assert (
        _support(1, input_count=2, output_count=2, parameter_count=0)["eligible"]
        is False
    )
    assert (
        _support(1, input_count=2, output_count=1, parameter_count=1)["eligible"]
        is False
    )


def test_exact_and_rejects_non_digital_pins() -> None:
    assert (
        _support(
            1,
            input_count=2,
            output_count=1,
            parameter_count=0,
            input_type="analog",
        )["eligible"]
        is False
    )
    assert (
        _support(
            1,
            input_count=3,
            output_count=1,
            parameter_count=0,
            output_type="serial",
        )["eligible"]
        is False
    )


def test_every_reviewed_non_promoted_code_remains_ineligible() -> None:
    for code in (19,):
        assert (
            _support(
                code,
                input_count=1,
                output_count=1,
                parameter_count=0,
            )["eligible"]
            is False
        )


@pytest.mark.parametrize(
    "input_types,output_types",
    (
        (("digital", "digital"), ("digital",)),
        (("digital", "analog"), ("analog",)),
        (("digital", "serial"), ("serial",)),
    ),
)
def test_serial_buffer_exact_typed_2x1_rows_are_eligible(
    input_types: tuple[str, ...], output_types: tuple[str, ...]
) -> None:
    report = stock_symbol_encoder_support(
        56,
        input_count=2,
        output_count=1,
        parameter_count=0,
        input_types=input_types,
        output_types=output_types,
    )
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


@pytest.mark.parametrize(
    "input_types,output_types,parameter_count",
    (
        (("analog", "analog"), ("analog",), 0),
        (("serial", "serial"), ("serial",), 0),
        (("digital", "analog"), ("serial",), 0),
        (("digital", "serial"), ("analog",), 0),
        (("digital", "digital"), ("digital",), 1),
    ),
)
def test_serial_buffer_neighboring_type_and_parameter_rows_remain_ineligible(
    input_types: tuple[str, ...],
    output_types: tuple[str, ...],
    parameter_count: int,
) -> None:
    assert not stock_symbol_encoder_support(
        56,
        input_count=2,
        output_count=1,
        parameter_count=parameter_count,
        input_types=input_types,
        output_types=output_types,
    )["eligible"]


def test_serial_buffer_3x2_remains_outside_public_authoring_contract() -> None:
    assert not stock_symbol_encoder_support(
        56,
        input_count=3,
        output_count=2,
        parameter_count=0,
        input_types=("digital", "serial", "serial"),
        output_types=("serial", "serial"),
    )["eligible"]
    assert not stock_symbol_encoder_support(
        56,
        input_count=1,
        output_count=1,
        parameter_count=0,
        input_types=("digital",),
        output_types=("digital",),
    )["eligible"]


def test_or_with_wrong_input_or_output_count_is_not_eligible() -> None:
    for input_count in (0, 8, 9):
        assert (
            _support(3, input_count=input_count, output_count=1, parameter_count=0)[
                "eligible"
            ]
            is False
        )
    assert (
        _support(3, input_count=4, output_count=2, parameter_count=0)["eligible"]
        is False
    )
    assert (
        _support(3, input_count=1, output_count=2, parameter_count=0)["eligible"]
        is False
    )


def test_or_with_non_digital_pins_is_not_eligible() -> None:
    assert (
        _support(
            3,
            input_count=4,
            output_count=1,
            parameter_count=0,
            input_type="analog",
        )["eligible"]
        is False
    )
    assert (
        _support(
            3,
            input_count=4,
            output_count=1,
            parameter_count=0,
            output_type="serial",
        )["eligible"]
        is False
    )


def test_not_smc205_one_input_one_output_is_eligible() -> None:
    report = _support(205, input_count=1, output_count=1, parameter_count=0)
    assert report["schema_version"] == ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_not_with_a_parameter_is_not_eligible() -> None:
    report = _support(205, input_count=1, output_count=1, parameter_count=1)
    assert report["eligible"] is False


def test_not_with_wrong_input_or_output_count_is_not_eligible() -> None:
    assert (
        _support(205, input_count=2, output_count=1, parameter_count=0)["eligible"]
        is False
    )
    assert (
        _support(205, input_count=1, output_count=2, parameter_count=0)["eligible"]
        is False
    )


def test_not_with_non_digital_pins_is_not_eligible() -> None:
    assert (
        _support(
            205,
            input_count=1,
            output_count=1,
            parameter_count=0,
            input_type="analog",
        )["eligible"]
        is False
    )
    assert (
        _support(
            205,
            input_count=1,
            output_count=1,
            parameter_count=0,
            output_type="serial",
        )["eligible"]
        is False
    )


def test_nor_smc4_one_input_one_output_is_eligible() -> None:
    report = _support(4, input_count=1, output_count=1, parameter_count=0)
    assert report["schema_version"] == ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


@pytest.mark.parametrize("input_count", (2, 3, 4, 5))
def test_retained_wide_nor_shapes_are_eligible(input_count: int) -> None:
    report = _support(4, input_count=input_count, output_count=1, parameter_count=0)
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_nor_with_a_parameter_is_not_eligible() -> None:
    report = _support(4, input_count=1, output_count=1, parameter_count=1)
    assert report["eligible"] is False


def test_nor_with_wrong_input_or_output_count_is_not_eligible() -> None:
    for retained_count in (1, 2, 3, 4, 5):
        assert digital_primitive_shape_ok(4, retained_count, 1) is True
    for input_count in (0, 6, 7):
        assert (
            _support(4, input_count=input_count, output_count=1, parameter_count=0)[
                "eligible"
            ]
            is False
        )
    assert (
        _support(4, input_count=1, output_count=2, parameter_count=0)["eligible"]
        is False
    )


def test_nor_with_non_digital_pins_is_not_eligible() -> None:
    assert (
        _support(
            4,
            input_count=1,
            output_count=1,
            parameter_count=0,
            input_type="analog",
        )["eligible"]
        is False
    )
    assert (
        _support(
            4,
            input_count=1,
            output_count=1,
            parameter_count=0,
            output_type="serial",
        )["eligible"]
        is False
    )


def test_or_nor_and_not_matrices_are_independently_eligible() -> None:
    for input_count in (1, 2, 3, 4, 5, 6, 7):
        assert (
            _support(3, input_count=input_count, output_count=1, parameter_count=0)[
                "eligible"
            ]
            is True
        )
    for input_count in (1, 2, 5):
        assert (
            _support(4, input_count=input_count, output_count=1, parameter_count=0)[
                "eligible"
            ]
            is True
        )
    assert (
        _support(205, input_count=1, output_count=1, parameter_count=0)["eligible"]
        is True
    )


def test_set_reset_latch_exact_two_by_two_shape_is_eligible() -> None:
    report = _support(12, input_count=2, output_count=2, parameter_count=0)
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_set_reset_latch_sparse_two_by_one_and_neighbor_shapes_stay_ineligible() -> (
    None
):
    # The compiler accepts a connected 2x1, but edit-v2 cannot express its declared two-output, unwired-O2 contract.
    assert digital_primitive_shape_ok(12, 2, 1) is True
    for input_count, output_count in ((2, 1), (1, 2), (2, 3), (3, 2)):
        assert (
            _support(
                12,
                input_count=input_count,
                output_count=output_count,
                parameter_count=0,
            )["eligible"]
            is False
        )
    assert (
        _support(12, input_count=2, output_count=2, parameter_count=1)["eligible"]
        is False
    )


@pytest.mark.parametrize("output_count", (1, 6))
def test_button_presser_exact_output_shapes_are_eligible(output_count: int) -> None:
    report = _support(99, input_count=1, output_count=output_count, parameter_count=0)
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_button_presser_neighbor_shapes_stay_ineligible() -> None:
    for output_count in (2, 3, 4, 5, 7):
        assert (
            _support(99, input_count=1, output_count=output_count, parameter_count=0)[
                "eligible"
            ]
            is False
        )
    assert (
        _support(99, input_count=2, output_count=1, parameter_count=0)["eligible"]
        is False
    )
    assert (
        _support(99, input_count=1, output_count=1, parameter_count=1)["eligible"]
        is False
    )


def test_full_toggle_exact_shape_is_eligible_and_sparse_forms_stay_closed() -> None:
    assert (
        _support(13, input_count=3, output_count=2, parameter_count=0)["eligible"]
        is True
    )
    for input_count, output_count in ((1, 1), (1, 2), (3, 1), (2, 2)):
        assert (
            _support(
                13,
                input_count=input_count,
                output_count=output_count,
                parameter_count=0,
            )["eligible"]
            is False
        )
    assert (
        _support(13, input_count=3, output_count=2, parameter_count=1)["eligible"]
        is False
    )


@pytest.mark.parametrize(
    ("input_count", "output_count"),
    ((2, 1), (3, 2), (4, 3), (6, 5), (8, 7)),
)
def test_retained_buffer_shapes_are_eligible(
    input_count: int, output_count: int
) -> None:
    report = _support(
        20,
        input_count=input_count,
        output_count=output_count,
        parameter_count=0,
    )
    assert report["eligible"] is True
    assert report["family"] == "digital-primitive"


def test_unlisted_buffer_shapes_stay_ineligible() -> None:
    # The private encoder accepts 2x2, but no retained fixture backs it publicly.
    assert digital_primitive_shape_ok(20, 2, 2) is True
    for input_count, output_count in ((1, 1), (2, 2), (5, 4), (7, 6), (9, 8)):
        assert (
            _support(
                20,
                input_count=input_count,
                output_count=output_count,
                parameter_count=0,
            )["eligible"]
            is False
        )
    assert (
        _support(20, input_count=2, output_count=1, parameter_count=1)["eligible"]
        is False
    )


@pytest.mark.parametrize(
    ("code", "input_policies", "output_policies", "parameter_count", "materialized"),
    (
        (11, ("required",), ("required", "optional-dummy"), 1, (1, 2)),
        (
            21,
            ("absent", "required", "required", "required", "required"),
            ("required", "required", "required", "required"),
            1,
            (4, 4),
        ),
        (
            21,
            ("absent", "required"),
            ("required",),
            1,
            (1, 1),
        ),
        (
            21,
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
            (5, 5),
        ),
        (12, ("required", "required"), ("required", "absent"), 0, (2, 1)),
        (
            13,
            ("absent", "absent", "required"),
            ("required", "absent"),
            0,
            (1, 1),
        ),
        (
            13,
            ("absent", "absent", "required"),
            ("required", "required"),
            0,
            (1, 2),
        ),
        (
            19,
            ("required", "absent", "required", "required"),
            ("required", "required"),
            0,
            (3, 2),
        ),
    ),
)
def test_exact_v3_binding_policy_rows_are_eligible(
    code: int,
    input_policies: tuple[str, ...],
    output_policies: tuple[str, ...],
    parameter_count: int,
    materialized: tuple[int, int],
) -> None:
    report = _policy_support(code, input_policies, output_policies, parameter_count)
    assert report["schema_version"] == POLICY_ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert (
        report["materialized_input_count"],
        report["materialized_output_count"],
    ) == materialized


@pytest.mark.parametrize(
    ("code", "input_policies", "output_policies", "parameter_count"),
    (
        (12, ("required", "required"), ("required", "required"), 0),
        (12, ("required", "required"), ("absent", "required"), 0),
        (13, ("required", "absent", "required"), ("required", "absent"), 0),
        (13, ("absent", "absent", "required"), ("absent", "required"), 0),
        (
            19,
            ("required", "required", "required", "required"),
            ("required", "required"),
            0,
        ),
        (
            19,
            ("required", "absent", "required", "required"),
            ("required", "required"),
            1,
        ),
        (21, ("required", "required"), ("required",), 1),
        (21, ("absent", "absent"), ("required",), 1),
        (21, ("required", "absent"), ("required",), 1),
        (
            21,
            ("required", "required", "required", "required", "required", "required"),
            ("required", "required", "required", "required", "required"),
            1,
        ),
        (
            21,
            ("absent", "absent", "required", "required", "required", "required"),
            ("required", "required", "required", "required", "required"),
            1,
        ),
        (
            21,
            ("absent", "required", "required", "required", "required"),
            ("required", "required", "required", "required", "required"),
            1,
        ),
        (999, ("required",), ("required",), 0),
    ),
)
def test_unreviewed_v3_binding_policy_rows_stay_ineligible(
    code: int,
    input_policies: tuple[str, ...],
    output_policies: tuple[str, ...],
    parameter_count: int,
) -> None:
    assert (
        _policy_support(code, input_policies, output_policies, parameter_count)[
            "eligible"
        ]
        is False
    )


def test_policy_support_rejects_framing_and_non_digital_pin_types() -> None:
    report = stock_symbol_policy_encoder_support(
        12,
        input_types=("digital",),
        output_types=("digital", "digital"),
        input_policies=("required", "required"),
        output_policies=("required", "absent"),
        parameter_count=0,
    )
    assert report["eligible"] is False
    report = stock_symbol_policy_encoder_support(
        12,
        input_types=("digital", "analog"),
        output_types=("digital", "digital"),
        input_policies=("required", "required"),
        output_policies=("required", "absent"),
        parameter_count=0,
    )
    assert report["eligible"] is False


def test_pulse_smc11_one_input_two_output_one_parameter_is_eligible() -> None:
    report = _support(11, input_count=1, output_count=2, parameter_count=1)
    assert report["schema_version"] == ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert report["family"] == "timed-or-analog-primitive"


def test_pulse_absent_second_output_form_is_not_eligible() -> None:
    # The valid 50-byte absent-O2 form must never be promoted alongside the dummy-materialized 54-byte form.
    report = _support(11, input_count=1, output_count=1, parameter_count=1)
    assert report["eligible"] is False


def test_pulse_with_zero_or_extra_parameters_is_not_eligible() -> None:
    assert (
        _support(11, input_count=1, output_count=2, parameter_count=0)["eligible"]
        is False
    )
    assert (
        _support(11, input_count=1, output_count=2, parameter_count=2)["eligible"]
        is False
    )


def test_pulse_with_wrong_input_or_output_count_is_not_eligible() -> None:
    assert (
        _support(11, input_count=2, output_count=2, parameter_count=1)["eligible"]
        is False
    )
    assert (
        _support(11, input_count=1, output_count=3, parameter_count=1)["eligible"]
        is False
    )


def test_pulse_with_non_digital_pins_is_not_eligible() -> None:
    assert (
        _support(
            11,
            input_count=1,
            output_count=2,
            parameter_count=1,
            input_type="analog",
        )["eligible"]
        is False
    )
    assert (
        _support(
            11,
            input_count=1,
            output_count=2,
            parameter_count=1,
            output_type="serial",
        )["eligible"]
        is False
    )


def test_other_timed_shapes_remain_ineligible_alongside_promoted_rows() -> None:
    # SmC=21 is listed with a deliberately wrong shape so its exact row cannot promote neighbouring layouts.
    for code in (9, 16, 21, 43, 50, 74, 98, 409):
        assert (
            _support(code, input_count=1, output_count=2, parameter_count=1)["eligible"]
            is False
        )


def test_mos_old4_smc21_exact_declared_shape_is_eligible() -> None:
    report = _support(21, input_count=5, output_count=4, parameter_count=1)
    assert report["schema_version"] == ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert report["family"] == "timed-or-analog-primitive"


@pytest.mark.parametrize(
    ("input_count", "output_count", "parameter_count"),
    [
        (2, 1, 1),
        (4, 3, 1),
        (6, 5, 1),
        (5, 4, 0),
        (5, 4, 2),
        (4, 4, 4),
    ],
)
def test_mos_old4_neighboring_and_newer_shapes_are_not_eligible(
    input_count: int, output_count: int, parameter_count: int
) -> None:
    assert (
        _support(
            21,
            input_count=input_count,
            output_count=output_count,
            parameter_count=parameter_count,
        )["eligible"]
        is False
    )


def test_mos_old4_with_non_digital_declared_pins_is_not_eligible() -> None:
    assert (
        _support(
            21,
            input_count=5,
            output_count=4,
            parameter_count=1,
            input_type="analog",
        )["eligible"]
        is False
    )
    assert (
        _support(
            21,
            input_count=5,
            output_count=4,
            parameter_count=1,
            output_type="serial",
        )["eligible"]
        is False
    )


def test_mos_old1_smc21_exact_policy_shape_is_eligible() -> None:
    report = _policy_support(21, ("absent", "required"), ("required",), 1)
    assert report["schema_version"] == POLICY_ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert (report["declared_input_count"], report["declared_output_count"]) == (2, 1)
    assert (report["materialized_input_count"], report["materialized_output_count"]) == (
        1,
        1,
    )
    assert _support(21, input_count=2, output_count=1, parameter_count=1)["eligible"] is False


def test_mos_old5_smc21_exact_policy_shape_is_eligible() -> None:
    report = _policy_support(
        21,
        ("absent", "required", "required", "required", "required", "required"),
        ("required", "required", "required", "required", "required"),
        1,
    )
    assert report["schema_version"] == POLICY_ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert (report["declared_input_count"], report["declared_output_count"]) == (6, 5)
    assert (report["materialized_input_count"], report["materialized_output_count"]) == (
        5,
        5,
    )
    assert _support(21, input_count=6, output_count=5, parameter_count=1)["eligible"] is False


@pytest.mark.parametrize("trigger_count", (3, 8, 10, 13))
def test_unreviewed_mos_old_form_arities_remain_ineligible(
    trigger_count: int,
) -> None:
    report = _policy_support(
        21,
        ("absent",) + ("required",) * trigger_count,
        ("required",) * trigger_count,
        1,
    )
    assert report["declared_input_count"] == trigger_count + 1
    assert report["declared_output_count"] == trigger_count
    assert report["eligible"] is False
    assert (
        _support(
            21,
            input_count=trigger_count + 1,
            output_count=trigger_count,
            parameter_count=1,
        )["eligible"]
        is False
    )


_STEPPER_SHAPES = (
    (2, 2),
    (2, 4),
    (4, 6),
    (5, 8),
    (6, 10),
    (7, 12),
    (11, 20),
)


@pytest.mark.parametrize("output_count,parameter_count", _STEPPER_SHAPES)
def test_stepper_smc98_exact_retained_shapes_are_eligible(
    output_count: int, parameter_count: int
) -> None:
    report = _support(
        98, input_count=1, output_count=output_count, parameter_count=parameter_count
    )
    assert report["schema_version"] == ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert report["family"] == "timed-or-analog-primitive"


@pytest.mark.parametrize("output_count,parameter_count", _STEPPER_SHAPES)
def test_stepper_smc98_exact_retained_shapes_are_eligible_through_policy_query(
    output_count: int, parameter_count: int
) -> None:
    report = _policy_support(
        98,
        ("required",),
        ("required",) * output_count,
        parameter_count,
    )
    assert report["schema_version"] == POLICY_ENCODER_SUPPORT_SCHEMA
    assert report["eligible"] is True
    assert (report["declared_input_count"], report["declared_output_count"]) == (
        1,
        output_count,
    )
    assert (
        report["materialized_input_count"],
        report["materialized_output_count"],
    ) == (1, output_count)


def test_stepper_smc98_excluded_stepper3_row_stays_ineligible() -> None:
    assert _support(98, input_count=1, output_count=3, parameter_count=4)["eligible"] is False
    assert (
        _policy_support(98, ("required",), ("required",) * 3, 4)["eligible"] is False
    )


@pytest.mark.parametrize(
    "input_count,output_count,parameter_count",
    [
        (2, 2, 2),
        (2, 4, 6),
        (2, 5, 8),
        (2, 7, 12),
        (2, 11, 20),
    ],
)
def test_stepper_smc98_two_input_neighbors_stay_ineligible(
    input_count: int, output_count: int, parameter_count: int
) -> None:
    assert (
        _support(
            98,
            input_count=input_count,
            output_count=output_count,
            parameter_count=parameter_count,
        )["eligible"]
        is False
    )
    assert (
        _policy_support(
            98,
            ("required",) * input_count,
            ("required",) * output_count,
            parameter_count,
        )["eligible"]
        is False
    )


@pytest.mark.parametrize(
    "output_count,parameter_count",
    [
        (2, 1),
        (2, 3),
        (3, 2),
        (2, 6),
        (4, 8),
        (6, 6),
        (11, 12),
    ],
)
def test_stepper_smc98_wrong_count_neighbors_stay_ineligible(
    output_count: int, parameter_count: int
) -> None:
    assert (
        _support(98, input_count=1, output_count=output_count, parameter_count=parameter_count)[
            "eligible"
        ]
        is False
    )
    assert (
        _policy_support(98, ("required",), ("required",) * output_count, parameter_count)[
            "eligible"
        ]
        is False
    )


def test_stepper_smc98_absent_input_and_non_digital_pins_stay_ineligible() -> None:
    assert (
        _policy_support(98, ("absent",), ("required", "required"), 4)["eligible"] is False
    )
    assert (
        _support(
            98, input_count=1, output_count=2, parameter_count=4, input_type="analog"
        )["eligible"]
        is False
    )
    assert (
        _support(
            98, input_count=1, output_count=2, parameter_count=4, output_type="serial"
        )["eligible"]
        is False
    )


def test_or_nor_not_pulse_and_mos_matrices_are_independently_eligible() -> None:
    or_report = _support(3, input_count=4, output_count=1, parameter_count=0)
    nor_report = _support(4, input_count=1, output_count=1, parameter_count=0)
    not_report = _support(205, input_count=1, output_count=1, parameter_count=0)
    pulse_report = _support(11, input_count=1, output_count=2, parameter_count=1)
    mos_report = _support(21, input_count=5, output_count=4, parameter_count=1)
    assert or_report["eligible"] is True
    assert nor_report["eligible"] is True
    assert not_report["eligible"] is True
    assert pulse_report["eligible"] is True
    assert mos_report["eligible"] is True


def test_validate_duration_literal_preserves_the_literal_and_returns_ticks() -> None:
    report = validate_duration_literal("4s")
    assert report["schema_version"] == DURATION_LITERAL_SCHEMA
    assert report["literal"] == "4s"
    assert report["ticks"] == 400


def test_validate_duration_literal_rejects_non_canonical_framing() -> None:
    for bad in (" 4s", "4s ", "4s\n", "", "\t4s", "4s\t", "4s\x7f", "²s"):
        with pytest.raises(ValueError):
            validate_duration_literal(bad)


def test_validate_duration_literal_is_bounded_before_private_parsing() -> None:
    oversized = "1" * MAX_DURATION_LITERAL_LENGTH + "s"
    with pytest.raises(ValueError, match="bounded"):
        validate_duration_literal(oversized)


def test_validate_duration_literal_wraps_decimal_arithmetic_failures() -> None:
    # The private Decimal parser can raise DecimalException or OverflowError; the public boundary exposes only ValueError.
    with pytest.raises(ValueError, match="does not parse"):
        validate_duration_literal("1e1000000s")


def test_validate_duration_literal_rejects_non_string() -> None:
    with pytest.raises(ValueError):
        validate_duration_literal(4)  # type: ignore[arg-type]


def test_validate_duration_literal_rejects_symbolic_and_unparseable_values() -> None:
    with pytest.raises(ValueError):
        validate_duration_literal("#DelayTime")
    with pytest.raises(ValueError):
        validate_duration_literal("not-a-duration")


def test_validate_duration_literal_rejects_values_outside_u32() -> None:
    with pytest.raises(ValueError):
        validate_duration_literal("42949672960t")  # 2**32 * 10 ticks


def test_validate_duration_literal_rejects_negative_ticks() -> None:
    with pytest.raises(ValueError):
        validate_duration_literal("-1t")
