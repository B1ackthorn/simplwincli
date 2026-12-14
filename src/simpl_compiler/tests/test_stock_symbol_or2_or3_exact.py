from __future__ import annotations


import pytest

from simpl_compiler.codegen.bin_gen import digital_primitive_shape_ok
from simpl_compiler.encoder_support import (
    _ELIGIBLE_DIGITAL_PRIMITIVE_SHAPES,
    stock_symbol_encoder_support,
)


def test_exact_or_shape_set_is_exhaustive_and_frozen() -> None:
    assert _ELIGIBLE_DIGITAL_PRIMITIVE_SHAPES[3] == frozenset(
        {(1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1), (7, 1)}
    )


@pytest.mark.parametrize(
    "input_count,output_count",
    (
        (8, 1),
        (0, 1),
        (2, 2),
        (3, 2),
    ),
)
def test_mandatory_neighboring_shapes_stay_unencodable(
    input_count: int, output_count: int
) -> None:
    report = stock_symbol_encoder_support(
        3,
        input_count=input_count,
        output_count=output_count,
        parameter_count=0,
        input_types=("digital",) * input_count,
        output_types=("digital",) * output_count,
    )
    assert report["eligible"] is False


@pytest.mark.parametrize("input_count", (2, 3))
def test_promoted_shapes_are_natively_encodable(input_count: int) -> None:
    assert digital_primitive_shape_ok(3, input_count, 1) is True


def test_nor_shape_set_contains_only_the_independently_promoted_rows() -> None:
    assert _ELIGIBLE_DIGITAL_PRIMITIVE_SHAPES[4] == frozenset(
        {(1, 1), (2, 1), (3, 1), (4, 1), (5, 1)}
    )


@pytest.mark.parametrize("input_count", (1, 4, 5, 6, 7))
def test_preexisting_or_shapes_remain_natively_encodable(input_count: int) -> None:
    assert digital_primitive_shape_ok(3, input_count, 1) is True
