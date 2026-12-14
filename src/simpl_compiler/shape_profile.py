"""Public, immutable native compiler shape-admission comparison view.

This module owns the current native compiler's family/shape admission
inventory. ``simpl_compiler.native`` consumes this exact object for
compilation. Repository-wide consumer tests guard the intended single-table
boundary and permitted import paths.

Non-claims (read before using this module):

- This is the current native compiler **admission inventory**, not a catalog
  of authorable stock symbols.
- It is a comparison input, not proof that any data-driven experiment or
  dataset derives a shape, family, or record layout. Maintainer-side
  measurement, composition and projection runs read this view only to
  enumerate cells and to compare; a measured, composed, projected, or
  byte-identical cell gains no authority from appearing here.
- Membership in :data:`NATIVE_SHAPE_PROFILE` does not authorize authoring,
  catalog insertion, product routing, or any runtime behavior.
- :mod:`simpl_compiler.encoder_support` remains the sole public
  authoring-eligibility boundary; that contract is deliberately narrower than
  this inventory and is derived independently.
- A future admitted-shape change still requires direct compiler evidence and the
  promotion process; this module never adds, removes, infers, or
  reorders a shape on its own.

The only permitted product consumer of :data:`NATIVE_SHAPE_PROFILE` is
:mod:`simpl_compiler.native`. Maintainer-side comparison runners may also read
it, strictly as an immutable scope enumeration -- membership only, never
kind/pin-order/layout/byte evidence -- and must import it openly and directly
rather than through each other. Nothing in :mod:`simpl_compiler.dataset`
re-exports it.
"""

from __future__ import annotations

from hashlib import sha256
from types import MappingProxyType
from typing import Iterable, Mapping


NATIVE_SHAPE_PROFILE_SCHEMA = "simplwin.native-shape-profile/v1"
NATIVE_SHAPE_PROFILE_DIGEST_ALGORITHM = "sha256-length-prefixed-shape-tuples/v1"

# A shape signature: the sorted (input, output, parameter) pins a connected symbol is compared against.
ShapePins = tuple[int, ...]
ShapeSignature = tuple[ShapePins, ShapePins, ShapePins]

NATIVE_SHAPE_PROFILE: Mapping[int, frozenset[ShapeSignature]] = MappingProxyType({
    1: frozenset({((1, 2), (1,), ()), ((1, 2, 3), (1,), ())}),
    3: frozenset({
        ((1,), (1,), ()),
        ((1, 2), (1,), ()),
        ((1, 2, 3), (1,), ()),
        ((1, 2, 3, 4), (1,), ()),
        ((1, 2, 3, 4, 5), (1,), ()),
        ((1, 2, 3, 4, 5, 6), (1,), ()),
        ((1, 2, 3, 4, 5, 6, 7), (1,), ()),
    }),
    4: frozenset({
        ((1,), (1,), ()),
        ((1, 2), (1,), ()),
        ((1, 2, 3), (1,), ()),
        ((1, 2, 3, 4), (1,), ()),
        ((1, 2, 3, 4, 5), (1,), ()),
    }),
    9: frozenset({
        ((1,), (1,), (1,)),
        ((1, 2), (1, 2), (1,)),
        ((1, 2, 3), (1, 2), (1,)),
    }),
    11: frozenset({((1,), (1,), (1,)), ((1,), (1, 2), (1,))}),
    12: frozenset({((1, 2), (1,), ()), ((1, 2), (1, 2), ())}),
    13: frozenset({((3,), (1,), ()), ((3,), (1, 2), ()), ((1, 2, 3), (1, 2), ())}),
    16: frozenset({((1,), (1,), (1,))}),
    19: frozenset({((1, 3, 4), (1, 2), ())}),
    20: frozenset({
        ((1, 2), (1,), ()),
        ((1, 2), (1, 2), ()),
        ((1, 2, 3), (1, 2), ()),
        ((1, 2, 3, 4), (1, 2, 3), ()),
        ((1, 2, 3, 4, 5, 6), (1, 2, 3, 4, 5), ()),
        (
            (1, 2, 3, 4, 5, 6, 7, 8),
            (1, 2, 3, 4, 5, 6, 7),
            (),
        ),
    }),
    21: frozenset({
        ((2,), (1,), (1,)),
        ((2, 3), (1, 2), (1,)),
        ((2, 3, 4), (1, 2, 3), (1,)),
        ((2, 3, 4, 5), (1, 2, 3, 4), (1,)),
        ((2, 3, 4, 5, 6), (1, 2, 3, 4, 5), (1,)),
        (tuple(range(2, 10)), tuple(range(1, 9)), (1,)),
        (tuple(range(2, 12)), tuple(range(1, 11)), (1,)),
        (tuple(range(2, 15)), tuple(range(1, 14)), (1,)),
        *((tuple(range(1, count + 1)),) * 3 for count in (4, 8, 10, 13)),
    }),
    23: frozenset({((1,), (1,), (1, 2))}),
    32: frozenset({
        ((1,), (1,), (1,)),
        ((1,), (1, 2, 3), (1, 2, 3)),
        ((1,), (1, 2, 3, 4), (1, 2, 3, 4)),
        ((1,), tuple(range(1, 8)), tuple(range(1, 8))),
        ((1,), tuple(range(1, 29)), tuple(range(1, 29))),
        ((1, 2), (1,), (1, 2)),
        ((1, 2, 3), (1,), (1, 2, 3)),
        (tuple(range(1, 6)), (1,), tuple(range(1, 6))),
        (tuple(range(1, 11)), (1,), tuple(range(1, 11))),
    }),
    43: frozenset({((), (1,), (1,))}),
    50: frozenset({((1,), (1,), (1,)), ((1, 2), (1, 2), (1,))}),
    56: frozenset({((1, 2), (1,), ()), ((1, 2, 3), (1, 2), ())}),
    74: frozenset({((1,), (1,), (1, 2))}),
    98: frozenset({
        ((1,), (1, 2), (1, 2)),
        ((1,), (1, 2), (1, 2, 3, 4)),
        ((1,), (1, 2, 3), (1, 2, 3, 4)),
        ((1,), (1, 2, 3, 4), (1, 2, 3, 4, 5, 6)),
        ((1,), (1, 2, 3, 4, 5), tuple(range(1, 9))),
        (
            (1,),
            (1, 2, 3, 4, 5, 6),
            (1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
        ),
        ((1,), tuple(range(1, 8)), tuple(range(1, 13))),
        ((1,), tuple(range(1, 12)), tuple(range(1, 21))),
        *((
            (1, 2),
            tuple(range(1, output_count + 1)),
            tuple(range(1, parameter_count + 1)),
        ) for output_count, parameter_count in ((2, 2), (4, 6), (5, 8), (7, 12), (11, 20))),
    }),
    99: frozenset({((1,), (1,), ()), ((1,), (1, 2, 3, 4, 5, 6), ())}),
    205: frozenset({((1,), (1,), ())}),
    409: frozenset({
        ((1, 2), (1,), (1,)),
        ((1, 2), (1, 2), (1,)),
        ((1, 2, 3), (1, 2), (1,)),
    }),
})

NATIVE_SHAPE_PROFILE_FAMILY_COUNT: int = len(NATIVE_SHAPE_PROFILE)
NATIVE_SHAPE_PROFILE_SHAPE_COUNT: int = sum(
    len(shapes) for shapes in NATIVE_SHAPE_PROFILE.values()
)


def _encode_uint(value: int) -> bytes:
    return value.to_bytes(8, "big", signed=False)


def _encode_pins(prefix: bytes, pins: ShapePins) -> bytes:
    return b"".join((prefix, _encode_uint(len(pins)), *(_encode_uint(pin) for pin in pins)))


def _encode_shape(shape: ShapeSignature) -> bytes:
    inputs, outputs, params = shape
    return b"".join((
        _encode_pins(b"I", inputs),
        _encode_pins(b"O", outputs),
        _encode_pins(b"P", params),
    ))


def canonical_shape_profile_digest(
    profile: Mapping[int, Iterable[ShapeSignature]],
) -> str:
    """Sort families and shapes for a stable digest, preserving duplicates supplied by the caller."""

    parts: list[bytes] = [
        NATIVE_SHAPE_PROFILE_DIGEST_ALGORITHM.encode("ascii"),
        b"\0",
    ]
    family_codes = sorted(profile)
    parts.append(_encode_uint(len(family_codes)))
    for code in family_codes:
        shapes = sorted(profile[code])
        parts.append(b"F")
        parts.append(_encode_uint(code))
        parts.append(_encode_uint(len(shapes)))
        for shape in shapes:
            parts.append(_encode_shape(shape))
    return sha256(b"".join(parts)).hexdigest()


NATIVE_SHAPE_PROFILE_DIGEST: str = canonical_shape_profile_digest(NATIVE_SHAPE_PROFILE)
