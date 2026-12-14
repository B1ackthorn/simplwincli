"""Derive expected instance labels from locked source because a missing library can leave internally consistent partial output."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any, Mapping

from smw_parser.module_inline import decode_shifted_module_body
from smw_parser.parse_smw import (
    RawBlock,
    RawDocument,
    SmwParseError,
    SmwResourceLimitError,
)

__all__ = [
    "SPLUS_EXPECTATION_SCHEMA",
    "SUPPRESSION_FLAG",
    "SE_NO_LOGIC_ROOT",
    "SE_EXPECTED_LABEL_ABSENT",
    "SE_UNEXPLAINED_EMITTED_LABEL",
    "SE_DUPLICATE_EMITTED_LABEL",
    "SE_RESERVED_DECLARATION_HANDLE",
    "SE_RESOURCE_LIMIT",
    "SE_INVALID_TREE",
    "RESERVED_ROOT_HANDLES",
    "SplusExpectationError",
    "DeclarationRef",
    "SplusExpectation",
    "derive_splus_expectation",
    "verify_emitted_labels",
]

SPLUS_EXPECTATION_SCHEMA = "simpl-compiler.splus-expectation/v1"

# The vendor emits no records beneath OpF=0.
SUPPRESSION_FLAG = ("OpF", "0")

#: A user-macro module instance: its body is a separate document.
_MACRO_SMC = 155
#: A SIMPL+ module instance: emits exactly one ``kind -48`` record.
_SPLUS_SMC = 103
# A logic container; the program's own root is the one named ``Logic``, nested ones are subsystems.
_CONTAINER_SMC = 156

# Handles 1-5 are reserved roots (the vendor emits DefineArguments at H=5), even when their blocks are absent.
RESERVED_ROOT_HANDLES = frozenset({1, 2, 3, 4, 5})

# Match the expander's module nesting limit.
_MAX_DEPTH = 32
_MAX_TREE_DEPTH = 128
_MAX_CHILD_SLOTS = 65_536
_MAX_DECLARATIONS = 131_072
_MAX_MODULE_BODIES = 512
_MAX_DECODED_BODY_BYTES = 64 * 1024 * 1024
_CHILD_FIELD = re.compile(r"C([1-9][0-9]*)")

SE_NO_LOGIC_ROOT = "SE-NO-LOGIC-ROOT"
SE_EXPECTED_LABEL_ABSENT = "SE-EXPECTED-LABEL-ABSENT"
SE_UNEXPLAINED_EMITTED_LABEL = "SE-UNEXPLAINED-EMITTED-LABEL"
SE_DUPLICATE_EMITTED_LABEL = "SE-DUPLICATE-EMITTED-LABEL"
SE_RESERVED_DECLARATION_HANDLE = "SE-RESERVED-DECLARATION-HANDLE"
SE_RESOURCE_LIMIT = "SE-RESOURCE-LIMIT"
SE_INVALID_TREE = "SE-INVALID-TREE"


class SplusExpectationError(ValueError):
    def __init__(self, code: str, message: str, *, detail: Any = None) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class DeclarationRef:
    label: str
    smc: int | None
    module: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "smc": self.smc,
            "module": self.module,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SplusExpectation:
    expected_labels: tuple[str, ...]
    suppressed: tuple[DeclarationRef, ...]
    opaque: tuple[DeclarationRef, ...]
    expected_modules: tuple[str, ...]
    consulted_modules: tuple[str, ...]

    @property
    def exact(self) -> bool:
        """Whether the expectation is a total, not merely a lower bound."""

        return not self.opaque

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SPLUS_EXPECTATION_SCHEMA,
            "expected_instances": len(self.expected_labels),
            "exact": self.exact,
            "expected_labels": list(self.expected_labels),
            "expected_modules": sorted(set(self.expected_modules)),
            "suppressed": [item.to_dict() for item in self.suppressed],
            "opaque": [item.to_dict() for item in self.opaque],
            "consulted_modules": list(self.consulted_modules),
        }


def _symbols(document: RawDocument) -> dict[int, RawBlock]:
    out: dict[int, RawBlock] = {}
    for block in document.blocks:
        if block.obj_type != "Sm":
            continue
        handle = block.get_int("H")
        if handle is not None:
            out[handle] = block
    return out


def _child_slots(block: RawBlock) -> tuple[tuple[int, int], ...]:
    values = block.get_all("mC")
    count = block.get_int("mC") if values else 0
    if len(values) > 1 or count is None or count < 0:
        raise SplusExpectationError(SE_INVALID_TREE, "symbol child count is invalid or ambiguous")
    if count > _MAX_CHILD_SLOTS:
        raise SplusExpectationError(SE_RESOURCE_LIMIT, "symbol child count exceeds the census limit")
    children: dict[int, int] = {}
    seen: set[int] = set()
    for key, value in block.pairs:
        match = _CHILD_FIELD.fullmatch(key)
        if match is None:
            continue
        slot_text = match.group(1)
        if len(slot_text) > len(str(count)):
            continue
        slot = int(slot_text)
        if slot > count:
            continue
        if slot in seen:
            raise SplusExpectationError(SE_INVALID_TREE, f"symbol repeats child slot C{slot}")
        seen.add(slot)
        try:
            children[slot] = int(value)
        except ValueError:
            continue
    return tuple(sorted(children.items()))


def _declared_children(symbols: Mapping[int, RawBlock]) -> set[int]:
    return {handle for block in symbols.values() for _, handle in _child_slots(block)}


def _logic_root(symbols: Mapping[int, RawBlock]) -> RawBlock | None:
    """Resolve the declared Logic root because other root trees reuse the same child positions."""

    claimed = _declared_children(symbols)
    for handle, block in symbols.items():
        if handle in claimed:
            continue
        if block.get_int("SmC") != _CONTAINER_SMC:
            continue
        if (block.get("Nm") or "").casefold() == "logic":
            return block
    return None


def _is_suppressed(block: RawBlock) -> bool:
    key, value = SUPPRESSION_FLAG
    return block.get(key) == value


def _module_key(name: str) -> str:
    """Flat staging resolves module declarations by case-insensitive basename."""

    return PurePosixPath(name.replace("\\", "/")).name.casefold()


def derive_splus_expectation(
    entrypoint_bytes: bytes,
    module_bodies: Mapping[str, bytes],
) -> SplusExpectation:
    try:
        document = RawDocument.parse_bytes(entrypoint_bytes, tolerant=True)
    except (SmwParseError, SmwResourceLimitError, ValueError) as exc:
        raise SplusExpectationError(
            SE_NO_LOGIC_ROOT, f"entrypoint document is unreadable: {exc}"
        ) from exc
    symbols = _symbols(document)
    root = _logic_root(symbols)
    if root is None:
        raise SplusExpectationError(
            SE_NO_LOGIC_ROOT,
            "entrypoint declares no parentless SmC=156 'Logic' container, so "
            "no emitted record label can be predicted",
        )

    if len(module_bodies) > _MAX_MODULE_BODIES:
        raise SplusExpectationError(SE_RESOURCE_LIMIT, "module body count exceeds the census limit")
    bodies = {_module_key(name): (name, blob) for name, blob in module_bodies.items()}
    parsed: dict[str, tuple[dict[int, RawBlock], RawBlock | None] | None] = {}
    expected: list[str] = []
    expected_modules: list[str] = []
    suppressed: list[DeclarationRef] = []
    opaque: list[DeclarationRef] = []
    consulted: list[str] = []
    declarations = 0
    decoded_body_bytes = 0

    def label_of(outer: tuple[str, ...], dotted: str) -> str:
        return ":".join(f"S-{segment}" for segment in (*outer, dotted))

    def walk(
        symbols: Mapping[int, RawBlock],
        container: RawBlock,
        dotted: str,
        outer: tuple[str, ...],
        stack: tuple[str, ...],
        ancestry: frozenset[int] = frozenset(),
    ) -> None:
        nonlocal declarations, decoded_body_bytes
        if id(container) in ancestry:
            raise SplusExpectationError(SE_INVALID_TREE, "logic child lists contain a cycle")
        if len(ancestry) >= _MAX_TREE_DEPTH:
            raise SplusExpectationError(SE_RESOURCE_LIMIT, "logic nesting exceeds the census limit")
        ancestry = ancestry | {id(container)}
        for slot, handle in _child_slots(container):
            declarations += 1
            if declarations > _MAX_DECLARATIONS:
                raise SplusExpectationError(SE_RESOURCE_LIMIT, "expanded declaration count exceeds the census limit")
            child = symbols.get(handle)
            if child is None:
                continue
            path = f"{dotted}.{slot}" if dotted else str(slot)
            label = label_of(outer, path)
            if not outer and handle in RESERVED_ROOT_HANDLES:
                raise SplusExpectationError(
                    SE_RESERVED_DECLARATION_HANDLE,
                    f"the entrypoint declares a logic symbol at position "
                    f"{label} on handle {handle}, which every genuine document "
                    "reserves for one of its own root nodes; the compiler "
                    "labels such a symbol's record after that reserved node "
                    "instead of after its position, so no label here can be "
                    "predicted from source",
                    detail=[label],
                )
            smc = child.get_int("SmC")
            name = child.get("Nm") or ""
            if _is_suppressed(child):
                suppressed.append(
                    DeclarationRef(label, smc, name, "suppression-flag")
                )
                continue
            if smc == _SPLUS_SMC:
                expected.append(label)
                expected_modules.append(name)
                continue
            if smc == _MACRO_SMC:
                entry = bodies.get(_module_key(name))
                if entry is None:
                    opaque.append(DeclarationRef(label, smc, name, "body-not-locked"))
                    continue
                body_name, blob = entry
                if body_name in stack:
                    opaque.append(DeclarationRef(label, smc, name, "module-cycle"))
                    continue
                if len(stack) >= _MAX_DEPTH:
                    opaque.append(DeclarationRef(label, smc, name, "depth-limit"))
                    continue
                if body_name not in parsed:
                    try:
                        # A shifted-form body is ordinary block text once reversed.
                        decoded = decode_shifted_module_body(blob)
                        decoded_body_bytes += len(decoded)
                        if decoded_body_bytes > _MAX_DECODED_BODY_BYTES:
                            raise SplusExpectationError(SE_RESOURCE_LIMIT, "decoded module bytes exceed the census limit")
                        body = RawDocument.parse_bytes(decoded, tolerant=True)
                    except SplusExpectationError:
                        raise
                    except (SmwParseError, SmwResourceLimitError, ValueError):
                        parsed[body_name] = None
                    else:
                        body_symbols = _symbols(body)
                        parsed[body_name] = (
                            body_symbols,
                            _logic_root(body_symbols),
                        )
                entry_parsed = parsed[body_name]
                if entry_parsed is None:
                    opaque.append(DeclarationRef(label, smc, name, "body-unparseable"))
                    continue
                body_symbols, body_root = entry_parsed
                if body_root is None:
                    # The bit-shifted (compiled_only) form parses to a header and no symbol tree: opaque, never guessed at.
                    opaque.append(DeclarationRef(label, smc, name, "body-no-logic-root"))
                    continue
                consulted.append(body_name)
                walk(body_symbols, body_root, "", (*outer, path), (*stack, body_name), ancestry)
                continue
            walk(symbols, child, path, outer, stack, ancestry)

    walk(symbols, root, "", (), ())
    return SplusExpectation(
        expected_labels=tuple(expected),
        suppressed=tuple(suppressed),
        opaque=tuple(opaque),
        expected_modules=tuple(expected_modules),
        consulted_modules=tuple(sorted(set(consulted))),
    )


def verify_emitted_labels(
    expectation: SplusExpectation, emitted_labels: tuple[str, ...]
) -> dict[str, Any]:
    seen: dict[str, int] = {}
    for label in emitted_labels:
        seen[label] = seen.get(label, 0) + 1
    duplicated = sorted(label for label, count in seen.items() if count > 1)
    if duplicated:
        raise SplusExpectationError(
            SE_DUPLICATE_EMITTED_LABEL,
            f"{len(duplicated)} SIMPL+ instance label(s) were emitted more than "
            f"once: {', '.join(duplicated[:8])}",
            detail=duplicated,
        )

    emitted = set(emitted_labels)
    absent = sorted(set(expectation.expected_labels) - emitted)
    if absent:
        raise SplusExpectationError(
            SE_EXPECTED_LABEL_ABSENT,
            f"the locked source declares {len(expectation.expected_labels)} "
            f"SIMPL+ instance(s) and the run emitted {len(emitted)} record(s), "
            f"missing {len(absent)}: {', '.join(absent[:8])}"
            + ("..." if len(absent) > 8 else ""),
            detail=absent,
        )

    prefixes = tuple(item.label for item in expectation.opaque)
    unexplained = sorted(
        label
        for label in emitted - set(expectation.expected_labels)
        if not any(
            label == prefix or label.startswith(prefix + ":") for prefix in prefixes
        )
    )
    if unexplained:
        raise SplusExpectationError(
            SE_UNEXPLAINED_EMITTED_LABEL,
            f"the run emitted {len(unexplained)} SIMPL+ record(s) the locked "
            "source neither declares nor attributes to a module whose body it "
            f"does not carry: {', '.join(unexplained[:8])}",
            detail=unexplained,
        )

    attributed = sorted(emitted - set(expectation.expected_labels))
    return {
        "schema_version": SPLUS_EXPECTATION_SCHEMA,
        "expected_instances": len(expectation.expected_labels),
        "emitted_instances": len(emitted),
        "exact": expectation.exact,
        "attributed_to_opaque_declarations": attributed,
        "suppressed_declarations": [item.to_dict() for item in expectation.suppressed],
        "opaque_declarations": [item.to_dict() for item in expectation.opaque],
    }
