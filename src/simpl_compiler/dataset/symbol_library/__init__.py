from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from types import MappingProxyType
from typing import Iterator, Mapping

from ..records import DatasetError

# Optional catalogs that neither the wheel nor the public tree carries: SIMPLWIN_SYMBOL_LIBRARY_DIR names a
# folder holding them. The compiler runs without them; only kind 213/214 records refuse.
CATALOG_ROOT = Path(
    os.environ.get("SIMPLWIN_SYMBOL_LIBRARY_DIR")
    or Path(__file__).resolve().parents[3] / "simplwin_oracle" / "datasets"
)
CORE_CATALOG = CATALOG_ROOT / "symbol-library-core-1241.json"
GEOMETRY_CATALOG = CATALOG_ROOT / "symbol-library-geometry-1241.json"

SCHEMA_VERSION = "simplwin.symbol-library/v1"
SOURCE_RELEASE = "1241"

# Column suffix per target generation; the unsuffixed base column carries no generation label.
GENERATIONS = MappingProxyType({"base": "", "3series": "5", "4series": "6"})


class SymbolLibraryError(DatasetError):
    """A symbol-library catalog could not be read as declared."""


class SymbolLibraryAmbiguityError(SymbolLibraryError):
    """One public symbol code is carried by more than one catalog record."""


class UnknownSymbolCodeError(SymbolLibraryError):
    """The catalog declares no symbol with this code."""


@dataclass(frozen=True)
class SymbolFacts:
    code: int
    name: str
    device_codes: tuple[int, ...]
    compiler_code: Mapping[str, int]
    parameter_method: Mapping[str, int]
    min_inputs: int | None
    max_inputs: int | None
    min_outputs: int | None
    max_outputs: int | None

    def record_kind(self, generation: str) -> int | None:
        if generation not in GENERATIONS:
            raise SymbolLibraryError(f"unknown target generation: {generation!r}")
        return self.compiler_code.get(generation)


def _int_tuple(row: Mapping[str, object], key: str) -> tuple[int, ...]:
    """A catalog column that carries a comma-joined list in some rows."""

    raw = row.get(key)
    if raw is None:
        return ()
    try:
        return tuple(int(item) for item in str(raw).split(",") if item.strip())
    except ValueError:
        raise SymbolLibraryError(f"{key} is not an integer list for code {row.get('Code')!r}")


def _int_or_none(row: Mapping[str, object], key: str) -> int | None:
    raw = row.get(key)
    if raw is None:
        return None
    try:
        return int(str(raw).strip())
    except ValueError:
        raise SymbolLibraryError(f"{key} is not an integer for code {row.get('Code')!r}")


def _facts(row: Mapping[str, object]) -> SymbolFacts:
    code = _int_or_none(row, "Code")
    if code is None:
        raise SymbolLibraryError("catalog row carries no Code")
    kinds: dict[str, int] = {}
    methods: dict[str, int] = {}
    for generation, suffix in GENERATIONS.items():
        kind = _int_or_none(row, f"CompilerCode{suffix}")
        if kind is not None:
            kinds[generation] = kind
        method = _int_or_none(row, f"CompilerParamCode{suffix}")
        if method is not None:
            methods[generation] = method
    name = row.get("Name")
    if not isinstance(name, str) or not name:
        raise SymbolLibraryError(f"code {code} carries no name")
    return SymbolFacts(
        code=code,
        name=name,
        device_codes=_int_tuple(row, "DeviceCode"),
        compiler_code=MappingProxyType(kinds),
        parameter_method=MappingProxyType(methods),
        min_inputs=_int_or_none(row, "MinVariableInputs"),
        max_inputs=_int_or_none(row, "MaxVariableInputs"),
        min_outputs=_int_or_none(row, "MinVariableOutputs"),
        max_outputs=_int_or_none(row, "MaxVariableOutputs"),
    )


class SymbolLibrary:
    def __init__(self, rows: list[Mapping[str, object]]) -> None:
        by_code: dict[int, list[SymbolFacts]] = {}
        for row in rows:
            facts = _facts(row)
            by_code.setdefault(facts.code, []).append(facts)
        self._by_code = by_code
        self._ambiguous = frozenset(
            code for code, group in by_code.items() if len(group) > 1
        )

    @classmethod
    def load(cls, path: Path | None = None) -> "SymbolLibrary":
        catalog = path or CORE_CATALOG
        try:
            document = json.loads(catalog.read_text())
        except OSError as exc:
            raise SymbolLibraryError(f"symbol-library catalog unreadable: {exc}")
        except ValueError as exc:
            raise SymbolLibraryError(f"symbol-library catalog is not valid JSON: {exc}")
        if document.get("schema_version") != SCHEMA_VERSION:
            raise SymbolLibraryError(
                f"unexpected catalog schema: {document.get('schema_version')!r}"
            )
        if document.get("source_release") != SOURCE_RELEASE:
            raise SymbolLibraryError(
                f"unexpected source release: {document.get('source_release')!r}"
            )
        rows = document.get("symbols")
        if not isinstance(rows, list) or not rows:
            raise SymbolLibraryError("catalog declares no symbols")
        return cls(rows)

    @property
    def ambiguous_codes(self) -> frozenset[int]:
        return self._ambiguous

    def __len__(self) -> int:
        return sum(len(group) for group in self._by_code.values())

    def __iter__(self) -> Iterator[SymbolFacts]:
        for group in self._by_code.values():
            yield from group

    def facts(self, code: int) -> SymbolFacts:
        group = self._by_code.get(code)
        if group is None:
            raise UnknownSymbolCodeError(f"catalog declares no symbol code {code}")
        if len(group) > 1:
            raise SymbolLibraryAmbiguityError(
                f"symbol code {code} is carried by {len(group)} catalog records"
            )
        return group[0]

    def record_kind(self, code: int, generation: str) -> int | None:
        return self.facts(code).record_kind(generation)

    def census(self) -> Mapping[str, int]:
        declared = {
            generation: sum(1 for f in self if generation in f.compiler_code)
            for generation in GENERATIONS
        }
        return MappingProxyType(
            {
                "records": len(self),
                "distinct_codes": len(self._by_code),
                "ambiguous_codes": len(self._ambiguous),
                "declares_kind_base": declared["base"],
                "declares_kind_3series": declared["3series"],
                "declares_kind_4series": declared["4series"],
            }
        )
