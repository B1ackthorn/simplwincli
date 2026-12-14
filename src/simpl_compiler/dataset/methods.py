"""Separate CFG method tables from the converter-control role, whose records contain no methods."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from types import MappingProxyType
from typing import Mapping

from .cfg import (
    CfgDocument,
    CfgDocumentationPolicy,
    CfgError,
    CfgLimits,
    DEFAULT_CFG_LIMITS,
    STRICT_DOCUMENTATION,
)
from .method_lang import (
    LoopContextProfile,
    Method,
    MethodLanguageError,
    VocabularyCensus,
    VocabularyProfile,
    parse_method,
    statement_depth,
    verify_loop_context,
)
from .snapshot import (
    CFG_METHOD_ROLES,
    CVT_CONFIG_ROLE,
    DatasetSnapshot,
    INS_G6_ROLE,
    OUTS_G6_ROLE,
    PARM_G6_ROLE,
)


_TABLE_DIGEST_DOMAIN = b"simplwin.cfg-method-table/v1"
_CONTROL_DIGEST_DOMAIN = b"simplwin.cfg-control-policy/v1"
_GLOBAL_SELECTOR_DIGEST_DOMAIN = b"simplwin.cfg-control-global-selectors/v1"

CONTROL_INT = "integer"
CONTROL_BOOL = "boolean"
CONTROL_STRING = "string"
CONTROL_VALUE_TYPES: tuple[str, ...] = (CONTROL_INT, CONTROL_BOOL, CONTROL_STRING)

_INTEGER_VALUE = re.compile(r"^-?[0-9]{1,10}$")
_BOOLEAN_VALUES = frozenset({"true", "false"})
G6_ROLES: tuple[str, ...] = (INS_G6_ROLE, OUTS_G6_ROLE, PARM_G6_ROLE)


class MethodTableError(CfgError):
    """A CFG method table violated its declared structure."""


class ControlConfigError(CfgError):
    """The converter-control role violated its strict key/type policy."""


@dataclass(frozen=True, slots=True)
class MethodTableSchema:
    section: str = "General"
    count_key: str = "NumMethods"
    version_key: str = "Version"


DEFAULT_METHOD_TABLE_SCHEMA = MethodTableSchema()


@dataclass(frozen=True, slots=True)
class MethodTable:
    role: str
    document: CfgDocument
    declared_count: int
    version: int
    methods: tuple[Method, ...]

    @property
    def statement_count(self) -> int:
        return sum(len(method.statements) for method in self.methods)

    @property
    def directive_count(self) -> int:
        return sum(1 for method in self.methods if method.directive is not None)

    @property
    def empty_methods(self) -> int:
        return sum(1 for method in self.methods if method.empty)

    @property
    def qualifier_count(self) -> int:
        return sum(
            len(statement.qualifiers)
            for method in self.methods
            for statement in method.statements
        )

    @property
    def max_expression_depth(self) -> int:
        depths = [
            statement_depth(statement)
            for method in self.methods
            for statement in method.statements
        ]
        return max(depths) if depths else 0

    @property
    def method_range(self) -> tuple[int, int]:
        return (1, len(self.methods))

    def shape_digest(self) -> str:
        digest = sha256(_TABLE_DIGEST_DOMAIN + b"\x00" + self.role.encode("ascii"))
        for method in self.methods:
            digest.update(b"\x1e")
            digest.update(
                f"{method.index}:{0 if method.directive is None else 1}:"
                f"{len(method.statements)}".encode("ascii")
            )
            for statement in method.statements:
                digest.update(b"\x1f")
                digest.update(
                    f"{0 if statement.target is None else 1}"
                    f":{len(statement.qualifiers)}"
                    f":{statement_depth(statement)}".encode("ascii")
                )
        return digest.hexdigest()

    def identity(self) -> dict[str, object]:
        return {
            "role": self.role,
            "version": self.version,
            "declared_methods": self.declared_count,
            "parsed_methods": len(self.methods),
            "statements": self.statement_count,
            "directives": self.directive_count,
            "empty_methods": self.empty_methods,
            "qualifiers": self.qualifier_count,
            "max_expression_depth": self.max_expression_depth,
            "shape_sha256": self.shape_digest(),
            "document": self.document.identity(),
        }


def build_method_table(
    role: str,
    document: CfgDocument,
    *,
    schema: MethodTableSchema = DEFAULT_METHOD_TABLE_SCHEMA,
    limits: CfgLimits = DEFAULT_CFG_LIMITS,
    census: VocabularyCensus,
) -> MethodTable:
    sections = [
        section for section in document.sections if section.name == schema.section
    ]
    if len(sections) != 1:
        raise MethodTableError(
            f"role {role} declares {len(sections)} {schema.section!r} sections, "
            "expected exactly one"
        )
    if len(document.sections) != 1:
        raise MethodTableError(
            f"role {role} declares {len(document.sections)} sections, expected "
            "one version/count section"
        )
    section = sections[0]
    declared = _required_int(role, section.optional(schema.count_key), schema.count_key)
    version = _required_int(role, section.optional(schema.version_key), schema.version_key)
    methods = tuple(
        parse_method(block, limits=limits, census=census)
        for block in document.methods
    )
    if declared != len(methods):
        raise MethodTableError(
            f"role {role} declares {declared} methods but frames {len(methods)}"
        )
    return MethodTable(
        role=role,
        document=document,
        declared_count=declared,
        version=version,
        methods=methods,
    )


def _required_int(role: str, text: str | None, key: str) -> int:
    if text is None:
        raise MethodTableError(f"role {role} declares no {key}")
    if not _INTEGER_VALUE.fullmatch(text):
        raise MethodTableError(f"role {role} declares a non-integer {key}")
    value = int(text)
    if value < 0:
        raise MethodTableError(f"role {role} declares a negative {key}")
    return value


@dataclass(frozen=True, slots=True)
class ControlSchema:
    version_section: str = "VERSION"
    version_key: str = "Version"
    global_method_section: str = "LGCMCVTBIN"
    global_method_keys: tuple[str, ...] = (
        "TrilistReg",
        "TrilistNoReg",
        "TrilistVarReg",
        "TrilistVarNoReg",
        "NotTrilistReg",
        "NotTrilistNoReg",
    )
    expected_sections: int = 5

    def __post_init__(self) -> None:
        if len(set(self.global_method_keys)) != len(self.global_method_keys):
            raise ControlConfigError("global_method_keys repeats a key")
        if not self.global_method_keys:
            raise ControlConfigError("global_method_keys must name at least one key")


DEFAULT_CONTROL_SCHEMA = ControlSchema()


def global_selector_digest(selectors: Mapping[str, int]) -> str:
    digest = sha256(_GLOBAL_SELECTOR_DIGEST_DOMAIN)
    for key in sorted(selectors):
        digest.update(b"\x1e")
        digest.update(f"{key}\x1f{selectors[key]}".encode("utf-8"))
    return digest.hexdigest()


def control_value_type(value: str) -> str:
    if _INTEGER_VALUE.fullmatch(value):
        return CONTROL_INT
    if value.casefold() in _BOOLEAN_VALUES:
        return CONTROL_BOOL
    return CONTROL_STRING


class ControlDocument:
    """Discard string values after classification because the control file may contain host paths."""

    def __init__(
        self,
        document: CfgDocument,
        *,
        schema: ControlSchema = DEFAULT_CONTROL_SCHEMA,
    ) -> None:
        self._document = document
        self._schema = schema
        if document.methods:
            raise ControlConfigError("the control role must frame no methods")
        if len(document.sections) != schema.expected_sections:
            raise ControlConfigError(
                f"the control role declares {len(document.sections)} sections, "
                f"expected {schema.expected_sections}"
            )
        counts = {name: 0 for name in CONTROL_VALUE_TYPES}
        shape: list[str] = []
        retained: dict[str, int] = {}
        for section in document.sections:
            for field in section.fields:
                kind = control_value_type(field.value)
                counts[kind] += 1
                shape.append(f"{section.name}\x1f{field.key}\x1f{kind}")
                if (
                    section.name == schema.global_method_section
                    and field.key in schema.global_method_keys
                ):
                    if kind != CONTROL_INT:
                        raise ControlConfigError(
                            f"global method selector {field.key} is not an integer"
                        )
                    if field.key in retained:
                        raise ControlConfigError(
                            f"global method selector {field.key} is declared twice"
                        )
                    retained[field.key] = int(field.value)
        missing = [key for key in schema.global_method_keys if key not in retained]
        if missing:
            raise ControlConfigError(
                f"the control role declares {len(retained)} of "
                f"{len(schema.global_method_keys)} global method selectors"
            )
        self._counts = MappingProxyType(counts)
        self._retained = MappingProxyType(
            {key: retained[key] for key in schema.global_method_keys}
        )
        digest = sha256(_CONTROL_DIGEST_DOMAIN)
        for entry in sorted(shape):
            digest.update(b"\x1e")
            digest.update(entry.encode("utf-8"))
        self._policy_digest = digest.hexdigest()
        self._empty_sections = sum(
            1 for section in document.sections if not section.fields
        )

    @property
    def document(self) -> CfgDocument:
        return self._document

    @property
    def global_method_selectors(self) -> Mapping[str, int]:
        return self._retained

    @property
    def value_type_counts(self) -> Mapping[str, int]:
        return self._counts

    @property
    def policy_sha256(self) -> str:
        return self._policy_digest

    @property
    def global_selector_sha256(self) -> str:
        return global_selector_digest(self._retained)

    def version(self) -> int:
        section = self._document.section(self._schema.version_section)
        return _required_int(
            CVT_CONFIG_ROLE,
            section.optional(self._schema.version_key),
            self._schema.version_key,
        )

    def structural_fit(self, tables: Mapping[str, MethodTable]) -> Mapping[str, bool]:
        """A selector fitting a table's range does not establish its target generation."""

        fit: dict[str, bool] = {}
        for role in G6_ROLES:
            table = tables.get(role)
            if table is None:
                raise ControlConfigError(f"structural fit needs the {role} table")
            low, high = table.method_range
            fit[role] = all(
                low <= value <= high for value in self._retained.values()
            )
        return MappingProxyType(fit)

    def report(self, tables: Mapping[str, MethodTable]) -> dict[str, object]:
        fit = self.structural_fit(tables)
        return {
            "version": self.version(),
            "sections": len(self._document.sections),
            "empty_sections": self._empty_sections,
            "value_types": dict(sorted(self._counts.items())),
            "policy_sha256": self._policy_digest,
            "global_method_selectors": len(self._retained),
            "global_method_selectors_sha256": self.global_selector_sha256,
            "generation6_structural_fit": dict(sorted(fit.items())),
            "target_generation_resolved": False,
            "identity": self._document.identity(),
        }


class MethodCorpus:
    def __init__(
        self,
        snapshot: DatasetSnapshot,
        *,
        schema: MethodTableSchema = DEFAULT_METHOD_TABLE_SCHEMA,
        control_schema: ControlSchema = DEFAULT_CONTROL_SCHEMA,
        documentation: Mapping[str, CfgDocumentationPolicy] | None = None,
    ) -> None:
        self._snapshot = snapshot
        self._census = VocabularyCensus()
        policies = dict(documentation or {})
        unknown = set(policies) - set(CFG_METHOD_ROLES) - {CVT_CONFIG_ROLE}
        if unknown:
            raise MethodTableError("documentation policy names a non-CFG role")
        tables: dict[str, MethodTable] = {}
        for role in CFG_METHOD_ROLES:
            document = snapshot.load_cfg(
                role, documentation=policies.get(role, STRICT_DOCUMENTATION)
            )
            tables[role] = build_method_table(
                role,
                document,
                schema=schema,
                limits=snapshot.cfg_limits,
                census=self._census,
            )
        self._tables = MappingProxyType(tables)
        self._control = ControlDocument(
            snapshot.load_cfg(
                CVT_CONFIG_ROLE,
                documentation=policies.get(CVT_CONFIG_ROLE, STRICT_DOCUMENTATION),
            ),
            schema=control_schema,
        )

    @property
    def tables(self) -> Mapping[str, MethodTable]:
        return self._tables

    @property
    def control(self) -> ControlDocument:
        return self._control

    @property
    def census(self) -> VocabularyCensus:
        return self._census

    def table(self, role: str) -> MethodTable:
        try:
            return self._tables[role]
        except KeyError:
            raise MethodTableError(f"corpus has no method table {role!r}") from None

    def method_range(self, role: str) -> tuple[int, int]:
        return self.table(role).method_range

    def documents(self) -> Mapping[str, CfgDocument]:
        documents = {role: self._tables[role].document for role in self._tables}
        documents[CVT_CONFIG_ROLE] = self._control.document
        return MappingProxyType(documents)

    def verify_vocabulary(self, profile: VocabularyProfile) -> None:
        self._census.verify(profile)

    def loop_context_profile(self) -> LoopContextProfile:
        return self._census.loop_context_profile()

    def verify_loop_context(self, profile: LoopContextProfile) -> None:
        verify_loop_context(self._census.loop_context_profile(), profile)

    def totals(self) -> dict[str, int]:
        return {
            "roles": len(self._tables),
            "methods": sum(len(table.methods) for table in self._tables.values()),
            "statements": sum(
                table.statement_count for table in self._tables.values()
            ),
            "directives": sum(
                table.directive_count for table in self._tables.values()
            ),
            "empty_methods": sum(
                table.empty_methods for table in self._tables.values()
            ),
            "qualifiers": sum(
                table.qualifier_count for table in self._tables.values()
            ),
            "max_expression_depth": max(
                table.max_expression_depth for table in self._tables.values()
            ),
            "distinct_spellings": self._census.distinct_spellings(),
        }

    def check_invariants(self, *, limits: CfgLimits) -> None:
        for table in self._tables.values():
            for method in table.methods:
                if method.directive is not None and method.statements:
                    if method.directive.line >= method.statements[0].line:
                        raise MethodLanguageError(
                            f"role {table.role} method {method.index} places its "
                            "directive after a statement"
                        )
                for statement in method.statements:
                    if statement_depth(statement) > limits.max_expression_depth:
                        raise MethodLanguageError(
                            f"role {table.role} method {method.index} exceeds the "
                            "expression depth ceiling"
                        )
                    if len(statement.qualifiers) > limits.max_qualifiers:
                        raise MethodLanguageError(
                            f"role {table.role} method {method.index} exceeds the "
                            "qualifier ceiling"
                        )
