"""A product-owned, digest-pinned, fail-closed native-compiler co-signer.

The one product call site is :func:`simpl_compiler.native.compile_smw`, which
uses this module only to verify an already-complete artifact map before it is
returned. It independently rebuilds the complete six-artifact native compile map
(``.bin``, ``.sig``, ``.rte``, ``.cdm``, ``boot.bt``, ``.lpz``) from a frozen
projection of an already-parsed SMW :class:`~smw_parser.parse_smw.Program`,
the caller's declared build inputs, and two digest-pinned product
co-sign-authority catalogs: the frozen seven-row zero-parameter catalog and
the separate counted-parameter catalog. It also admits inert
``SmC=156`` container handling.

It never imports or calls :mod:`simpl_compiler.native`, any
:mod:`simpl_compiler.codegen` symbol, ``analyze_smw``, ``compile_smw``,
``program_from_parsed_smw``, ``program_bin``, ``digital_primitive_record``,
``compose_profile_program``, or any tools/route/controller/MCP module, and
performs no filesystem write, process, network, Windows/Wine/COM access. The
product imports are the leaf :mod:`simpl_compiler.record_synthesis` and
:mod:`simpl_compiler.parameter_record_synthesis` modules plus the strict
product-only parameter catalog loader. None imports
``simpl_compiler.dataset``, so loading either product catalog never pulls the
comparison package's snapshot/TIO/CFG readers into ``sys.modules``. The
shared clean-room parser's ``Program`` type is used purely as a type check on
an already-parsed object the caller supplies -- this module never parses a
file itself.

Product co-sign authority, not publisher authority. This module's catalog
document declares ``co_sign_authority: true`` and ``publisher_authority:
false``; loading it grants this module the authority to decide its own
eligibility and pin-order facts, never to publish, route, select, or alter
any product artifact. The handwritten backend (:mod:`simpl_compiler.native`)
remains the sole artifact publisher, unchanged: ``compile_smw`` calls this
module only after its own artifact map is already complete, to compare this
module's independently rendered bytes against it; this module's own output
is discarded either way and never reaches ``CompileResult``, ``write_result``,
or any file.

Closed evidence domain. The frozen catalog admits seven zero-parameter
rows. The separate counted-parameter catalog admits exactly two rows
and only their evidence-bounded value transforms. Both witness all-digital
connected-signal vectors and a single first-reference driver per signal,
with no module/container semantics beyond an inert ``SmC=156`` declaration.
This module therefore refuses -- rather than generalizes -- any non-digital
signal, any multiply-driven signal, any unadmitted parameter shape or value,
any ``_native_record_name`` (or other unrecognized) symbol extra, any non-156
unadmitted symbol, any header field outside the
small consumed/ignored sets restated below, any header field that is
declared but falsy, and any program whose devices declare no ``parent=="1"``
entry. No oracle evidence witnesses the last two, so both are typed refusals
rather than default substitution or fallback. Every fixed encoding constant (the ``[LOGOSSIG001.000]``
header, the 32 reserved signals, route word ``0x8009``, the digital SIG/RTE
type codes, the 16-byte record header, the LPZ member order and fixed zip
date) is restated here from closed, previously-accepted clean-room
knowledge; none is copied from a reference artifact or the incumbent
implementation at runtime.

Non-claims. This module names no CFG-operation meaning, makes no
processor/runtime/target-generation claim, and grants no product or
publisher authority beyond deciding its own co-sign verdict: the handwritten
backend remains the sole artifact publisher. Byte agreement proven by this
module's test suite is an independence/readiness proof only. It is blind at
the shared roots this module shares with the incumbent -- the clean-room
parser and same-process stdlib ``zlib``/``zipfile`` -- which is why "co-signed"
is never claimed to be vendor conformance, processor acceptance, or runtime
correctness.

A request-envelope refusal is a no-claim, not a build failure. A composer
charset/length refusal on the caller's own ``stem``, ``source_identity``,
``compiled_on``, or ``event_sched_bit_mask`` inputs is a fact about the
*request*, decided before this module's frozen source projection ever runs;
:func:`validate_request_envelope` lets the wired call site classify that
miss as outside the verified domain up front, using this module's own
composer validators, so no rule is ever duplicated between the pre-check and
the composer that would otherwise enforce it again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from io import BytesIO
import importlib.resources
import json
import re
from types import MappingProxyType
from typing import TYPE_CHECKING, Mapping
import zipfile
import zlib

from smw_parser.parse_smw import Program
from simpl_compiler.parameter_cosign_catalog import (
    PARAMETER_COSIGN_CATALOG_SHA256,
    ParameterCoSignCatalogError,
    load_parameter_cosign_profiles as _load_parameter_cosign_profiles,
)

if TYPE_CHECKING:
    # Deferred so classification alone does not load record synthesis.
    from simpl_compiler.record_synthesis import ProfileRow
    from simpl_compiler.parameter_record_synthesis import ParameterProfileRow


COSIGN_REPORT_SCHEMA = "simplwin.cosign-report/v1"
_ZERO_PROFILE = "zero"
_PARAMETER_PROFILE = "parameter"
_CATALOG_SET_DIGEST_DOMAIN = b"simplwin.cosign-catalog-set/v1\0"

SIG_HEADER = b"[LOGOSSIG001.000]"
RESERVED_SIGNAL_COUNT = 32
_ROUTE_RESERVED_WORD = 0x8009
_ROUTE_TYPE_DIGITAL = 5
_RECORD_HEADER_BYTES = 16
_FIELD_HEADER_BYTES = 4
RECORD_KIND_LEADING_REM = 31
_NAME_FIELD_TYPE = 4
_COUNT_FIELD_TYPE = 15
_TEXT_FIELD_TYPE = 3
_LPZ_ZIP_DATE = (2000, 1, 1, 0, 0, 0)
_LPZ_EXTERNAL_ATTR = 0o100644 << 16

_CONSUMED_HEADER_FIELDS: tuple[str, ...] = (
    "CltNm",
    "PgmNm",
    "CmVr",
    "DbVr",
    "DvcDbVr",
    "SmVr",
    "DvVr",
    "PIT",
)
_HEADER_DEFAULTS: Mapping[str, str] = MappingProxyType(
    {
        "CltNm": "Corpus",
        "PgmNm": "Test",
        "CmVr": "3.03",
        "DbVr": "228.35.001.00",
        "DvcDbVr": "200.435.001.00",
        "SmVr": "1234",
        "DvVr": "1234",
        "PIT": "Main",
    }
)
# Hd-block fields no encoder here reads: output-independent, so ignored rather than refused.
_IGNORED_HEADER_FIELDS = frozenset(
    {
        "CnC",
        "CnH",
        "S0Nd",
        "S1Nd",
        "SLNd",
        "PrNm",
        "DlrNm",
        "TpN1",
        "TpN2",
        "TpN3",
        "TpN4",
        "TpN5",
        "APg",
        "FltTmp",
        "FpCS",
        "EnType",
        "ZeroOnIoOk",
        "SGMethod",
        "Cmn1",
    }
)
_IGNORED_DEVICE_EXTRA_KEYS = frozenset({"DvC", "ObjVer", "Ad", "RelStat", "ProdLine", "mC", "DvVr"})
# Declared counts the upstream shape gate already consumed, plus the ObjVer/SmVr version stamps.
_IGNORED_SYMBOL_EXTRA_KEYS = frozenset({"ObjVer", "SmVr", "CF", "n1I", "n1O", "mI", "mO", "tO"})
_MAX_HEADER_FIELDS = len(_CONSUMED_HEADER_FIELDS) + len(_IGNORED_HEADER_FIELDS)

_METADATA_IOPCFG_REV = "4.1.76"
_METADATA_SOURCE_ENV = "SIMPL Windows v4.3000"
_METADATA_CONFIG_REV = "22"
_METADATA_INCLUDE4_DAT = "2.21.184"


class CoSignError(ValueError):
    """Base class for every co-sign composer refusal."""


class CoSignScopeError(CoSignError):
    """A source element or request falls outside the closed v1 verified domain."""


class CoSignSourceError(CoSignError):
    """A source-instance fact is missing, malformed, or internally inconsistent."""


class CoSignLimitError(CoSignError):
    """An independently enforced resource or magnitude ceiling was breached."""


class CoSignCatalogError(CoSignError):
    """The packaged product co-sign catalog is unusable, drifted, or malformed."""


@dataclass(frozen=True, slots=True)
class CoSignLimits:
    max_header_value_bytes: int = 512
    max_devices: int = 16
    max_symbols: int = 64
    max_records: int = 16
    max_signals: int = 64
    max_pins_per_record: int = 16
    max_name_bytes: int = 512
    max_stem_bytes: int = 64
    max_source_identity_bytes: int = 1024
    max_compiled_on_bytes: int = 128
    max_signum: int = 0xFFFF
    max_program_bytes: int = 1 << 20
    max_artifact_bytes: int = 1 << 20

    def __post_init__(self) -> None:
        for name in self.__slots__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise CoSignLimitError(f"limit {name} must be a positive integer")


DEFAULT_LIMITS = CoSignLimits()


_CATALOG_PACKAGE = "simpl_compiler.catalogs"
_CATALOG_RESOURCE = "zero-parameter-record-profiles-cosign.json"

COSIGN_SCHEMA = "simplwin.record-profile-cosign/v1"

COSIGN_CATALOG_SHA256 = "59025449523cda2af8d0922c6fb6222bf575c4f51a034f9b141d29eb1c668955"
COSIGN_CATALOG_SET_SHA256 = sha256(
    _CATALOG_SET_DIGEST_DOMAIN
    + b"".join(
        bytes.fromhex(digest)
        for digest in sorted(
            (COSIGN_CATALOG_SHA256, PARAMETER_COSIGN_CATALOG_SHA256)
        )
    )
).hexdigest()
# Digest of the comparison catalog the product rows were derived from.
SOURCE_CATALOG_SHA256 = "93dd43b48ada3029841416d9d0147f9315a188c0770588f5491a05ebeb278f21"
EXPECTED_CONTRACT_SHA256 = "b0373975cd5031a5dce5255b5c37f8aab908616e8ab8af8f604b73269d7a21cc"
EXPECTED_ENVELOPE_LIMITS_DIGEST = "7983201982751ed999a3bbabd7d36978cf75506b548416d81b2debfb4e6192ba"
EXPECTED_INDEX_CONTENT_SHA256 = "5d96f1ccbc551c0754cfd6fea251192e3a72eb78a6ec5c7dab754654a93a8748"
EXPECTED_NATIVE_SHAPE_PROFILE_SCHEMA = "simplwin.native-shape-profile/v1"
EXPECTED_NATIVE_SHAPE_PROFILE_DIGEST = "4794879b54ee7155affb9daabe2a48a044521aee8906d649bec654f54e84e6af"
EXPECTED_RELATION_LIMITS_DIGEST = "f39c4238e964ef826902367590a743a665562a2b886ceda8d38945db387e2112"
EXPECTED_REPORT_DIGEST = "0456ba5aaef919c72341bc9f1ee120a688f4d4cec8439718474c1981b0c761bf"

EXPECTED_ROW_COUNT = 7

_MAX_CATALOG_BYTES = 64 * 1024
_MAX_CATALOG_ROWS = 64
_MAX_JSON_NODES = 20_000
_MAX_JSON_DEPTH = 16
_MAX_STRING_BYTES = 4096
_MAX_EVIDENCE_IDENTITIES_PER_ROW = 64

_TOP_FIELDS = frozenset(
    {
        "schema_version",
        "co_sign_authority",
        "publisher_authority",
        "source_catalog_sha256",
        "contract_sha256",
        "envelope_limits_digest",
        "index_content_sha256",
        "native_shape_profile_digest",
        "native_shape_profile_schema",
        "relation_limits_digest",
        "report_digest",
        "rows",
    }
)
_ROW_FIELDS = frozenset(
    {
        "discovery_observations",
        "envelope_grammar",
        "evidence_identities",
        "family",
        "header_u16_orientation",
        "header_u32_orientation",
        "holdout_observations",
        "input_pin_order",
        "inputs",
        "kind_byte_order",
        "kind_magnitude_ceiling",
        "kind_value",
        "name_codepoint_max",
        "name_codepoint_min",
        "name_length_max_units",
        "name_length_min_units",
        "output_pin_order",
        "outputs",
        "parameters",
        "s8_cell_status",
        "s8_input_pin_order_rule",
        "s8_input_status",
        "s8_output_pin_order_rule",
        "s8_output_status",
    }
)

_PROMOTED_CELL_STATUS = "PROVEN_FOR_PROMOTION_EVIDENCE"
_ORIENTATION_RESOLVED = "RESOLVED_LITTLE_ENDIAN"
_KIND_BYTE_ORDER_UNCLAIMED = "UNCLAIMED"
_STATUS_RULE_PAIRS = frozenset(
    {
        ("PROVEN_DISCRIMINATING", "DECLARED_PIN_ASCENDING"),
        ("DEGENERATE_SINGLE_PIN", "NOT_APPLICABLE"),
    }
)
ENVELOPE_GRAMMAR = "simple-name-u32-regions/v1"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

Shape = tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...]]
Key = tuple[int, Shape]


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise CoSignCatalogError("the catalog contains a duplicate JSON key")
        result[key] = value
    return result


def _guard_json_shape(value: object) -> None:
    nodes = 0

    def walk(item: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > _MAX_JSON_NODES:
            raise CoSignCatalogError("the catalog exceeds its node ceiling")
        if depth > _MAX_JSON_DEPTH:
            raise CoSignCatalogError("the catalog exceeds its depth ceiling")
        if isinstance(item, str):
            if len(item.encode("utf-8")) > _MAX_STRING_BYTES:
                raise CoSignCatalogError("the catalog contains an oversized string")
        elif isinstance(item, list):
            for child in item:
                walk(child, depth + 1)
        elif isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise CoSignCatalogError("the catalog contains a non-string key")
                if len(key.encode("utf-8")) > _MAX_STRING_BYTES:
                    raise CoSignCatalogError("the catalog contains an oversized key")
                walk(child, depth + 1)
        elif item is not None and not isinstance(item, (bool, int, float)):
            raise CoSignCatalogError("the catalog contains an unsupported value type")

    walk(value, 0)


def _require_ascending_pin_run(value: object, *, label: str) -> tuple[int, ...]:
    if not isinstance(value, list) or any(
        isinstance(pin, bool) or not isinstance(pin, int) or pin < 1 for pin in value
    ):
        raise CoSignCatalogError(f"catalog row {label} must be a list of positive ints")
    pins = tuple(value)
    if not pins or pins != tuple(sorted(set(pins))):
        raise CoSignCatalogError(f"catalog row {label} must be non-empty, unique, and ascending")
    return pins


def _require_pin_permutation(value: object, *, declared: tuple[int, ...], label: str) -> tuple[int, ...]:
    if not isinstance(value, list) or any(isinstance(pin, bool) or not isinstance(pin, int) for pin in value):
        raise CoSignCatalogError(f"catalog row {label} must be a list of ints")
    pins = tuple(value)
    if len(pins) != len(declared) or set(pins) != set(declared) or len(set(pins)) != len(pins):
        raise CoSignCatalogError(f"catalog row {label} must be an exact permutation of its declared pins")
    return pins


def _require_evidence_identities(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) < 2:
        raise CoSignCatalogError("catalog row needs at least two evidence identities")
    if len(value) > _MAX_EVIDENCE_IDENTITIES_PER_ROW:
        raise CoSignCatalogError("catalog row evidence identities exceed the bounded ceiling")
    identities = tuple(value)
    for identity in identities:
        if not isinstance(identity, str) or _SHA256_HEX_RE.fullmatch(identity) is None:
            raise CoSignCatalogError("catalog row evidence identity is not a lowercase sha256 hex digest")
    if tuple(sorted(set(identities))) != identities:
        raise CoSignCatalogError("catalog row evidence identities must be sorted and unique")
    return identities


def _require_positive_int(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise CoSignCatalogError(f"catalog row {label} must be a positive integer")
    return value


def _canonical_sort_key(key: Key) -> tuple[int, tuple[int, ...], tuple[int, ...], tuple[int, ...]]:
    family_code, shape = key
    inputs, outputs, parameters = shape
    return (family_code, inputs, outputs, parameters)


def _build_cosign_rows_from_document(document: Mapping[str, object]) -> Mapping[Key, ProfileRow]:
    from simpl_compiler.record_synthesis import ProfileRow

    if not isinstance(document, Mapping) or set(document) != _TOP_FIELDS:
        raise CoSignCatalogError("the catalog is outside its closed top-level schema")
    _guard_json_shape(dict(document))

    if document["schema_version"] != COSIGN_SCHEMA:
        raise CoSignCatalogError("the catalog schema version disagrees")
    if document["co_sign_authority"] is not True or document["publisher_authority"] is not False:
        raise CoSignCatalogError("the catalog authority flags disagree with the pinned values")
    for field_name, expected in (
        ("source_catalog_sha256", SOURCE_CATALOG_SHA256),
        ("contract_sha256", EXPECTED_CONTRACT_SHA256),
        ("envelope_limits_digest", EXPECTED_ENVELOPE_LIMITS_DIGEST),
        ("index_content_sha256", EXPECTED_INDEX_CONTENT_SHA256),
        ("native_shape_profile_digest", EXPECTED_NATIVE_SHAPE_PROFILE_DIGEST),
        ("native_shape_profile_schema", EXPECTED_NATIVE_SHAPE_PROFILE_SCHEMA),
        ("relation_limits_digest", EXPECTED_RELATION_LIMITS_DIGEST),
        ("report_digest", EXPECTED_REPORT_DIGEST),
    ):
        if document[field_name] != expected:
            raise CoSignCatalogError(f"the catalog {field_name} disagrees with the pinned identity")

    rows = document["rows"]
    if not isinstance(rows, list) or len(rows) > _MAX_CATALOG_ROWS:
        raise CoSignCatalogError("the catalog exceeds its bounded row-count ceiling")
    if len(rows) != EXPECTED_ROW_COUNT:
        raise CoSignCatalogError("the catalog does not contain the expected row count")

    admitted: dict[Key, ProfileRow] = {}
    previous_key: Key | None = None
    for row in rows:
        if not isinstance(row, dict) or set(row) != _ROW_FIELDS:
            raise CoSignCatalogError("a catalog row is outside its closed schema")

        family_code = row["family"]
        if isinstance(family_code, bool) or not isinstance(family_code, int) or family_code < 1:
            raise CoSignCatalogError("a catalog row family must be a positive integer")

        inputs = _require_ascending_pin_run(row["inputs"], label="inputs")
        outputs = _require_ascending_pin_run(row["outputs"], label="outputs")
        if row["parameters"] != []:
            raise CoSignCatalogError("a catalog row parameters must be an empty shape")
        shape: Shape = (inputs, outputs, ())
        key: Key = (family_code, shape)

        for value, label in (
            (row["discovery_observations"], "discovery_observations"),
            (row["holdout_observations"], "holdout_observations"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 2:
                raise CoSignCatalogError(f"a catalog row {label} must be at least two")

        _require_evidence_identities(row["evidence_identities"])

        if row["s8_cell_status"] != _PROMOTED_CELL_STATUS:
            raise CoSignCatalogError("a catalog row relation status is not proven for promotion")
        input_pair = (row["s8_input_status"], row["s8_input_pin_order_rule"])
        output_pair = (row["s8_output_status"], row["s8_output_pin_order_rule"])
        if input_pair not in _STATUS_RULE_PAIRS or output_pair not in _STATUS_RULE_PAIRS:
            raise CoSignCatalogError("a catalog row pin-order status/rule pair is not admissible")

        input_pin_order = _require_pin_permutation(row["input_pin_order"], declared=inputs, label="input_pin_order")
        output_pin_order = _require_pin_permutation(row["output_pin_order"], declared=outputs, label="output_pin_order")
        if input_pin_order != tuple(sorted(inputs)):
            raise CoSignCatalogError("a catalog row input order is not ascending")
        if output_pin_order != tuple(sorted(outputs)):
            raise CoSignCatalogError("a catalog row output order is not ascending")

        if row["header_u16_orientation"] != _ORIENTATION_RESOLVED or row["header_u32_orientation"] != _ORIENTATION_RESOLVED:
            raise CoSignCatalogError("a catalog row header orientation is not resolved little-endian")
        if row["kind_byte_order"] != _KIND_BYTE_ORDER_UNCLAIMED:
            raise CoSignCatalogError("a catalog row kind byte order must be UNCLAIMED")
        if row["envelope_grammar"] != ENVELOPE_GRAMMAR:
            raise CoSignCatalogError("a catalog row envelope grammar is not the one closed grammar")

        kind_magnitude_ceiling = _require_positive_int(row["kind_magnitude_ceiling"], label="kind_magnitude_ceiling")
        kind_value = row["kind_value"]
        if isinstance(kind_value, bool) or not isinstance(kind_value, int) or not 0 <= kind_value < kind_magnitude_ceiling:
            raise CoSignCatalogError("a catalog row kind value must be non-negative and below its magnitude ceiling")

        name_length_min = _require_positive_int(row["name_length_min_units"], label="name_length_min_units")
        name_length_max = _require_positive_int(row["name_length_max_units"], label="name_length_max_units")
        name_codepoint_min = _require_positive_int(row["name_codepoint_min"], label="name_codepoint_min")
        name_codepoint_max = _require_positive_int(row["name_codepoint_max"], label="name_codepoint_max")
        if name_length_min > name_length_max or name_codepoint_min > name_codepoint_max:
            raise CoSignCatalogError("a catalog row name bounds are inverted")

        if key in admitted:
            raise CoSignCatalogError("the catalog admits a duplicate family/shape cell")
        if previous_key is not None and _canonical_sort_key(key) <= _canonical_sort_key(previous_key):
            raise CoSignCatalogError("catalog rows are not sorted by their canonical key")
        previous_key = key

        admitted[key] = ProfileRow(
            family_code=family_code,
            shape=shape,
            input_pin_order=input_pin_order,
            output_pin_order=output_pin_order,
            kind_value=kind_value,
            kind_magnitude_ceiling=kind_magnitude_ceiling,
            name_length_min_units=name_length_min,
            name_length_max_units=name_length_max,
            name_codepoint_min=name_codepoint_min,
            name_codepoint_max=name_codepoint_max,
        )

    if len(admitted) != EXPECTED_ROW_COUNT:
        raise CoSignCatalogError("the catalog does not admit exactly the expected row count")
    return MappingProxyType(admitted)


def load_cosign_profiles() -> Mapping[Key, ProfileRow]:
    resource = importlib.resources.files(_CATALOG_PACKAGE).joinpath(_CATALOG_RESOURCE)
    try:
        with resource.open("rb") as stream:
            data = stream.read(_MAX_CATALOG_BYTES + 1)
    except OSError:
        raise CoSignCatalogError("the catalog resource is unavailable") from None
    if len(data) > _MAX_CATALOG_BYTES:
        raise CoSignCatalogError("the catalog exceeds its bounded byte ceiling")
    if sha256(data).hexdigest() != COSIGN_CATALOG_SHA256:
        raise CoSignCatalogError("the catalog file digest disagrees with the pinned identity")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CoSignCatalogError("the catalog is not valid JSON") from None
    return _build_cosign_rows_from_document(document)


def load_parameter_cosign_profiles() -> Mapping[Key, ParameterProfileRow]:
    try:
        return _load_parameter_cosign_profiles()
    except ParameterCoSignCatalogError as error:
        raise CoSignCatalogError(str(error)) from error


def _bounded_ascii(value: str, *, limit: int, label: str) -> str:
    if not isinstance(value, str):
        raise CoSignSourceError(f"{label} must be a string")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError:
        raise CoSignScopeError(f"{label} uses a non-ASCII codepoint outside the closed v1 domain") from None
    if len(encoded) > limit:
        raise CoSignLimitError(f"{label} exceeds its bounded byte ceiling")
    if any(character in value for character in "\x00\r\n"):
        raise CoSignScopeError(f"{label} contains a disallowed control character")
    return value


def _bounded_unicode(value: str, *, limit: int, label: str) -> str:
    if not isinstance(value, str):
        raise CoSignSourceError(f"{label} must be a string")
    try:
        encoded = value.encode("utf-16le")
    except UnicodeEncodeError:
        raise CoSignScopeError(f"{label} is not encodable as UTF-16LE") from None
    if len(encoded) > limit:
        raise CoSignLimitError(f"{label} exceeds its bounded byte ceiling")
    if any(character in value for character in "\x00\r\n"):
        raise CoSignScopeError(f"{label} contains a disallowed control character")
    return value


_STEM_CHARSET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


def _validate_stem(stem: str, limits: CoSignLimits) -> str:
    if not isinstance(stem, str) or not stem:
        raise CoSignSourceError("stem must be a non-empty string")
    if not set(stem) <= _STEM_CHARSET:
        raise CoSignScopeError("stem uses a character outside the closed portable charset")
    if len(stem) > limits.max_stem_bytes:
        raise CoSignLimitError("stem exceeds its bounded byte ceiling")
    return stem


def _validate_source_identity(source_identity: str, limits: CoSignLimits) -> str:
    if not isinstance(source_identity, str) or not source_identity:
        raise CoSignSourceError("source_identity must be a non-empty string")
    if len(source_identity.encode("utf-8")) > limits.max_source_identity_bytes:
        raise CoSignLimitError("source_identity exceeds its bounded byte ceiling")
    if any(character in source_identity for character in "\x00\r\n"):
        raise CoSignScopeError("source_identity contains a disallowed control character")
    return source_identity


def _validate_compiled_on(compiled_on: str, limits: CoSignLimits) -> str:
    return _bounded_ascii(compiled_on, limit=limits.max_compiled_on_bytes, label="compiled_on")


def _validate_event_sched_bit_mask(
    event_sched_bit_mask: int | None, limits: CoSignLimits
) -> int | None:
    """The u16 ceiling comes from the wire format and is independent of resource limits."""

    if event_sched_bit_mask is None:
        return None
    if (
        isinstance(event_sched_bit_mask, bool)
        or not isinstance(event_sched_bit_mask, int)
        or not 0 <= event_sched_bit_mask <= 0xFFFF
    ):
        raise CoSignLimitError("event_sched_bit_mask must fit in an unsigned 16-bit value")
    return event_sched_bit_mask


def validate_request_envelope(
    *,
    stem: str,
    source_identity: str,
    compiled_on: str,
    event_sched_bit_mask: int | None,
    limits: CoSignLimits = DEFAULT_LIMITS,
) -> None:
    _validate_stem(stem, limits)
    _validate_source_identity(source_identity, limits)
    _validate_compiled_on(compiled_on, limits)
    _validate_event_sched_bit_mask(event_sched_bit_mask, limits)


@dataclass(frozen=True, slots=True)
class _ProjectedRecord:
    handle: int = field(repr=False)
    family_code: int = field(repr=False)
    shape: tuple = field(repr=False)
    profile_kind: str = field(repr=False)
    input_pins: Mapping[int, int] = field(repr=False)
    output_pins: Mapping[int, int] = field(repr=False)
    param_text: Mapping[int, str] = field(repr=False)
    input_pin_order: tuple = field(repr=False)
    output_pin_order: tuple = field(repr=False)


@dataclass(frozen=True, slots=True)
class _ProjectedSignal:
    handle: int = field(repr=False)
    name: str = field(repr=False)
    has_driver: bool = field(repr=False)
    consumer_count: int = field(repr=False)


@dataclass(frozen=True, slots=True)
class CoSignSourceFacts:
    header: Mapping[str, str] = field(repr=False)
    target_rack: str = field(repr=False)
    records: tuple = field(repr=False)
    signals: Mapping[int, _ProjectedSignal] = field(repr=False)
    catalog_digest: str = field(repr=False)
    projection_digest: str = field(repr=False)


def _shape_of(symbol) -> tuple:
    return (
        tuple(sorted(symbol.inputs)),
        tuple(sorted(symbol.outputs)),
        tuple(sorted(symbol.params)),
    )


def _project_header(raw_header: Mapping[str, object], limits: CoSignLimits) -> Mapping[str, str]:
    if not isinstance(raw_header, Mapping):
        raise CoSignSourceError("program header must be a mapping")
    if len(raw_header) > _MAX_HEADER_FIELDS:
        raise CoSignLimitError("program header declares too many fields")
    result: dict[str, str] = {}
    for key, value in raw_header.items():
        if not isinstance(key, str):
            raise CoSignSourceError("a header key must be a string")
        if key in _IGNORED_HEADER_FIELDS:
            continue
        if key not in _CONSUMED_HEADER_FIELDS:
            raise CoSignScopeError("a header field is outside the closed v1 schema")
        if not value:
            raise CoSignScopeError(
                "a header field is declared but empty, outside the witnessed v1 domain"
            )
        text = str(value)
        result[key] = _bounded_ascii(text, limit=limits.max_header_value_bytes, label="header value")
    for key in _CONSUMED_HEADER_FIELDS:
        result.setdefault(key, _HEADER_DEFAULTS[key])
    return MappingProxyType(result)


def _project_target_rack(devices: Mapping[str, object], limits: CoSignLimits) -> str:
    if not isinstance(devices, Mapping):
        raise CoSignSourceError("program devices must be a mapping")
    if len(devices) > limits.max_devices:
        raise CoSignLimitError("program declares too many devices")
    ordered = list(devices.values())
    for device in ordered:
        for key in getattr(device, "extras", {}):
            if key not in _IGNORED_DEVICE_EXTRA_KEYS:
                raise CoSignScopeError("a device declares an extra outside the closed v1 schema")
    for device in ordered:
        if getattr(device, "parent", None) == "1":
            name = getattr(device, "name", "") or "CP4N"
            return _bounded_ascii(name, limit=limits.max_header_value_bytes, label="device name")
    raise CoSignScopeError(
        "no device declares parent=='1'; the target rack is outside the witnessed v1 domain"
    )


def _project_record(
    symbol,
    *,
    zero_catalog: Mapping[Key, ProfileRow] | None,
    parameter_catalog: Mapping[Key, ParameterProfileRow] | None,
    limits: CoSignLimits,
) -> _ProjectedRecord:
    declared_parameter_count = symbol.extras.get("mP")
    for key in symbol.extras:
        if key == "_native_record_name":
            raise CoSignScopeError("a custom record-name extra is outside the closed v1 domain")
        if key == "mP" and symbol.params:
            continue
        if key not in _IGNORED_SYMBOL_EXTRA_KEYS:
            raise CoSignScopeError("a record symbol declares an extra outside the closed v1 schema")
    shape = _shape_of(symbol)
    if symbol.params:
        from simpl_compiler.parameter_record_synthesis import (
            ParameterAmbiguityError,
            ParameterLimitError,
            ParameterSourceError,
            encode_parameter_values,
        )

        if parameter_catalog is None:
            raise CoSignCatalogError(
                "the parameter co-sign catalog was not loaded for a parameter record"
            )
        row = parameter_catalog.get((symbol.smc, shape))
        profile_kind = _PARAMETER_PROFILE
        if row is not None:
            if declared_parameter_count is None:
                raise CoSignSourceError(
                    "a parameter record is missing its declared mP count"
                )
            if declared_parameter_count != str(len(symbol.params)):
                raise CoSignSourceError(
                    "a parameter record's declared mP count disagrees with its parameters"
                )
            try:
                encode_parameter_values(row, symbol.params)
            except ParameterAmbiguityError as error:
                raise CoSignScopeError(str(error)) from error
            except ParameterSourceError as error:
                raise CoSignSourceError(str(error)) from error
            except ParameterLimitError as error:
                raise CoSignLimitError(str(error)) from error
    else:
        if zero_catalog is None:
            raise CoSignCatalogError(
                "the zero-parameter co-sign catalog was not loaded for a record"
            )
        row = zero_catalog.get((symbol.smc, shape))
        profile_kind = _ZERO_PROFILE
    if row is None:
        raise CoSignScopeError("the symbol family/shape is outside the catalog-admitted cells")
    if len(symbol.inputs) > limits.max_pins_per_record or len(symbol.outputs) > limits.max_pins_per_record:
        raise CoSignLimitError("a record declares more pins than its bounded ceiling")
    return _ProjectedRecord(
        handle=symbol.handle,
        family_code=symbol.smc,
        shape=shape,
        profile_kind=profile_kind,
        input_pins=MappingProxyType(dict(symbol.inputs)),
        output_pins=MappingProxyType(dict(symbol.outputs)),
        param_text=MappingProxyType(dict(symbol.params)),
        input_pin_order=row.input_pin_order,
        output_pin_order=row.output_pin_order,
    )


def _validate_container(symbol) -> None:
    if symbol.inputs or symbol.outputs or symbol.params:
        raise CoSignScopeError("an SmC=156 container declares pins outside the closed inert rule")
    for key in symbol.extras:
        if key not in _IGNORED_SYMBOL_EXTRA_KEYS:
            raise CoSignScopeError("a container symbol declares an extra outside the closed v1 schema")


def _project_signals(program: Program, records: tuple, *, limits: CoSignLimits) -> Mapping[int, _ProjectedSignal]:
    driver_count: dict[int, int] = {}
    consumer_count: dict[int, int] = {}
    connected: set[int] = set()
    for record in records:
        for handle in record.output_pins.values():
            driver_count[handle] = driver_count.get(handle, 0) + 1
            connected.add(handle)
        for handle in record.input_pins.values():
            consumer_count[handle] = consumer_count.get(handle, 0) + 1
            connected.add(handle)
    missing = connected.difference(program.signals)
    if missing:
        raise CoSignSourceError("a connected pin references a signal with no declaration")
    for handle, count in driver_count.items():
        if count > 1:
            raise CoSignScopeError("a signal is driven by more than one admitted record")
    if len(connected) > limits.max_signals:
        raise CoSignLimitError("the program connects more signals than its bounded ceiling")

    signals: dict[int, _ProjectedSignal] = {}
    for handle, signal in program.signals.items():
        if handle not in connected:
            continue
        if signal.sig_type != "digital":
            raise CoSignScopeError("a connected signal type is outside the closed v1 all-digital domain")
        name = _bounded_unicode(signal.name, limit=limits.max_name_bytes, label="signal name")
        signals[handle] = _ProjectedSignal(
            handle=handle,
            name=name,
            has_driver=handle in driver_count,
            consumer_count=consumer_count.get(handle, 0),
        )
    return MappingProxyType(signals)


def _projection_digest(records: tuple, signals: Mapping[int, _ProjectedSignal]) -> str:
    hasher = sha256()
    parameterized = any(record.profile_kind == _PARAMETER_PROFILE for record in records)
    hasher.update(
        b"simplwin.cosign-projection/v2"
        if parameterized
        else b"simplwin.cosign-projection/v1"
    )
    for record in records:
        hasher.update(str(record.family_code).encode("ascii"))
        hasher.update(str(record.shape).encode("ascii"))
        hasher.update(str(record.input_pin_order).encode("ascii"))
        hasher.update(str(record.output_pin_order).encode("ascii"))
        if parameterized:
            hasher.update(record.profile_kind.encode("ascii"))
            for ordinal, text in sorted(record.param_text.items()):
                hasher.update(ordinal.to_bytes(4, "big"))
                hasher.update(sha256(text.encode("utf-8")).digest())
        hasher.update(b";")
    for handle in sorted(signals):
        signal = signals[handle]
        hasher.update(b"1" if signal.has_driver else b"0")
        hasher.update(str(signal.consumer_count).encode("ascii"))
        hasher.update(b";")
    return hasher.hexdigest()


def _catalog_digest(records: tuple) -> str:
    profile_kinds = frozenset(record.profile_kind for record in records)
    if profile_kinds == {_ZERO_PROFILE}:
        return COSIGN_CATALOG_SHA256
    if profile_kinds == {_PARAMETER_PROFILE}:
        return PARAMETER_COSIGN_CATALOG_SHA256
    if profile_kinds == {_ZERO_PROFILE, _PARAMETER_PROFILE}:
        return COSIGN_CATALOG_SET_SHA256
    raise CoSignSourceError("the projected record profile kind is invalid")


def project_co_sign_facts(program: Program, *, limits: CoSignLimits = DEFAULT_LIMITS) -> CoSignSourceFacts:
    if not isinstance(program, Program):
        raise CoSignSourceError("project_co_sign_facts requires an already-parsed Program")

    header = _project_header(program.header, limits)
    target_rack = _project_target_rack(program.devices, limits)

    if len(program.symbols) > limits.max_symbols:
        raise CoSignLimitError("the program declares more symbols than its bounded ceiling")

    record_symbols = [symbol for symbol in program.symbols.values() if symbol.smc != 156]
    needs_zero_catalog = any(not symbol.params for symbol in record_symbols)
    needs_parameter_catalog = any(symbol.params for symbol in record_symbols)
    zero_catalog = load_cosign_profiles() if needs_zero_catalog else None
    parameter_catalog = load_parameter_cosign_profiles() if needs_parameter_catalog else None

    records: list[_ProjectedRecord] = []
    for symbol in program.symbols.values():
        if symbol.smc == 156:
            _validate_container(symbol)
            continue
        records.append(
            _project_record(
                symbol,
                zero_catalog=zero_catalog,
                parameter_catalog=parameter_catalog,
                limits=limits,
            )
        )

    if not records:
        raise CoSignScopeError("a program with no catalog-admitted record is outside the v1 domain")
    if len(records) > limits.max_records:
        raise CoSignLimitError("the program declares more admitted records than its bounded ceiling")

    signals = _project_signals(program, tuple(records), limits=limits)

    return CoSignSourceFacts(
        header=header,
        target_rack=target_rack,
        records=tuple(records),
        signals=signals,
        catalog_digest=_catalog_digest(tuple(records)),
        projection_digest=_projection_digest(tuple(records), signals),
    )


def _allocate_signums(records: tuple, *, limits: CoSignLimits) -> dict[int, int]:
    """Signums start at 32 and are assigned at first reference, each record's inputs before its outputs."""

    signum_by_handle: dict[int, int] = {}
    next_signum = RESERVED_SIGNAL_COUNT
    for record in records:
        for pin in record.input_pin_order:
            handle = record.input_pins[pin]
            if handle not in signum_by_handle:
                signum_by_handle[handle] = next_signum
                next_signum += 1
        for pin in record.output_pin_order:
            handle = record.output_pins[pin]
            if handle not in signum_by_handle:
                signum_by_handle[handle] = next_signum
                next_signum += 1
    if next_signum - 1 > limits.max_signum:
        raise CoSignLimitError("signum allocation exceeds its bounded ceiling")
    return signum_by_handle


def _typed_field(type_id: int, payload: bytes, *, limits: CoSignLimits) -> bytes:
    size = len(payload) + 2
    if size > 0xFFFF:
        raise CoSignLimitError("a field payload exceeds its bounded ceiling")
    return size.to_bytes(2, "little") + type_id.to_bytes(2, "little") + payload


def _record_header(total_size: int, kind: int, extra2_offset: int, field_end_offset: int) -> bytes:
    for value in (total_size, extra2_offset, field_end_offset):
        if not 0 <= value < (1 << 32):
            raise CoSignLimitError("a record header offset exceeds its bounded ceiling")
    if not -(2**31) <= kind < 2**31:
        raise CoSignLimitError("a record kind exceeds its bounded ceiling")
    return (
        total_size.to_bytes(4, "little")
        + kind.to_bytes(4, "little", signed=True)
        + extra2_offset.to_bytes(4, "little")
        + field_end_offset.to_bytes(4, "little")
    )


def _leading_rem_text(facts: CoSignSourceFacts, *, stem: str, source_identity: str, compiled_on: str) -> str:
    header = facts.header
    lines = [
        f"Source File:  {source_identity}",
        f"Program File: {stem}.smw",
        f"System Name:  {header['CltNm']}",
        f"Programmer:   {header['PgmNm']}",
        f"Compiled On:  {compiled_on}",
        f"Compiler Rev: {header['CmVr']}",
        f"CrestronDB:   {header['DbVr']}",
        f"DeviceDB:     {header['DvcDbVr']}",
        f"SYMLIB Rev:   {header['SmVr']}",
        f"IOLIB Rev:    {header['DvVr']}",
        f"IOPCFG Rev:   {_METADATA_IOPCFG_REV}",
        f"Source Env:   {_METADATA_SOURCE_ENV}",
        f"Target Rack:  {facts.target_rack}",
        f"Config Rev:   {_METADATA_CONFIG_REV}",
        f"Include4.dat: {_METADATA_INCLUDE4_DAT}",
    ]
    return "\r\n".join(lines) + "\r\n"


def _leading_rem_record(text: str, *, limits: CoSignLimits) -> bytes:
    name_field = _typed_field(_NAME_FIELD_TYPE, "LeadingREM".encode("utf-16le"), limits=limits)
    count_field = _typed_field(_COUNT_FIELD_TYPE, (1).to_bytes(4, "little"), limits=limits)
    text_field = _typed_field(_TEXT_FIELD_TYPE, text.encode("utf-16le"), limits=limits)
    field_blob = name_field + count_field + text_field
    field_end_offset = _RECORD_HEADER_BYTES + len(field_blob)
    extra2_offset = field_end_offset
    total_size = extra2_offset
    header = _record_header(total_size, RECORD_KIND_LEADING_REM, extra2_offset, field_end_offset)
    return header + field_blob


def _sig_entry(name: str, signum: int, marker: int, *, limits: CoSignLimits) -> bytes:
    payload = name.encode("utf-16le")
    size = 2 + len(payload) + 6
    if size > 0xFFFF:
        raise CoSignLimitError("a signal name is too long for the .sig entry ceiling")
    if not 0 <= signum <= 0xFFFF:
        raise CoSignLimitError("a signal signum is outside the .sig entry range")
    return (
        size.to_bytes(2, "little")
        + payload
        + signum.to_bytes(2, "little")
        + (0).to_bytes(2, "little")
        + marker.to_bytes(2, "little")
    )


def _build_sig(facts: CoSignSourceFacts, signum_by_handle: Mapping[int, int], *, limits: CoSignLimits) -> bytes:
    out = bytearray(SIG_HEADER)
    out += _sig_entry("0", 0, 0x180, limits=limits)
    out += _sig_entry("1", 1, 0x180, limits=limits)
    for handle, signal in facts.signals.items():
        signum = signum_by_handle[handle]
        marker = 0x100 if signal.has_driver else 0
        out += _sig_entry(signal.name, signum, marker, limits=limits)
    return bytes(out)


def _build_rte(facts: CoSignSourceFacts, signum_by_handle: Mapping[int, int], *, limits: CoSignLimits) -> bytes:
    out = bytearray()
    out += _ROUTE_RESERVED_WORD.to_bytes(4, "little") + (0).to_bytes(4, "little")
    out += (0).to_bytes(2, "little") + _ROUTE_RESERVED_WORD.to_bytes(4, "little")
    out += (0).to_bytes(2, "little") + (1).to_bytes(4, "little")
    for _ in range(2, RESERVED_SIGNAL_COUNT):
        out += _ROUTE_TYPE_DIGITAL.to_bytes(2, "little") + (0).to_bytes(4, "little")
    for handle, signum in sorted(signum_by_handle.items(), key=lambda item: item[1]):
        signal = facts.signals[handle]
        if not 0 <= signal.consumer_count < (1 << 32):
            raise CoSignLimitError("a consumer count exceeds its bounded ceiling")
        out += _ROUTE_TYPE_DIGITAL.to_bytes(2, "little") + signal.consumer_count.to_bytes(4, "little")
    return bytes(out)


def _build_cdm(records: tuple) -> bytes:
    out = bytearray()
    for index, record in enumerate(records, start=1):
        out += record.handle.to_bytes(4, "little") + index.to_bytes(4, "little")
    return bytes(out)


def _build_boot(
    facts: CoSignSourceFacts,
    *,
    stem: str,
    compiled_on: str,
    event_sched_bit_mask: int,
    record_count: int,
    visible_signal_count: int,
    integral_parameter_count: int = 0,
) -> bytes:
    header = facts.header
    number_signals = RESERVED_SIGNAL_COUNT + visible_signal_count
    lines = [
        "[LG_BOOT_DATA]",
        f"BinFileName={stem}.bin",
        f"SMWFileName={stem}.smw",
        f"NumberSymbols={1 + record_count}",
        f"NumberSignals={number_signals}",
        f"RouteFileName={stem}.rte",
        "CUZ=1.000.0021",
        f"RackType={facts.target_rack}",
        "SymParamVersion=21.000.0021",
        f"NumberParameters={1 + integral_parameter_count}",
        f"NumRealIntegralParams={integral_parameter_count}",
        "NumRealStringParams=1",
        "NVRAMUsed=0",
        "SplusNVRAMUsed=0",
        f"CompileDateTime={compiled_on}",
        f"EventSchedBitMask={event_sched_bit_mask}",
        f"NumberDigitalSigs={number_signals}",
        "NumberAnalogSigs=0",
        "NumberSerialSigs=0",
        f"CompilerVersion={header['CmVr']}",
        f"SourceEnvironmentVersion={_METADATA_SOURCE_ENV}",
        f"SymbolLibraryVersion={header['SmVr']}",
        f"IOLibraryVersion={header['DvVr']}",
        "CmcvtbinCfgVersion=22",
        "InputSigFileVersion=4",
        "OutputSigFileVersion=1",
        "ParamFileVersion=76",
        f"CresDBVersion={header['DbVr']}",
        "DeviceDBVersion=",
        "IllegalJamStatus=0",
        "AccurateSigCounts=True",
        f"IncludeDatVersion={_METADATA_INCLUDE4_DAT}",
        "HighestNodeType=0",
        "NumActiveNodes=0",
        "NumConsoleSyms=0",
        "NumTmsgSyms=0",
        "LogosSPlusExists=False",
        "NumDevicesToRegister=0",
        f"FriendlyName={header['PIT']}",
        "IsProdigy=FALSE",
        "NumProgramsSupported=10",
        "ProductID=1",
        "DevelopmentToolID=1",
        "",
        "[LG_SLAVE_INFO]",
        "LogosNumSlaveEntries=0",
        "",
        "[LG_MANIFEST_INFO]",
        "NumFilesInManifest=4",
        f"ManifestEntry1={stem}.bin",
        f"ManifestEntry2={stem}.rte",
        f"ManifestEntry3={stem}.cdm",
        "ManifestEntry4=boot.bt",
        "",
        "[LG_SPLUS_INFO]",
        "SPlusWriteParamsToBinFile=TRUE",
        "SPlusWriteParamsToExternalFile=TRUE",
        f"SPlusParametersFile={stem}.spp",
        "LogosNumSplusFiles=0",
        "",
        "[SNIPPET_INFO]",
        "NumSnippets=2",
    ]
    main = "\r\n".join(lines) + "\r\n"
    symlib = header["SmVr"]
    snippets = f"SnippetInfo1=Symlib2.Tio {symlib}\nSnippetInfo2=Symlib2.Tio {symlib}\n"
    try:
        return (main + snippets).encode("ascii")
    except UnicodeEncodeError:
        raise CoSignScopeError("boot data uses a non-ASCII codepoint outside the closed v1 domain") from None


def _build_lpz(stem: str, artifacts: Mapping[str, bytes]) -> bytes:
    out = BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in (f"{stem}.bin", f"{stem}.rte", f"{stem}.cdm", "boot.bt"):
            info = zipfile.ZipInfo(name, date_time=_LPZ_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = _LPZ_EXTERNAL_ATTR
            archive.writestr(info, artifacts[name])
    return out.getvalue()


_ARTIFACT_ROLE_SUFFIXES = ("bin", "sig", "rte", "cdm", "lpz")


def _artifact_role(stem: str, name: str) -> str:
    if name == "boot.bt":
        return "boot.bt"
    for suffix in _ARTIFACT_ROLE_SUFFIXES:
        if name == f"{stem}.{suffix}":
            return suffix
    raise CoSignScopeError("an artifact name is outside the closed six-role schema")


@dataclass(frozen=True, slots=True)
class CoSignBuild:
    artifacts: Mapping[str, bytes] = field(repr=False)
    report: Mapping[str, object] = field(repr=False)


def _build_report(
    stem: str,
    artifacts: Mapping[str, bytes],
    *,
    catalog_digest: str,
    projection_digest: str,
    record_count: int,
) -> Mapping[str, object]:
    roles: dict[str, Mapping[str, object]] = {}
    for name, content in artifacts.items():
        role = _artifact_role(stem, name)
        roles[role] = MappingProxyType({"bytes": len(content), "sha256": sha256(content).hexdigest()})
    return MappingProxyType(
        {
            "schema_version": COSIGN_REPORT_SCHEMA,
            "roles": MappingProxyType(dict(sorted(roles.items()))),
            "catalog_digest": catalog_digest,
            "projection_digest": projection_digest,
            "record_count": record_count,
        }
    )


def compose_co_sign(
    facts: CoSignSourceFacts,
    *,
    stem: str,
    source_identity: str,
    compiled_on: str,
    event_sched_bit_mask: int | None = None,
    catalog: Mapping[Key, ProfileRow] | None = None,
    parameter_catalog: Mapping[Key, ParameterProfileRow] | None = None,
    limits: CoSignLimits = DEFAULT_LIMITS,
) -> CoSignBuild:
    from simpl_compiler.parameter_record_synthesis import (
        ParameterSourceFacts,
        synthesize_parameter_record,
    )
    from simpl_compiler.record_synthesis import SourceFacts, synthesize_profile_record

    if not isinstance(facts, CoSignSourceFacts):
        raise CoSignSourceError("compose_co_sign requires a CoSignSourceFacts projection")
    stem = _validate_stem(stem, limits)
    source_identity = _validate_source_identity(source_identity, limits)
    compiled_on = _validate_compiled_on(compiled_on, limits)
    event_sched_bit_mask = _validate_event_sched_bit_mask(event_sched_bit_mask, limits)

    if catalog is None and any(record.profile_kind == _ZERO_PROFILE for record in facts.records):
        catalog = load_cosign_profiles()
    if parameter_catalog is None and any(
        record.profile_kind == _PARAMETER_PROFILE for record in facts.records
    ):
        parameter_catalog = load_parameter_cosign_profiles()

    signum_by_handle = _allocate_signums(facts.records, limits=limits)

    record_bytes_list: list[bytes] = []
    for index, record in enumerate(facts.records, start=1):
        if record.profile_kind == _ZERO_PROFILE:
            if catalog is None:
                raise CoSignCatalogError("the zero-parameter catalog is absent during composition")
            source = SourceFacts(
                name=f"S-{index}",
                input_pins=dict(record.input_pins),
                output_pins=dict(record.output_pins),
                signum_by_handle=signum_by_handle,
            )
            record_bytes_list.append(
                synthesize_profile_record(
                    record.family_code,
                    record.shape,
                    source=source,
                    catalog=catalog,
                )
            )
        elif record.profile_kind == _PARAMETER_PROFILE:
            if parameter_catalog is None:
                raise CoSignCatalogError("the parameter catalog is absent during composition")
            parameter_source = ParameterSourceFacts(
                name=f"S-{index}",
                input_pins=dict(record.input_pins),
                output_pins=dict(record.output_pins),
                signum_by_handle=signum_by_handle,
                param_text=dict(record.param_text),
            )
            record_bytes_list.append(
                synthesize_parameter_record(
                    record.family_code,
                    record.shape,
                    source=parameter_source,
                    catalog=parameter_catalog,
                )
            )
        else:
            raise CoSignSourceError("the projected record profile kind is invalid")

    metadata_text = _leading_rem_text(facts, stem=stem, source_identity=source_identity, compiled_on=compiled_on)
    metadata_record = _leading_rem_record(metadata_text, limits=limits)
    bin_bytes = metadata_record + b"".join(record_bytes_list)
    if len(bin_bytes) > limits.max_program_bytes:
        raise CoSignLimitError("the composed program BIN exceeds its bounded byte ceiling")

    if event_sched_bit_mask is None:
        event_sched_bit_mask = 0x4000 | (zlib.crc32(bin_bytes) & 0x3FFF)

    sig_bytes = _build_sig(facts, signum_by_handle, limits=limits)
    rte_bytes = _build_rte(facts, signum_by_handle, limits=limits)
    cdm_bytes = _build_cdm(facts.records)
    boot_bytes = _build_boot(
        facts,
        stem=stem,
        compiled_on=compiled_on,
        event_sched_bit_mask=event_sched_bit_mask,
        record_count=len(facts.records),
        visible_signal_count=len(facts.signals),
        integral_parameter_count=sum(len(record.param_text) for record in facts.records),
    )

    artifacts: dict[str, bytes] = {
        f"{stem}.bin": bin_bytes,
        f"{stem}.sig": sig_bytes,
        f"{stem}.rte": rte_bytes,
        f"{stem}.cdm": cdm_bytes,
        "boot.bt": boot_bytes,
    }
    artifacts[f"{stem}.lpz"] = _build_lpz(stem, artifacts)

    for name, content in artifacts.items():
        if len(content) > limits.max_artifact_bytes:
            raise CoSignLimitError(f"artifact role {_artifact_role(stem, name)} exceeds its byte ceiling")

    report = _build_report(
        stem,
        artifacts,
        catalog_digest=facts.catalog_digest,
        projection_digest=facts.projection_digest,
        record_count=len(facts.records),
    )
    return CoSignBuild(artifacts=MappingProxyType(dict(artifacts)), report=report)
