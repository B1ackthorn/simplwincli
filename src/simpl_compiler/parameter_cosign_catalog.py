from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import importlib.resources
import json
import re
from types import MappingProxyType
from typing import Mapping

from simpl_compiler.parameter_record_synthesis import (
    Key,
    ParameterCatalogError,
    ParameterProfileRow,
    ParameterSynthesisLimits,
    ParameterTransform,
)


PARAMETER_COSIGN_SCHEMA = "simplwin.parameter-record-profile-cosign/v3"
S14_PARAMETER_COSIGN_SCHEMA = "simplwin.parameter-record-profile-cosign/v2"
S13_PARAMETER_COSIGN_CATALOG_SHA256 = (
    "0e3d1962747d799eece98a9fe3419cc54e9b8dfd6983fbd1478eb0fb3a7aa727"
)
S14_PARAMETER_COSIGN_CATALOG_SHA256 = (
    "d220d8d459e9c9b115054ca1e7319ac0ee4b9af79b0c0cf89f8ceff3a2eee778"
)
PARAMETER_COSIGN_CATALOG_SHA256 = (
    "4e74875ae623676b26c578f5fad48dc1ad3bea6fa55fc30c934eb64e303a7c3c"
)
SOURCE_COMPARISON_CATALOG_SHA256 = (
    "b4a750e4c70ba5a9baf3d792ac7b734dc208b70f8890725603960830ead17ba0"
)
REFERENCE_TREE_SHA256 = (
    "cf84feb9f2fde252fbdb024112fec3570d0031d581dbb88bf60472f8a2cc644e"
)
EXTENDED_REFERENCE_TREE_SHA256 = (
    "4bea968d7bf7bf9dd7dbe3a24482ee94945c681222a83a60cd47b9a03a2b28d5"
)
FAMILY_REFERENCE_TREE_SHA256 = (
    "4a053b0932b69750a73a91dcacb756a547dae6d394e2dc13cc801697f5f358f9"
)
REPLAY_REPORT_SHA256 = (
    "0207c7ff099420025e062ec0a7db69657a4248c75e6427f16b6eae141dab0774"
)
CLOSURE_IDENTITY_SHA256 = (
    "2a86f458220836e2a60e8f0ee0100f90dbf9068bcb6e500ec17bf27a2d2b4985"
)
EXPECTED_CONTRACT_SHA256 = (
    "b0373975cd5031a5dce5255b5c37f8aab908616e8ab8af8f604b73269d7a21cc"
)
EXPECTED_NON_CLAIMS = (
    "processor runtime semantics",
    "processor acceptance",
    "parameter suffixes or values outside each row's explicit transform domain",
    "parameter shapes other than those listed in rows",
    "publisher authority",
)

_CATALOG_PACKAGE = "simpl_compiler.catalogs"
_ADMITTED_SET_DOMAIN = b"simplwin.parameter-cosign-admitted-set/v1\0"
_MAX_EVIDENCE_IDENTITIES = 64
_MAGNITUDE_CEILING_U32 = 1 << 24
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_S14_TOP_FIELDS = frozenset(
    {
        "schema_version",
        "co_sign_authority",
        "publisher_authority",
        "source_comparison_catalog_sha256",
        "reference_tree_sha256",
        "extended_reference_tree_sha256",
        "contract_sha256",
        "rows",
        "non_claims",
    }
)
_TOP_FIELDS = _S14_TOP_FIELDS | {
    "admitted_key_set_sha256",
    "historical_catalog_sha256",
    "name_envelope",
    "pin_order_authority_identities",
    "closure_identity_sha256",
    "replay_report_sha256",
    "family_reference_tree_sha256",
}
_S14_ROW_FIELDS = frozenset(
    {
        "family",
        "inputs",
        "outputs",
        "parameters",
        "record_kind",
        "field_type_ids",
        "trailing_input_words",
        "transforms",
        "input_order_status",
        "input_pin_order",
        "input_pin_order_rule",
        "output_order_status",
        "output_pin_order",
        "output_pin_order_rule",
        "name_length_min_units",
        "name_length_max_units",
        "name_codepoint_min",
        "name_codepoint_max",
        "discovery_observations",
        "holdout_observations",
        "reference_build_observations",
        "evidence_identities",
    }
)
_ROW_FIELDS = _S14_ROW_FIELDS | {"evidence_provenance", "pin_order_control_identity"}
_NAME_ENVELOPE_FIELDS = frozenset(
    {"length_min_units", "length_max_units", "codepoint_min", "codepoint_max"}
)
_TRANSFORM_FIELDS = frozenset(
    {
        "suffix",
        "scale_numerator",
        "scale_denominator",
        "rounding",
        "rule_digest",
        "allowed_encoded_values",
    }
)

# A rule is identified by the evidence that proved it, so rows never inherit each other's domain.
_TRANSFORM_AUTHORITY: frozenset[tuple[str, int, int, str, str, frozenset[int] | None]] = (
    frozenset(
        {
            (
                "s",
                100,
                1,
                "exact-integer-only",
                "05957c2e435d6e595ed07136317068bda3c820658f3fa4ea9dfb35980732c42d",
                None,
            ),
            (
                "t",
                1,
                1,
                "exact-integer-only",
                "e823614048601d9f8e2b3e8e1ea395d20754f4fbcc87dc982931c66fd412a124",
                frozenset({1}),
            ),
            (
                "t",
                1,
                1,
                "exact-integer-only",
                "d5776a8510e093448f2290d4fcb174fbf12f6a789cf4423c46417f6cf4c03bdc",
                None,
            ),
        }
    )
)

_DEGENERATE_ORDER_PAIR = ("DEGENERATE_SINGLE_PIN", "NOT_APPLICABLE")
_MULTI_PIN_ORDER_PAIRS = frozenset(
    {
        ("PROVEN_DISCRIMINATING", "DECLARED_PIN_ASCENDING"),
        ("PROVEN_BY_FAMILY_KIND_CONTROL", "DECLARED_PIN_ASCENDING"),
    }
)
_CONTROL_CITING_STATUS = "PROVEN_BY_FAMILY_KIND_CONTROL"
_EVIDENCE_PROVENANCE = frozenset(
    {"FIRST_REFERENCE_SET", "SECOND_REFERENCE_SET", "FAMILY_21_REFERENCE_SET"}
)


@dataclass(frozen=True, slots=True)
class ParameterCoSignSelection:
    resource: str
    schema_version: str
    catalog_sha256: str
    admitted_key_set_sha256: str
    expected_row_count: int
    name_envelope: tuple[int, int, int, int]
    pin_order_authority_identities: frozenset[str]
    top_fields: frozenset[str]
    row_fields: frozenset[str]
    pinned_top_digests: tuple[tuple[str, str], ...]


S14_SELECTION = ParameterCoSignSelection(
    resource="parameter-record-profiles-cosign-v2.json",
    schema_version=S14_PARAMETER_COSIGN_SCHEMA,
    catalog_sha256=S14_PARAMETER_COSIGN_CATALOG_SHA256,
    admitted_key_set_sha256=(
        "12aac555e865a88916e0053afe1389a71a9b1ebe9bdab5667c163636ed9e2c14"
    ),
    expected_row_count=2,
    name_envelope=(3, 10, 45, 83),
    pin_order_authority_identities=frozenset(),
    top_fields=_S14_TOP_FIELDS,
    row_fields=_S14_ROW_FIELDS,
    pinned_top_digests=(
        ("source_comparison_catalog_sha256", SOURCE_COMPARISON_CATALOG_SHA256),
        ("reference_tree_sha256", REFERENCE_TREE_SHA256),
        ("extended_reference_tree_sha256", EXTENDED_REFERENCE_TREE_SHA256),
        ("contract_sha256", EXPECTED_CONTRACT_SHA256),
    ),
)

S23_SELECTION = ParameterCoSignSelection(
    resource="parameter-record-profiles-cosign-v3.json",
    schema_version=PARAMETER_COSIGN_SCHEMA,
    catalog_sha256=PARAMETER_COSIGN_CATALOG_SHA256,
    admitted_key_set_sha256=(
        "6bc49f3eee0a447f619cc63352bb8759f5f7c7e510f5fdc15ecaafebf94b6817"
    ),
    expected_row_count=7,
    name_envelope=(3, 12, 45, 83),
    pin_order_authority_identities=frozenset(
        {
            "a02b79f50b82a8ef4a19de91fe1c83711dfd8da92f2082da93bf93c36f3a621c",
        }
    ),
    top_fields=_TOP_FIELDS,
    row_fields=_ROW_FIELDS,
    pinned_top_digests=(
        ("source_comparison_catalog_sha256", SOURCE_COMPARISON_CATALOG_SHA256),
        ("reference_tree_sha256", REFERENCE_TREE_SHA256),
        ("extended_reference_tree_sha256", EXTENDED_REFERENCE_TREE_SHA256),
        ("family_reference_tree_sha256", FAMILY_REFERENCE_TREE_SHA256),
        ("replay_report_sha256", REPLAY_REPORT_SHA256),
        ("closure_identity_sha256", CLOSURE_IDENTITY_SHA256),
        ("historical_catalog_sha256", S14_PARAMETER_COSIGN_CATALOG_SHA256),
        ("contract_sha256", EXPECTED_CONTRACT_SHA256),
    ),
)

ACTIVE_SELECTION = S23_SELECTION
EXPECTED_ROW_COUNT = ACTIVE_SELECTION.expected_row_count


class ParameterCoSignCatalogError(ParameterCatalogError):
    """The parameter co-sign catalog is unavailable, drifted, or malformed."""


def _fail(message: str) -> None:
    raise ParameterCoSignCatalogError(message)


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail("the parameter co-sign catalog contains a duplicate JSON key")
        result[key] = value
    return result


def _guard_json_shape(
    value: object,
    *,
    limits: ParameterSynthesisLimits,
) -> None:
    nodes = 0

    def walk(item: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > limits.max_json_nodes:
            _fail("the parameter co-sign catalog exceeds its node ceiling")
        if depth > limits.max_json_depth:
            _fail("the parameter co-sign catalog exceeds its depth ceiling")
        if isinstance(item, str):
            if len(item.encode("utf-8")) > limits.max_string_bytes:
                _fail("the parameter co-sign catalog contains an oversized string")
        elif isinstance(item, list):
            for child in item:
                walk(child, depth + 1)
        elif isinstance(item, dict):
            for key, child in item.items():
                if (
                    not isinstance(key, str)
                    or len(key.encode("utf-8")) > limits.max_string_bytes
                ):
                    _fail("the parameter co-sign catalog contains a malformed key")
                walk(child, depth + 1)
        elif item is not None and not isinstance(item, (bool, int, float)):
            _fail("the parameter co-sign catalog contains an unsupported value")

    walk(value, 0)


def _positive_int(value: object, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        _fail(f"parameter co-sign row {label} must be a positive integer")
    return value


def _ascending_run(value: object, *, label: str) -> tuple[int, ...]:
    if not isinstance(value, list) or any(
        isinstance(item, bool) or not isinstance(item, int) or item < 1
        for item in value
    ):
        _fail(f"parameter co-sign row {label} must be positive integers")
    result = tuple(value)
    if not result or result != tuple(sorted(set(result))):
        _fail(f"parameter co-sign row {label} must be unique and ascending")
    return result


def _pin_permutation(
    value: object,
    *,
    declared: tuple[int, ...],
    label: str,
) -> tuple[int, ...]:
    if not isinstance(value, list) or any(
        isinstance(item, bool) or not isinstance(item, int) for item in value
    ):
        _fail(f"parameter co-sign row {label} must be integers")
    result = tuple(value)
    if len(result) != len(declared) or set(result) != set(declared):
        _fail(f"parameter co-sign row {label} must permute its declared pins exactly")
    return result


def _digest_or_none(value: object, *, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        _fail(f"parameter co-sign row {label} is not a lowercase sha256 digest")
    return value


def _canonical_json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            indent=2,
        ).encode("utf-8")
        + b"\n"
    )


def _admitted_set_digest(entries: list[list[object]]) -> str:
    return sha256(
        _ADMITTED_SET_DOMAIN
        + _canonical_json_bytes(sorted(entries, key=_canonical_json_bytes))
    ).hexdigest()


def build_parameter_cosign_rows(
    document: Mapping[str, object],
    *,
    selection: ParameterCoSignSelection = ACTIVE_SELECTION,
    limits: ParameterSynthesisLimits = ParameterSynthesisLimits(),
) -> Mapping[Key, ParameterProfileRow]:
    if not isinstance(document, Mapping) or set(document) != selection.top_fields:
        _fail("the parameter co-sign catalog is outside its closed schema")
    _guard_json_shape(dict(document), limits=limits)
    if document["schema_version"] != selection.schema_version:
        _fail("the parameter co-sign catalog schema version disagrees")
    if (
        document["co_sign_authority"] is not True
        or document["publisher_authority"] is not False
    ):
        _fail("the parameter co-sign catalog authority flags disagree")
    for field_name, expected in selection.pinned_top_digests:
        if document[field_name] != expected:
            _fail(f"the parameter co-sign catalog {field_name} disagrees")
    if document["non_claims"] != list(EXPECTED_NON_CLAIMS):
        _fail("the parameter co-sign catalog non-claims disagree")
    if "admitted_key_set_sha256" in selection.top_fields and (
        document["admitted_key_set_sha256"] != selection.admitted_key_set_sha256
    ):
        _fail("the parameter co-sign catalog declared admitted set disagrees")
    if "pin_order_authority_identities" in selection.top_fields:
        authorities = document["pin_order_authority_identities"]
        if (
            not isinstance(authorities, list)
            or tuple(authorities) != tuple(sorted(selection.pin_order_authority_identities))
            or any(
                not isinstance(identity, str) or _SHA256_RE.fullmatch(identity) is None
                for identity in authorities
            )
        ):
            _fail("the parameter co-sign pin-order authority set disagrees")

    rows = document["rows"]
    if (
        not isinstance(rows, list)
        or len(rows) != selection.expected_row_count
        or len(rows) > limits.max_catalog_rows
    ):
        _fail("the parameter co-sign catalog row count disagrees")

    catalog: dict[Key, ParameterProfileRow] = {}
    admitted_entries: list[list[object]] = []
    previous_key: Key | None = None
    for raw in rows:
        if not isinstance(raw, Mapping) or set(raw) != selection.row_fields:
            _fail("a parameter co-sign row is outside its closed schema")
        family = _positive_int(raw["family"], label="family")
        inputs = _ascending_run(raw["inputs"], label="inputs")
        outputs = _ascending_run(raw["outputs"], label="outputs")
        parameters = _ascending_run(raw["parameters"], label="parameters")
        if parameters != tuple(range(1, len(parameters) + 1)):
            _fail("parameter co-sign row parameter ordinals are not contiguous")
        input_order = _pin_permutation(
            raw["input_pin_order"],
            declared=inputs,
            label="input_pin_order",
        )
        output_order = _pin_permutation(
            raw["output_pin_order"],
            declared=outputs,
            label="output_pin_order",
        )
        control = (
            _digest_or_none(
                raw["pin_order_control_identity"],
                label="pin_order_control_identity",
            )
            if "pin_order_control_identity" in selection.row_fields
            else None
        )
        for side, declared in (("input", inputs), ("output", outputs)):
            observed_pair = (
                raw[f"{side}_order_status"],
                raw[f"{side}_pin_order_rule"],
            )
            if len(declared) == 1:
                admissible = observed_pair == _DEGENERATE_ORDER_PAIR and control is None
            else:
                admissible = observed_pair in _MULTI_PIN_ORDER_PAIRS and (
                    (observed_pair[0] == _CONTROL_CITING_STATUS) is (control is not None)
                )
                if observed_pair[1] == "DECLARED_PIN_ASCENDING":
                    admissible = admissible and (
                        (input_order if side == "input" else output_order) == declared
                    )
            if not admissible:
                _fail(f"parameter co-sign row {side} pin-order evidence disagrees")
        if control is not None and control not in selection.pin_order_authority_identities:
            _fail("parameter co-sign row cites an unreviewed pin-order authority")
        shape = (inputs, outputs, parameters)
        key = (family, shape)
        provenance = (
            raw["evidence_provenance"]
            if "evidence_provenance" in selection.row_fields
            else None
        )
        if provenance is not None and provenance not in _EVIDENCE_PROVENANCE:
            _fail("parameter co-sign row provenance is outside the reviewed set")

        kind = raw["record_kind"]
        if (
            isinstance(kind, bool)
            or not isinstance(kind, int)
            or not -(2**31) <= kind < _MAGNITUDE_CEILING_U32
        ):
            _fail("parameter co-sign row record kind is outside its bounded domain")
        field_types = raw["field_type_ids"]
        expected_fields = (4, 15) + (2,) * len(parameters)
        if not isinstance(field_types, list) or tuple(field_types) != expected_fields:
            _fail("parameter co-sign row typed-field sequence disagrees")

        trailing = raw["trailing_input_words"]
        if not isinstance(trailing, list) or any(
            isinstance(word, bool) or not isinstance(word, int) or word != 0
            for word in trailing
        ):
            _fail("parameter co-sign row trailing words are not the proven zero run")

        transforms_raw = raw["transforms"]
        if not isinstance(transforms_raw, list) or not transforms_raw:
            _fail("parameter co-sign row transforms disagree")
        transforms: dict[str, ParameterTransform] = {}
        for transform_raw in transforms_raw:
            if (
                not isinstance(transform_raw, Mapping)
                or set(transform_raw) != _TRANSFORM_FIELDS
            ):
                _fail("a parameter co-sign transform is outside its closed schema")
            suffix = transform_raw["suffix"]
            if not isinstance(suffix, str) or not suffix or suffix in transforms:
                _fail("a parameter co-sign transform suffix disagrees")
            allowed_raw = transform_raw["allowed_encoded_values"]
            if allowed_raw is None:
                allowed = None
            elif isinstance(allowed_raw, list) and all(
                isinstance(item, int)
                and not isinstance(item, bool)
                and 0 <= item <= 0xFFFFFFFF
                for item in allowed_raw
            ):
                if tuple(sorted(set(allowed_raw))) != tuple(allowed_raw):
                    _fail("a parameter co-sign transform allowlist is not canonical")
                allowed = frozenset(allowed_raw)
            else:
                _fail("a parameter co-sign transform allowlist is malformed")
            rule = (
                suffix,
                transform_raw["scale_numerator"],
                transform_raw["scale_denominator"],
                transform_raw["rounding"],
                transform_raw["rule_digest"],
                allowed,
            )
            if rule not in _TRANSFORM_AUTHORITY:
                _fail("a parameter co-sign transform evidence rule disagrees")
            transforms[suffix] = ParameterTransform(
                suffix=suffix,
                scale_numerator=rule[1],
                scale_denominator=rule[2],
                rounding=rule[3],
                rule_digest=rule[4],
                allowed_encoded_values=rule[5],
            )
            admitted_entries.append(
                [
                    family,
                    list(inputs),
                    list(outputs),
                    list(parameters),
                    provenance,
                    raw["input_order_status"],
                    list(input_order),
                    raw["input_pin_order_rule"],
                    raw["output_order_status"],
                    list(output_order),
                    raw["output_pin_order_rule"],
                    control,
                    suffix,
                    rule[4],
                    sorted(allowed) if allowed is not None else None,
                ]
            )
        if tuple(transforms) != tuple(sorted(transforms)):
            _fail("parameter co-sign transforms are not canonically ordered")

        discovery = _positive_int(
            raw["discovery_observations"],
            label="discovery_observations",
        )
        holdout = _positive_int(
            raw["holdout_observations"],
            label="holdout_observations",
        )
        _positive_int(
            raw["reference_build_observations"],
            label="reference_build_observations",
        )
        name_min = _positive_int(
            raw["name_length_min_units"],
            label="name_length_min_units",
        )
        name_max = _positive_int(
            raw["name_length_max_units"],
            label="name_length_max_units",
        )
        codepoint_min = _positive_int(
            raw["name_codepoint_min"],
            label="name_codepoint_min",
        )
        codepoint_max = _positive_int(
            raw["name_codepoint_max"],
            label="name_codepoint_max",
        )
        if name_min > name_max or codepoint_min > codepoint_max:
            _fail("parameter co-sign row name bounds are inverted")

        identities_raw = raw["evidence_identities"]
        if (
            not isinstance(identities_raw, list)
            or not 2 <= len(identities_raw) <= _MAX_EVIDENCE_IDENTITIES
            or any(
                not isinstance(identity, str) or _SHA256_RE.fullmatch(identity) is None
                for identity in identities_raw
            )
        ):
            _fail("parameter co-sign row evidence identities are malformed")
        if tuple(sorted(set(identities_raw))) != tuple(identities_raw):
            _fail("parameter co-sign row evidence identities are not canonical")

        if key in catalog or (previous_key is not None and key <= previous_key):
            _fail("parameter co-sign rows are duplicate or not canonically ordered")
        previous_key = key
        catalog[key] = ParameterProfileRow(
            family_code=family,
            shape=shape,
            input_pin_order=input_order,
            output_pin_order=output_order,
            kind_value=kind,
            field_type_ids=tuple(field_types),
            trailing_input_words=tuple(trailing),
            transforms=transforms,
            name_length_min_units=name_min,
            name_length_max_units=name_max,
            name_codepoint_min=codepoint_min,
            name_codepoint_max=codepoint_max,
            discovery_observations=discovery,
            holdout_observations=holdout,
            evidence_identities=tuple(identities_raw),
        )

    if _admitted_set_digest(admitted_entries) != selection.admitted_key_set_sha256:
        _fail("the parameter co-sign admitted key/suffix set disagrees")

    envelope = (
        min(row.name_length_min_units for row in catalog.values()),
        max(row.name_length_max_units for row in catalog.values()),
        min(row.name_codepoint_min for row in catalog.values()),
        max(row.name_codepoint_max for row in catalog.values()),
    )
    if envelope != selection.name_envelope:
        _fail("the parameter co-sign common name envelope disagrees")
    if "name_envelope" in selection.top_fields:
        declared = document["name_envelope"]
        if (
            not isinstance(declared, Mapping)
            or set(declared) != _NAME_ENVELOPE_FIELDS
            or (
                declared["length_min_units"],
                declared["length_max_units"],
                declared["codepoint_min"],
                declared["codepoint_max"],
            )
            != envelope
        ):
            _fail("the declared name envelope is not the union of its own rows")
    return MappingProxyType(catalog)


def load_parameter_cosign_profiles(
    *,
    selection: ParameterCoSignSelection = ACTIVE_SELECTION,
    limits: ParameterSynthesisLimits = ParameterSynthesisLimits(),
) -> Mapping[Key, ParameterProfileRow]:
    resource = importlib.resources.files(_CATALOG_PACKAGE).joinpath(selection.resource)
    try:
        with resource.open("rb") as stream:
            data = stream.read(limits.max_catalog_bytes + 1)
    except OSError:
        _fail("the parameter co-sign catalog resource is unavailable")
    if len(data) > limits.max_catalog_bytes:
        _fail("the parameter co-sign catalog exceeds its byte ceiling")
    if sha256(data).hexdigest() != selection.catalog_sha256:
        _fail("the parameter co-sign catalog digest disagrees")
    try:
        document = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        _fail("the parameter co-sign catalog is not valid JSON")
    return build_parameter_cosign_rows(document, selection=selection, limits=limits)
