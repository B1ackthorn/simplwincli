"""Exact pin-order relations admitted from the pinned dataset and record-pin-relations catalog."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import importlib.resources
import json
import re
from types import MappingProxyType
from typing import Mapping, Sequence


SCHEMA_VERSION = "simplwin.record-relations/v1"
ORIGIN_DATA_DRIVEN = "data-driven-exact-cell"

RELEASE_1241_SNAPSHOT_SHA256 = (
    "6fb07954803259116441c94b2da67a3b4c194fc71d4d020a14785ad5df5ec666"
)
S3B2_COMPOSED_LEDGER_SHA256 = (
    "6495b74256de0bb144fa363faeef6816542fc5323b801eedf329f459aa6fbdd1"
)
S3B3_FILTERED_LEDGER_SHA256 = (
    "ada39a5f79e371ea4f7de1f1c7f04eaac2f52c345bc084829fc84ba241279d2b"
)
S4_RELATION_SET_SHA256 = (
    "a7b8ea428bdcaa61b7cf58530c37374e94122d9b0b85a904204f0e46372b7660"
)
S4_SOURCE_SET_SHA256 = (
    "d2077fe92d031b354a91665f777633309bde1f9135a794a4d33701aaf18f7fe6"
)

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LEDGER_DIGEST_DOMAIN = b"simplwin.record-relations-ledger/v1\x00"
_RELATION_DIGEST_DOMAIN = b"simplwin.record-relation/v1\x00"

PinRun = tuple[int, ...]
ShapeSignature = tuple[PinRun, PinRun, PinRun]
CellKey = tuple[int, ShapeSignature]


class RelationRouteError(ValueError):
    """An admitted product relation is missing, malformed, or digest-drifted."""


class PinOrderRule(str, Enum):
    ASCENDING_CONNECTED_PIN = "ascending-connected-pin"
    DESCENDING_CONNECTED_PIN = "descending-connected-pin"

    def apply(self, pins: Sequence[int]) -> PinRun:
        normalized = _normalize_pin_run(pins, label="connected pin run")
        if self is PinOrderRule.ASCENDING_CONNECTED_PIN:
            return normalized
        return tuple(reversed(normalized))


def _require_sha256(value: object, *, label: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise RelationRouteError(f"{label} must be one lowercase sha256 digest")
    return value


def _normalize_pin_run(values: object, *, label: str) -> PinRun:
    if isinstance(values, (str, bytes, Mapping)) or not isinstance(values, Sequence):
        raise RelationRouteError(f"{label} must be a finite sequence")
    pins = tuple(values)
    if any(isinstance(pin, bool) or not isinstance(pin, int) or pin < 1 for pin in pins):
        raise RelationRouteError(f"{label} must contain positive integer pins")
    if pins != tuple(sorted(pins)) or len(set(pins)) != len(pins):
        raise RelationRouteError(f"{label} must be unique and ascending")
    return pins


def _normalize_pin_order(
    values: object, expected: PinRun, *, label: str
) -> PinRun:
    if isinstance(values, (str, bytes, Mapping)) or not isinstance(values, Sequence):
        raise RelationRouteError(f"{label} must be a finite sequence")
    pins = tuple(values)
    if any(isinstance(pin, bool) or not isinstance(pin, int) or pin < 1 for pin in pins):
        raise RelationRouteError(f"{label} must contain positive integer pins")
    if len(pins) != len(expected) or len(set(pins)) != len(pins) or set(pins) != set(
        expected
    ):
        raise RelationRouteError(f"{label} must contain every connected pin exactly once")
    return pins


def _normalize_shape(value: object) -> ShapeSignature:
    if not isinstance(value, tuple) or len(value) != 3:
        raise RelationRouteError("a relation shape needs three pin runs")
    return (
        _normalize_pin_run(value[0], label="input pin run"),
        _normalize_pin_run(value[1], label="output pin run"),
        _normalize_pin_run(value[2], label="parameter pin run"),
    )


@dataclass(frozen=True, slots=True)
class RecordRelation:
    family_code: int
    shape: ShapeSignature
    input_rule: PinOrderRule
    output_rule: PinOrderRule
    input_evidence_sha256: str
    output_evidence_sha256: str
    origin: str = ORIGIN_DATA_DRIVEN

    def __post_init__(self) -> None:
        if (
            isinstance(self.family_code, bool)
            or not isinstance(self.family_code, int)
            or self.family_code < 1
        ):
            raise RelationRouteError("a relation family code must be a positive integer")
        object.__setattr__(self, "shape", _normalize_shape(self.shape))
        if not isinstance(self.input_rule, PinOrderRule) or not isinstance(
            self.output_rule, PinOrderRule
        ):
            raise RelationRouteError("a relation needs closed input and output rules")
        _require_sha256(self.input_evidence_sha256, label="input evidence")
        _require_sha256(self.output_evidence_sha256, label="output evidence")
        if self.origin != ORIGIN_DATA_DRIVEN:
            raise RelationRouteError("a relation carries an unknown origin")

    @property
    def key(self) -> CellKey:
        return (self.family_code, self.shape)

    @property
    def sha256(self) -> str:
        payload = json.dumps(
            self.report(include_digest=False),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        return sha256(_RELATION_DIGEST_DOMAIN + payload).hexdigest()

    def report(self, *, include_digest: bool = True) -> dict[str, object]:
        report: dict[str, object] = {
            "family_code": self.family_code,
            "shape": [list(run) for run in self.shape],
            "input_rule": self.input_rule.value,
            "output_rule": self.output_rule.value,
            "input_evidence_sha256": self.input_evidence_sha256,
            "output_evidence_sha256": self.output_evidence_sha256,
            "origin": self.origin,
        }
        if include_digest:
            report["sha256"] = self.sha256
        return report


@dataclass(frozen=True, slots=True)
class RelationDecision:
    family_code: int
    shape: ShapeSignature
    input_pin_order: PinRun
    output_pin_order: PinRun
    relation_sha256: str
    origin: str = ORIGIN_DATA_DRIVEN

    def __post_init__(self) -> None:
        if (
            isinstance(self.family_code, bool)
            or not isinstance(self.family_code, int)
            or self.family_code < 1
        ):
            raise RelationRouteError("a decision family code must be positive")
        object.__setattr__(self, "shape", _normalize_shape(self.shape))
        object.__setattr__(
            self,
            "input_pin_order",
            _normalize_pin_order(
                self.input_pin_order,
                self.shape[0],
                label="decision input pin order",
            ),
        )
        object.__setattr__(
            self,
            "output_pin_order",
            _normalize_pin_order(
                self.output_pin_order,
                self.shape[1],
                label="decision output pin order",
            ),
        )
        _require_sha256(self.relation_sha256, label="relation identity")
        if self.origin != ORIGIN_DATA_DRIVEN:
            raise RelationRouteError("a decision carries an unknown origin")

    def report(self) -> dict[str, object]:
        return {
            "family_code": self.family_code,
            "shape": [list(run) for run in self.shape],
            "input_pin_order": list(self.input_pin_order),
            "output_pin_order": list(self.output_pin_order),
            "relation_sha256": self.relation_sha256,
            "origin": self.origin,
        }


_S8_CATALOG_PACKAGE = "simpl_compiler.catalogs"
_S8_CATALOG_RESOURCE = "record-pin-relations.json"
_S8_CATALOG_SCHEMA = "simplwin.record-relations-catalog/v1"

_S8_SOURCE_CANDIDATE_DOCUMENT_SHA256 = (
    "a85f6ce5e11070fde55ea9332d279511c9ef884baeb78cc978e13d68560d4508"
)
_S8_SOURCE_CANDIDATE_DOCUMENT_BYTES = 5697
_S8_SOURCE_REPORT_DIGEST_SHA256 = (
    "6cf3b8a0b29fb03bcadaab4e158c3d284d36bb973e42aebd73232cd99a6194a0"
)
_S8_INDEX_CONTENT_SHA256 = (
    "5d96f1ccbc551c0754cfd6fea251192e3a72eb78a6ec5c7dab754654a93a8748"
)

RECORD_RELATIONS_S8_CATALOG_SHA256 = (
    "0ce0a4728b6899063f2b3d8d5f244f473cc01b951519c5c4907b6f4a92afc5e2"
)

_S8_MAX_CATALOG_BYTES = 64 * 1024
_S8_EXPECTED_ROW_COUNT = 6
_S8_MAX_EVIDENCE_IDENTITIES_PER_ROW = 64
_S8_MAX_JSON_NODES = 20_000
_S8_MAX_JSON_DEPTH = 16
_S8_MAX_STRING_BYTES = 4096

_S8_TOP_FIELDS = frozenset(
    {
        "schema_version",
        "source_candidate_document_sha256",
        "source_candidate_document_bytes",
        "source_report_digest_sha256",
        "index_content_sha256",
        "rows",
    }
)
_S8_ROW_FIELDS = frozenset(
    {
        "family",
        "inputs",
        "outputs",
        "parameters",
        "discovery_observations",
        "holdout_observations",
        "input_status",
        "output_status",
        "input_pin_order_rule",
        "output_pin_order_rule",
        "input_pin_order",
        "output_pin_order",
        "cell_status",
        "evidence_identities",
    }
)
# NOT_APPLICABLE is admitted only for a single-pin side, where ascending and descending coincide.
_S8_ALLOWED_PIN_ORDER_RULES = frozenset({"DECLARED_PIN_ASCENDING", "NOT_APPLICABLE"})
_S8_CELL_STATUS_PROMOTED = "PROVEN_FOR_PROMOTION_EVIDENCE"
_S8_SIDE_STATUS_PROVEN = "PROVEN_DISCRIMINATING"
_S8_SIDE_STATUS_SINGLE = "DEGENERATE_SINGLE_PIN"

_S8_SIDE_EVIDENCE_DIGEST_DOMAIN = b"simplwin.record-relations-s8-side-evidence/v1\x00"


def _s8_no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RelationRouteError("the S8 catalog contains a duplicate JSON key")
        result[key] = value
    return result


def _s8_guard_json_shape(value: object) -> None:
    nodes = 0

    def walk(item: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > _S8_MAX_JSON_NODES:
            raise RelationRouteError("the S8 catalog exceeds its node ceiling")
        if depth > _S8_MAX_JSON_DEPTH:
            raise RelationRouteError("the S8 catalog exceeds its depth ceiling")
        if isinstance(item, str):
            if len(item.encode("utf-8")) > _S8_MAX_STRING_BYTES:
                raise RelationRouteError("the S8 catalog contains an oversized string")
        elif isinstance(item, list):
            for child in item:
                walk(child, depth + 1)
        elif isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise RelationRouteError("the S8 catalog contains a non-string key")
                if len(key.encode("utf-8")) > _S8_MAX_STRING_BYTES:
                    raise RelationRouteError("the S8 catalog contains an oversized key")
                walk(child, depth + 1)
        elif item is not None and not isinstance(item, (bool, int, float)):
            raise RelationRouteError("the S8 catalog contains an unsupported value type")

    walk(value, 0)


def _s8_require_pin_run(value: object, *, label: str) -> PinRun:
    if (
        not isinstance(value, list)
        or any(isinstance(pin, bool) or not isinstance(pin, int) or pin < 1 for pin in value)
    ):
        raise RelationRouteError(f"S8 catalog row {label} must be a list of positive ints")
    pins = tuple(value)
    if pins != tuple(sorted(set(pins))):
        raise RelationRouteError(f"S8 catalog row {label} must be unique and ascending")
    return pins


def _s8_require_pin_permutation(
    value: object, *, declared: PinRun, label: str
) -> PinRun:
    if not isinstance(value, list) or any(
        isinstance(pin, bool) or not isinstance(pin, int) for pin in value
    ):
        raise RelationRouteError(f"S8 catalog row {label} must be a list of ints")
    pins = tuple(value)
    if len(pins) != len(declared) or set(pins) != set(declared) or len(set(pins)) != len(pins):
        raise RelationRouteError(
            f"S8 catalog row {label} must be an exact permutation of its declared pins"
        )
    return pins


def _s8_require_evidence_identities(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise RelationRouteError("S8 catalog row evidence identities must be a non-empty list")
    if len(value) < 2:
        raise RelationRouteError("S8 catalog row needs at least two evidence identities")
    if len(value) > _S8_MAX_EVIDENCE_IDENTITIES_PER_ROW:
        raise RelationRouteError("S8 catalog row evidence identities exceed the bounded ceiling")
    identities = tuple(value)
    for identity in identities:
        _require_sha256(identity, label="S8 catalog row evidence identity")
    if tuple(sorted(set(identities))) != identities:
        raise RelationRouteError("S8 catalog row evidence identities must be sorted and unique")
    return identities


def _s8_pin_order_rule_for(rule: str, pins: PinRun) -> "PinOrderRule":
    if rule == "DECLARED_PIN_ASCENDING":
        return PinOrderRule.ASCENDING_CONNECTED_PIN
    if rule == "NOT_APPLICABLE" and len(pins) == 1:
        return PinOrderRule.ASCENDING_CONNECTED_PIN
    raise RelationRouteError("S8 catalog row pin-order rule is not an admitted spelling")


def _s8_validate_side_status(*, status: object, rule: str, pins: PinRun) -> None:
    if len(pins) == 1:
        if status != _S8_SIDE_STATUS_SINGLE or rule != "NOT_APPLICABLE":
            raise RelationRouteError(
                "S8 catalog single-pin side status/rule disagrees with the evidence gate"
            )
        return
    if status != _S8_SIDE_STATUS_PROVEN or rule != "DECLARED_PIN_ASCENDING":
        raise RelationRouteError(
            "S8 catalog multi-pin side status/rule disagrees with the evidence gate"
        )


def _s8_side_evidence_sha256(
    *,
    side: str,
    family_code: int,
    shape: ShapeSignature,
    rule: str,
    status: str,
    pin_order: PinRun,
    discovery_observations: int,
    holdout_observations: int,
    evidence_identities: tuple[str, ...],
) -> str:
    payload = json.dumps(
        {
            "family_code": family_code,
            "shape": [list(run) for run in shape],
            "side": side,
            "side_status": status,
            "pin_order_rule": rule,
            "pin_order": list(pin_order),
            "discovery_observations": discovery_observations,
            "holdout_observations": holdout_observations,
            "evidence_identities": list(evidence_identities),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return sha256(_S8_SIDE_EVIDENCE_DIGEST_DOMAIN + payload).hexdigest()


def _s8_build_relation(row: Mapping[str, object]) -> RecordRelation:
    if set(row) != _S8_ROW_FIELDS:
        raise RelationRouteError("an S8 catalog row is outside its closed schema")
    family_code = row["family"]
    if isinstance(family_code, bool) or not isinstance(family_code, int) or family_code < 1:
        raise RelationRouteError("S8 catalog row family must be a positive integer")

    inputs = _s8_require_pin_run(row["inputs"], label="inputs")
    outputs = _s8_require_pin_run(row["outputs"], label="outputs")
    parameters = row["parameters"]
    if parameters != []:
        raise RelationRouteError("S8 catalog row parameters must be an empty shape")
    shape = _normalize_shape((inputs, outputs, ()))

    discovery_observations = row["discovery_observations"]
    holdout_observations = row["holdout_observations"]
    for value, label in (
        (discovery_observations, "discovery_observations"),
        (holdout_observations, "holdout_observations"),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 2:
            raise RelationRouteError(f"S8 catalog row {label} must be at least two")

    if row["cell_status"] != _S8_CELL_STATUS_PROMOTED:
        raise RelationRouteError("S8 catalog row cell_status is outside the closed set")

    input_rule_name = row["input_pin_order_rule"]
    output_rule_name = row["output_pin_order_rule"]
    if (
        input_rule_name not in _S8_ALLOWED_PIN_ORDER_RULES
        or output_rule_name not in _S8_ALLOWED_PIN_ORDER_RULES
    ):
        raise RelationRouteError("S8 catalog row pin-order rule is outside the admitted set")
    input_status = row["input_status"]
    output_status = row["output_status"]
    _s8_validate_side_status(status=input_status, rule=input_rule_name, pins=inputs)
    _s8_validate_side_status(status=output_status, rule=output_rule_name, pins=outputs)

    input_pin_order = _s8_require_pin_permutation(
        row["input_pin_order"], declared=inputs, label="input_pin_order"
    )
    output_pin_order = _s8_require_pin_permutation(
        row["output_pin_order"], declared=outputs, label="output_pin_order"
    )
    input_rule = _s8_pin_order_rule_for(input_rule_name, input_pin_order)
    output_rule = _s8_pin_order_rule_for(output_rule_name, output_pin_order)
    if input_rule.apply(inputs) != input_pin_order:
        raise RelationRouteError("S8 catalog row input pin order disagrees with its own rule")
    if output_rule.apply(outputs) != output_pin_order:
        raise RelationRouteError("S8 catalog row output pin order disagrees with its own rule")

    evidence_identities = _s8_require_evidence_identities(row["evidence_identities"])

    input_evidence_sha256 = _s8_side_evidence_sha256(
        side="input",
        family_code=family_code,
        shape=shape,
        rule=input_rule_name,
        status=input_status,
        pin_order=input_pin_order,
        discovery_observations=discovery_observations,
        holdout_observations=holdout_observations,
        evidence_identities=evidence_identities,
    )
    output_evidence_sha256 = _s8_side_evidence_sha256(
        side="output",
        family_code=family_code,
        shape=shape,
        rule=output_rule_name,
        status=output_status,
        pin_order=output_pin_order,
        discovery_observations=discovery_observations,
        holdout_observations=holdout_observations,
        evidence_identities=evidence_identities,
    )
    return RecordRelation(
        family_code=family_code,
        shape=shape,
        input_rule=input_rule,
        output_rule=output_rule,
        input_evidence_sha256=input_evidence_sha256,
        output_evidence_sha256=output_evidence_sha256,
    )


def _load_s8_catalog_rows() -> tuple[Mapping[str, object], ...]:
    resource = importlib.resources.files(_S8_CATALOG_PACKAGE).joinpath(_S8_CATALOG_RESOURCE)
    try:
        with resource.open("rb") as stream:
            data = stream.read(_S8_MAX_CATALOG_BYTES + 1)
    except OSError:
        raise RelationRouteError("the S8 catalog resource is unavailable") from None
    if len(data) > _S8_MAX_CATALOG_BYTES:
        raise RelationRouteError("the S8 catalog exceeds its bounded byte ceiling")
    if sha256(data).hexdigest() != RECORD_RELATIONS_S8_CATALOG_SHA256:
        raise RelationRouteError("the S8 catalog file digest disagrees with the pinned identity")
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_s8_no_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RelationRouteError("the S8 catalog is not valid JSON") from None
    if not isinstance(document, dict) or set(document) != _S8_TOP_FIELDS:
        raise RelationRouteError("the S8 catalog is outside its closed top-level schema")
    _s8_guard_json_shape(document)

    if document["schema_version"] != _S8_CATALOG_SCHEMA:
        raise RelationRouteError("the S8 catalog schema version disagrees")
    if document["source_candidate_document_sha256"] != _S8_SOURCE_CANDIDATE_DOCUMENT_SHA256:
        raise RelationRouteError("the S8 catalog source candidate document identity disagrees")
    if document["source_candidate_document_bytes"] != _S8_SOURCE_CANDIDATE_DOCUMENT_BYTES:
        raise RelationRouteError("the S8 catalog source candidate document size disagrees")
    if document["source_report_digest_sha256"] != _S8_SOURCE_REPORT_DIGEST_SHA256:
        raise RelationRouteError("the S8 catalog source report digest disagrees")
    if document["index_content_sha256"] != _S8_INDEX_CONTENT_SHA256:
        raise RelationRouteError("the S8 catalog evidence-audit index identity disagrees")

    rows = document["rows"]
    if not isinstance(rows, list) or len(rows) != _S8_EXPECTED_ROW_COUNT:
        raise RelationRouteError("the S8 catalog does not contain exactly six rows")
    for row in rows:
        if not isinstance(row, dict) or set(row) != _S8_ROW_FIELDS:
            raise RelationRouteError("an S8 catalog row is outside its closed schema")
    return tuple(rows)


def _build_s8_relations() -> tuple[RecordRelation, ...]:
    rows = _load_s8_catalog_rows()
    relations = tuple(_s8_build_relation(row) for row in rows)
    keys = [relation.key for relation in relations]
    if len(set(keys)) != len(keys):
        raise RelationRouteError("the S8 catalog contains a duplicate family/shape cell")
    return tuple(sorted(relations, key=lambda relation: relation.key))


S8_RECORD_RELATIONS: tuple[RecordRelation, ...] = _build_s8_relations()
S8_ADMITTED_CELL_KEYS = frozenset(relation.key for relation in S8_RECORD_RELATIONS)
_S8_RELATION_BY_KEY: Mapping[CellKey, RecordRelation] = MappingProxyType(
    {relation.key: relation for relation in S8_RECORD_RELATIONS}
)

if len(S8_ADMITTED_CELL_KEYS) != _S8_EXPECTED_ROW_COUNT:
    raise RelationRouteError("the S8 catalog cell scope drifted")


_OUTPUT_EVIDENCE: Mapping[CellKey, str] = MappingProxyType(
    {
        (12, ((1, 2), (1,), ())): (
            "1c283ac302d3af813b3d87c5917d6733b746a586e8c0b8c3e0e6c9053883aa3d"
        ),
        (12, ((1, 2), (1, 2), ())): (
            "62d101b26b71ff18aa6b14113a9bd7b43f928f8e3bc1580aa90ec8743ee1ec8c"
        ),
        (13, ((1, 2, 3), (1, 2), ())): (
            "73bc65fd43af9028259dc9085c9f3409d16729f4efa87d204ffae7298d79b044"
        ),
        (13, ((3,), (1,), ())): (
            "1f1d1e3af545d9cf7ad04e4c733ec8b6b684b765b9dffe6d498e1d17060f4028"
        ),
        (13, ((3,), (1, 2), ())): (
            "9d0856a1bc4394cf91ec48cc131aa09fc9193c77227b2f18ece4f6e72b0686d7"
        ),
    }
)

_COMPOSED_KEYS = frozenset(
    {
        (12, ((1, 2), (1,), ())),
        (12, ((1, 2), (1, 2), ())),
        (13, ((1, 2, 3), (1, 2), ())),
    }
)
_FILTERED_KEYS = frozenset(
    {
        (13, ((3,), (1,), ())),
        (13, ((3,), (1, 2), ())),
    }
)
S7_ADMITTED_CELL_KEYS = _COMPOSED_KEYS | _FILTERED_KEYS


def _relation(key: CellKey) -> RecordRelation:
    family_code, shape = key
    input_evidence = (
        S3B2_COMPOSED_LEDGER_SHA256
        if key in _COMPOSED_KEYS
        else S3B3_FILTERED_LEDGER_SHA256
    )
    return RecordRelation(
        family_code=family_code,
        shape=shape,
        input_rule=PinOrderRule.DESCENDING_CONNECTED_PIN,
        output_rule=PinOrderRule.ASCENDING_CONNECTED_PIN,
        input_evidence_sha256=input_evidence,
        output_evidence_sha256=_OUTPUT_EVIDENCE[key],
    )


S7_RECORD_RELATIONS: tuple[RecordRelation, ...] = tuple(
    _relation(key) for key in sorted(S7_ADMITTED_CELL_KEYS)
)


def _require_disjoint_admitted_scopes(
    s7_keys: frozenset[CellKey], s8_keys: frozenset[CellKey]
) -> None:
    if s7_keys & s8_keys:
        raise RelationRouteError(
            "the S8 catalog collides with an existing S7 family/shape cell"
        )


_require_disjoint_admitted_scopes(S7_ADMITTED_CELL_KEYS, S8_ADMITTED_CELL_KEYS)

ADMITTED_CELL_KEYS = S7_ADMITTED_CELL_KEYS | S8_ADMITTED_CELL_KEYS

RECORD_RELATIONS: tuple[RecordRelation, ...] = tuple(
    sorted(S7_RECORD_RELATIONS + S8_RECORD_RELATIONS, key=lambda relation: relation.key)
)


def _expected_relation_for_key(key: CellKey) -> RecordRelation:
    if key in S7_ADMITTED_CELL_KEYS:
        return _relation(key)
    if key in S8_ADMITTED_CELL_KEYS:
        return _S8_RELATION_BY_KEY[key]
    raise RelationRouteError("an admitted relation key is outside the closed catalogs")


def relation_ledger_sha256(relations: Sequence[RecordRelation]) -> str:
    if isinstance(relations, (str, bytes, Mapping)) or not isinstance(
        relations, Sequence
    ):
        raise RelationRouteError("a relation ledger must be a finite sequence")
    payload = {
        "schema_version": SCHEMA_VERSION,
        "snapshot_sha256": RELEASE_1241_SNAPSHOT_SHA256,
        "s3b2_composed_ledger_sha256": S3B2_COMPOSED_LEDGER_SHA256,
        "s3b3_filtered_ledger_sha256": S3B3_FILTERED_LEDGER_SHA256,
        "s4_relation_set_sha256": S4_RELATION_SET_SHA256,
        "s4_source_set_sha256": S4_SOURCE_SET_SHA256,
        "relations": [],
    }
    for relation in relations:
        if not isinstance(relation, RecordRelation):
            raise RelationRouteError("the relation ledger contains a malformed row")
        payload["relations"].append(relation.report())
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "ascii"
    )
    return sha256(_LEDGER_DIGEST_DOMAIN + encoded).hexdigest()


RELATION_LEDGER_SHA256 = (
    "50ea18c75b3eacd02f4465f156521f2c9a885df2645cb4ee399c8a3ddd5bc402"
)


def validate_relation_ledger(
    relations: Sequence[RecordRelation],
    *,
    expected_sha256: str = RELATION_LEDGER_SHA256,
) -> Mapping[CellKey, RecordRelation]:
    _require_sha256(expected_sha256, label="expected ledger identity")
    if isinstance(relations, (str, bytes, Mapping)) or not isinstance(
        relations, Sequence
    ):
        raise RelationRouteError("a relation ledger must be a finite sequence")
    entries = tuple(relations)
    if len(entries) != len(ADMITTED_CELL_KEYS):
        raise RelationRouteError("the relation ledger does not contain exactly eleven rows")
    if any(not isinstance(entry, RecordRelation) for entry in entries):
        raise RelationRouteError("the relation ledger contains a malformed row")
    by_key = {entry.key: entry for entry in entries}
    if len(by_key) != len(entries) or frozenset(by_key) != ADMITTED_CELL_KEYS:
        raise RelationRouteError("the relation ledger cell scope drifted")
    for key, entry in by_key.items():
        if entry != _expected_relation_for_key(key):
            raise RelationRouteError("an admitted relation row drifted")
    if relation_ledger_sha256(entries) != expected_sha256:
        raise RelationRouteError("the relation ledger identity drifted")
    return MappingProxyType(by_key)


_RELATION_BY_KEY = validate_relation_ledger(RECORD_RELATIONS)
_RELATION_IDENTITY_BY_KEY: Mapping[CellKey, str] = MappingProxyType(
    {entry.key: entry.sha256 for entry in RECORD_RELATIONS}
)


def _connected_shape(
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    parameters: Mapping[int, object],
) -> ShapeSignature:
    try:
        return (
            tuple(sorted(inputs)),
            tuple(sorted(outputs)),
            tuple(sorted(parameters)),
        )
    except (TypeError, ValueError):
        raise RelationRouteError("an admitted cell carries malformed pin keys") from None


def _validate_handle_maps(
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    *,
    allow_reused_inputs: bool = False,
) -> None:
    input_handles: list[int] = []
    output_handles: list[int] = []
    for label, mapping in (("input", inputs), ("output", outputs)):
        if not isinstance(mapping, Mapping):
            raise RelationRouteError(f"an admitted {label} pin map is malformed")
        for pin, handle in mapping.items():
            if (
                isinstance(pin, bool)
                or not isinstance(pin, int)
                or pin < 1
                or isinstance(handle, bool)
                or not isinstance(handle, int)
                or handle < 1
            ):
                raise RelationRouteError(
                    f"an admitted {label} pin map needs positive integer pins and handles"
                )
            if label == "input":
                input_handles.append(handle)
            else:
                output_handles.append(handle)
    if not allow_reused_inputs and len(set(input_handles)) != len(input_handles):
        raise RelationRouteError("an admitted cell reuses a connected input signal handle")
    if len(set(output_handles)) != len(output_handles):
        raise RelationRouteError("an admitted cell reuses a connected output signal handle")
    if set(input_handles) & set(output_handles):
        raise RelationRouteError("an admitted cell reuses a connected signal handle")


def _validate_selected_relation(key: CellKey, relation: RecordRelation) -> None:
    if (
        relation.key != key
        or relation != _expected_relation_for_key(key)
        or relation.sha256 != _RELATION_IDENTITY_BY_KEY[key]
    ):
        raise RelationRouteError("the selected admitted relation drifted")


_ADMITTED_FAMILIES = frozenset(family_code for family_code, _shape in ADMITTED_CELL_KEYS)


def resolve_digital_record_relation(
    family_code: int,
    inputs: Mapping[int, int],
    outputs: Mapping[int, int],
    parameters: Mapping[int, object],
) -> RelationDecision | None:
    """Resolve one exact admitted cell; None outside the closed scope."""

    if family_code not in _ADMITTED_FAMILIES:
        return None
    shape = _connected_shape(inputs, outputs, parameters)
    key = (family_code, shape)
    if key not in ADMITTED_CELL_KEYS:
        return None
    relation = _RELATION_BY_KEY.get(key)
    if relation is None:
        raise RelationRouteError("an admitted cell has no product relation")
    _validate_selected_relation(key, relation)
    if _RELATION_BY_KEY.get(key) is not relation:
        raise RelationRouteError("an admitted relation lookup is inconsistent")
    _validate_handle_maps(
        inputs,
        outputs,
        allow_reused_inputs=key in S8_ADMITTED_CELL_KEYS,
    )
    input_order = relation.input_rule.apply(tuple(sorted(inputs)))
    output_order = relation.output_rule.apply(tuple(sorted(outputs)))
    return RelationDecision(
        family_code=family_code,
        shape=shape,
        input_pin_order=input_order,
        output_pin_order=output_order,
        relation_sha256=relation.sha256,
    )


def relation_ledger_report() -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "cell_count": len(RECORD_RELATIONS),
        "family_count": len({entry.family_code for entry in RECORD_RELATIONS}),
        "origin": ORIGIN_DATA_DRIVEN,
        "snapshot_sha256": RELEASE_1241_SNAPSHOT_SHA256,
        "s4_relation_set_sha256": S4_RELATION_SET_SHA256,
        "s4_source_set_sha256": S4_SOURCE_SET_SHA256,
        "ledger_sha256": RELATION_LEDGER_SHA256,
        "relations": [entry.report() for entry in RECORD_RELATIONS],
    }


__all__ = [
    "ADMITTED_CELL_KEYS",
    "ORIGIN_DATA_DRIVEN",
    "PinOrderRule",
    "RECORD_RELATIONS",
    "RECORD_RELATIONS_S8_CATALOG_SHA256",
    "RELATION_LEDGER_SHA256",
    "RelationDecision",
    "RelationRouteError",
    "S7_ADMITTED_CELL_KEYS",
    "S7_RECORD_RELATIONS",
    "S8_ADMITTED_CELL_KEYS",
    "S8_RECORD_RELATIONS",
    "resolve_digital_record_relation",
    "relation_ledger_report",
    "relation_ledger_sha256",
    "validate_relation_ledger",
]
