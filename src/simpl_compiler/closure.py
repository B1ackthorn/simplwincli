"""Require a classification for every source field before emitting artifacts."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Mapping

from smw_parser.parse_smw import Program, RawBlock

from .result import CLOSURE_SCHEMA

PROFILE_ID = "simpl-native/logic-micro-v1"

ENCODED = "encoded-runtime"
STRUCTURE = "validated-structure"
BUILD_METADATA = "build-metadata"
COMPATIBILITY = "compatibility-metadata"

_INTEGER = re.compile(r"^-?[0-9]+$")
_NUMBERED_FIELD = re.compile(r"^([IOPC])([1-9][0-9]*)$")
# NGrpStI/NGrpStO declare an extent, not a count: GrpSt entries are sparse and a marker takes no emitted slot.
_GROUP_STATE_FIELD = re.compile(r"^GrpSt([IO])([1-9][0-9]*)$")
_INTEGER_FIELDS = frozenset(
    {
        "Version",
        "H",
        "PrH",
        "SmC",
        "CnC",
        "CnH",
        "S0Nd",
        "S1Nd",
        "SLNd",
        "TpN1",
        "TpN2",
        "TpN3",
        "TpN4",
        "TpN5",
        "CF",
        "n1I",
        "n1O",
        "mI",
        "mO",
        "tO",
        "mP",
        "mC",
    }
)
_MAX_FIELD_RULE_CACHE = 65_536

_FIXED_FIELDS: Mapping[str, Mapping[str, tuple[str, str]]] = {
    "": {
        "Version": (STRUCTURE, "source-format-version"),
    },
    "FSgntr": {
        "ObjTp": (STRUCTURE, "object-kind"),
        "Sgntr": (COMPATIBILITY, "source-family"),
        "RelVrs": (COMPATIBILITY, "editor-release"),
        "IntStrVrs": (COMPATIBILITY, "internal-structure-version"),
        "MinSMWVrs": (COMPATIBILITY, "minimum-editor-version"),
        "MinTIOVrs": (COMPATIBILITY, "minimum-symbol-library-version"),
        "SavedBy": (BUILD_METADATA, "source-authoring-tool"),
    },
    "Hd": {
        "ObjTp": (STRUCTURE, "object-kind"),
        "CnC": (STRUCTURE, "central-controller-code"),
        "CnH": (STRUCTURE, "central-controller-handle"),
        "S0Nd": (STRUCTURE, "root-node"),
        "S1Nd": (STRUCTURE, "root-node"),
        "SLNd": (STRUCTURE, "root-node"),
        "PrNm": (BUILD_METADATA, "source-project-name"),
        "CmVr": (ENCODED, "boot-compiler-version"),
        "DbVr": (ENCODED, "boot-cresdb-version"),
        "DvcDbVr": (COMPATIBILITY, "device-database-version"),
        "PgmNm": (BUILD_METADATA, "program-title"),
        "DlrNm": (BUILD_METADATA, "dealer-name"),
        "CltNm": (BUILD_METADATA, "client-name"),
        "SmVr": (ENCODED, "boot-symbol-library-version"),
        "DvVr": (ENCODED, "boot-io-library-version"),
        "TpN1": (STRUCTURE, "tree-node"),
        "TpN2": (STRUCTURE, "tree-node"),
        "TpN3": (STRUCTURE, "tree-node"),
        "TpN4": (STRUCTURE, "tree-node"),
        "TpN5": (STRUCTURE, "tree-node"),
        "APg": (BUILD_METADATA, "authoring-option"),
        "FltTmp": (BUILD_METADATA, "authoring-option"),
        "FpCS": (BUILD_METADATA, "authoring-option"),
        "EnType": (BUILD_METADATA, "authoring-option"),
        "ZeroOnIoOk": (BUILD_METADATA, "authoring-option"),
        "PIT": (ENCODED, "boot-friendly-name"),
        "SGMethod": (BUILD_METADATA, "authoring-option"),
        "Cmn1": (BUILD_METADATA, "header-comment"),
    },
    "Dv": {
        "ObjTp": (STRUCTURE, "object-kind"),
        "Nm": (ENCODED, "boot-rack-type"),
        "H": (STRUCTURE, "device-handle"),
        "PrH": (STRUCTURE, "device-parent"),
        "DvC": (STRUCTURE, "device-class"),
        "ObjVer": (COMPATIBILITY, "device-object-version"),
        "DvVr": (COMPATIBILITY, "device-library-version"),
        "Ad": (STRUCTURE, "device-address"),
        "RelStat": (COMPATIBILITY, "device-release-status"),
        "ProdLine": (COMPATIBILITY, "device-product-line"),
        "mC": (STRUCTURE, "device-child-count"),
        "SmH": (STRUCTURE, "device-symbol-reference"),
        "DbH": (STRUCTURE, "device-database-reference"),
        "EtH": (STRUCTURE, "device-ethernet-reference"),
        "CmH": (STRUCTURE, "device-comport-reference"),
        "CsH": (STRUCTURE, "device-cresnet-reference"),
        "VtpH": (STRUCTURE, "device-touchpanel-reference"),
        "SlC": (COMPATIBILITY, "device-slot-code"),
        "SlF": (COMPATIBILITY, "device-slot-flags"),
        "DvF": (COMPATIBILITY, "device-flags"),
    },
    "Sg": {
        "ObjTp": (STRUCTURE, "object-kind"),
        "H": (STRUCTURE, "signal-handle"),
        "Nm": (ENCODED, "signal-name"),
        "SgTp": (ENCODED, "signal-type"),
    },
    "Sm": {
        "ObjTp": (STRUCTURE, "object-kind"),
        "H": (STRUCTURE, "symbol-handle"),
        "SmC": (ENCODED, "symbol-record-family"),
        "Nm": (BUILD_METADATA, "symbol-display-name"),
        "Cmn1": (BUILD_METADATA, "symbol-comment"),
        "ObjVer": (COMPATIBILITY, "symbol-object-version"),
        "SmVr": (COMPATIBILITY, "symbol-library-version"),
        "PrH": (STRUCTURE, "symbol-parent"),
        "CF": (STRUCTURE, "symbol-carriage-flags"),
        "n1I": (STRUCTURE, "declared-input-group-one"),
        "n1O": (STRUCTURE, "declared-output-group-one"),
        "mI": (STRUCTURE, "declared-input-count"),
        "mO": (STRUCTURE, "declared-output-count"),
        "tO": (STRUCTURE, "declared-output-total"),
        "mP": (STRUCTURE, "declared-parameter-count"),
        "mC": (STRUCTURE, "declared-child-count"),
            "DvH": (STRUCTURE, "symbol-device-reference"),
        "CedH": (STRUCTURE, "symbol-ced-reference"),
        # n2I is deliberately absent: retained blocks often break n1I + n2I == mI.
        "NGrpStI": (STRUCTURE, "symbol-group-state-input-extent"),
        "NGrpStO": (STRUCTURE, "symbol-group-state-output-extent"),
},
}


@dataclass(frozen=True)
class ClosureEntry:
    block_index: int
    object_type: str
    key: str
    occurrence: int
    disposition: str
    consumer: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "block_index": self.block_index,
            "object_type": self.object_type or "<document>",
            "key": self.key,
            "occurrence": self.occurrence,
            "disposition": self.disposition,
            "consumer": self.consumer,
        }


@dataclass(frozen=True)
class ClosureIssue:
    code: str
    detail: str
    block_index: int | None = None
    object_type: str | None = None
    key: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            key: value
            for key, value in (
                ("code", self.code),
                ("detail", self.detail),
                ("block_index", self.block_index),
                ("object_type", self.object_type),
                ("key", self.key),
            )
            if value is not None
        }


@dataclass(frozen=True)
class DocumentClosure:
    source_sha256: str
    entries: tuple[ClosureEntry, ...]
    issues: tuple[ClosureIssue, ...]
    object_counts: Mapping[str, int]

    @property
    def success(self) -> bool:
        return not self.issues

    @property
    def ledger_sha256(self) -> str:
        payload = [entry.to_dict() for entry in self.entries]
        return sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def to_dict(self, *, max_issues: int = 100) -> dict[str, Any]:
        categories = Counter(entry.disposition for entry in self.entries)
        issue_counts = Counter(issue.code for issue in self.issues)
        return {
            "schema_version": CLOSURE_SCHEMA,
            "profile": PROFILE_ID,
            "success": self.success,
            "source_sha256": self.source_sha256,
            "ledger_sha256": self.ledger_sha256,
            "blocks": sum(self.object_counts.values()),
            "fields": len(self.entries),
            "object_counts": dict(sorted(self.object_counts.items())),
            "disposition_counts": dict(sorted(categories.items())),
            "issue_counts": dict(sorted(issue_counts.items())),
            "issues": [issue.to_dict() for issue in self.issues[:max_issues]],
            "issues_truncated": max(0, len(self.issues) - max_issues),
        }


def analyze_document_closure(program: Program, source_path: str | Path) -> DocumentClosure:
    path = Path(source_path)
    source_bytes = path.read_bytes()
    entries: list[ClosureEntry] = []
    issues: list[ClosureIssue] = []
    unclassified_details: dict[tuple[str, str], str] = {}
    field_rule_cache: dict[
        str,
        dict[str, tuple[tuple[str, str] | None, str | None]],
    ] = {}
    object_counts = Counter(block.obj_type or "<document>" for block in program.raw.blocks)

    if program.raw.newline != b"\r\n":
        issues.append(ClosureIssue("unsupported_line_endings", "profile requires CRLF source"))
    object_sequence = [block.obj_type for block in program.raw.blocks]
    if object_sequence[:4] != ["", "FSgntr", "Hd", "Dv"]:
        issues.append(
            ClosureIssue(
                "unsupported_block_order",
                "profile requires Version, FSgntr, Hd, and one root Dv as the first four blocks",
            )
        )
    tail = object_sequence[4:]
    if any(item not in {"Sg", "Sm"} for item in tail) or (
        "Sm" in tail and "Sg" in tail[tail.index("Sm") :]
    ):
        issues.append(
            ClosureIssue(
                "unsupported_block_domain",
                "logic-micro/v1 permits only signal blocks followed by symbol blocks",
            )
        )
    expected_counts = {"<document>": 1, "FSgntr": 1, "Hd": 1, "Dv": 1}
    for kind, wanted in expected_counts.items():
        if object_counts.get(kind, 0) != wanted:
            issues.append(
                ClosureIssue(
                    "invalid_block_count",
                    f"{kind} count is {object_counts.get(kind, 0)}; expected {wanted}",
                    object_type=kind,
                )
            )

    for block_index, block in enumerate(program.raw.blocks):
        _classify_block(
            block,
            block_index,
            entries,
            issues,
            unclassified_details,
            field_rule_cache,
        )

    version = program.raw.blocks[0].get("Version") if program.raw.blocks else None
    if version != "1":
        issues.append(ClosureIssue("unsupported_source_version", "Version must equal 1", 0))
    signature = next(program.raw.of_type("FSgntr"), None)
    if signature is not None and signature.get("Sgntr") != "SimplWindow":
        issues.append(
            ClosureIssue("unsupported_source_family", "Sgntr must be SimplWindow", object_type="FSgntr")
        )
    if len(program.devices) != 1:
        issues.append(ClosureIssue("unsupported_device_topology", "profile requires one root device"))
    containers = [
        symbol
        for symbol in program.symbols.values()
        if symbol.smc == 156 and symbol.parent is None and symbol.name.casefold() == "logic"
    ]
    if program.symbols and len(containers) != 1:
        issues.append(
            ClosureIssue(
                "unsupported_logic_root",
                "profile requires exactly one root Logic container (SmC=156)",
            )
        )
    if len(program.signals) != object_counts.get("Sg", 0):
        issues.append(ClosureIssue("lossy_signal_parse", "one or more Sg blocks did not produce a signal"))
    if len(program.symbols) != object_counts.get("Sm", 0):
        issues.append(ClosureIssue("lossy_symbol_parse", "one or more Sm blocks did not produce a symbol"))

    return DocumentClosure(
        sha256(source_bytes).hexdigest(),
        tuple(entries),
        tuple(issues),
        dict(object_counts),
    )


def _classify_block(
    block: RawBlock,
    block_index: int,
    entries: list[ClosureEntry],
    issues: list[ClosureIssue],
    unclassified_details: dict[tuple[str, str], str],
    field_rule_cache: dict[
        str,
        dict[str, tuple[tuple[str, str] | None, str | None]],
    ],
) -> None:
    object_type = block.obj_type
    rules = _FIXED_FIELDS.get(object_type)
    if rules is None:
        issues.append(
            ClosureIssue(
                "unclassified_block",
                f"object type {object_type!r} has no native closure rule",
                block_index,
                object_type,
            )
        )
        return
    seen: dict[str, int] = {}
    cached_rules = field_rule_cache.setdefault(object_type, {})
    for key, value in block.pairs:
        occurrence = seen.get(key, 0) + 1
        seen[key] = occurrence
        cached = cached_rules.get(key)
        if cached is None:
            rule = rules.get(key)
            numbered = (
                _NUMBERED_FIELD.fullmatch(key)
                if rule is None and object_type in ("Sm", "Dv")
                else None
            )
            if rule is None and object_type == "Sm":
                group_state = _GROUP_STATE_FIELD.fullmatch(key)
                if group_state is not None:
                    rule = (
                        STRUCTURE,
                        "symbol-group-state-input"
                        if group_state.group(1) == "I"
                        else "symbol-group-state-output",
                    )
            family = numbered.group(1) if numbered is not None else None
            if family is not None:
                if object_type == "Dv":
                    # A device declares mC children and names them C1..CmC.
                    rule = (
                        (STRUCTURE, "device-child-link")
                        if family == "C"
                        else None
                    )
                else:
                    rule = (
                        (ENCODED, "symbol-input-signal")
                        if family == "I"
                        else (ENCODED, "symbol-output-signal")
                        if family == "O"
                        else (ENCODED, "symbol-parameter-literal")
                        if family == "P"
                        else (STRUCTURE, "symbol-child-link")
                    )
            cached = (rule, family)
            if len(cached_rules) < _MAX_FIELD_RULE_CACHE:
                cached_rules[key] = cached
        else:
            rule, family = cached
        if rule is None:
            detail_key = (object_type, key)
            detail = unclassified_details.get(detail_key)
            if detail is None:
                detail = (
                    f"{object_type or '<document>'}.{key} has no native disposition"
                )
                if len(unclassified_details) < _MAX_FIELD_RULE_CACHE:
                    unclassified_details[detail_key] = detail
            issues.append(
                ClosureIssue(
                    "unclassified_field",
                    detail,
                    block_index,
                    object_type or "<document>",
                    key,
                )
            )
            continue
        entries.append(
            ClosureEntry(block_index, object_type, key, occurrence, rule[0], rule[1])
        )
        if occurrence > 1:
            issues.append(
                ClosureIssue(
                    "duplicate_field",
                    f"duplicate field {key!r} is not supported by this profile",
                    block_index,
                    object_type or "<document>",
                    key,
                )
            )
        if key in _INTEGER_FIELDS or family in {"I", "O", "C"}:
            if not _INTEGER.fullmatch(value):
                issues.append(
                    ClosureIssue(
                        "malformed_integer_field",
                        f"{key} must be a decimal integer",
                        block_index,
                        object_type or "<document>",
                        key,
                    )
                )
    if object_type and (not block.pairs or block.pairs[0] != ("ObjTp", object_type)):
        issues.append(
            ClosureIssue(
                "object_type_not_first",
                "ObjTp must be the first and unique field in a typed block",
                block_index,
                object_type,
                "ObjTp",
            )
        )
