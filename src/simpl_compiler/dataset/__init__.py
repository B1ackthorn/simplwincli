"""Compare pinned vendor catalogs with the handwritten compiler without granting encoder eligibility."""

from importlib import import_module

_EXPORTS = {
    "cfg": (
        "CFG_COMMENT_PREFIXES", "DEFAULT_CFG_LIMITS", "DOC_ANOMALY_BANNER", "DOC_ANOMALY_FREE_TEXT",
        "CfgAnomaly", "CfgDecodeError", "CfgDocument", "CfgDocumentationEntry", "CfgDocumentationPolicy",
        "CfgError", "CfgField", "CfgFramingError", "CfgLimits", "CfgMethodBlock", "CfgResourceLimitError",
        "CfgSection", "STRICT_DOCUMENTATION", "anomaly_digest", "documentation_report", "parse_cfg",
    ),
    "snapshot_validation": (
        "E1_SCHEMA", "RELEASE_1241_COMPILER_KEYS", "RELEASE_1241_DOCUMENTATION",
        "RELEASE_1241_LOOP_CONTEXT", "RELEASE_1241_SPECIALS", "RELEASE_1241_TOTALS",
        "RELEASE_1241_VOCABULARY", "E1Error", "ReleaseProfile", "RoleExpectation", "compiler_isolation",
        "release_1241_profile", "run_e1",
    ),
    "method_lang": (
        "LITERAL_FORMS", "OPERATOR_KINDS", "VOCABULARY_CLASSES", "Binary", "Call", "Directive", "Group",
        "Literal", "LoopContextProfile", "LoopIndex", "Method", "MethodLanguageError",
        "MethodVocabularyError", "Name", "Qualifier", "Statement", "Unary", "VocabularyCensus",
        "VocabularyClass", "VocabularyProfile", "class_digest", "expression_depth", "parse_expression",
        "parse_method", "parse_statement", "qualifier_tuple_digest", "statement_depth",
        "verify_loop_context",
    ),
    "methods": (
        "CONTROL_VALUE_TYPES", "ControlConfigError", "ControlDocument", "ControlSchema", "MethodCorpus",
        "MethodTable", "MethodTableError", "MethodTableSchema", "build_method_table",
        "global_selector_digest",
    ),
    "records": (
        "AMBIGUOUS_OBJECT_TYPE", "BEGIN_DELIMITER", "DEFAULT_COMMENT_PREFIXES", "DEFAULT_LIMITS",
        "END_DELIMITER", "MAX_OBJECT_TYPES", "SEMANTIC_ENCODING", "UNTYPED_OBJECT_TYPE", "DatasetError",
        "RawField", "RawRecord", "RecordAccessError", "RecordDecodeError", "RecordDocument",
        "RecordFramingError", "RecordLimits", "RecordResourceLimitError", "object_type_counts",
        "parse_int", "parse_records", "read_record_file", "semantic_text",
    ),
    "selectors": (
        "ABSENT", "AMBIGUOUS", "DISPOSITIONS", "OPCODE_DECLARATION", "OUT_OF_RANGE_SPECIAL", "RESOLVED",
        "SELECTOR_KINDS", "UNAVAILABLE_GENERATIONS", "UNBOUND_TABLE", "ZERO_SENTINEL",
        "CompilerDeclarationField", "CompilerKeyCensus", "DeclarationDomain", "SelectorDataError",
        "SelectorDispositionError", "SelectorField", "SelectorLibrary", "SelectorProjection",
        "SelectorSchema", "SelectorSchemaError", "SelectorValue", "SpecialValue", "SpecialValueProfile",
        "census_compiler_keys", "cross_check", "declaration_domains_digest", "is_compiler_like_key",
        "verify_compiler_keys",
    ),
    "snapshot": (
        "ACCEPTED_VALIDATION_RESULTS", "CFG_METHOD_ROLES", "CFG_ROLES", "CVT_CONFIG_ROLE",
        "DATASET_ROLES", "INS_BASE_ROLE", "INS_G5_ROLE", "INS_G6_ROLE", "OUTS_BASE_ROLE", "OUTS_G5_ROLE",
        "OUTS_G6_ROLE", "PARM_BASE_ROLE", "PARM_G5_ROLE", "PARM_G6_ROLE", "TIO_ROLES", "IODEV_ROLE",
        "OPTIONAL_ROLES", "REQUIRED_ROLES", "REQUIRED_VALIDATION_GATES", "SYMLIB2_ROLE", "SYMLIB_ROLE",
        "DatasetAsset", "DatasetSnapshot", "DatasetSnapshotError",
    ),
    "tio": (
        "BASE_GENERATION", "DEFAULT_TIO_SCHEMA", "GENERATIONS", "Cardinality", "CardinalityKeys",
        "DeviceInventory", "ReferenceResolution", "SelectorCensus", "SymbolAvailability", "SymbolEntry",
        "SymbolLibrary", "TioAmbiguityError", "TioDataError", "TioDataset", "TioSchema", "TioSchemaError",
        "TioSignature", "consensus_int", "consensus_raw", "consensus_text", "find_signature",
        "object_type_census",
    ),
}
_MODULE_FOR = {name: module for module, names in _EXPORTS.items() for name in names}
__all__ = sorted(_MODULE_FOR)


def __getattr__(name: str):
    if name in _EXPORTS:
        return import_module(f".{name}", __name__)
    if name in _MODULE_FOR:
        return getattr(import_module(f".{_MODULE_FOR[name]}", __name__), name)
    raise AttributeError(name)


def __dir__():
    return sorted(set(globals()) | _EXPORTS.keys() | _MODULE_FOR.keys())
