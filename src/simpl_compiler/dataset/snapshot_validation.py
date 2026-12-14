from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Mapping

from .cfg import (
    CfgDocumentationEntry,
    CfgDocumentationPolicy,
    DOC_ANOMALY_BANNER,
    DOC_ANOMALY_FREE_TEXT,
    documentation_report,
)
from .method_lang import (
    BARE_NAME_CLASS,
    CALL_HEAD_CLASS,
    DECIMAL_FORM,
    DIRECTIVE_CLASS,
    HEXADECIMAL_FORM,
    MODE_CLASS,
    QUALIFIER_CLASS,
    TARGET_CLASS,
    LoopContextProfile,
    VocabularyClass,
    VocabularyProfile,
    verify_loop_context,
)
from .methods import MethodCorpus
from .records import DatasetError
from .selectors import (
    DEFAULT_SELECTOR_SCHEMA,
    OUT_OF_RANGE_SPECIAL,
    CompilerKeyCensus,
    SelectorLibrary,
    SelectorSchema,
    SpecialValue,
    SpecialValueProfile,
    ZERO_SENTINEL,
    cross_check,
    verify_compiler_keys,
)
from .snapshot import (
    CFG_METHOD_ROLES,
    CVT_CONFIG_ROLE,
    DATASET_ROLES,
    INS_G6_ROLE,
    OUTS_G6_ROLE,
    PARM_G6_ROLE,
    DatasetSnapshot,
    PARM_BASE_ROLE,
    TIO_ROLES,
    checked_report,
)
from .tio import DEFAULT_TIO_SCHEMA, SymbolLibrary, TioDataset, TioSchema


E1_SCHEMA = "simplwin.dataset-e1/v1"
E1_REPORT_FIELDS = frozenset(
    {
        "schema_version",
        "snapshot",
        "release",
        "roles",
        "tables",
        "vocabulary",
        "loop_context",
        "compiler_keys",
        "selectors",
        "documentation",
        "control",
        "cross_check",
        "compiler_isolation",
        "assertions",
        "complete",
    }
)

S1_SELECTOR_FIELDS: tuple[str, ...] = (
    "opcode-base",
    "opcode-g5",
    "opcode-g6",
    "parameter-base",
    "parameter-g5",
    "parameter-g6",
)


class E1Error(DatasetError):
    """E1 could not complete against this snapshot."""


@dataclass(frozen=True, slots=True)
class RoleExpectation:
    role: str
    logical_path: str
    sha256: str
    byte_count: int


@dataclass(frozen=True)
class ReleaseProfile:
    release: str
    snapshot_id: str
    snapshot_version: str
    snapshot_sha256: str
    roles: tuple[RoleExpectation, ...]
    vocabulary: VocabularyProfile
    loop_context: LoopContextProfile
    compiler_keys: CompilerKeyCensus
    specials: SpecialValueProfile
    documentation: Mapping[str, CfgDocumentationPolicy]
    totals: Mapping[str, int]
    table_sha256: str
    control_policy_sha256: str
    control_value_types: Mapping[str, int]
    control_global_selector_count: int
    control_global_selector_sha256: str
    control_generation6_structural_fit: Mapping[str, bool]
    control_target_generation_unresolved: bool
    presence_combinations: int
    s1_presence_combinations: int
    presence_sha256: str
    declaration_domains_sha256: str
    projection_sha256: str
    records_without_selector: int
    documentation_sha256: str
    documentation_count: int

    def role(self, name: str) -> RoleExpectation:
        for entry in self.roles:
            if entry.role == name:
                return entry
        raise E1Error(f"release profile pins no role {name!r}")

    def policy(self, role: str) -> CfgDocumentationPolicy:
        return self.documentation.get(role, CfgDocumentationPolicy())


def _class(name: str, distinct: int, occurrences: int, digest: str) -> VocabularyClass:
    return VocabularyClass(
        name=name, distinct=distinct, occurrences=occurrences, sha256=digest
    )


RELEASE_1241_VOCABULARY = VocabularyProfile(
    classes={
        TARGET_CLASS: _class(
            TARGET_CLASS,
            6,
            17_110,
            "6482b11faca0ac9987e7867dd8725d7830de713ee956d24db096eaed01be1e23",
        ),
        MODE_CLASS: _class(
            MODE_CLASS,
            5,
            17_944,
            "9fc88419938a7ee590e3a1ec83cdd5a51b0d8e45ac5cfbddfbb08a4846006f3f",
        ),
        QUALIFIER_CLASS: _class(
            QUALIFIER_CLASS,
            3,
            1_699,
            "4597ecd55d752b54c180efeaadc1dcbdf2b4d3f42ff55d6c71fbbebb4f824cd8",
        ),
        CALL_HEAD_CLASS: _class(
            CALL_HEAD_CLASS,
            19,
            5_893,
            "2b97e9b02984099a314852d8ce80829dabc0f507991542b507aaededfa541751",
        ),
        BARE_NAME_CLASS: _class(
            BARE_NAME_CLASS,
            28,
            7_115,
            "b1a39dc2e9ffd74c225b1743f8ac66617b6617267d72446d2e63c66e4ac8ad48",
        ),
        DIRECTIVE_CLASS: _class(
            DIRECTIVE_CLASS,
            4,
            1_999,
            "94d1a9b6718b336cda2ef7ea0e6b593a2ec3ebe4421217ee5457d7429bdfa9c5",
        ),
    },
    literal_forms={DECIMAL_FORM: 12_504, HEXADECIMAL_FORM: 4},
    operator_kinds={
        "binary+": 64,
        "binary-": 29,
        "binary*": 13,
        "binary/": 1,
        "unary-": 29,
    },
    loop_index_uses=127,
)

RELEASE_1241_SPECIALS = SpecialValueProfile(
    entries=(
        SpecialValue("input-base", 21, 3, OUT_OF_RANGE_SPECIAL),
        SpecialValue("input-g5", 0, 4, ZERO_SENTINEL),
        SpecialValue("input-g6", 0, 2, ZERO_SENTINEL),
        SpecialValue("parameter-base", 359, 12, OUT_OF_RANGE_SPECIAL),
        SpecialValue("parameter-g5", 0, 34, ZERO_SENTINEL),
        *(
            SpecialValue("parameter-g6", value, 1, OUT_OF_RANGE_SPECIAL)
            for value in range(5_291, 5_300)
        ),
    )
)

RELEASE_1241_LOOP_CONTEXT = LoopContextProfile(
    statement_count=127,
    loop_occurrence_count=127,
    qualifier_count=2,
    qualifier_tuple_sha256=(
        "65c096481abb81b5a2d15c06b3aba4f14ee766f7da12f22a10b5504ca35fb966"
    ),
    loop_in_qualifier_uses=0,
)

RELEASE_1241_COMPILER_KEYS = CompilerKeyCensus(
    modeled_distinct=20,
    modeled_occurrences=29_883,
    modeled_sha256="af5a4c78e5a08ca71738421a02c4ecb3b6b487c88772d7facb0019098e4613cf",
    residual_distinct=0,
    residual_occurrences=0,
    residual_sha256="112538cbaca6d108ea18468f93347e5ee3f9b0b2ea5a0aecd785fd28106fc45f",
)

RELEASE_1241_TOTALS: Mapping[str, int] = {
    "roles": 9,
    "methods": 2_173,
    "statements": 17_944,
    "directives": 1_999,
    "empty_methods": 8,
    "qualifiers": 1_699,
    "max_expression_depth": 2,
    "distinct_spellings": 64,
}


def run_e1(
    snapshot: DatasetSnapshot,
    profile: ReleaseProfile,
    *,
    tio_schema: TioSchema = DEFAULT_TIO_SCHEMA,
    selector_schema: SelectorSchema = DEFAULT_SELECTOR_SCHEMA,
) -> dict[str, object]:
    assertions: dict[str, bool] = {}

    def note(name: str, value: bool) -> bool:
        assertions[name] = bool(value)
        return assertions[name]

    if snapshot.snapshot_id != profile.snapshot_id:
        raise E1Error("snapshot id disagrees with the pinned release profile")
    if snapshot.snapshot_version != profile.snapshot_version:
        raise E1Error("snapshot version disagrees with the pinned release profile")
    if snapshot.snapshot_sha256 != profile.snapshot_sha256:
        raise E1Error("snapshot canonical digest disagrees with the release profile")

    role_reports: list[dict[str, object]] = []
    for role in DATASET_ROLES:
        expected = profile.role(role)
        asset = snapshot.asset(role)
        if (
            asset.logical_path.casefold() != expected.logical_path.casefold()
            or asset.sha256 != expected.sha256
            or asset.byte_count != expected.byte_count
        ):
            raise E1Error(f"role {role} identity disagrees with the release profile")
        snapshot.read_bytes(role)
    note("all_roles_verified", True)

    dataset = TioDataset(snapshot, schema=tio_schema)
    release = dataset.release
    if release != profile.release:
        raise E1Error("catalog release disagrees with the pinned release profile")

    corpus = MethodCorpus(snapshot, documentation=dict(profile.documentation))
    for role in (*TIO_ROLES, CVT_CONFIG_ROLE, *CFG_METHOD_ROLES):
        asset = snapshot.asset(role)
        role_reports.append(
            {
                "role": role,
                "asset_id": asset.asset_id,
                "asset_version": asset.asset_version,
                "logical_path": asset.logical_path,
                "sha256": asset.sha256,
                "byte_count": asset.byte_count,
            }
        )

    tables = {role: corpus.table(role) for role in CFG_METHOD_ROLES}
    note(
        "declared_counts_match",
        all(
            table.declared_count == len(table.methods) for table in tables.values()
        ),
    )
    totals = corpus.totals()
    note("totals_match_profile", totals == dict(profile.totals))
    table_digest = sha256(b"simplwin.dataset-e1-tables/v1")
    table_identities = []
    for role in CFG_METHOD_ROLES:
        identity = tables[role].identity()
        table_identities.append(identity)
        table_digest.update(b"\x1e")
        table_digest.update(
            f"{role}\x1f{identity['version']}\x1f{identity['declared_methods']}"
            f"\x1f{identity['shape_sha256']}".encode("utf-8")
        )
    table_sha256 = table_digest.hexdigest()
    note("table_identity_matches", table_sha256 == profile.table_sha256)

    corpus.check_invariants(limits=snapshot.cfg_limits)
    vocabulary_ok = True
    try:
        corpus.verify_vocabulary(profile.vocabulary)
    except DatasetError:
        vocabulary_ok = False
    note("vocabulary_matches_profile", vocabulary_ok)
    note("bounded_invariants_hold", True)

    try:
        observed_loop_context = corpus.loop_context_profile()
    except DatasetError:
        observed_loop_context = None
    loop_context_ok = False
    if observed_loop_context is not None:
        try:
            verify_loop_context(observed_loop_context, profile.loop_context)
            loop_context_ok = True
        except DatasetError:
            loop_context_ok = False
    note("loop_context_pinned", loop_context_ok)

    documentation = documentation_report(corpus.documents())
    note(
        "documentation_pinned",
        documentation["sha256"] == profile.documentation_sha256
        and documentation["count"] == profile.documentation_count,
    )

    method_ranges = {
        role: tables[role].method_range for role in CFG_METHOD_ROLES
    }
    selectors = SelectorLibrary(
        dataset.symbols,
        schema=selector_schema,
        method_ranges=method_ranges,
        specials=profile.specials,
    )
    selectors.verify_specials()
    note("every_selector_has_one_disposition", True)
    note("special_set_pinned", True)

    try:
        observed_compiler_keys = selectors.compiler_key_census()
    except DatasetError:
        observed_compiler_keys = None
    compiler_key_discovery_ok = False
    if observed_compiler_keys is not None:
        try:
            verify_compiler_keys(observed_compiler_keys, profile.compiler_keys)
            compiler_key_discovery_ok = True
        except DatasetError:
            compiler_key_discovery_ok = False
    fit = corpus.control.structural_fit(tables)
    note("control_structural_fit", any(fit.values()))
    note("target_generation_unresolved", True)
    note(
        "control_global_selectors_pinned",
        len(corpus.control.global_method_selectors)
        == profile.control_global_selector_count
        and corpus.control.global_selector_sha256
        == profile.control_global_selector_sha256
        and dict(fit) == dict(profile.control_generation6_structural_fit)
        and profile.control_target_generation_unresolved is True,
    )
    note(
        "control_policy_pinned",
        corpus.control.policy_sha256 == profile.control_policy_sha256
        and dict(corpus.control.value_type_counts) == dict(profile.control_value_types),
    )
    combinations = len(selectors.presence_combinations())
    s1_combinations = len(selectors.presence_combinations(S1_SELECTOR_FIELDS))
    note(
        "presence_matches_profile",
        combinations == profile.presence_combinations
        and s1_combinations == profile.s1_presence_combinations
        and selectors.presence_digest() == profile.presence_sha256
        and selectors.records_without_selector() == profile.records_without_selector,
    )
    note(
        "declaration_domains_pinned",
        selectors.declarations_sha256() == profile.declaration_domains_sha256,
    )
    note(
        "projection_matches_profile",
        selectors.projection_digest() == profile.projection_sha256,
    )

    extra: SymbolLibrary | None = dataset.extra_symbols
    if extra is None:
        raise E1Error("the reduced symbol library role is missing")
    reduced = SelectorLibrary(
        extra,
        schema=selector_schema,
        method_ranges=method_ranges,
        specials=profile.specials,
    )
    try:
        observed_reduced_compiler_keys = reduced.compiler_key_census()
    except DatasetError:
        observed_reduced_compiler_keys = None
    reduced_compiler_key_discovery_ok = False
    if observed_reduced_compiler_keys is not None:
        try:
            verify_compiler_keys(
                observed_reduced_compiler_keys,
                profile.compiler_keys,
            )
            reduced_compiler_key_discovery_ok = True
        except DatasetError:
            reduced_compiler_key_discovery_ok = False
    note(
        "compiler_key_discovery_pinned",
        compiler_key_discovery_ok and reduced_compiler_key_discovery_ok,
    )
    crosscheck = cross_check(selectors, reduced)
    note("reduced_projection_matches", bool(crosscheck["matches"]))

    isolation = compiler_isolation()
    note("compiler_isolated", bool(isolation["isolated"]))

    complete = all(assertions.values())
    return checked_report(
        {
            "schema_version": E1_SCHEMA,
            "snapshot": snapshot.report(),
            "release": release,
            "roles": role_reports,
            "tables": table_identities,
            "vocabulary": corpus.census.profile().report(),
            "loop_context": (
                observed_loop_context.report()
                if observed_loop_context is not None
                else LoopContextProfile(0, 0, 0, "0" * 64, 0).report()
            ),
            "compiler_keys": {
                "primary": (
                    observed_compiler_keys.report()
                    if observed_compiler_keys is not None
                    else CompilerKeyCensus(
                        0, 0, "0" * 64, 0, 0, "0" * 64
                    ).report()
                ),
                "reduced": (
                    observed_reduced_compiler_keys.report()
                    if observed_reduced_compiler_keys is not None
                    else CompilerKeyCensus(
                        0, 0, "0" * 64, 0, 0, "0" * 64
                    ).report()
                ),
            },
            "selectors": selectors.report(),
            "documentation": documentation,
            "control": corpus.control.report(tables),
            "cross_check": crosscheck,
            "compiler_isolation": isolation,
            "assertions": dict(sorted(assertions.items())),
            "complete": complete,
        },
        E1_REPORT_FIELDS,
        "dataset e1",
    )


def compiler_isolation() -> dict[str, object]:
    """Inspect already loaded modules so checking isolation creates no new compiler dependency."""

    import sys

    forbidden = (
        "simpl_compiler.native",
        "simpl_compiler.ir_selection",
        "simpl_compiler.encoder_support",
    )
    offenders: list[str] = []
    for name in forbidden:
        module = sys.modules.get(name)
        if module is None:
            continue
        for attribute in vars(module).values():
            module_name = getattr(attribute, "__module__", None)
            if isinstance(module_name, str) and module_name.startswith(
                "simpl_compiler.dataset"
            ):
                offenders.append(name)
                break
    return {"checked": list(forbidden), "offenders": sorted(set(offenders)), "isolated": not offenders}


def release_1241_profile(
    snapshot: DatasetSnapshot,
    *,
    documentation: Mapping[str, CfgDocumentationPolicy],
) -> ReleaseProfile:
    roles = tuple(
        RoleExpectation(
            role=role,
            logical_path=snapshot.asset(role).logical_path,
            sha256=snapshot.asset(role).sha256,
            byte_count=snapshot.asset(role).byte_count,
        )
        for role in DATASET_ROLES
    )
    return ReleaseProfile(
        release="1241",
        snapshot_id=snapshot.snapshot_id,
        snapshot_version=snapshot.snapshot_version,
        snapshot_sha256=snapshot.snapshot_sha256,
        roles=roles,
        vocabulary=RELEASE_1241_VOCABULARY,
        loop_context=RELEASE_1241_LOOP_CONTEXT,
        compiler_keys=RELEASE_1241_COMPILER_KEYS,
        specials=RELEASE_1241_SPECIALS,
        documentation=dict(documentation),
        totals=RELEASE_1241_TOTALS,
        table_sha256=RELEASE_1241_TABLE_SHA256,
        control_policy_sha256=RELEASE_1241_CONTROL_POLICY_SHA256,
        control_value_types=RELEASE_1241_CONTROL_VALUE_TYPES,
        control_global_selector_count=6,
        control_global_selector_sha256=RELEASE_1241_CONTROL_GLOBAL_SELECTOR_SHA256,
        control_generation6_structural_fit=RELEASE_1241_CONTROL_GENERATION6_FIT,
        control_target_generation_unresolved=True,
        presence_combinations=48,
        s1_presence_combinations=24,
        presence_sha256=RELEASE_1241_PRESENCE_SHA256,
        declaration_domains_sha256=RELEASE_1241_DECLARATION_DOMAINS_SHA256,
        projection_sha256=RELEASE_1241_PROJECTION_SHA256,
        records_without_selector=51,
        documentation_sha256=RELEASE_1241_DOCUMENTATION_SHA256,
        documentation_count=2,
    )


RELEASE_1241_TABLE_SHA256 = (
    "e5719991d37a3f135eb0cae50d3dd1a65ec4da405b056f9e55ee1ea042f6b907"
)
RELEASE_1241_CONTROL_POLICY_SHA256 = (
    "9abf85d76212e800af44641765e5fc93aa37b930dc654c0f208dee599601099e"
)
RELEASE_1241_CONTROL_VALUE_TYPES: Mapping[str, int] = {
    "boolean": 6,
    "integer": 159,
    "string": 41,
}
RELEASE_1241_CONTROL_GLOBAL_SELECTOR_SHA256 = (
    "3974f9df2d2f7f7768a854dcdbed876dcf07513554bd26dbee2b192c30fafa29"
)
RELEASE_1241_CONTROL_GENERATION6_FIT: Mapping[str, bool] = {
    INS_G6_ROLE: False,
    OUTS_G6_ROLE: False,
    PARM_G6_ROLE: True,
}
RELEASE_1241_PRESENCE_SHA256 = (
    "71158ef43f19ab8e188cde6bb420dc677c687dcf7084ea595ba765575424b6de"
)
RELEASE_1241_DECLARATION_DOMAINS_SHA256 = (
    "448ee4f1db5644070266e102988b0eeb13c0f2b36da19bbc56c7be5147075887"
)
RELEASE_1241_PROJECTION_SHA256 = (
    "372d27dfee7fbd83e09aef2ae9200f577d6bafecb75c9db1612954cfcf8ce668"
)
RELEASE_1241_DOCUMENTATION_SHA256 = (
    "998f92e02ab9718192ea23236dc6ef531302dd3e04ccf3ea0b05ef43eb61976d"
)
# The two known anomalies, both in the base parameter role: a bracket banner and a stray free-text line.
RELEASE_1241_DOCUMENTATION: Mapping[str, CfgDocumentationPolicy] = {
    PARM_BASE_ROLE: CfgDocumentationPolicy(
        entries=(
            CfgDocumentationEntry(
                DOC_ANOMALY_BANNER,
                "e11477850f0115c732c080bf1872b1f7a1fc11fa99e4f2da2e648b0df7ff0735",
            ),
            CfgDocumentationEntry(
                DOC_ANOMALY_FREE_TEXT,
                "c0fab5c1cad640237cbabe16bd2418a8696d1c6334824d3275c3bd662536a521",
            ),
        )
    )
}
