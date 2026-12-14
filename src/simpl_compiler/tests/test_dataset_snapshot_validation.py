from __future__ import annotations

import pytest

from simpl_compiler.dataset.cfg import CfgDocumentationPolicy
from simpl_compiler.dataset.snapshot_validation import (
    RELEASE_1241_COMPILER_KEYS,
    RELEASE_1241_CONTROL_GENERATION6_FIT,
    RELEASE_1241_DOCUMENTATION,
    RELEASE_1241_LOOP_CONTEXT,
    RELEASE_1241_SPECIALS,
    RELEASE_1241_TOTALS,
    RELEASE_1241_VOCABULARY,
    S1_SELECTOR_FIELDS,
    E1Error,
    ReleaseProfile,
    compiler_isolation,
)
from simpl_compiler.dataset.method_lang import (
    BARE_NAME_CLASS,
    CALL_HEAD_CLASS,
    DIRECTIVE_CLASS,
    MODE_CLASS,
    QUALIFIER_CLASS,
    TARGET_CLASS,
)
from simpl_compiler.dataset.selectors import (
    OUT_OF_RANGE_SPECIAL,
    ZERO_SENTINEL,
)
from simpl_compiler.dataset.snapshot import PARM_BASE_ROLE


def test_pinned_release_profile_reconciles_the_review_anchors() -> None:
    assert RELEASE_1241_TOTALS["methods"] == 2_173
    assert RELEASE_1241_TOTALS["statements"] == 17_944
    assert RELEASE_1241_TOTALS["directives"] == 1_999
    assert RELEASE_1241_TOTALS["empty_methods"] == 8
    assert RELEASE_1241_TOTALS["qualifiers"] == 1_699
    assert RELEASE_1241_TOTALS["max_expression_depth"] == 2

    classes = RELEASE_1241_VOCABULARY.classes
    assert classes[CALL_HEAD_CLASS].distinct == 19
    assert classes[BARE_NAME_CLASS].distinct == 28
    assert classes[QUALIFIER_CLASS].distinct == 3
    assert classes[DIRECTIVE_CLASS].distinct == 4
    # Six targets plus five insertion modes.
    assert classes[TARGET_CLASS].distinct + classes[MODE_CLASS].distinct == 11
    assert RELEASE_1241_VOCABULARY.token_memberships == 65
    assert RELEASE_1241_VOCABULARY.loop_index_uses == 127
    assert len(RELEASE_1241_VOCABULARY.operator_kinds) == 5

    assert RELEASE_1241_SPECIALS.zero_sentinel_occurrences == 40
    assert RELEASE_1241_SPECIALS.out_of_range_occurrences == 24
    assert RELEASE_1241_SPECIALS.distinct_out_of_range_values == 11
    parameter_base = [
        entry for entry in RELEASE_1241_SPECIALS.entries if entry.field == "parameter-base"
    ]
    assert sum(entry.occurrences for entry in parameter_base) == 12
    assert all(entry.disposition == OUT_OF_RANGE_SPECIAL for entry in parameter_base)
    parameter_g5 = [
        entry for entry in RELEASE_1241_SPECIALS.entries if entry.field == "parameter-g5"
    ]
    assert [entry.occurrences for entry in parameter_g5] == [34]
    assert all(entry.disposition == ZERO_SENTINEL for entry in parameter_g5)


def test_control_generation6_structural_fit_is_pinned_exactly() -> None:
    assert RELEASE_1241_CONTROL_GENERATION6_FIT == {
        "ins-g6": False,
        "outs-g6": False,
        "parm-g6": True,
    }


def test_the_two_documentation_anomalies_are_pinned_to_one_role() -> None:
    assert set(RELEASE_1241_DOCUMENTATION) == {PARM_BASE_ROLE}
    entries = RELEASE_1241_DOCUMENTATION[PARM_BASE_ROLE].entries
    assert len(entries) == 2
    assert {entry.kind for entry in entries} == {"bracket-banner", "free-text"}
    assert all(len(entry.sha256) == 64 for entry in entries)


def test_s1_selector_subset_is_the_six_existing_columns() -> None:
    assert len(S1_SELECTOR_FIELDS) == 6
    assert set(S1_SELECTOR_FIELDS) == {
        "opcode-base",
        "opcode-g5",
        "opcode-g6",
        "parameter-base",
        "parameter-g5",
        "parameter-g6",
    }


def test_compiler_isolation_check_reports_no_offender() -> None:
    import simpl_compiler.native  # noqa: F401  (imported to be inspected)

    isolation = compiler_isolation()
    assert isolation["isolated"] is True
    assert isolation["offenders"] == []


def test_profile_lookup_failures_are_explicit() -> None:
    profile = ReleaseProfile(
        release="0",
        snapshot_id="x",
        snapshot_version="1",
        snapshot_sha256="a" * 64,
        roles=(),
        vocabulary=RELEASE_1241_VOCABULARY,
        loop_context=RELEASE_1241_LOOP_CONTEXT,
        compiler_keys=RELEASE_1241_COMPILER_KEYS,
        specials=RELEASE_1241_SPECIALS,
        documentation={},
        totals={},
        table_sha256="a" * 64,
        control_policy_sha256="a" * 64,
        control_value_types={},
        control_global_selector_count=6,
        control_global_selector_sha256="a" * 64,
        control_generation6_structural_fit={},
        control_target_generation_unresolved=True,
        presence_combinations=0,
        s1_presence_combinations=0,
        presence_sha256="a" * 64,
        declaration_domains_sha256="a" * 64,
        projection_sha256="a" * 64,
        records_without_selector=0,
        documentation_sha256="a" * 64,
        documentation_count=0,
    )
    with pytest.raises(E1Error, match="pins no role"):
        profile.role("symlib")
    assert profile.policy("symlib") == CfgDocumentationPolicy()
