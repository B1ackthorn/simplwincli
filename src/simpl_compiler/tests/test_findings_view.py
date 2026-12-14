from __future__ import annotations

import pickle

import pytest

from simpl_compiler.closure import ClosureIssue
from simpl_compiler.native import Finding, _FindingsView, _map_closure_issue


ISSUE_A = ClosureIssue("unclassified_field", "detail-a", 0, "Sm", "Mystery")
ISSUE_B = ClosureIssue("duplicate_field", "detail-b", 1, "Sg", "Nm")
ISSUE_C = ClosureIssue("unclassified_field", "detail-a", 0, "Sm", "Mystery")
NATIVE_X = Finding("unsupported_smc", "detail-x", symbol_handle=7, smc=99)
NATIVE_Y = Finding("missing_signal", "detail-y", signal_handle=3)
NATIVE_Z = Finding("unsupported_smc", "detail-x", symbol_handle=7, smc=99)


def _expected_tuple(
    closure_issues: tuple[ClosureIssue, ...], native: tuple[Finding, ...]
) -> tuple[Finding, ...]:
    return tuple(_map_closure_issue(issue) for issue in closure_issues) + native


def test_empty_view_has_zero_length_and_is_falsy() -> None:
    view = _FindingsView((), ())
    assert len(view) == 0
    assert not view
    assert tuple(view) == ()
    assert list(view) == []


def test_closure_only_view_maps_with_prefix_and_no_handles() -> None:
    view = _FindingsView((ISSUE_A, ISSUE_B), ())
    assert len(view) == 2
    assert bool(view)
    mapped = tuple(view)
    assert mapped == (
        Finding("whole_document_unclassified_field", "detail-a"),
        Finding("whole_document_duplicate_field", "detail-b"),
    )
    for finding in mapped:
        assert finding.symbol_handle is None
        assert finding.smc is None
        assert finding.signal_handle is None


def test_native_only_view_preserves_native_values_unchanged() -> None:
    view = _FindingsView((), (NATIVE_X, NATIVE_Y))
    assert tuple(view) == (NATIVE_X, NATIVE_Y)
    assert view[0] is NATIVE_X
    assert view[1] is NATIVE_Y


def test_mixed_view_orders_closure_findings_before_native() -> None:
    view = _FindingsView((ISSUE_A, ISSUE_B), (NATIVE_X, NATIVE_Y))
    assert len(view) == 4
    assert tuple(view) == _expected_tuple((ISSUE_A, ISSUE_B), (NATIVE_X, NATIVE_Y))
    assert view[0].code == "whole_document_unclassified_field"
    assert view[1].code == "whole_document_duplicate_field"
    assert view[2] is NATIVE_X
    assert view[3] is NATIVE_Y


def test_duplicate_equal_values_are_counted_and_indexed_like_a_tuple() -> None:
    view = _FindingsView((ISSUE_A, ISSUE_C), (NATIVE_X, NATIVE_Z))
    expected = _expected_tuple((ISSUE_A, ISSUE_C), (NATIVE_X, NATIVE_Z))
    assert view.count(expected[0]) == expected.count(expected[0])
    assert view.count(NATIVE_X) == expected.count(NATIVE_X)
    assert view.index(expected[0]) == expected.index(expected[0])
    assert view.index(NATIVE_X) == expected.index(NATIVE_X)


def test_index_start_stop_coercion_and_errors_match_tuple() -> None:
    view = _FindingsView((ISSUE_A, ISSUE_C), (NATIVE_X, NATIVE_Z))
    expected = _expected_tuple((ISSUE_A, ISSUE_C), (NATIVE_X, NATIVE_Z))
    assert view.index(NATIVE_X, -2) == expected.index(NATIVE_X, -2)
    assert view.index(expected[0], -100, 1) == expected.index(expected[0], -100, 1)
    with pytest.raises(TypeError):
        view.index(expected[0], None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        expected.index(expected[0], None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"tuple\.index\(x\): x not in tuple"):
        view.index(Finding("absent", "absent"))


@pytest.mark.parametrize("position", (0, 1, 2, 3, -1, -2, -3, -4))
def test_positive_and_negative_indices_match_tuple_semantics(position: int) -> None:
    closure_issues = (ISSUE_A, ISSUE_B)
    native = (NATIVE_X, NATIVE_Y)
    view = _FindingsView(closure_issues, native)
    expected = _expected_tuple(closure_issues, native)
    assert view[position] == expected[position]


@pytest.mark.parametrize("position", (4, -5, 100, -100))
def test_out_of_range_index_raises_index_error(position: int) -> None:
    view = _FindingsView((ISSUE_A, ISSUE_B), (NATIVE_X, NATIVE_Y))
    with pytest.raises(IndexError):
        view[position]


def test_non_integer_non_slice_index_raises_type_error() -> None:
    view = _FindingsView((ISSUE_A,), (NATIVE_X,))
    with pytest.raises(TypeError):
        view["nope"]  # type: ignore[index]


def test_index_protocol_object_matches_tuple_semantics() -> None:
    class Indexable:
        def __index__(self) -> int:
            return -1

    view = _FindingsView((ISSUE_A,), (NATIVE_X,))
    expected = _expected_tuple((ISSUE_A,), (NATIVE_X,))
    index = Indexable()
    assert view[index] is expected[index]  # type: ignore[index]


@pytest.mark.parametrize(
    "sliced",
    (
        slice(None, None, None),
        slice(0, 0),
        slice(1, 3),
        slice(None, 2),
        slice(2, None),
        slice(None, None, -1),
        slice(None, None, 2),
        slice(-3, None),
        slice(None, -1),
        slice(10, 20),
        slice(-100, 100),
        slice(3, 1),
        slice(3, 1, -1),
    ),
)
def test_every_slice_shape_matches_tuple_and_returns_a_plain_tuple(
    sliced: slice,
) -> None:
    closure_issues = (ISSUE_A, ISSUE_B)
    native = (NATIVE_X, NATIVE_Y)
    view = _FindingsView(closure_issues, native)
    expected = _expected_tuple(closure_issues, native)
    result = view[sliced]
    assert type(result) is tuple
    assert result == expected[sliced]


def test_zero_slice_step_raises_like_a_tuple() -> None:
    view = _FindingsView((ISSUE_A,), (NATIVE_X,))
    with pytest.raises(ValueError, match="slice step cannot be zero"):
        _ = view[::0]


def test_slices_materialize_only_the_selected_elements(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[ClosureIssue] = []
    view = _FindingsView((ISSUE_A, ISSUE_B, ISSUE_C), (NATIVE_X,))

    def _tracking_map(issue: ClosureIssue) -> Finding:
        calls.append(issue)
        return _map_closure_issue(issue)

    monkeypatch.setattr("simpl_compiler.native._map_closure_issue", _tracking_map)
    result = view[0:1]
    assert result == (Finding("whole_document_unclassified_field", "detail-a"),)
    assert calls == [ISSUE_A]


def test_equality_holds_with_tuple_in_both_directions() -> None:
    closure_issues = (ISSUE_A,)
    native = (NATIVE_X,)
    view = _FindingsView(closure_issues, native)
    expected = _expected_tuple(closure_issues, native)
    assert view == expected
    assert expected == view


def test_equality_holds_between_two_equivalent_views() -> None:
    closure_issues = (ISSUE_A, ISSUE_B)
    native = (NATIVE_X,)
    left = _FindingsView(closure_issues, native)
    right = _FindingsView(closure_issues, native)
    assert left == right
    assert not (left != right)


def test_view_remains_unequal_to_a_list_like_the_old_tuple() -> None:
    closure_issues = (ISSUE_A,)
    native = (NATIVE_X,)
    view = _FindingsView(closure_issues, native)
    expected_list = list(_expected_tuple(closure_issues, native))
    assert view != expected_list
    assert expected_list != view
    assert not (view == expected_list)


def test_hash_matches_uncached_tuple_hash_and_is_recomputed_each_call() -> None:
    closure_issues = (ISSUE_A, ISSUE_B)
    native = (NATIVE_X,)
    view = _FindingsView(closure_issues, native)
    expected = _expected_tuple(closure_issues, native)
    assert hash(view) == hash(expected)
    assert hash(view) == hash(view)


def test_repr_is_bounded_and_names_the_private_view() -> None:
    view = _FindingsView((ISSUE_A, ISSUE_B, ISSUE_C), (NATIVE_X,))
    text = repr(view)
    assert "_FindingsView" in text
    assert "closure_issues=3" in text
    assert "native=1" in text
    assert "detail-a" not in text


def test_pickle_round_trips_from_component_tuples() -> None:
    closure_issues = (ISSUE_A, ISSUE_B)
    native = (NATIVE_X, NATIVE_Y)
    view = _FindingsView(closure_issues, native)
    restored = pickle.loads(pickle.dumps(view))
    assert isinstance(restored, _FindingsView)
    assert restored == view
    assert restored._closure_issues == closure_issues
    assert restored._native == native


def test_repeated_iteration_and_access_do_not_cache_mapped_findings() -> None:
    view = _FindingsView((ISSUE_A,), ())
    first = view[0]
    second = view[0]
    assert first == second
    assert first is not second
    assert list(view) == list(view)


def test_source_tuples_are_referenced_not_copied() -> None:
    closure_issues = (ISSUE_A, ISSUE_B)
    native = (NATIVE_X,)
    view = _FindingsView(closure_issues, native)
    assert view._closure_issues is closure_issues
    assert view._native is native


@pytest.mark.parametrize("attribute", ("_closure_issues", "_native"))
def test_component_slots_cannot_be_reassigned_or_deleted(attribute: str) -> None:
    view = _FindingsView((ISSUE_A,), (NATIVE_X,))
    with pytest.raises(AttributeError, match="immutable"):
        setattr(view, attribute, ())
    with pytest.raises(AttributeError, match="immutable"):
        delattr(view, attribute)
