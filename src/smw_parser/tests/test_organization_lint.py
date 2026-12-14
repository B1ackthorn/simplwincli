from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))

from smw_parser.lint_findings import Finding  # noqa: E402
from smw_parser.organization_lint import (  # noqa: E402
    DUPLICATE_SUBSYSTEM_LABEL_RULE,
    LARGE_JOB_MIN_SYMBOLS,
    LONG_FLAT_LIST_RULE,
    MAX_FINDINGS_PER_RULE,
    MAX_FLAT_LIST,
    ORGANIZATION_RULES,
    REPEATED_MODULE_COMMENT_RULE,
    ROOT_CLUTTER_MIN,
    ROOT_CLUTTER_RULE,
    TRUNCATED_RULE,
    UNNAMED_SUBSYSTEM_RULE,
    lint_organization,
)
from smw_parser.parse_smw import RawBlock, RawDocument  # noqa: E402

LOGIC = 4


class _Job:
    """A synthetic Logic tree. `link` picks whether children are tied to parents by PrH, by C slots, or both."""

    def __init__(self, link: str = "both") -> None:
        self.link = link
        self.symbols: list[dict] = []
        self.by_handle: dict[int, dict] = {}
        self._next = 100
        self._put(LOGIC, None, 156, "Logic", None, {})

    def _put(self, handle, parent, smc, name, comment, fields) -> int:
        symbol = {"H": handle, "SmC": smc, "Nm": name, "PrH": parent, "Cmn1": comment,
                  "fields": fields, "kids": []}
        self.symbols.append(symbol)
        self.by_handle[handle] = symbol
        if parent is not None:
            self.by_handle[parent]["kids"].append(handle)
        return handle

    def add(self, parent, smc, name, comment=None, **fields) -> int:
        handle = self._next
        self._next += 1
        return self._put(handle, parent, smc, name, comment, fields)

    def subsystem(self, parent, label=None) -> int:
        return self.add(parent, 156, "SUBSYSTEM", label)

    def gates(self, parent, count, name="AND", smc=1) -> list[int]:
        return [self.add(parent, smc, name) for _ in range(count)]

    def module(self, parent, name, comment=None, smc=155, **fields) -> int:
        return self.add(parent, smc, name, comment, **fields)

    def doc(self) -> RawDocument:
        lines = ["[", "ObjTp=Hd", "Version=1", "]"]
        for symbol in self.symbols:
            lines += ["[", "ObjTp=Sm", f"H={symbol['H']}", f"SmC={symbol['SmC']}", f"Nm={symbol['Nm']}"]
            if symbol["PrH"] is not None and self.link in ("both", "prh"):
                lines.append(f"PrH={symbol['PrH']}")
            if symbol["Cmn1"] is not None:
                lines.append(f"Cmn1={symbol['Cmn1']}")
            lines += [f"{key}={value}" for key, value in symbol["fields"].items()]
            if symbol["kids"] and self.link in ("both", "slots"):
                lines.append(f"mC={len(symbol['kids'])}")
                lines += [f"C{slot}={kid}" for slot, kid in enumerate(symbol["kids"], 1)]
            lines.append("]")
        return RawDocument.parse_bytes(("\n".join(lines) + "\n").encode("cp1252"))


def _raw(*blocks: list[str]) -> RawDocument:
    text = "".join("[\n" + "\n".join(fields) + "\n]\n" for fields in blocks)
    return RawDocument.parse_bytes(text.encode("cp1252"))


def _run(job: _Job) -> list[Finding]:
    return lint_organization(job.doc())


def _rules(findings: list[Finding]) -> list[str]:
    return [finding.rule for finding in findings]


def _sized_job(loose: int, others: int) -> _Job:
    job = _Job()
    job.gates(LOGIC, loose)
    for start in range(0, others, 20):
        area = job.subsystem(LOGIC, f"Area {start // 20}")
        job.gates(area, min(20, others - start))
    return job


def _busy_job() -> _Job:
    job = _Job()
    job.gates(LOGIC, ROOT_CLUTTER_MIN)
    job.gates(job.subsystem(LOGIC, "Big"), MAX_FLAT_LIST + 1)
    job.subsystem(LOGIC)
    job.subsystem(LOGIC, "Twin")
    job.subsystem(LOGIC, "twin")
    amps = job.subsystem(LOGIC, "Amps")
    for _ in range(2):
        job.module(amps, "Amp.umc")
    return job


def test_documented_thresholds():
    assert MAX_FLAT_LIST == 24
    assert ROOT_CLUTTER_MIN == 8


# --- clean documents ---------------------------------------------------------------------------


def test_documents_without_a_logic_root_report_nothing():
    assert lint_organization(RawDocument()) == []
    job = _Job()
    job.gates(job.subsystem(LOGIC, "Room"), 40)
    job.symbols[0]["Nm"] = "Elsewhere"
    assert _run(job) == []


def test_tiny_job_may_keep_its_logic_at_the_root():
    job = _Job()
    job.gates(LOGIC, 20)
    assert _run(job) == []
    job.gates(job.subsystem(LOGIC, "Spare"), 3)
    assert _run(job) == []


def test_stock_symbols_without_comments_are_quiet():
    job = _Job()
    room = job.subsystem(LOGIC, "Room")
    job.gates(room, 12, "AND", 1)
    job.gates(room, 12, "OR", 3)
    assert _run(job) == []


def test_organized_job_with_distinct_commented_modules_is_clean():
    job = _Job()
    for index in range(3):
        room = job.subsystem(LOGIC, f"Room {index}")
        job.gates(room, 10)
        for zone in ("Patio", "Bar", "Lobby"):
            job.module(room, "Zone Amp v1.0.umc", zone)
    assert _run(job) == []


def test_device_trees_and_device_bound_symbols_are_ignored():
    job = _Job()
    cards = job.add(None, 157, "Central Control Modules")
    for _ in range(40):
        job.add(cards, 6840, "Panel", "T-01")
    room = job.subsystem(LOGIC, "Room")
    for _ in range(30):
        job.add(room, 6840, "Panel", None, DvH="7")
    for _ in range(30):
        job.add(LOGIC, 6840, "Panel", None, DvH="8")
    assert _run(job) == []


def test_nothing_below_a_nonfolder_symbol_is_read():
    job = _Job()
    macro = job.module(job.subsystem(LOGIC, "Room"), "Helper.umc", "Helper")
    job.gates(macro, 40)
    assert _run(job) == []


# --- root clutter ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("loose", "others", "flagged"),
    [
        (ROOT_CLUTTER_MIN, LARGE_JOB_MIN_SYMBOLS - ROOT_CLUTTER_MIN, True),
        (ROOT_CLUTTER_MIN, LARGE_JOB_MIN_SYMBOLS - ROOT_CLUTTER_MIN - 1, False),
        (ROOT_CLUTTER_MIN - 1, 60, False),
        (60, 0, True),
        (LARGE_JOB_MIN_SYMBOLS - 1, 0, False),
    ],
)
def test_root_clutter_needs_enough_loose_symbols_in_a_large_job(loose, others, flagged):
    findings = _run(_sized_job(loose, others))
    assert _rules(findings) == ([ROOT_CLUTTER_RULE] if flagged else [])


def test_root_clutter_reports_counts_and_location():
    doc = _sized_job(9, 40).doc()
    (finding,) = lint_organization(doc)
    assert finding.severity == "WARN"
    assert finding.rule == ROOT_CLUTTER_RULE
    assert finding.obj_type == "Sm"
    assert finding.handle == str(LOGIC)
    assert doc.blocks[finding.block_index].get("H") == str(LOGIC)
    assert "9 loose symbols" in finding.message
    assert "49 symbols in 2 subsystems" in finding.message


# --- long flat lists ---------------------------------------------------------------------------


@pytest.mark.parametrize("link", ["both", "slots", "prh"])
def test_subsystem_with_a_long_flat_list_is_reported(link):
    job = _Job(link)
    big = job.subsystem(LOGIC, "Big")
    job.gates(big, MAX_FLAT_LIST + 1)
    (finding,) = _run(job)
    assert finding.rule == LONG_FLAT_LIST_RULE
    assert finding.severity == "WARN"
    assert finding.handle == str(big)
    assert f"lists {MAX_FLAT_LIST + 1} symbols" in finding.message
    assert "'Big'" in finding.message


def test_flat_list_at_the_limit_is_fine():
    job = _Job()
    job.gates(job.subsystem(LOGIC, "Big"), MAX_FLAT_LIST)
    assert _run(job) == []


def test_nested_subsystems_do_not_count_toward_a_flat_list():
    job = _Job()
    floor = job.subsystem(LOGIC, "Floor")
    job.gates(floor, 10)
    for name in ("A", "B", "C"):
        job.gates(job.subsystem(floor, name), 10)
    assert _run(job) == []


def test_long_flat_list_is_found_in_a_nested_subsystem():
    job = _Job()
    inner = LOGIC
    for name in ("Floor", "Zone", "Rack"):
        inner = job.subsystem(inner, name)
    job.gates(inner, MAX_FLAT_LIST + 5)
    (finding,) = _run(job)
    assert finding.handle == str(inner)
    assert "'Rack'" in finding.message


# --- subsystem labels --------------------------------------------------------------------------


def test_unlabeled_subsystems_are_reported_once_per_parent():
    job = _Job()
    blank = job.subsystem(LOGIC)
    template = job.subsystem(LOGIC, "SUBSYSTEM")
    spaces = job.subsystem(LOGIC, "   ")
    slash = job.subsystem(LOGIC, "\\")
    job.subsystem(LOGIC, "Lobby")
    (finding,) = _run(job)
    assert finding.rule == UNNAMED_SUBSYSTEM_RULE
    assert finding.severity == "WARN"
    assert finding.handle == str(blank)
    assert finding.message.startswith("4 subsystems have no label")
    assert f"H={blank}, {template}, {spaces}, {slash}" in finding.message


def test_template_name_is_not_a_label_but_a_renamed_container_is():
    job = _Job()
    job.add(LOGIC, 156, "Lobby Logic")
    for label in ("Alpha", "Beta"):
        job.subsystem(LOGIC, label)
    assert _run(job) == []


def test_sibling_labels_match_ignoring_case_and_spaces():
    job = _Job()
    first = job.subsystem(LOGIC, "Living Room")
    second = job.subsystem(LOGIC, "  living   ROOM ")
    third = job.subsystem(LOGIC, "LIVINGROOM")
    job.subsystem(LOGIC, "Kitchen")
    (finding,) = _run(job)
    assert finding.rule == DUPLICATE_SUBSYSTEM_LABEL_RULE
    assert finding.severity == "WARN"
    assert finding.handle == str(first)
    assert finding.message.startswith("3 sibling subsystems")
    assert f"H={first}, {second}, {third}" in finding.message
    assert "'Living Room'" in finding.message


def test_same_label_under_different_parents_is_fine():
    job = _Job()
    first = job.subsystem(LOGIC, "Floor 1")
    second = job.subsystem(LOGIC, "Floor 2")
    job.subsystem(first, "Lobby")
    job.subsystem(second, "Lobby")
    assert _run(job) == []


def test_blank_labels_are_unnamed_not_duplicates():
    job = _Job()
    job.subsystem(LOGIC)
    job.subsystem(LOGIC, " ")
    assert _rules(_run(job)) == [UNNAMED_SUBSYSTEM_RULE]


def test_long_labels_are_clipped_in_diagnostics():
    job = _Job()
    job.subsystem(LOGIC, "x" * 500)
    job.subsystem(LOGIC, "X" * 500)
    (finding,) = _run(job)
    assert finding.rule == DUPLICATE_SUBSYSTEM_LABEL_RULE
    assert "x" * 41 not in finding.message.lower()


def test_windows_1252_labels_are_shown_as_written():
    job = _Job()
    first = job.subsystem(LOGIC, "Bob’s Room")
    job.subsystem(LOGIC, "Bob’s Room")
    (finding,) = _run(job)
    assert finding.rule == DUPLICATE_SUBSYSTEM_LABEL_RULE
    assert finding.handle == str(first)
    assert "'Bob’s Room'" in finding.message


# --- repeated module instances -----------------------------------------------------------------


def test_repeated_module_without_comments_is_reported():
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    ids = [job.module(audio, "Volume Control v1.2.umc") for _ in range(3)]
    (finding,) = _run(job)
    assert finding.rule == REPEATED_MODULE_COMMENT_RULE
    assert finding.severity == "WARN"
    assert finding.handle == str(ids[0])
    assert "3 instances of module 'Volume Control v1.2.umc'" in finding.message
    assert "3 without a descriptive comment" in finding.message


def test_a_comment_that_repeats_the_filename_is_not_a_purpose():
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    name = "Volume Control v1.2.umc"
    ids = [
        job.module(audio, name, name),
        job.module(audio, name, "volume control"),
        job.module(audio, name, "Patio"),
    ]
    (finding,) = _run(job)
    assert "2 without a descriptive comment" in finding.message
    assert f"(H={ids[0]}, {ids[1]})" in finding.message
    assert "sharing" not in finding.message


def test_shared_comments_are_reported_but_distinct_ones_are_not():
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    first = job.module(audio, "Zone Amp.umc", "Patio")
    second = job.module(audio, "Zone Amp.umc", " patio ")
    job.module(audio, "Zone Amp.umc", "Bar")
    (finding,) = _run(job)
    assert finding.handle == str(first)
    assert f"2 sharing a comment (H={first}, {second})" in finding.message
    assert "without" not in finding.message


def test_numeric_or_punctuation_comments_are_not_descriptive():
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    job.module(audio, "Zone Amp.umc", "1")
    job.module(audio, "Zone Amp.umc", "---")
    (finding,) = _run(job)
    assert "2 without a descriptive comment" in finding.message


@pytest.mark.parametrize(
    ("name", "comment", "weak"),
    [
        ("Volume Control v1.2.umc", "Volume Control", True),
        ("Volume Control v1.2.umc", "volume_control_V1.2", True),
        ("Zone Amp 3.0.umc", "zone amp", True),
        ("Amp2.usp", "AMP", True),
        ("TV2.umc", "tv", True),
        ("TV2.umc", "T", False),
        ("Zone Amp.umc", "Zone", False),
    ],
)
def test_only_the_module_name_with_or_without_its_version_is_not_a_purpose(name, comment, weak):
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    restated = job.module(audio, name, comment)
    job.module(audio, name, "Patio")
    findings = _run(job)
    if weak:
        (finding,) = findings
        assert f"1 without a descriptive comment (H={restated})" in finding.message
    else:
        assert findings == []


def test_windows_1252_letters_keep_comments_distinct():
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    for zone in ("Zone Š", "Zone Ž", "Œ"):
        job.module(audio, "Zone Amp.umc", zone)
    assert _run(job) == []


def test_single_instances_and_split_scopes_are_quiet():
    job = _Job()
    room_a = job.subsystem(LOGIC, "A")
    room_b = job.subsystem(LOGIC, "B")
    job.module(room_a, "Amp.umc")
    job.module(room_b, "Amp.umc")
    job.module(room_a, "Mixer.umc")
    assert _run(job) == []


def test_simpl_plus_instances_are_checked_like_user_macros():
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    for _ in range(2):
        job.module(audio, "Matrix v2.usp", smc=103)
    (finding,) = _run(job)
    assert finding.rule == REPEATED_MODULE_COMMENT_RULE


# --- malformed documents -----------------------------------------------------------------------


def test_cycles_and_back_edges_terminate():
    doc = _raw(
        ["ObjTp=Sm", "H=4", "SmC=156", "Nm=Logic", "mC=2", "C1=10", "C2=11"],
        ["ObjTp=Sm", "H=10", "SmC=156", "Nm=SUBSYSTEM", "Cmn1=Lobby", "PrH=4", "mC=2", "C1=4", "C2=10"],
        ["ObjTp=Sm", "H=11", "SmC=156", "Nm=SUBSYSTEM", "Cmn1=lobby", "PrH=4", "mC=1", "C1=11"],
        ["ObjTp=Sm", "H=20", "SmC=156", "Nm=SUBSYSTEM", "Cmn1=Ring", "PrH=21", "mC=1", "C1=21"],
        ["ObjTp=Sm", "H=21", "SmC=156", "Nm=SUBSYSTEM", "Cmn1=Ring", "PrH=20", "mC=1", "C1=20"],
    )
    findings = lint_organization(doc)
    assert _rules(findings) == [DUPLICATE_SUBSYSTEM_LABEL_RULE]
    assert findings[0].handle == "10"


def test_unusable_handles_and_counts_are_skipped():
    doc = _raw(
        ["ObjTp=Sm", "H=4", "SmC=156", "Nm=Logic", "mC=3", "C1=abc", "C2=99999999999999999999",
         "C3=-5", "C12345678901234=7"],
        ["ObjTp=Sm", "H=oops", "SmC=156", "Nm=SUBSYSTEM"],
        ["ObjTp=Sm", "SmC=156", "Nm=SUBSYSTEM", "PrH=4"],
        ["ObjTp=Sm", "H=5", "SmC=zzz", "PrH=99999999999999999999999999"],
        ["ObjTp=Sm", "H=6", "PrH=6", "SmC=156", "Nm=SUBSYSTEM", "mC=1", "C1=6"],
        ["ObjTp=Sg", "H=4", "Nm=NotASymbol"],
    )
    assert lint_organization(doc) == []


def test_hand_built_blocks_with_malformed_pairs_are_skipped():
    doc = RawDocument(blocks=[
        RawBlock([("ObjTp", "Sm"), ("H", None), ("SmC", 156)]),
        RawBlock([("ObjTp", "Sm"), ("oops",)]),
        RawBlock([("ObjTp", "Sm"), (1, 2)]),
        RawBlock([("ObjTp", "Sm"), ("H", "4"), ("SmC", "156"), ("Nm", "Logic")]),
    ])
    assert lint_organization(doc) == []


def test_deep_nesting_does_not_recurse():
    job = _Job()
    parent = LOGIC
    for depth in range(2000):
        parent = job.subsystem(parent, f"Level {depth}")
    job.gates(parent, MAX_FLAT_LIST + 6)
    (finding,) = _run(job)
    assert finding.rule == LONG_FLAT_LIST_RULE
    assert finding.handle == str(parent)


# --- bounded and safe output -------------------------------------------------------------------


def test_output_is_capped_per_rule_with_a_truncation_notice():
    job = _Job()
    rooms = []
    for index in range(MAX_FINDINGS_PER_RULE + 30):
        rooms.append(job.subsystem(LOGIC, f"Room {index}"))
        job.gates(rooms[-1], MAX_FLAT_LIST + 1 + index % 5)
    findings = _run(job)
    assert len(findings) == MAX_FINDINGS_PER_RULE + 1
    *warnings, notice = findings
    assert {finding.rule for finding in warnings} == {LONG_FLAT_LIST_RULE}
    assert notice.rule == TRUNCATED_RULE
    assert notice.severity == "INFO"
    assert f"{LONG_FLAT_LIST_RULE}=30" in notice.message
    counts = [int(finding.message.split(" lists ")[1].split()[0]) for finding in warnings]
    assert counts == sorted(counts, reverse=True)
    assert counts[0] == MAX_FLAT_LIST + 5
    largest_first = [room for extra in (4, 3, 2, 1, 0) for index, room in enumerate(rooms) if index % 5 == extra]
    assert [finding.handle for finding in warnings] == [str(room) for room in largest_first[:MAX_FINDINGS_PER_RULE]]


def test_truncation_notice_counts_the_omitted_warnings_of_each_rule():
    job = _Job()
    extra = 7
    for index in range(MAX_FINDINGS_PER_RULE + extra):
        room = job.subsystem(LOGIC, f"Room {index}")
        job.subsystem(room)
        for _ in range(2):
            job.module(room, "Amp.umc")
    *warnings, notice = _run(job)
    assert _rules(warnings) == (
        [UNNAMED_SUBSYSTEM_RULE] * MAX_FINDINGS_PER_RULE
        + [REPEATED_MODULE_COMMENT_RULE] * MAX_FINDINGS_PER_RULE
    )
    assert notice.rule == TRUNCATED_RULE
    assert notice.handle == str(LOGIC)
    assert notice.message.endswith(
        f"Omitted counts by rule are {UNNAMED_SUBSYSTEM_RULE}={extra}, {REPEATED_MODULE_COMMENT_RULE}={extra}"
    )


def test_long_module_names_are_clipped_in_diagnostics():
    job = _Job()
    rack = job.subsystem(LOGIC, "y" * 500)
    for _ in range(2):
        job.module(rack, "m" * 500 + ".umc")
    (finding,) = _run(job)
    assert finding.rule == REPEATED_MODULE_COMMENT_RULE
    assert "m" * 41 not in finding.message
    assert "y" * 41 not in finding.message
    assert len(finding.message) < 300


def test_many_siblings_collapse_into_one_finding_per_rule():
    job = _Job()
    for _ in range(500):
        job.subsystem(LOGIC)
    for _ in range(500):
        job.subsystem(LOGIC, "Same")
    unnamed, duplicate = _run(job)
    assert unnamed.rule == UNNAMED_SUBSYSTEM_RULE
    assert unnamed.message.startswith("500 subsystems have no label")
    assert "(+492 more)" in unnamed.message
    assert duplicate.rule == DUPLICATE_SUBSYSTEM_LABEL_RULE
    assert duplicate.message.startswith("500 sibling subsystems")
    assert max(len(unnamed.message), len(duplicate.message)) < 300


def test_diagnostics_carry_no_parameters_or_comment_text():
    job = _Job()
    audio = job.subsystem(LOGIC, "Audio")
    for _ in range(3):
        job.module(audio, "Zone Amp.umc", "hunter2-note", P1="hunter2", P2="top-secret-token")
    findings = _run(job)
    assert _rules(findings) == [REPEATED_MODULE_COMMENT_RULE]
    text = " ".join(finding.message for finding in findings)
    assert "hunter2" not in text
    assert "top-secret-token" not in text


def test_findings_follow_the_shared_contract_in_stable_rule_order():
    doc = _busy_job().doc()
    findings = lint_organization(doc)
    assert _rules(findings) == [
        ROOT_CLUTTER_RULE,
        LONG_FLAT_LIST_RULE,
        UNNAMED_SUBSYSTEM_RULE,
        DUPLICATE_SUBSYSTEM_LABEL_RULE,
        REPEATED_MODULE_COMMENT_RULE,
    ]
    for finding in findings:
        assert isinstance(finding, Finding)
        assert finding.severity in {"WARN", "INFO"}
        assert finding.rule in ORGANIZATION_RULES
        assert finding.rule.startswith("organization.")
        assert finding.obj_type == "Sm"
        assert doc.blocks[finding.block_index].get("H") == finding.handle


def test_lint_is_read_only_and_deterministic():
    doc = _busy_job().doc()
    before = doc.to_bytes()
    first = lint_organization(doc)
    assert lint_organization(doc) == first
    assert doc.to_bytes() == before
