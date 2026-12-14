from __future__ import annotations

import glob
import json
from pathlib import Path
import tomllib
import zipfile

import pytest

from simplwin_controller import ControllerConfig, SimplWinController
from smw_parser.pin_names import PinNameResolver
from smw_parser.tests import test_pin_wiring_lint as pw
from smw_parser.tests import test_splus_interface_lint as si
from smw_parser.parse_smw import Program, SmwFramingError
from smw_parser.render_smw import Renderer
from smw_parser.semantic_ir import SemanticProgramIR
from smw_parser.trace_semantic import trace_semantic_program


pytestmark = pytest.mark.usefixtures("memoized_smw_analysis")

ROOT = Path(__file__).resolve().parents[3]


def _controller() -> SimplWinController:
    return SimplWinController(ControllerConfig(repo_root=ROOT))


def test_readonly_inspection_capabilities_are_local_controller_routes() -> None:
    controller = _controller()
    for capability_id in (
        "program.parse",
        "program.render",
        "program.lint",
        "program.trace",
        "model.device_endpoints",
        "signal.resolve",
    ):
        route = controller.describe_route(capability_id)
        assert route.dispatch == "local-adapter"
        assert route.local_adapter is True




def _lint_fixture(tmp_path: Path, *symbols: list[str]) -> tuple[dict, str]:
    selector = pw._write_library(tmp_path / "library")
    program = tmp_path / "Program.smw"
    program.write_text(pw._program(*symbols))
    return selector, str(program)


def _incomplete_buffer() -> list[str]:
    return pw._buffer(20, n1i=1, n1o=1, inputs={1: 100}, outputs={1: 101})


def _complete_buffer() -> list[str]:
    return pw._buffer(20, n1i=3, n1o=2, inputs={1: 100, 2: 101, 3: 102},
                      outputs={1: 103, 2: 100})


def test_lint_leaves_symbol_pin_wiring_unchecked_without_a_library(
    tmp_path: Path,
) -> None:
    _selector, program = _lint_fixture(tmp_path, _incomplete_buffer())
    linted = _controller().execute("program.lint", {"path": program})
    assert linted.success is True
    assert "symbol_pin_wiring" not in linted.data["provenance"]
    assert not any(
        item["rule"] == "sm.pin_declared_unwired" for item in linted.data["findings"]
    )


def test_lint_requires_the_symbol_library_and_its_search_roots_together(
    tmp_path: Path,
) -> None:
    selector, program = _lint_fixture(tmp_path, _incomplete_buffer())
    only_library = _controller().execute(
        "program.lint", {"path": program, "symbol_library": selector}
    )
    assert only_library.success is False
    assert only_library.result_kind == "invalid_input"
    assert "supplied together" in only_library.reason

    only_roots = _controller().execute(
        "program.lint",
        {"path": program, "symbol_library_search_roots": [str(tmp_path / "library")]},
    )
    assert only_roots.success is False
    assert only_roots.result_kind == "invalid_input"


def test_lint_reports_the_field_failure_shape_through_the_controller(
    tmp_path: Path,
) -> None:
    selector, program = _lint_fixture(tmp_path, _incomplete_buffer())
    linted = _controller().execute(
        "program.lint",
        {
            "path": program,
            "symbol_library": selector,
            "symbol_library_search_roots": [str(tmp_path / "library")],
        },
    )
    assert linted.success is False
    assert linted.result_kind == "structural_lint_failed"
    unwired = [
        item
        for item in linted.data["findings"]
        if item["rule"] == "sm.pin_declared_unwired"
    ]
    assert len(unwired) == 1
    assert unwired[0]["handle"] == "20"
    assert "O1" in unwired[0]["message"] and "I2" in unwired[0]["message"]
    provenance = linted.data["provenance"]["symbol_pin_wiring"]
    assert provenance["schema_version"] == "simplwin.lint-symbol-pin-wiring/v1"
    assert provenance["rules"] == ["sm.pin_declared_unwired"]
    assert provenance["library_release"] == pw.RELEASE
    assert provenance["library"]["declared_release"] == pw.RELEASE
    assert provenance["library"]["enumerated"]["sha256"]
    assert provenance["library"]["compact"]["sha256"]
    assert any(
        item["rule"] == "stats.symbol_pin_wiring" for item in linted.data["findings"]
    )


def test_lint_accuses_neither_a_complete_slot_nor_an_ineligible_symbol(
    tmp_path: Path,
) -> None:
    selector, program = _lint_fixture(
        tmp_path,
        _complete_buffer(),
        ["ObjTp=Sm", "H=30", f"SmC={pw.FIXED_GATE}", "ObjVer=1", "PrH=1", "CF=2",
         "n1I=1", "n1O=1", "mI=1", "mO=1", "tO=1", "O1=100"],
        ["ObjTp=Sm", "H=33", f"SmC={pw.MACRO}", "ObjVer=1", "PrH=1", "CF=2",
         "n1I=40", "n1O=40", "mI=40", "I3=100", "mO=40", "tO=40", "O7=101"],
        ["ObjTp=Sm", "H=34", f"SmC={pw.PANEL}", "ObjVer=1", "PrH=1", "CF=2",
         "n1I=499", "n1O=499", "mI=499", "I1=100", "mO=499", "tO=499", "O1=101"],
    )
    linted = _controller().execute(
        "program.lint",
        {
            "path": program,
            "symbol_library": selector,
            "symbol_library_search_roots": [str(tmp_path / "library")],
        },
    )
    assert linted.success is True
    assert not any(
        item["rule"] == "sm.pin_declared_unwired" for item in linted.data["findings"]
    )
    assert "symbol_pin_wiring" in linted.data["provenance"]


def test_lint_refuses_an_unresolvable_symbol_library(tmp_path: Path) -> None:
    selector, program = _lint_fixture(tmp_path, _incomplete_buffer())
    linted = _controller().execute(
        "program.lint",
        {
            "path": program,
            "symbol_library": selector,
            "symbol_library_search_roots": [str(tmp_path / "absent")],
        },
    )
    assert linted.success is False
    assert linted.result_kind == "invalid_input"
    assert "symbol_library" in linted.reason




def _splus_lint_fixture(tmp_path: Path, fields: dict) -> tuple[str, list[str]]:
    si._write_pair(tmp_path / "install")
    lock = si._write_lock(tmp_path, si._lock())
    program = tmp_path / "Program.smw"
    program.write_text("[\nObjTp=Hd\nVersion=1\n]\n" + si._sm(101, fields))
    return str(lock), [str(tmp_path / "install")]


def test_lint_requires_the_managed_lock_and_its_search_roots_together(
    tmp_path: Path,
) -> None:
    lock, roots = _splus_lint_fixture(tmp_path, si._CLEAN)
    program = str(tmp_path / "Program.smw")

    only_lock = _controller().execute(
        "program.lint", {"path": program, "splus_managed_lock": lock}
    )
    assert only_lock.success is False
    assert only_lock.result_kind == "invalid_input"
    assert "supplied together" in only_lock.reason

    only_roots = _controller().execute(
        "program.lint",
        {"path": program, "splus_interface_search_roots": roots},
    )
    assert only_roots.success is False
    assert only_roots.result_kind == "invalid_input"


def test_lint_reports_the_splus_extent_defect_through_the_controller(
    tmp_path: Path,
) -> None:
    lock, roots = _splus_lint_fixture(tmp_path, si._DEFECT)
    program = str(tmp_path / "Program.smw")

    linted = _controller().execute(
        "program.lint",
        {
            "path": program,
            "splus_managed_lock": lock,
            "splus_interface_search_roots": roots,
        },
    )
    assert linted.success is False
    assert linted.result_kind == "structural_lint_failed"
    rules = {item["rule"] for item in linted.data["findings"]}
    assert "sm.splus_extent_field_unmodeled" in rules
    assert "sm.splus_extent_not_closed" in rules
    assert "sm.splus_list_extent_out_of_range" in rules
    provenance = linted.data["provenance"]["splus_interface"]
    assert provenance["schema_version"] == "simplwin.lint-splus-interface/v1"
    assert provenance["managed_lock"] == lock
    assert provenance["entrypoint_sha256"]


def test_lint_leaves_the_corrected_twin_clean_through_the_controller(
    tmp_path: Path,
) -> None:
    lock, roots = _splus_lint_fixture(tmp_path, si._CLEAN)
    program = str(tmp_path / "Program.smw")

    linted = _controller().execute(
        "program.lint",
        {
            "path": program,
            "splus_managed_lock": lock,
            "splus_interface_search_roots": roots,
        },
    )
    assert linted.success is True
    assert not any(
        item["rule"].startswith("sm.splus_extent") for item in linted.data["findings"]
    )
    assert "splus_interface" in linted.data["provenance"]


def test_lint_splus_interface_route_matches_the_cli(tmp_path: Path, capsys) -> None:
    from smw_parser.lint_smw import main as lint_main

    lock, roots = _splus_lint_fixture(tmp_path, si._DEFECT)
    program = str(tmp_path / "Program.smw")

    linted = _controller().execute(
        "program.lint",
        {
            "path": program,
            "splus_managed_lock": lock,
            "splus_interface_search_roots": roots,
        },
    )
    controller_findings = [
        (item["severity"], item["rule"], item["message"])
        for item in linted.data["findings"]
        if item["rule"].startswith("sm.splus") or item["rule"] == "stats.splus_interface"
    ]

    argv = ["--json", program, "--managed-lock", lock]
    for root in roots:
        argv += ["--interface-search-root", root]
    lint_main(argv)
    cli_output = json.loads(capsys.readouterr().out)
    cli_findings = [
        (item["severity"], item["rule"], item["message"])
        for item in cli_output
        if item["rule"].startswith("sm.splus") or item["rule"] == "stats.splus_interface"
    ]
    assert controller_findings == cli_findings


def test_lint_tier_a_runs_without_any_splus_field(tmp_path: Path) -> None:
    program = tmp_path / "Program.smw"
    program.write_text("[\nObjTp=Hd\nVersion=1\n]\n" + si._sm(101, si._DEFECT))

    linted = _controller().execute("program.lint", {"path": str(program)})

    assert linted.success is False
    rules = {item["rule"] for item in linted.data["findings"]}
    assert "sm.splus_extent_field_unmodeled" in rules
    assert "sm.splus_list_extent_out_of_range" not in rules
    provenance = linted.data["provenance"]["splus_interface"]
    assert provenance["managed_lock"] is None
    assert provenance["managed_lock_sha256"] is None
    assert provenance["interface_authority"] == "pairing-only"
    assert provenance["rules"] == [
        "sm.splus_extent_field_unmodeled",
        "sm.splus_extent_not_closed",
        "sm.splus_extent_field_malformed",
        "sm.splus_list_extent_out_of_range",
        "sm.splus_pin_type_mismatch",
    ]


def test_lint_splus_interface_authority_defaults_to_warn_and_can_be_elevated(
    tmp_path: Path,
) -> None:
    lock, roots = _splus_lint_fixture(tmp_path, si._DEFECT)
    program = str(tmp_path / "Program.smw")

    default = _controller().execute(
        "program.lint",
        {
            "path": program,
            "splus_managed_lock": lock,
            "splus_interface_search_roots": roots,
        },
    )
    default_range_findings = [
        item
        for item in default.data["findings"]
        if item["rule"] == "sm.splus_list_extent_out_of_range"
    ]
    assert default_range_findings
    assert all(item["severity"] == "WARN" for item in default_range_findings)
    assert default.data["provenance"]["splus_interface"]["interface_authority"] == (
        "pairing-only"
    )
    assert default.data["provenance"]["splus_interface"]["managed_lock_sha256"]

    attested = _controller().execute(
        "program.lint",
        {
            "path": program,
            "splus_managed_lock": lock,
            "splus_interface_search_roots": roots,
            "splus_interface_authority": "operator-attested-authored",
        },
    )
    attested_range_findings = [
        item
        for item in attested.data["findings"]
        if item["rule"] == "sm.splus_list_extent_out_of_range"
    ]
    assert attested_range_findings
    assert all(item["severity"] == "ERROR" for item in attested_range_findings)
    assert attested.data["provenance"]["splus_interface"]["interface_authority"] == (
        "operator-attested-authored"
    )


def _splus_pin_type_lint_fixture(tmp_path: Path) -> tuple[str, list[str]]:
    ush_bytes = si._pin_type_ush()
    si._write_pair(tmp_path / "install", ush=ush_bytes)
    lock = si._write_lock(tmp_path, si._lock(ush=ush_bytes))
    program = tmp_path / "Program.smw"
    program.write_text(
        "[\nObjTp=Hd\nVersion=1\n]\n"
        + si._sm(101, si._PIN_TYPE_FIELDS)
        + si._PIN_TYPE_SIGNALS
    )
    return str(lock), [str(tmp_path / "install")]


def test_lint_reports_pin_type_mismatch_through_the_controller(tmp_path: Path) -> None:
    lock, roots = _splus_pin_type_lint_fixture(tmp_path)
    program = str(tmp_path / "Program.smw")

    linted = _controller().execute(
        "program.lint",
        {
            "path": program,
            "splus_managed_lock": lock,
            "splus_interface_search_roots": roots,
            "splus_interface_authority": "operator-attested-authored",
        },
    )
    mismatches = [
        item
        for item in linted.data["findings"]
        if item["rule"] == "sm.splus_pin_type_mismatch"
    ]
    assert len(mismatches) == 2
    assert all(item["severity"] == "ERROR" for item in mismatches)
    assert (
        "sm.splus_pin_type_mismatch"
        in linted.data["provenance"]["splus_interface"]["rules"]
    )


def test_lint_rejects_an_invalid_splus_interface_authority_value(tmp_path: Path) -> None:
    lock, roots = _splus_lint_fixture(tmp_path, si._CLEAN)
    program = str(tmp_path / "Program.smw")

    result = _controller().execute(
        "program.lint",
        {
            "path": program,
            "splus_managed_lock": lock,
            "splus_interface_search_roots": roots,
            "splus_interface_authority": "authored",
        },
    )
    assert result.success is False
    assert result.result_kind == "invalid_input"


def test_lint_rejects_splus_interface_authority_without_a_managed_lock(
    tmp_path: Path,
) -> None:
    program = tmp_path / "Program.smw"
    program.write_text("[\nObjTp=Hd\nVersion=1\n]\n")

    result = _controller().execute(
        "program.lint",
        {
            "path": str(program),
            "splus_interface_authority": "operator-attested-authored",
        },
    )
    assert result.success is False
    assert result.result_kind == "invalid_input"


def _packaged_by(patterns: list[str], package_dir: Path, member: Path) -> bool:
    relative = member.relative_to(package_dir).as_posix()
    return any(
        relative in (Path(match).as_posix() for match in glob.glob(pattern, root_dir=package_dir, recursive=True))
        for pattern in patterns
    )


def test_package_data_matching_is_rooted_at_the_package_and_does_not_recurse_for_a_star() -> None:
    schema = ROOT / "src" / "smw_parser" / "schemas" / "semantic-trace-v1.schema.json"
    package = ROOT / "src" / "smw_parser"
    assert _packaged_by(["schemas/*.json", "device_cues.json"], package, schema)
    assert _packaged_by(["**/*.json"], package, schema)
    assert not _packaged_by(["*.json"], package, schema)
    assert not _packaged_by(["device_cues.json"], package, schema)


def test_the_smw_parser_schemas_are_in_the_built_wheel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    build_meta = pytest.importorskip("setuptools.build_meta")
    source = ROOT / "src" / "smw_parser"
    settings = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
    project = tmp_path / "project"
    package = project / "src" / "smw_parser"
    for member in source.rglob("*"):
        # Payloads stay small: the cue catalogue alone is megabytes.
        if member.is_file() and "tests" not in member.relative_to(source).parts and member.suffix in {".py", ".json"}:
            target = package / member.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(member.read_bytes() if member.stat().st_size < 65536 else b"{}")
    (project / "pyproject.toml").write_text(
        "\n".join(
            [
                "[build-system]",
                'requires = ["setuptools"]',
                'build-backend = "setuptools.build_meta"',
                "[project]",
                'name = "smw-parser-probe"',
                'version = "0"',
                "[tool.setuptools]",
                f"include-package-data = {str(settings['include-package-data']).lower()}",
                "[tool.setuptools.packages.find]",
                f"where = {json.dumps(settings['packages']['find']['where'])}",
                f"include = {json.dumps(settings['packages']['find']['include'])}",
                "[tool.setuptools.package-data]",
                f"smw_parser = {json.dumps(settings['package-data']['smw_parser'])}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(project)
    out = tmp_path / "out"
    out.mkdir()
    wheel = build_meta.build_wheel(str(out))
    with zipfile.ZipFile(out / wheel) as archive:
        names = set(archive.namelist())
    for schema in sorted((source / "schemas").glob("*.json")):
        assert f"smw_parser/schemas/{schema.name}" in names
    assert "smw_parser/device_cues.json" not in names


def test_trace_semantic_ir_source_mismatch_is_invalid_input_not_operation_failure(
    tmp_path: Path,
) -> None:
    controller = _controller()
    path = tmp_path / "blank_line.smw"
    path.write_bytes(
        b"[\r\nObjTp=Sg\r\nH=1\r\nNm=Seed\r\n]\r\n"
        b"\r\n"
        b"[\r\nObjTp=Sm\r\nH=100\r\nNm=SymA\r\nI1=1\r\n]\r\n"
    )
    with pytest.raises(SmwFramingError, match="blank line outside any block"):
        Program.load(path)

    traced = controller.execute(
        "program.trace", {"path": str(path), "signal": "Seed"}
    )
    assert traced.success is False
    assert traced.result_kind == "invalid_input"
    assert "blank line outside any block" in traced.reason


def _sg(handle: int, name: str) -> bytes:
    return (
        b"[\r\nObjTp=Sg\r\nH=" + str(handle).encode() + b"\r\nNm="
        + name.encode() + b"\r\n]\r\n"
    )


def _sm(handle: int, name: str, pins: dict[str, int]) -> bytes:
    body = b"".join(f"{key}={value}\r\n".encode() for key, value in pins.items())
    return (
        b"[\r\nObjTp=Sm\r\nH=" + str(handle).encode() + b"\r\nNm="
        + name.encode() + b"\r\n" + body + b"]\r\n"
    )


def _wide_fanout_fixture(
    tmp_path: Path, filename: str, *, symbol_count: int, name_len: int
) -> Path:
    raw = _sg(1, "Seed")
    for i in range(symbol_count):
        raw += _sm(100 + i, f"Sym{i:05d}" + ("X" * name_len), {"I1": 1})
    path = tmp_path / filename
    path.write_bytes(raw)
    return path


def test_trace_combined_graph_and_text_budget_is_utf8_bytes_not_char_count(
    tmp_path: Path,
) -> None:
    controller = _controller()

    small_path = _wide_fanout_fixture(
        tmp_path, "wide_small.smw", symbol_count=4, name_len=8
    )
    small = controller.execute(
        "program.trace",
        {
            "path": str(small_path),
            "signal": "Seed",
            "direction": "forward",
            "depth": 1,
            "max_branch": 64,
        },
    )
    assert small.success is True

    large_path = _wide_fanout_fixture(
        tmp_path, "wide_large.smw", symbol_count=64, name_len=18000
    )
    large_program = Program.load(large_path)
    large_ir = SemanticProgramIR.from_program(large_program)
    large_graph = trace_semantic_program(
        large_ir,
        query="Seed",
        direction="forward",
        depth=1,
        max_branch=64,
    )
    legacy_text = "\n".join(
        Renderer(
            large_program,
            pin_resolver=PinNameResolver(large_path.parent),
            max_pins=24,
        ).trace(1, direction="forward", depth=1, max_branch=64)
    )
    graph_bytes = json.dumps(
        large_graph,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    text_bytes = legacy_text.encode("utf-8")
    limit = 2 * 1024 * 1024
    assert len(graph_bytes) < limit
    assert len(text_bytes) < limit
    assert len(graph_bytes) + len(text_bytes) > limit

    large = controller.execute(
        "program.trace",
        {
            "path": str(large_path),
            "signal": "Seed",
            "direction": "forward",
            "depth": 1,
            "max_branch": 64,
        },
    )
    assert large.success is False
    assert large.result_kind == "invalid_input"
    assert "exceeds 2 MiB" in large.reason


@pytest.mark.parametrize("query", ("--1", "²"))
def test_trace_malformed_numeric_query_is_invalid_input(
    tmp_path: Path, query: str
) -> None:
    controller = _controller()
    path = _wide_fanout_fixture(
        tmp_path, "malformed_query.smw", symbol_count=1, name_len=0
    )
    traced = controller.execute(
        "program.trace",
        {"path": str(path), "signal": query},
    )
    assert traced.success is False
    assert traced.result_kind == "invalid_input"
    assert "no signal matching" in traced.reason


@pytest.mark.parametrize(("usp", "warned", "silent"), [
    (b'#SYMBOL_NAME "Test Module"\n// note\nDIGITAL_INPUT go;\n', True, True),
    (b'#SYMBOL_NAME "Test Module"\n/* note */\nDIGITAL_INPUT go;\n', True, False),
    (b'#SYMBOL_NAME "Test Module"\r\n// note\r\nDIGITAL_INPUT go;\r\n', False, False),
])
def test_lint_names_a_simplplus_source_beside_the_program_whose_lines_end_in_lf(
    tmp_path: Path, usp: bytes, warned: bool, silent: bool,
) -> None:
    (tmp_path / si.USP_NAME).write_bytes(usp)
    program = tmp_path / "Program.smw"
    program.write_text("[\nObjTp=Hd\nVersion=1\n]\n" + si._sm(101, si._CLEAN))
    linted = _controller().execute("program.lint", {"path": str(program)})
    assert linted.success is True
    found = [item for item in linted.data["findings"] if item["rule"] == "sm.splus_line_end"]
    assert len(found) == warned
    if warned:
        assert (found[0]["severity"], found[0]["block_index"], found[0]["handle"]) == ("WARN", 1, "101")
        assert found[0]["message"].startswith(f"{si.USP_NAME}: line 1 ends in a bare line feed (LF).")
        assert ("silent loss" in found[0]["message"]) == silent
