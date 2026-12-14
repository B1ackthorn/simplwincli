from __future__ import annotations

from collections.abc import Iterable
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import textwrap

import pytest

from release import export_check

CLI = '''
import sys


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    domain, rest = arguments[0], arguments[1:]
    if domain == "demo":
        from demo_pkg.cli import main as domain_main
    else:
        return 2
    return domain_main(rest)
'''
DOMAIN = '''
"""Demo commands."""
import argparse


def main(argv=None):
    parser = argparse.ArgumentParser(prog="simplwin demo")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="run the demo")
    run.add_argument("--name", required=True)
    commands.add_parser("show", help="show the demo")
    arguments = parser.parse_args(argv)
    raise SystemExit("the handler must not run")
'''
MCP = '''
from fastmcp import FastMCP

mcp = FastMCP("demo", instructions="Demo server.")


@mcp.tool()
def hello() -> str:
    """Say hello."""
    return "hello"
'''
README = '''# Demo

Version 1.2.0 needs Python 3.12 or 3.13. See [usage](docs/USAGE.md#run-it).

```sh
simplwin demo run --name x > out.json
STORE=s simplwin demo show
```
'''
# The product's own helper marks the spelling, so the rule reads the mark the product sets.
RETIRED = DOMAIN.replace(
    'run.add_argument("--name", required=True)',
    'from simplwin_fsio.cli_help import hide_spellings\n'
    '    hide_spellings(run, run.add_argument("--name", "--label", required=True), "--label")')
HELPER = Path(export_check.__file__).resolve().parents[1] / "src" / "simplwin_fsio" / "cli_help.py"
USAGE = '''# Usage

## Run it

`simplwin demo show` lists `src/demo_pkg/cli.py`.
'''


def _registry(capabilities=None, surfaces=None) -> dict:
    surfaces = surfaces if surfaces is not None else [
        {"id": "cli:demo run", "kind": "cli-command", "entry_point": "simplwin demo run", "token": "demo run",
         "capability_id": "demo.run"},
        {"id": "cli:demo show", "kind": "cli-command", "entry_point": "simplwin demo show", "token": "demo show",
         "capability_id": "demo.run"},
        {"id": "mcp-tool:hello", "kind": "mcp-tool", "entry_point": "mcp tool hello", "token": "hello",
         "capability_id": "demo.run"},
    ]
    capabilities = capabilities if capabilities is not None else [
        {"id": "demo.run", "description": "Run the demo.", "status": "verified",
         "last_verified": {"date": "2026-01-01", "platform": "Linux, Python 3.12"},
         "entry_points": ["mcp tool hello", "simplwin demo run", "simplwin demo show"]},
    ]
    return {"schema_version": "simplwin.capability-registry/v1", "capabilities": capabilities, "surfaces": surfaces}


def _write(root: Path, files: dict[str, str]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content) if name.endswith(".py") else content, encoding="utf-8")


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    _write(root, {
        "pyproject.toml": textwrap.dedent('''\
            [project]
            name = "demo"
            version = "1.2.0"
            requires-python = ">=3.12,<3.14"

            [tool.pytest.ini_options]
            pythonpath = ["src"]
            testpaths = ["src/demo_pkg/tests"]
            addopts = "-ra -p demo_fixtures"
            '''),
        "README.md": README,
        "docs/USAGE.md": USAGE,
        "src/simplwin_cli.py": CLI,
        "src/demo_fixtures.py": "",
        "src/demo_pkg/__init__.py": "",
        "src/demo_pkg/cli.py": DOMAIN,
        "src/demo_pkg/tests/test_demo.py": "def test_demo():\n    pass\n",
        "src/mcp_server/__init__.py": "",
        "src/mcp_server/simpl_mcp.py": MCP,
        "src/demo_pkg/schemas/a.schema.json": json.dumps({"$defs": {"x": {"type": "string"}},
                                                          "properties": {"y": {"$ref": "#/$defs/x"},
                                                                         "z": {"$ref": "b.schema.json#/$defs/w"}}}),
        "src/demo_pkg/schemas/b.schema.json": json.dumps({"$defs": {"w": {"type": "integer"}}}),
        "src/simplwin_controller/data/product_registry.json": json.dumps(_registry(), indent=2),
        ".github/workflows/ci.yml": 'jobs:\n  test:\n    strategy:\n      matrix:\n        python-version: ["3.12", "3.13"]\n',
    })
    return root


def _check(root: Path) -> list[dict]:
    return export_check.run_check(root)["findings"]


def _only(findings: list[dict], rule: str, path: str, text: str) -> dict:
    matches = [item for item in findings if item["rule"] == rule and item["path"] == path and text in item["message"]]
    assert matches, findings
    assert all(item["repair"] for item in matches)
    return matches[0]


def test_a_consistent_tree_passes(tree: Path) -> None:
    report = export_check.run_check(tree)
    assert report["findings"] == [], report["findings"]
    assert report["documented_commands"] == 3
    assert report["success"] is True


def test_a_link_to_a_missing_file_or_heading_is_reported(tree: Path) -> None:
    (tree / "README.md").write_text(README.replace("docs/USAGE.md#run-it", "docs/USAGE.md#walk-it")
                                    + "\n[guide](docs/GUIDE.md)\n", encoding="utf-8")
    findings = _check(tree)
    assert _only(findings, "reference", "README.md", "#walk-it")["line"] == 3
    assert _only(findings, "reference", "README.md", "docs/GUIDE.md")["line"] == 10


def test_an_inline_repository_path_the_export_lacks_is_reported(tree: Path) -> None:
    (tree / "docs/USAGE.md").write_text(USAGE + "\nRun `tools/release.py` or read `src/demo_pkg/gone.py`.\n"
                                        "Build output lands in `src/demo_pkg/dist/demo.whl`.\n", encoding="utf-8")
    (tree / ".gitignore").write_text("dist/\n", encoding="utf-8")
    findings = _check(tree)
    _only(findings, "reference", "docs/USAGE.md", "`tools/release.py`")
    _only(findings, "reference", "docs/USAGE.md", "`src/demo_pkg/gone.py`")
    assert not [item for item in findings if "dist/demo.whl" in item["message"]]


def test_docker_compose_and_systemd_paths_are_resolved_in_the_tree(tree: Path) -> None:
    _write(tree, {
        "src/mcp_server/docker-compose.yml": textwrap.dedent('''\
            services:
              demo:
                build:
                  context: ../..
                  dockerfile: src/mcp_server/Dockerfile
                volumes:
                  - ./programs:/programs:ro
                  - "${HOSTS_FILE:-./known_hosts.empty}:/run/hosts:ro"
            '''),
        "src/mcp_server/Dockerfile": "FROM python:3.12\nCOPY --from=base /x /x\nCOPY src/demo_pkg/ ./demo_pkg/\n"
                                     "COPY src/missing.py ./missing.py\n",
        "deploy/demo.service": "[Service]\nExecStart=/usr/bin/python3 src/demo_pkg/gone.py\n",
    })
    findings = _check(tree)
    assert _only(findings, "reference", "src/mcp_server/Dockerfile", "src/missing.py")["line"] == 4
    assert _only(findings, "reference", "src/mcp_server/docker-compose.yml", "known_hosts.empty")["line"] == 8
    assert not [item for item in findings if "programs" in item["message"]]
    _only(findings, "reference", "deploy/demo.service", "src/demo_pkg/gone.py")


def test_pytest_roots_and_plugins_must_ship(tree: Path) -> None:
    (tree / "src/demo_fixtures.py").unlink()
    text = (tree / "pyproject.toml").read_text().replace('["src/demo_pkg/tests"]', '["src/demo_pkg/tests", "tools"]')
    (tree / "pyproject.toml").write_text(text)
    findings = _check(tree)
    _only(findings, "reference", "pyproject.toml", "testpaths entry tools")
    _only(findings, "reference", "pyproject.toml", "plugin demo_fixtures")


def test_reference_check_skips_the_readme_virtual_environment(tree: Path) -> None:
    broken = json.dumps({"$ref": "gone.schema.json"})
    project = "src/demo_pkg/schemas/local.schema.json"
    _write(tree, {".venv/lib/site-packages/demo/sample.json": broken, project: broken})
    findings = _check(tree)
    assert [item["path"] for item in findings] == [project]
    _only(findings, "reference", project, "gone.schema.json")


def test_a_schema_reference_must_resolve(tree: Path) -> None:
    (tree / "src/demo_pkg/schemas/b.schema.json").write_text(json.dumps({"$defs": {}}))
    (tree / "src/demo_pkg/schemas/c.schema.json").write_text(json.dumps({"$ref": "gone.schema.json"}))
    findings = _check(tree)
    _only(findings, "reference", "src/demo_pkg/schemas/a.schema.json", "b.schema.json#/$defs/w")
    _only(findings, "reference", "src/demo_pkg/schemas/c.schema.json", "gone.schema.json")


def test_a_documented_command_that_does_not_parse_is_reported(tree: Path) -> None:
    (tree / "README.md").write_text(README.replace("--name x", "--nme x") + "\n```sh\nsimplwin demo stop \\\n"
                                    "  --now\n```\n", encoding="utf-8")
    findings = _check(tree)
    assert _only(findings, "command", "README.md", "--nme")["line"] == 6
    assert _only(findings, "command", "README.md", "simplwin demo stop --now")["line"] == 11


def test_inline_commands_need_only_a_valid_path_and_grammar_blocks_are_skipped(tree: Path) -> None:
    text = README + "\n`simplwin demo run` and `simplwin demo nope`.\n\n" + export_check.GRAMMAR_MARKER + \
        "\n```sh\nsimplwin demo run [--name NAME]\n```\n"
    (tree / "README.md").write_text(text, encoding="utf-8")
    findings = [item for item in _check(tree) if item["rule"] == "command"]
    assert len(findings) == 1
    assert "demo nope" in findings[0]["message"]


def _retire_label(tree: Path, cli: str = RETIRED) -> None:
    _write(tree, {"src/demo_pkg/cli.py": cli, "src/simplwin_fsio/__init__.py": "",
                  "src/simplwin_fsio/cli_help.py": HELPER.read_text(encoding="utf-8")})


def test_an_option_spelling_help_does_not_show_is_reported(tree: Path) -> None:
    _retire_label(tree)
    assert _check(tree) == []
    (tree / "README.md").write_text(README.replace("--name x", "--label x") + "\nAdd `--label x` to it, or run "
                                    "`simplwin demo run --label=y`.\n", encoding="utf-8")
    findings = _check(tree)
    assert {(item["rule"], item["line"], item["repair"]) for item in findings} == {
        ("command", 6, "write --name"), ("command", 10, "write --name")}
    assert sorted(item["message"] for item in findings) == [
        "--label is a spelling no command's --help shows",
        "`simplwin demo run --label x` uses --label, a spelling --help does not show",
        "`simplwin demo run --label=y` uses --label, a spelling --help does not show",
    ]


def test_a_spelling_another_command_shows_is_reported_only_where_it_is_hidden(tree: Path) -> None:
    shown_elsewhere = 'commands.add_parser("show", help="show the demo").add_argument("--label")'
    _retire_label(tree, RETIRED.replace('commands.add_parser("show", help="show the demo")', shown_elsewhere))
    (tree / "README.md").write_text(README.replace("--name x", "--label x").replace("demo show", "demo show --label x")
                                    + "\nAdd `--label x` to it.\n", encoding="utf-8")
    findings = _check(tree)
    assert [(item["line"], item["message"]) for item in findings] == [
        (6, "`simplwin demo run --label x` uses --label, a spelling --help does not show")]


def test_the_probe_reads_the_staged_parser_not_the_installed_one(tree: Path) -> None:
    (tree / "README.md").write_text("```sh\nsimplwin build smw --store s\n```\n", encoding="utf-8")
    _only(_check(tree), "command", "README.md", "unknown simplwin domain 'build'")


def test_version_drift_is_reported(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(export_check, "ALLOWANCES", ())
    (tree / "README.md").write_text(README.replace("Version 1.2.0", "Release 1.2.1.").replace("or 3.13", "or 3.14"),
                                    encoding="utf-8")
    (tree / ".github/workflows/ci.yml").write_text('python-version: ["3.12"]\n')
    findings = _check(tree)
    _only(findings, "version", "README.md", "release 1.2.1 differs from the package version 1.2.0")
    _only(findings, "version", "README.md", "'Python 3.12 or 3.14'")
    _only(findings, "version", ".github/workflows/ci.yml", "CI tests Python [12]")


def test_internal_vocabulary_in_user_text_is_reported(tree: Path) -> None:
    domain = DOMAIN.replace('help="run the demo"', 'help="run the demo against the oracle"').replace(
        'raise SystemExit("the handler must not run")',
        'raise ValueError("refused until a later device-tree round")\n'
        '    return {"note": "covered by the tier 2 suite"}')
    _write(tree, {"src/demo_pkg/cli.py": domain,
                  "src/demo_pkg/schemas/d.schema.json": json.dumps({"description": "An owner-selected library."}),
                  "docs/USAGE.md": USAGE + "\nThe wave 6 profile is used.\n"})
    findings = _check(tree)
    _only(findings, "vocabulary", "src/demo_pkg/cli.py", "'oracle'")
    _only(findings, "vocabulary", "src/demo_pkg/cli.py", "later device-tree round")
    _only(findings, "vocabulary", "src/demo_pkg/cli.py", "tier 2")
    _only(findings, "vocabulary", "src/demo_pkg/schemas/d.schema.json", "owner-selected")
    _only(findings, "vocabulary", "docs/USAGE.md", "wave 6")


def test_vocabulary_in_comments_and_private_names_is_not_user_text(tree: Path) -> None:
    domain = DOMAIN.replace('"""Demo commands."""', '"""Demo commands."""\n# Compared with the oracle offline.\n'
                            'ORACLE_PROFILE = "maintainer-oracle"\n')
    _write(tree, {"src/demo_pkg/cli.py": domain})
    assert _check(tree) == []


def _assert_skip_reasons(root: Path, paths: Iterable[Path]) -> None:
    findings = [
        finding.text()
        for path in paths if path.suffix == ".py" and export_check.is_test_source(path.as_posix())
        for finding in export_check.check_skip_reasons(path.as_posix(), (root / path).read_text(encoding="utf-8"))
    ]
    assert not findings, "\n" + "\n".join(findings)


def test_shipped_skip_reasons() -> None:
    root = Path(__file__).resolve().parents[1]
    manifest = root / "release/public_export/manifest.json"
    if manifest.is_file():
        paths = (Path(entry["path"]) for entry in json.loads(manifest.read_text(encoding="utf-8"))["entries"])
    else:
        paths = (path.relative_to(root) for area in ("src", "examples", "release")
                 for path in (root / area).rglob("*.py"))
    _assert_skip_reasons(root, paths)


def test_shipped_skip_reasons_reject_planted_reasons(tree: Path) -> None:
    path = Path("src/demo_pkg/tests/test_inputs.py")
    _write(tree, {path.as_posix(): '''\
        import pytest
        WHY = "private corpus missing"
        @pytest.mark.skipif(True, reason=WHY)
        def test_tables():
            pytest.skip(f"maintainer-local inputs for {__name__}")
        def test_archive():
            pytest.skip(reason="ask the owner")
        '''})
    with pytest.raises(AssertionError) as error:
        _assert_skip_reasons(tree, [path])
    for line in (3, 5, 7):
        assert f"{path.as_posix()}:{line}: vocabulary" in str(error.value)


def test_computed_skip_reason_fails_in_ci_only(tmp_path: Path) -> None:
    _write(tmp_path, {"src/test_inputs.py": '''\
        import pytest
        def test_inputs():
            role = "maintainer"
            pytest.skip(f"ask the {role}")
        '''})
    release = tmp_path / "release"
    release.mkdir()
    for name in ("export_check.py", "conftest.py"):
        shutil.copy(Path(__file__).with_name(name), release)

    def run(**settings: str) -> subprocess.CompletedProcess[str]:
        environment = {key: value for key, value in os.environ.items() if key != "CI"} | settings
        return subprocess.run([sys.executable, "-m", "pytest", "-q", "src", "release"], cwd=tmp_path,
                              env=environment, capture_output=True, text=True)

    result = run(CI="true")
    assert result.returncode == pytest.ExitCode.TESTS_FAILED, result.stderr
    assert "test_inputs.py:4: vocabulary" in result.stdout, result.stdout
    assert run().returncode == pytest.ExitCode.OK


def test_a_pending_allowance_is_listed_without_failing(tree: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(export_check, "ALLOWANCES", (
        export_check.Allowance("vocabulary", "docs/USAGE.md", "wave", "awaiting review", pending="2026-12-04"),))
    (tree / "docs/USAGE.md").write_text(USAGE + "\nThe wave 6 profile is used.\n", encoding="utf-8")
    report = export_check.run_check(tree)
    assert report["success"] is True
    assert report["pending"][0]["pending"] == "2026-12-04"
    assert report["pending"][0]["allowance"] == "awaiting review"


def test_registry_and_product_must_agree(tree: Path) -> None:
    registry = _registry()
    registry["surfaces"] = [row for row in registry["surfaces"] if row["token"] != "demo show"] + [
        {"id": "mcp-tool:retired", "kind": "mcp-tool", "entry_point": "mcp tool retired", "token": "retired",
         "capability_id": "demo.run"}]
    registry["capabilities"].append({"id": "demo.idle", "description": "Reads src/demo_pkg/gone.py.",
                                     "entry_points": []})
    (tree / "src/simplwin_controller/data/product_registry.json").write_text(json.dumps(registry, indent=2))
    findings = _check(tree)
    registry_path = "src/simplwin_controller/data/product_registry.json"
    _only(findings, "registry", registry_path, "registers cli-command 'demo show', which the registry omits")
    _only(findings, "registry", registry_path, "lists mcp-tool 'retired', which the product does not register")
    _only(findings, "registry", registry_path, "capability demo.idle names no entry point")
    _only(findings, "registry", registry_path, "names 'simplwin demo show', which no surface provides")
    _only(findings, "reference", registry_path, "src/demo_pkg/gone.py")


def test_the_cli_reports_findings_with_path_line_rule_and_repair(tree: Path, capsys: pytest.CaptureFixture) -> None:
    (tree / "README.md").write_text(README + "\n[gone](GONE.md)\n", encoding="utf-8")
    assert export_check.main([str(tree)]) == 1
    output = capsys.readouterr().out
    assert "README.md:10: reference: link to GONE.md, which the export lacks. Repair: " in output
    assert export_check.main([str(tree.parent)]) == 2
