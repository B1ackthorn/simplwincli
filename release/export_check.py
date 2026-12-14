#!/usr/bin/env python3
"""Offline consistency check for a staged public export.

    python release/export_check.py TREE [--json]

Reads TREE alone, from an empty working directory, so an input the export lacks
cannot be found in another checkout. Each finding names the staged path, line,
rule and a suggested repair. Exit status: 0 clean (pending exceptions are
listed), 1 findings, 2 the check could not run.

Rules: ``reference`` (links, heading fragments, repository paths in inline code,
Docker COPY sources, Compose paths, pytest roots, schema ``$ref``), ``command``
(documented ``simplwin`` lines parse against the real argument parser and use
the option spellings ``--help`` shows; the handler never runs), ``version``,
``vocabulary`` and ``registry``.

A fenced block that shows grammar rather than a command is preceded by the line
``<!-- export-check: grammar -->``.
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass
import fnmatch
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib
from typing import Any, Iterator

GRAMMAR_MARKER = "<!-- export-check: grammar -->"
SHELL_FENCES = frozenset({"", "sh", "bash", "shell", "console", "zsh"})
SKIP_DIRS = frozenset({".git", ".venv", "node_modules", "__pycache__", ".pytest_cache"})

# Terms that make sense only inside the project's own development process.
VOCABULARY = (
    ("oracle", re.compile(r"(?i)\boracle\b"), "name the comparison with SIMPL Windows, or drop it"),
    ("wave", re.compile(r"(?i)\bwave[ -]?\d+\b"), "describe the capability instead of the research wave"),
    ("test tier", re.compile(r"(?i)\btier[ -]?\d\b"), "say what the user can do, not which test tier covers it"),
    ("gate jargon", re.compile(r"(?i)\b(?:quick gate|nightly gate|acceptance kit)\b"),
     "describe the check the user can run"),
    ("round", re.compile(r"(?i)\b(?:later|next|future|this) (?:[\w-]+ )?round\b|\bround \d+\b"),
     "state the current behaviour, not the development schedule"),
)
OWNER_JARGON = ("owner jargon", re.compile(r"(?i)\bowner[- ](?:selected|installed|input|supplied|roots?)\b"),
                "say who supplies it: the user, the operator, or the installation")
TEST_INPUT_JARGON = ("test input jargon",
                     re.compile(r"(?i)(?<![a-z0-9])(?:owners?|maintainers?|private[ _-]+corpus)(?![a-z0-9])"),
                     "name the missing input and point to its setup instructions")
TEXT_KEYS = frozenset({"note", "notes", "message", "finding", "findings", "reason"})
PARSER_CALLS = frozenset({"add_argument", "add_parser", "ArgumentParser", "add_argument_group", "add_subparsers",
                          "add_mutually_exclusive_group"})
PARSER_KEYWORDS = frozenset({"help", "description", "epilog", "title", "usage"})


@dataclass(frozen=True)
class Allowance:
    """A finding the check accepts, with its reason. ``pending`` dates a temporary one."""

    rule: str
    path: str
    contains: str
    reason: str
    pending: str | None = None


ALLOWANCES: tuple[Allowance, ...] = ()


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    message: str
    repair: str
    allowance: str = ""
    pending: str | None = None

    def text(self) -> str:
        return f"{self.path}:{self.line}: {self.rule}: {self.message}. Repair: {self.repair}"


class CheckError(RuntimeError):
    """The check cannot run on this tree."""


class Tree:
    def __init__(self, root: Path):
        self.root = root
        self.files = sorted(self._walk())
        self.file_set = set(self.files)
        self.dirs = {str(PurePosixPath(path).parent) for path in self.files}
        for path in list(self.dirs):
            parts = PurePosixPath(path).parts
            self.dirs.update(str(PurePosixPath(*parts[:index])) for index in range(1, len(parts)))
        self.top = {PurePosixPath(path).parts[0] for path in self.files}
        self._text: dict[str, str | None] = {}

    def _walk(self) -> Iterator[str]:
        for directory, names, files in os.walk(self.root):
            names[:] = sorted(name for name in names if name not in SKIP_DIRS)
            for name in files:
                yield (Path(directory) / name).relative_to(self.root).as_posix()

    def exists(self, path: str) -> bool:
        path = str(PurePosixPath(path))
        return path in self.file_set or path in self.dirs or path == "."

    def text(self, path: str) -> str | None:
        if path not in self._text:
            try:
                self._text[path] = (self.root / path).read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                self._text[path] = None
        return self._text[path]

    def generated(self, path: str) -> bool:
        """Whether a shipped ``.gitignore`` marks the path as build output rather than a tracked input."""

        for ignore in self.glob(".gitignore", "**/.gitignore"):
            base = str(PurePosixPath(ignore).parent)
            relative = path if base == "." else path.removeprefix(base + "/")
            if relative == path and base != ".":
                continue
            parts = PurePosixPath(relative).parts
            for rule in (self.text(ignore) or "").splitlines():
                rule = rule.strip()
                if not rule or rule.startswith(("#", "!")):
                    continue
                anchored = rule.startswith("/") or "/" in rule.strip("/")
                rule = rule.strip("/")
                if anchored and any(fnmatch.fnmatch("/".join(parts[:index]), rule) for index in range(1, len(parts) + 1)):
                    return True
                if not anchored and any(fnmatch.fnmatch(part, rule) for part in parts):
                    return True
        return False

    def glob(self, *patterns: str) -> list[str]:
        return [path for path in self.files if any(fnmatch.fnmatch(path, pattern) for pattern in patterns)]


def _normal(base: str, target: str) -> str | None:
    parts: list[str] = []
    for part in PurePosixPath(base, target).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts) or "."


# Markdown -------------------------------------------------------------------------------------------------------

FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([\w+-]*)")
LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)|!\[[^\]]*\]\(\s*<?([^)\s>]+)>?")
REFERENCE_LINK = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)")
INLINE_CODE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
HTML_ANCHOR = re.compile(r"""<a\s+(?:id|name)=["']([^"']+)["']""")
PATH_SUFFIXES = frozenset({".py", ".md", ".json", ".toml", ".yml", ".yaml", ".lock", ".in", ".txt", ".cs", ".csproj",
                           ".xml", ".smw", ".svg", ".sh", ".conf", ".mjs", ".js", ".css", ".html", ".example"})
PRIVATE_TOP = frozenset({"tools", "ci", "corpus", "config", "test_files", "native_host", "agent", "relink_dev",
                         ".forgejo", ".agent-runs"})


@dataclass
class MarkdownDocument:
    path: str
    prose: list[tuple[int, str]]
    blocks: list[tuple[int, str, list[tuple[int, str]], bool]]


def parse_markdown(path: str, text: str) -> MarkdownDocument:
    prose: list[tuple[int, str]] = []
    blocks: list[tuple[int, str, list[tuple[int, str]], bool]] = []
    lines = text.splitlines()
    index = 0
    previous = ""
    while index < len(lines):
        line = lines[index]
        match = FENCE.match(line)
        if match:
            fence, info = match.group(2), match.group(3).lower()
            body: list[tuple[int, str]] = []
            start = index + 1
            index += 1
            while index < len(lines) and not lines[index].strip().startswith(fence):
                body.append((index + 1, lines[index]))
                index += 1
            blocks.append((start, info, body, previous.strip() == GRAMMAR_MARKER))
            previous = ""
            index += 1
            continue
        prose.append((index + 1, line))
        if line.strip():
            previous = line
        index += 1
    return MarkdownDocument(path, prose, blocks)


def slug(heading: str) -> str:
    text = re.sub(r"`|\*\*|__|\[([^\]]*)\]\([^)]*\)", r"\1", heading).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(text: str) -> set[str]:
    found: set[str] = set()
    counts: dict[str, int] = {}
    for line in parse_markdown("", text).prose:
        heading = HEADING.match(line[1])
        if heading:
            base = slug(heading.group(2))
            count = counts.get(base, 0)
            counts[base] = count + 1
            found.add(base if count == 0 else f"{base}-{count}")
        found.update(HTML_ANCHOR.findall(line[1]))
    return found


def _looks_like_repository_path(token: str, tree: Tree) -> bool:
    if any(char in token for char in " <>{}*$|?[]()=,;:'\"~") or token.startswith(("/", "-", "http")):
        return False
    if token.startswith("./"):
        token = token[2:]
    parts = PurePosixPath(token).parts
    if not parts:
        return False
    if len(parts) == 1:
        return token in {"pyproject.toml", "README.md", "AGENTS.md", "CLAUDE.md", "LICENSE"}
    return parts[0] in tree.top or parts[0] in PRIVATE_TOP


def check_markdown_references(tree: Tree, documents: list[MarkdownDocument]) -> Iterator[Finding]:
    anchor_cache: dict[str, set[str]] = {}

    def anchors_of(path: str) -> set[str]:
        if path not in anchor_cache:
            anchor_cache[path] = anchors(tree.text(path) or "")
        return anchor_cache[path]

    for document in documents:
        base = str(PurePosixPath(document.path).parent)
        for number, line in document.prose:
            targets = [group for match in LINK.finditer(line) for group in match.groups() if group]
            reference = REFERENCE_LINK.match(line)
            if reference:
                targets.append(reference.group(1))
            for target in targets:
                if re.match(r"^[a-zA-Z][\w+.-]*:", target):
                    continue
                location, _, fragment = target.partition("#")
                resolved = _normal(base, location) if location else document.path
                if resolved is None or not tree.exists(resolved):
                    yield Finding(document.path, number, "reference", f"link to {target}, which the export lacks",
                                  "link to a shipped file or remove the link")
                    continue
                if fragment and resolved.endswith(".md") and fragment.lower() not in anchors_of(resolved):
                    yield Finding(document.path, number, "reference",
                                  f"link to #{fragment}, which is not a heading of {resolved}",
                                  "use the target heading's anchor")
            for match in INLINE_CODE.finditer(line):
                token = match.group(1).strip().rstrip(".")
                if not _looks_like_repository_path(token, tree):
                    continue
                candidate = _normal("", token.removeprefix("./"))
                relative = _normal(base, token)
                if not (candidate and (tree.exists(candidate.rstrip("/")) or tree.generated(candidate))) and not (
                        relative and tree.exists(relative.rstrip("/"))):
                    yield Finding(document.path, number, "reference", f"`{token}` names a path the export lacks",
                                  "ship the file, name a shipped path, or describe it without a path")


# Commands --------------------------------------------------------------------------------------------------------

ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SHELL_STOP = frozenset({">", ">>", "2>", "2>&1", "|", "||", "&&", ";", "<", "&"})


def command_argv(text: str) -> list[str] | None:
    """The ``simplwin`` argv of one shell line, or None when the line runs something else."""

    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars="|&;<>")
        lexer.whitespace_split = True
        lexer.commenters = "#"
        tokens = list(lexer)
    except ValueError:
        return None
    while tokens and ASSIGNMENT.match(tokens[0]):
        tokens.pop(0)
    if not tokens or tokens[0] != "simplwin":
        return None
    argv: list[str] = []
    for token in tokens[1:]:
        if token in SHELL_STOP or re.fullmatch(r"[0-9]?[<>|&;]+", token):
            break
        argv.append(token)
    return argv


def documented_commands(documents: list[MarkdownDocument]) -> Iterator[tuple[str, int, str, list[str], bool]]:
    """Every documented ``simplwin`` invocation: (path, line, text, argv, complete)."""

    for document in documents:
        for _, info, body, grammar in document.blocks:
            if grammar or info not in SHELL_FENCES:
                continue
            pending = ""
            first = 0
            for number, line in body:
                stripped = line.rstrip()
                if not pending:
                    first = number
                if stripped.endswith("\\"):
                    pending += stripped[:-1] + " "
                    continue
                joined = (pending + stripped).strip()
                pending = ""
                if joined.startswith("$ "):
                    joined = joined[2:]
                argv = command_argv(joined)
                if argv is not None:
                    yield document.path, first, joined, argv, True
        for number, line in document.prose:
            for match in INLINE_CODE.finditer(line):
                argv = command_argv(match.group(1))
                if argv is not None:
                    yield document.path, number, match.group(1), argv, False


PROBE = r'''
import argparse, contextlib, io, json, os, sys
root, src = sys.argv[1], os.path.join(sys.argv[1], "src")
sys.path[:0] = [src, root]
request = json.load(sys.stdin)
first_party = set(request["first_party"])

class Stop(Exception):
    pass

class Refused(Exception):
    pass

class Exited(Exception):
    pass

def capture(entry, argv):
    captured = []
    original = argparse.ArgumentParser.parse_known_args
    def grab(self, *args, **kwargs):
        captured.append(self)
        raise Stop
    argparse.ArgumentParser.parse_known_args = grab
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                entry(argv)
            except (Stop, SystemExit):
                pass
    finally:
        argparse.ArgumentParser.parse_known_args = original
    return captured[0] if captured else None

def leaves(parser, prefix=()):
    found = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, child in action.choices.items():
                found.extend(leaves(child, prefix + (name,)) or [prefix + (name,)])
    return found

import importlib
import simplwin_cli
domains, parsers, errors, out = {}, {}, {}, {}
for domain, (module, function) in request["domains"].items():
    try:
        entry = getattr(importlib.import_module(module), function)
    except Exception as exc:
        errors[domain] = f"{type(exc).__name__}: {exc}"
        continue
    parser = capture(entry, []) or capture(entry, ["--help"])
    parsers[domain] = parser
    domains[domain] = [" ".join((domain,) + leaf) for leaf in (leaves(parser) if parser else [])] or [domain]

def walk(parser):
    yield parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in {id(child): child for child in action.choices.values()}.values():
                yield from walk(child)

def retired(parser):
    return {spelling: action.option_strings[0] for action in parser._actions
            for spelling in getattr(action, "hidden_spellings", ())}

shown, unshown = set(), {}
for parser in filter(None, parsers.values()):
    for node in walk(parser):
        hidden = retired(node)
        shown.update(spelling for action in node._actions for spelling in action.option_strings
                     if spelling not in hidden)
        for spelling, replacement in hidden.items():
            unshown.setdefault(spelling, set()).add(replacement)
unshown = {spelling: sorted(names) for spelling, names in unshown.items() if spelling not in shown}

def refuse(self, message):
    raise Refused(message)

def leave(self, status=0, message=None):
    raise Exited(status)

visited = []
parse_known_args = argparse.ArgumentParser.parse_known_args

def visit(self, *args, **kwargs):
    visited.append(self)
    return parse_known_args(self, *args, **kwargs)

argparse.ArgumentParser.error = refuse
argparse.ArgumentParser.exit = leave
argparse.ArgumentParser.parse_known_args = visit

def attempt(argv):
    if not argv or argv[0] in ("-h", "--help"):
        return None
    domain = "version" if argv[0] == "--version" else argv[0]
    if domain not in request["domains"]:
        return f"unknown simplwin domain {argv[0]!r}"
    if domain in errors:
        return f"domain {domain} does not load: {errors[domain]}"
    parser = parsers[domain]
    if parser is None:
        return None if len(argv) == 1 else f"simplwin {domain} takes no arguments"
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            parser.parse_args(argv[1:])
    except Refused as exc:
        return str(exc)
    except Exited:
        pass
    return None

results, used = [], []
for argv in request["commands"]:
    visited.clear()
    results.append(attempt(argv))
    names = {token.partition("=")[0] for token in argv}
    used.append({spelling: replacement for node in visited for spelling, replacement in retired(node).items()
                 if spelling in names})
outside = sorted(
    name for name, module in list(sys.modules.items())
    if name.split(".")[0] in first_party and getattr(module, "__file__", None)
    and not os.path.realpath(module.__file__).startswith(os.path.realpath(src) + os.sep))
print(json.dumps({"domains": domains, "errors": errors, "results": results, "used": used, "unshown": unshown,
                  "outside": outside}))
'''


def cli_domains(tree: Tree) -> dict[str, tuple[str, str]]:
    """Each ``simplwin`` domain mapped to the module and function the entry point dispatches to."""

    text = tree.text("src/simplwin_cli.py")
    if text is None:
        raise CheckError("src/simplwin_cli.py is missing")
    domains: dict[str, tuple[str, str]] = {}
    for node in ast.walk(ast.parse(text)):
        if not (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)):
            continue
        target = node.test.comparators[0]
        names = ([target.value] if isinstance(target, ast.Constant)
                 else [item.value for item in target.elts] if isinstance(target, ast.Set) else [])
        for statement in node.body:
            if isinstance(statement, ast.ImportFrom) and statement.module:
                for name in names:
                    if isinstance(name, str) and not name.startswith("-"):
                        domains[name] = (statement.module, statement.names[0].name)
    return dict(sorted(domains.items()))


def run_probe(tree: Tree, commands: list[list[str]]) -> dict[str, Any]:
    first_party = sorted({PurePosixPath(path).parts[1].removesuffix(".py") for path in tree.glob("src/*")
                          if len(PurePosixPath(path).parts) > 1} |
                         {PurePosixPath(path).parts[1] for path in tree.glob("src/*/__init__.py")})
    request = {"domains": cli_domains(tree), "commands": commands, "first_party": first_party}
    environment = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    with tempfile.TemporaryDirectory(prefix="export-check-") as empty:
        process = subprocess.run([sys.executable, "-I", "-B", "-c", PROBE, str(tree.root.resolve())],
                                 input=json.dumps(request), capture_output=True, text=True, cwd=empty,
                                 env=environment, timeout=600)
    if process.returncode:
        raise CheckError(f"the parser probe failed: {process.stderr.strip()[-2000:]}")
    return json.loads(process.stdout.strip().splitlines()[-1])


def check_commands(probe: dict[str, Any], commands: list[tuple[str, int, str, list[str], bool]]) -> Iterator[Finding]:
    for (path, line, text, argv, complete), error in zip(commands, probe["results"], strict=True):
        if error is None:
            continue
        if not complete and re.match(r"(the following arguments are|one of the arguments .*) required", error):
            continue
        yield Finding(path, line, "command", f"`simplwin {' '.join(argv)}` does not parse: {error}",
                      f"correct the command, or put `{GRAMMAR_MARKER}` before a block that shows grammar")
    for (path, line, _, argv, _), used in zip(commands, probe["used"], strict=True):
        for spelling, replacement in sorted(used.items()):
            yield Finding(path, line, "command",
                          f"`simplwin {' '.join(argv)}` uses {spelling}, a spelling --help does not show",
                          f"write {replacement}")
    for name in probe["outside"]:
        yield Finding("src", 0, "command", f"module {name} loaded from outside the staged tree",
                      "run the check with an interpreter that does not see another checkout")


OPTION = re.compile(r"(?<![\w-])--[a-z0-9][a-z0-9-]*")


def check_option_spellings(probe: dict[str, Any], documents: list[MarkdownDocument]) -> Iterator[Finding]:
    """Options named in inline code outside a whole command, by a spelling no command's --help shows."""

    unshown = probe["unshown"]
    for document in documents:
        for number, line in document.prose:
            for match in INLINE_CODE.finditer(line):
                if command_argv(match.group(1)) is not None:
                    continue
                for spelling in sorted(set(OPTION.findall(match.group(1))) & unshown.keys()):
                    yield Finding(document.path, number, "command",
                                  f"{spelling} is a spelling no command's --help shows",
                                  f"write {' or '.join(unshown[spelling])}")


# Registry ---------------------------------------------------------------------------------------------------------

REGISTRY = "src/simplwin_controller/data/product_registry.json"
MCP_SOURCE = "src/mcp_server/simpl_mcp.py"


def mcp_surfaces(tree: Tree) -> dict[str, set[str]]:
    text = tree.text(MCP_SOURCE)
    found: dict[str, set[str]] = {"tool": set(), "resource": set(), "prompt": set()}
    if text is None:
        return found
    for node in ast.parse(text).body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                    and isinstance(decorator.func.value, ast.Name) and decorator.func.value.id == "mcp"
                    and decorator.func.attr in found):
                continue
            token = node.name
            if decorator.func.attr == "resource" and decorator.args and isinstance(decorator.args[0], ast.Constant):
                token = str(decorator.args[0].value)
            for keyword in decorator.keywords:
                if keyword.arg == "name" and isinstance(keyword.value, ast.Constant):
                    token = str(keyword.value.value)
            found[decorator.func.attr].add(token)
    return found


def _line_of(text: str, needle: str) -> int:
    index = text.find(needle)
    return text.count("\n", 0, index) + 1 if index >= 0 else 0


def check_registry(tree: Tree, probe: dict[str, Any]) -> Iterator[Finding]:
    text = tree.text(REGISTRY)
    if text is None:
        yield Finding(REGISTRY, 0, "registry", "the shipped registry is missing", "ship the generated registry")
        return
    registry = json.loads(text)
    surfaces = registry.get("surfaces", [])
    listed = {(row["kind"], row["token"]) for row in surfaces}
    commands = {token for tokens in probe["domains"].values() for token in tokens}
    for domain, error in sorted(probe["errors"].items()):
        yield Finding("src/simplwin_cli.py", 0, "registry", f"simplwin {domain} does not load: {error}",
                      "ship the module the domain imports")
    actual = {("cli-command", token) for token in commands}
    for kind, tokens in mcp_surfaces(tree).items():
        actual.update((f"mcp-{kind}", token) for token in tokens)
    for kind, token in sorted(actual - listed):
        yield Finding(REGISTRY, 0, "registry", f"the product registers {kind} {token!r}, which the registry omits",
                      "regenerate the registry and route the surface to a capability")
    for kind, token in sorted(listed - actual):
        if kind == "cli-command" and token.split()[0] in probe["errors"]:
            continue
        yield Finding(REGISTRY, _line_of(text, f'"token": "{token}"'), "registry",
                      f"the registry lists {kind} {token!r}, which the product does not register",
                      "regenerate the registry from the shipped sources")
    capability_ids = {item["id"] for item in registry.get("capabilities", [])}
    entry_points = {row["entry_point"] for row in surfaces}
    for row in surfaces:
        if row["capability_id"] not in capability_ids:
            yield Finding(REGISTRY, _line_of(text, f'"id": "{row["id"]}"'), "registry",
                          f"surface {row['id']} routes to unknown capability {row['capability_id']}",
                          "route it to a shipped capability")
    for item in registry.get("capabilities", []):
        line = _line_of(text, f'"id": "{item["id"]}"')
        if not item.get("entry_points"):
            yield Finding(REGISTRY, line, "registry", f"capability {item['id']} names no entry point",
                          "bind it to the command or tool that provides it, or leave it out of the shipped registry")
        for entry in item.get("entry_points", []):
            if entry not in entry_points:
                yield Finding(REGISTRY, line, "registry", f"capability {item['id']} names {entry!r}, which no surface "
                              "provides", "regenerate the registry")
        for value in _strings(item):
            for token in re.findall(r"(?<![\w./-])(?:src|docs|release|examples|skills|tools|ci|corpus)/[\w./-]+",
                                    value):
                if not tree.exists(token.rstrip("./")):
                    yield Finding(REGISTRY, line, "reference", f"capability {item['id']} names {token}, which the "
                                  "export lacks", "name a shipped path or describe it without one")


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


# Other references -------------------------------------------------------------------------------------------------

def check_pytest_roots(tree: Tree) -> Iterator[Finding]:
    text = tree.text("pyproject.toml") or ""
    options = tomllib.loads(text).get("tool", {}).get("pytest", {}).get("ini_options", {})
    for key in ("testpaths", "pythonpath"):
        for entry in options.get(key, []):
            if not tree.exists(entry):
                yield Finding("pyproject.toml", _line_of(text, f'"{entry}"'), "reference",
                              f"pytest {key} entry {entry} is not in the export",
                              "remove the entry or ship the directory")
    addopts = options.get("addopts", "")
    tokens = shlex.split(addopts if isinstance(addopts, str) else " ".join(addopts))
    for flag, value in zip(tokens, tokens[1:]):
        if flag != "-p" or value.startswith("no:"):
            continue
        module = value.replace(".", "/")
        if not any(tree.exists(f"{base}/{module}.py") or tree.exists(f"{base}/{module}/__init__.py")
                   for base in options.get("pythonpath", ["."])):
            yield Finding("pyproject.toml", _line_of(text, value), "reference",
                          f"pytest plugin {value} is not in the export", "ship the plugin or drop it from addopts")


def check_docker(tree: Tree) -> Iterator[Finding]:
    contexts: dict[str, str] = {}
    for compose in tree.glob("*docker-compose*.yml", "*compose*.yaml", "*/docker-compose*.yml", "**/compose.yml"):
        text = tree.text(compose) or ""
        base = str(PurePosixPath(compose).parent)
        lines = text.splitlines()
        context = None
        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("context:"):
                context = _normal(base, stripped.split(":", 1)[1].strip().strip("\"'"))
                if context is None or not tree.exists(context):
                    yield Finding(compose, number, "reference", "the build context is outside the export",
                                  "point the context at the repository")
            elif stripped.startswith("dockerfile:") and context:
                dockerfile = _normal(context, stripped.split(":", 1)[1].strip().strip("\"'"))
                if dockerfile and tree.exists(dockerfile):
                    contexts[dockerfile] = context
                else:
                    yield Finding(compose, number, "reference", f"Dockerfile {dockerfile} is not in the export",
                                  "ship the Dockerfile or correct the path")
            elif stripped.startswith("- ") and ":" in stripped and stripped[2:].lstrip("\"'").startswith(("./", "${")):
                source = stripped[2:].strip("\"'").split(":/", 1)[0]
                default = re.fullmatch(r"\$\{[A-Z0-9_]+:-([^}]+)\}", source)
                source = default.group(1) if default else source
                if source.startswith("./") and PurePosixPath(source).suffix:
                    resolved = _normal(base, source)
                    if resolved is None or not tree.exists(resolved):
                        yield Finding(compose, number, "reference",
                                      f"mounted file {source} is not in the export",
                                      "ship the file, or document it as an operator-supplied mount")
    for dockerfile in tree.glob("Dockerfile", "**/Dockerfile", "**/*.Dockerfile"):
        context = contexts.get(dockerfile, ".")
        for number, line in enumerate((tree.text(dockerfile) or "").splitlines(), 1):
            words = line.split()
            if not words or words[0].upper() not in {"COPY", "ADD"}:
                continue
            arguments = [word for word in words[1:] if not word.startswith("--")]
            if any(word.startswith("--from") for word in words[1:]) or len(arguments) < 2:
                continue
            for source in arguments[:-1]:
                if re.match(r"^[a-z]+://", source) or "$" in source:
                    continue
                resolved = _normal(context, source.rstrip("/"))
                if resolved is None or not (tree.exists(resolved) or tree.glob(resolved)):
                    yield Finding(dockerfile, number, "reference", f"COPY source {source} is not in the export",
                                  "ship the file or remove the COPY")


def check_systemd(tree: Tree) -> Iterator[Finding]:
    for unit in tree.glob("*.service", "**/*.service", "**/*.timer", "**/*.socket"):
        for number, line in enumerate((tree.text(unit) or "").splitlines(), 1):
            key, _, value = line.partition("=")
            if key.strip() not in {"ExecStart", "ExecStartPre", "WorkingDirectory", "EnvironmentFile"}:
                continue
            for token in value.split():
                token = token.lstrip("-@")
                if _looks_like_repository_path(token, tree) and not tree.exists(token):
                    yield Finding(unit, number, "reference", f"{key.strip()} names {token}, which the export lacks",
                                  "ship the file or name the installed path")


def _pointer(document: Any, pointer: str) -> bool:
    if pointer in ("", "/"):
        return True
    for part in pointer.lstrip("/").split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(document, dict) and part in document:
            document = document[part]
        elif isinstance(document, list) and part.isdigit() and int(part) < len(document):
            document = document[int(part)]
        else:
            return False
    return True


def check_schema_refs(tree: Tree) -> Iterator[Finding]:
    loaded: dict[str, Any] = {}

    def load(path: str) -> Any:
        if path not in loaded:
            try:
                loaded[path] = json.loads(tree.text(path) or "null")
            except json.JSONDecodeError:
                loaded[path] = None
        return loaded[path]

    def references(value: Any) -> Iterator[str]:
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "$ref" and isinstance(item, str):
                    yield item
                else:
                    yield from references(item)
        elif isinstance(value, list):
            for item in value:
                yield from references(item)

    for path in tree.glob("*.json", "**/*.json"):
        if "node_modules/" in path or "lock" in PurePosixPath(path).name:
            continue
        document = load(path)
        if document is None:
            continue
        for reference in sorted(set(references(document))):
            if re.match(r"^[a-zA-Z][\w+.-]*:", reference):
                continue
            location, _, fragment = reference.partition("#")
            target_path = _normal(str(PurePosixPath(path).parent), location) if location else path
            line = _line_of(tree.text(path) or "", f'"{reference}"')
            if target_path is None or target_path not in tree.file_set:
                yield Finding(path, line, "reference", f"$ref {reference} names a file the export lacks",
                              "ship the referenced schema or correct the reference")
            elif not _pointer(load(target_path), fragment):
                yield Finding(path, line, "reference", f"$ref {reference} does not resolve",
                              "point the reference at an existing definition")


# Versions ---------------------------------------------------------------------------------------------------------

def _python_minors(specifier: str) -> set[int]:
    minors = set(range(0, 40))
    for clause in specifier.split(","):
        match = re.fullmatch(r"\s*(>=|<=|<|>|==|~=)\s*3\.(\d+)(?:\.\d+)?\s*", clause)
        if not match:
            raise CheckError(f"requires-python clause {clause!r} is not understood")
        operator, minor = match.group(1), int(match.group(2))
        keep = {">=": lambda m: m >= minor, "~=": lambda m: m >= minor, ">": lambda m: m > minor,
                "<": lambda m: m < minor, "<=": lambda m: m <= minor, "==": lambda m: m == minor}[operator]
        minors = {item for item in minors if keep(item)}
    return minors


PYTHON_PHRASE = re.compile(r"\bPython\s+(3\.\d+)(\+|(?:\s*(?:,|or|and|to|–|-)\s*3\.\d+)*)")


def check_versions(tree: Tree, documents: list[MarkdownDocument]) -> Iterator[Finding]:
    text = tree.text("pyproject.toml")
    if text is None:
        yield Finding("pyproject.toml", 0, "version", "pyproject.toml is missing", "ship pyproject.toml")
        return
    project = tomllib.loads(text).get("project", {})
    version = project.get("version", "")
    supported = _python_minors(project.get("requires-python", ">=3.0"))
    span = f"3.{min(supported)}" + (f" to 3.{max(supported)}" if len(supported) > 1 else "")
    family = re.match(r"(\d+\.\d+)\.", version)
    release = re.compile(rf"(?<![\w.-]){re.escape(family.group(1))}\.\d+(?:(?:a|b|rc)\d+)?(?!\w|\.\d)") if family else None

    def lines() -> Iterator[tuple[str, int, str]]:
        for document in documents:
            for number, line in document.prose:
                yield document.path, number, line
            for _, _, body, _ in document.blocks:
                for number, line in body:
                    yield document.path, number, line

    for path, number, line in lines():
        for match in PYTHON_PHRASE.finditer(line):
            named = {int(item) for item in re.findall(r"3\.(\d+)", match.group(0))}
            listed = match.group(2) and not match.group(2).startswith("+")
            if named - supported or (listed and named != supported):
                yield Finding(path, number, "version", f"{match.group(0)!r} disagrees with requires-python "
                              f"({span})", f"state Python {span}")
        if release:
            for match in release.finditer(line):
                if match.group(0) != version:
                    yield Finding(path, number, "version", f"release {match.group(0)} differs from the package "
                                  f"version {version}", f"use {version}, or drop the number")
    for workflow in tree.glob(".github/workflows/*.yml", ".github/workflows/*.yaml"):
        for number, line in enumerate((tree.text(workflow) or "").splitlines(), 1):
            match = re.search(r"python-version:\s*\[([^\]]*)\]", line)
            if match:
                named = {int(item) for item in re.findall(r"3\.(\d+)", match.group(1))}
                if named != supported:
                    yield Finding(workflow, number, "version", f"CI tests Python {sorted(named)} but requires-python "
                                  f"allows {span}", "test exactly the supported versions")
    registry = tree.text(REGISTRY) or ""
    for number, line in enumerate(registry.splitlines(), 1):
        if '"platform"' in line:
            for minor in re.findall(r"Python 3\.(\d+)", line):
                if int(minor) not in supported:
                    yield Finding(REGISTRY, number, "version", f"platform names Python 3.{minor}, outside {span}",
                                  "record a supported Python version")


# Vocabulary -------------------------------------------------------------------------------------------------------

def _string_value(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(part.value if isinstance(part, ast.Constant) else "{}" for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left, right = _string_value(node.left), _string_value(node.right)
        if left is not None or right is not None:
            return (left or "{}") + (right or "{}")
    if isinstance(node, (ast.List, ast.Tuple)):
        parts = [_string_value(item) for item in node.elts]
        return "\n".join(part for part in parts if part is not None) or None
    return None


def _call_name(node: ast.Call) -> str:
    return node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")


def user_strings(source: str, entry_point: bool) -> Iterator[tuple[int, str]]:
    """Strings a user reads: parser help, refusals, result notes and messages, entry-point docstrings."""

    tree = ast.parse(source)
    passes_doc = "__doc__" in source
    if (entry_point or passes_doc) and ast.get_docstring(tree):
        yield tree.body[0].lineno, ast.get_docstring(tree) or ""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if _call_name(node) in PARSER_CALLS:
                for keyword in node.keywords:
                    if keyword.arg in PARSER_KEYWORDS:
                        value = _string_value(keyword.value)
                        if value:
                            yield keyword.value.lineno, value
            for keyword in node.keywords:
                if keyword.arg in TEXT_KEYS:
                    value = _string_value(keyword.value)
                    if value:
                        yield keyword.value.lineno, value
        elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and node.exc.args:
            value = _string_value(node.exc.args[0])
            if value:
                yield node.exc.args[0].lineno, value
        elif isinstance(node, ast.Dict):
            for key, value_node in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value in TEXT_KEYS:
                    value = _string_value(value_node)
                    if value:
                        yield value_node.lineno, value
        elif entry_point and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                node.name == "main" or node.name.endswith("_main") or any(
                    isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
                    and isinstance(item.func.value, ast.Name) and item.func.value.id == "mcp"
                    for item in node.decorator_list)):
            docstring = ast.get_docstring(node)
            if docstring:
                yield node.body[0].lineno, docstring
        elif isinstance(node, ast.keyword) and node.arg == "instructions":
            value = _string_value(node.value)
            if value:
                yield node.value.lineno, value


def vocabulary_findings(path: str, line: int, text: str, *, skip_reason: bool = False) -> Iterator[Finding]:
    for name, pattern, repair in (*VOCABULARY, TEST_INPUT_JARGON if skip_reason else OWNER_JARGON):
        for match in pattern.finditer(text):
            offset = text.count("\n", 0, match.start())
            yield Finding(path, line + offset, "vocabulary", f"{name}: {match.group(0)!r} in text a user reads", repair)


def is_test_source(path: str) -> bool:
    parts = PurePosixPath(path).parts
    return ("tests" in parts or parts[-1].startswith(("test_", "conftest")) or parts[-1].endswith("_test.py")
            or parts[-1] == "simplwin_test_fixtures.py")


def check_skip_reasons(path: str, source: str) -> Iterator[Finding]:
    tree = ast.parse(source)
    constants = {name.id: node.value for node in tree.body if isinstance(node, ast.Assign)
                 for name in node.targets if isinstance(name, ast.Name)}
    positions = {"skip": 0, "skipTest": 0, "SkipTest": 0, "skipif": None, "skipIf": 1, "skipUnless": 1,
                 "importorskip": 2}
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or _call_name(call) not in positions:
            continue
        position = positions[_call_name(call)]
        reason = next((kw.value for kw in call.keywords if kw.arg == "reason"), None)
        if reason is None and position is not None and position < len(call.args):
            reason = call.args[position]
        if reason is not None:
            value = constants.get(reason.id, reason) if isinstance(reason, ast.Name) else reason
            yield from vocabulary_findings(path, reason.lineno, _string_value(value) or "", skip_reason=True)


def _json_descriptions(value: Any, text: str) -> Iterator[tuple[int, str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"description", "title"} and isinstance(item, str):
                yield _line_of(text, json.dumps(item, ensure_ascii=False)[1:-1][:60]) or 1, item
            else:
                yield from _json_descriptions(item, text)
    elif isinstance(value, list):
        for item in value:
            yield from _json_descriptions(item, text)


def check_vocabulary(tree: Tree, documents: list[MarkdownDocument], domains: dict[str, tuple[str, str]]
                     ) -> Iterator[Finding]:
    entry_modules = {"src/" + module.replace(".", "/") + ".py" for module, _ in domains.values()}
    entry_modules.update({"src/simplwin_cli.py", MCP_SOURCE})
    entry_modules.update(tree.glob("src/*/__main__.py"))
    for path in tree.glob("*.py", "**/*.py"):
        source = tree.text(path)
        if source is None:
            continue
        try:
            if is_test_source(path):
                yield from check_skip_reasons(path, source)
                continue
            strings = list(user_strings(source, path in entry_modules))
        except SyntaxError as exc:
            yield Finding(path, exc.lineno or 0, "vocabulary", "the module does not parse", "fix the syntax")
            continue
        for line, text in strings:
            yield from vocabulary_findings(path, line, text)
    for path in tree.glob("*.json", "**/*.json"):
        if "node_modules/" in path or "/tests/" in path:
            continue
        text = tree.text(path) or ""
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            continue
        for line, value in _json_descriptions(document, text):
            yield from vocabulary_findings(path, line, value)
    for document in documents:
        for number, line in document.prose:
            yield from vocabulary_findings(document.path, number, line)


# Driver -----------------------------------------------------------------------------------------------------------

def _allowance(finding: Finding) -> Allowance | None:
    for allowance in ALLOWANCES:
        if (allowance.rule == finding.rule and fnmatch.fnmatch(finding.path, allowance.path)
                and allowance.contains in finding.message):
            return allowance
    return None


def markdown_documents(tree: Tree) -> list[MarkdownDocument]:
    documents = []
    for path in tree.glob("*.md", "**/*.md"):
        if "node_modules/" in path:
            continue
        text = tree.text(path)
        if text is not None:
            documents.append(parse_markdown(path, text))
    return documents


def run_check(root: str | Path) -> dict[str, Any]:
    root = Path(root)
    if not (root / "pyproject.toml").is_file():
        raise CheckError(f"{root} is not a staged export: pyproject.toml is missing")
    tree = Tree(root)
    documents = markdown_documents(tree)
    commands = list(documented_commands(documents))
    probe = run_probe(tree, [argv for _, _, _, argv, _ in commands])
    findings: list[Finding] = []
    for group in (check_markdown_references(tree, documents), check_pytest_roots(tree), check_docker(tree),
                  check_systemd(tree), check_schema_refs(tree), check_commands(probe, commands),
                  check_option_spellings(probe, documents), check_registry(tree, probe),
                  check_versions(tree, documents),
                  check_vocabulary(tree, documents, cli_domains(tree))):
        findings.extend(group)
    unique: dict[tuple[str, int, str, str], Finding] = {}
    for finding in findings:
        unique.setdefault((finding.path, finding.line, finding.rule, finding.message), finding)
    failing, accepted = [], []
    for finding in sorted(unique.values(), key=lambda item: (item.path, item.line, item.rule, item.message)):
        allowance = _allowance(finding)
        if allowance is None:
            failing.append(finding)
            continue
        finding.allowance, finding.pending = allowance.reason, allowance.pending
        accepted.append(finding)
    return {
        "tree": str(root),
        "files": len(tree.files),
        "documented_commands": len(commands),
        "findings": [asdict(item) for item in failing],
        "pending": [asdict(item) for item in accepted if item.pending],
        "allowed": len([item for item in accepted if not item.pending]),
        "success": not failing,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tree", help="the staged export's repository directory")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    arguments = parser.parse_args(argv)
    tree = Path(arguments.tree).resolve()
    with tempfile.TemporaryDirectory(prefix="export-check-cwd-") as empty:
        previous = Path.cwd()
        os.chdir(empty)
        try:
            report = run_check(tree)
        except (CheckError, OSError, ValueError, subprocess.SubprocessError) as exc:
            print(f"export-check: {exc}", file=sys.stderr)
            return 2
        finally:
            os.chdir(previous)
    if arguments.json:
        print(json.dumps(report, indent=2))
    else:
        for item in report["findings"]:
            print(Finding(**item).text())
        for item in report["pending"]:
            print(f"pending since {item['pending']}: {Finding(**item).text()} ({item['allowance']})")
        print(f"export-check: {len(report['findings'])} findings, {len(report['pending'])} pending, "
              f"{report['documented_commands']} documented commands parsed, {report['files']} files")
    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
