"""Every `simplwin` command, option and positional explains itself, and each thing has one spelling in --help."""

from __future__ import annotations

import argparse
import contextlib
import io
import re
from unittest import mock

import pytest

import simplwin_cli
from simplwin_fsio import cli_help

# An option string that every command spells the same way, and the sentence its help starts with there.
SHARED = {
    "--store": cli_help.STORE,
    "--lock": cli_help.LOCK,
    "--manifest": cli_help.MANIFEST,
    "--known-hosts": cli_help.KNOWN_HOSTS,
    "--credential-file": cli_help.CREDENTIAL_FILE,
    "--credential-ref": cli_help.CREDENTIAL_REF,
    "--identity-file": cli_help.IDENTITY_FILE,
    "--lease-dir": cli_help.LEASE_DIR,
    "--actor-id": cli_help.ACTOR_ID,
    "--username": "console user",
}

# Older spellings that still parse: (command, older spelling, the spelling --help shows).
OLD_SPELLINGS = [
    (("deploy", "inspect"), "--user", "--username"),
    (("deploy", "run"), "--user", "--username"),
    (("deploy", "build-and-run"), "--user", "--username"),
    (("deploy", "restore-rollback"), "--user", "--username"),
    (("deploy", "cpz"), "--user", "--username"),
    (("deploy", "cpz-restore"), "--user", "--username"),
    (("deploy", "run"), "--lpz", "--package"),
    (("deploy", "first-load"), "--project", "--manifest"),
    (("deploy", "first-load-restore"), "--project", "--manifest"),
    (("scenario", "probe"), "--project", "--manifest"),
    (("scenario", "validate"), "--project", "--manifest"),
    (("scenario", "draft"), "--project", "--manifest"),
    (("scenario", "run"), "--project", "--manifest"),
    (("transaction", "validate"), "--project", "--manifest"),
    (("transaction", "draft"), "--project", "--manifest"),
    (("transaction", "run"), "--project", "--manifest"),
    (("catalog", "device-refresh"), "--out", "--output"),
    (("home", "build"), "--timeout-seconds", "--timeout"),
    (("home", "import-handoff"), "--deadline", "--deadline-seconds"),
    (("project", "adopt"), "--rollback", "--rollback-lpz"),
    (("project", "adopt"), "--ir-user-root", "--user-db"),
    (("project", "adopt"), "--ir-stock-archive", "--stock-archive"),
    (("project", "adopt"), "--ir-stock-root", "--stock-root"),
    (("project", "adopt"), "--ir-reference", "--reference"),
    (("project", "adopt"), "--ir-acceptance", "--acceptance"),
    (("toolchain", "ir-lock"), "--user-root", "--user-db"),
    (("lint",), "--module-manifest", "--manifest"),
    (("lint",), "--module-lock", "--lock"),
    (("lint",), "--module-store", "--store"),
]


class _Captured(Exception):
    def __init__(self, parser: argparse.ArgumentParser) -> None:
        self.parser = parser


def _capture(self: argparse.ArgumentParser, *args: object, **kwargs: object) -> None:
    raise _Captured(self)


def _domains() -> list[str]:
    with contextlib.redirect_stdout(io.StringIO()) as listing:
        simplwin_cli.main(["--help"])
    return re.search(r"\{([a-z|-]+)\}", listing.getvalue()).group(1).split("|")


def _domain_parser(domain: str) -> argparse.ArgumentParser | None:
    with (
        mock.patch.object(argparse.ArgumentParser, "parse_args", _capture),
        mock.patch.object(argparse.ArgumentParser, "parse_known_args", _capture),
        contextlib.redirect_stdout(io.StringIO()),
    ):
        try:
            simplwin_cli.main([domain])
        except _Captured as captured:
            return captured.parser
    return None


def _walk(parser: argparse.ArgumentParser, path: tuple[str, ...]):
    """Yield (path, parser, action, summary) for every argument of a parser tree; summary is set for subcommands."""

    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            summaries = {choice.dest: choice.help for choice in action._choices_actions}
            seen: set[int] = set()
            for name, child in action.choices.items():
                if id(child) not in seen:
                    seen.add(id(child))
                    yield path + (name,), child, None, summaries.get(name)
                    yield from _walk(child, path + (name,))
        elif not isinstance(action, argparse._HelpAction):
            yield path, parser, action, None


def undocumented(parser: argparse.ArgumentParser, path: tuple[str, ...]) -> list[str]:
    """Each subcommand without a summary and each argument without help; a hidden (suppressed) one is deliberate."""

    problems = []
    for where, _, action, summary in _walk(parser, path):
        name = " ".join(where)
        if action is None:
            if not summary or summary is argparse.SUPPRESS:
                problems.append(f"{name}: no summary")
        elif not action.help:
            problems.append(f"{name} {'/'.join(action.option_strings) or action.dest}: no help")
    return problems


@pytest.fixture(scope="module")
def parsers() -> dict[str, argparse.ArgumentParser]:
    found = {domain: _domain_parser(domain) for domain in _domains()}
    assert [domain for domain, parser in found.items() if parser is None] == ["version"]
    return {domain: parser for domain, parser in found.items() if parser is not None}


def _leaf(parsers: dict[str, argparse.ArgumentParser], path: tuple[str, ...]) -> argparse.ArgumentParser:
    parser = parsers[path[0]]
    for name in path[1:]:
        parser = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices[name]
    return parser


def test_every_domain_has_a_description(parsers) -> None:
    assert [domain for domain, parser in parsers.items() if not parser.description] == []


def test_every_command_option_and_positional_has_help(parsers) -> None:
    problems = [problem for domain, parser in parsers.items() for problem in undocumented(parser, ("simplwin", domain))]
    assert problems == []


def test_an_undocumented_option_or_command_is_reported() -> None:
    parser = _domain_parser("lessons")
    assert undocumented(parser, ("lessons",)) == []
    parser.add_argument("--bare")
    commands = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    commands.add_parser("child").add_argument("value")
    commands.add_parser("hidden", help="has a summary").add_argument("--quiet", help=argparse.SUPPRESS)

    assert undocumented(parser, ("lessons",)) == [
        "lessons child: no summary",
        "lessons child value: no help",
        "lessons --bare: no help",
    ]


def test_a_shared_option_reads_the_same_everywhere(parsers) -> None:
    differing = [
        f"{' '.join(path)} {action.option_strings[0]}: {action.help}"
        for domain, parser in parsers.items()
        for path, _, action, _ in _walk(parser, ("simplwin", domain))
        if action is not None and action.option_strings and action.option_strings[0] in SHARED
        and not action.help.startswith(SHARED[action.option_strings[0]])
    ]
    assert differing == []


def test_help_shows_one_spelling_of_each_option(parsers) -> None:
    shown = []
    for domain, parser in parsers.items():
        for path, owner, action, _ in _walk(parser, ("simplwin", domain)):
            hidden = getattr(action, "hidden_spellings", ())
            text = owner.format_help()
            shown.extend(f"{' '.join(path)} {spelling}" for spelling in hidden
                         if re.search(rf"(?<![\w-]){re.escape(spelling)}(?![\w-])", text))
    assert shown == []


def _required_argv(parser: argparse.ArgumentParser) -> list[str]:
    """The least argv the parser accepts: one value for each required argument and each required group."""

    def value(action: argparse.Action) -> list[str]:
        if action.nargs == 0:
            return []
        token = str(action.choices[0] if action.choices else "1")
        return [token] if action.nargs in (None, "?", 1, "*", "+") else [token] * action.nargs

    argv: list[str] = []
    for group in parser._mutually_exclusive_groups:
        if group.required:
            action = group._group_actions[0]
            argv += (action.option_strings[:1] + value(action)) if action.option_strings else value(action)
    grouped = {id(action) for group in parser._mutually_exclusive_groups for action in group._group_actions}
    for action in parser._actions:
        if id(action) in grouped or isinstance(action, argparse._HelpAction):
            continue
        if action.option_strings and action.required:
            argv += [action.option_strings[0], *value(action)]
        elif not action.option_strings and action.nargs not in ("?", "*"):
            argv += value(action)
    return argv


@pytest.mark.parametrize(("path", "older", "shown"), OLD_SPELLINGS, ids=lambda item: str(item))
def test_an_older_spelling_parses_to_the_same_value(parsers, path, older, shown) -> None:
    parser = _leaf(parsers, path)
    action = parser._option_string_actions[shown]
    assert action.option_strings[0] == shown and older in action.hidden_spellings
    base = _required_argv(parser)
    if action.required:
        base = base[: base.index(shown)] + base[base.index(shown) + 2:]
    given = "4" if action.nargs != 0 else None

    def parse(spelling: str) -> argparse.Namespace:
        return parser.parse_args([*base, spelling, *([given] if given else [])])

    assert vars(parse(older)) == vars(parse(shown))
    assert getattr(parse(older), action.dest) not in (None, [], action.default)
