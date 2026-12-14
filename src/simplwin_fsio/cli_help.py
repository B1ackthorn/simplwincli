"""Help sentences shared by the `simplwin` command parsers, and older option spellings kept out of --help."""

from __future__ import annotations

import argparse
import copy

STORE = "the asset store folder, as given to simplwin setup"
MANIFEST = "the project's simplwin.project.json"
LOCK = "the project's simplwin.lock.json"
KNOWN_HOSTS = "known_hosts file holding the processor's pinned SSH host key"
CREDENTIAL_FILE = "owner-only (0600) file with CRESTRON_PASS= and, optionally, CRESTRON_USER= lines"
USERNAME = "console user, unless the credential file names one; default %(default)s"
CREDENTIAL_REF = "env-dev:NAME, where environment variable NAME holds the password; never the password itself"
IDENTITY_FILE = "owner-only SSH private key file to log in with instead of a password"
LEASE_DIR = "folder recording who holds each processor's console; defaults to $SIMPLWIN_SESSION_LEASE_DIR or a temp folder"
SLOT = "program slot, 1 to 10"
PACKAGE = "the built .lpz"
BUILD_RESULT = "the compile-result.json the build wrote beside the .lpz"
SOURCE = "the program's .smw in the project, which the .lpz was built from"
SCENARIO = "the scenario JSON, from simplwin scenario draft"
TRANSACTION = "the transaction JSON, from simplwin transaction draft"
PRESERVE_TO = "a new or empty folder for this load's receipt and the slot's earlier files; restoring needs it"
TARGET_POLICY = "the processor's target policy JSON, from simplwin deploy target-policy"
ACTOR_ID = "who is making this change, recorded with it"
LIBRARY_STORE = "asset store holding the installed programming tables; requires --tables"
TABLES = "SNAPSHOT_ID@VERSION of the programming tables simplwin setup installed"
USER_DB = "a folder of the user's own IR drivers (repeatable)"
STOCK_ARCHIVE = "Crestron's stock IR driver archive (CresIRDB.zip)"
STOCK_ROOT = "a folder of loose stock IR drivers (repeatable)"
IR_REFERENCE = "an .lpz SIMPL Windows built from this program, to verify the IR drivers against"
IR_ACCEPTANCE = "JSON of your acceptance of this program's IR driver digests: source_sha256 and drivers"
PROJECT_ROOT = "the project folder; defaults to the folder holding the project file"
OFFLINE = "refuse any locked asset that can be used only on its asset server"
IR_PROFILE = "JSON of SIMPL Windows IR search settings: UserDB, CrestronDBPath, Copy* flags"
SECRET_ROOT = "folder of secret files; defaults to SIMPLWIN_SECRET_ROOT"
JSON = "print the full JSON report instead of a summary"


class _HiddenSpellingFormatter(argparse.HelpFormatter):
    def _format_action_invocation(self, action: argparse.Action) -> str:
        hidden = getattr(action, "hidden_spellings", ())
        if hidden:
            action = copy.copy(action)
            action.option_strings = [spelling for spelling in action.option_strings if spelling not in hidden]
        return super()._format_action_invocation(action)


def hide_spellings(parser: argparse.ArgumentParser, action: argparse.Action, *spellings: str) -> argparse.Action:
    """Keep accepting `spellings` for `action` but leave them out of the parser's --help.

    Usage lines show only an option's first spelling, so the shown spelling must come first.
    """

    if not spellings or action.option_strings[0] in spellings or set(spellings) - set(action.option_strings):
        raise ValueError(f"cannot hide {spellings} of {action.option_strings}")
    action.hidden_spellings = frozenset(spellings)  # type: ignore[attr-defined]
    if action.metavar is None and action.nargs != 0:
        action.metavar = action.option_strings[0].lstrip("-").replace("-", "_").upper()
    if not issubclass(parser.formatter_class, _HiddenSpellingFormatter):
        parser.formatter_class = type("HelpFormatter", (_HiddenSpellingFormatter, parser.formatter_class), {})
    return action
