"""Every place that turns an outside name into a file name answers the fixed list the same way on every Python."""

from types import SimpleNamespace

import pytest

from simpl_compiler.splus_library import SPlusLibraryError, _flat_filename
from simplwin_artifact.diff import ArtifactDiffError, _safe_name
from simplwin_catalog.library import LibraryError
from simplwin_catalog.library_archive import _MemberChecks
from simplwin_clz.program_info import validate_assembly_name
from simplwin_fsio.tests.test_names import NAMES, ORDINARY
from simplwin_project import splus_outputs
from simplwin_project.ide_archive import filename
from simplwin_project.module_selection import UserModuleSearch
from simplwin_project.native_intake import MODULE_LOCATION, NativeIntakeError
from simplwin_toolchain.graphics_inputs import GraphicsInputError, _flat_name as graphics_name
from simplwin_toolchain.ir_inputs import IrInputError, _flat_name as ir_name
from simplwin_transaction.document import TransactionError, _file_name
from simplwin_transaction.slot import SlotError, _require_flat_name
from smw_parser.device_tree import DeviceTreeError
from smw_parser.relabel import _require_program_file_name

NON_ASCII = {"caf\u00e9.txt"}


def _refuses(call, error, check=lambda exc: True):
    try:
        call()
    except error as exc:
        assert check(exc), exc
        return True
    return False


def _ide_archive(name, tmp_path):
    return _refuses(lambda: filename(name), ValueError, lambda e: "qualified flat Windows filename" in str(e))


def _splus_outputs(name, tmp_path):
    meta = {"role": "program", "directory": "C:\\Program", "seconds": "0"}
    logical = f"program/{name}"
    descriptor = SimpleNamespace(
        metadata=meta, logical_path=logical, sha256="0" * 64, kind="x", compatibility={},
        version=splus_outputs._version(logical, meta, "0" * 64),
    )
    return _refuses(lambda: splus_outputs.materialize([(descriptor, b"")], tmp_path), ValueError,
                    lambda e: str(e) == "invalid locked compiled-module input")


def _module_selection(name, tmp_path):
    search = UserModuleSearch(tmp_path, tmp_path, tmp_path, set())
    try:
        search.resolve(name)
    except NativeIntakeError as exc:
        assert exc.code == MODULE_LOCATION and "requires its original location" in str(exc)
        return True
    except KeyError:
        pass  # an accepted name whose suffix is not a module's
    return False


def _library_archive(name, tmp_path):
    return _refuses(lambda: _MemberChecks(10**6, 10**12, 10**12).check(name, False, 0), LibraryError,
                    lambda e: str(e) == "library archive has an unsafe member")


def _program_info(name, tmp_path):
    return _refuses(lambda: validate_assembly_name(name), ValueError, lambda e: "assembly_name" in str(e))


def _graphics_inputs(name, tmp_path):
    return _refuses(lambda: graphics_name(name), GraphicsInputError)


def _ir_inputs(name, tmp_path):
    return _refuses(lambda: ir_name(name + ".ir"), IrInputError)


def _relabel(name, tmp_path):
    return _refuses(lambda: _require_program_file_name(name + ".smw", "PrNm"), DeviceTreeError,
                    lambda e: e.code == "DT-LABEL-INVALID")


def _slot(name, tmp_path):
    return _refuses(lambda: _require_flat_name(name), SlotError, lambda e: e.code == "TXN-PRESERVE-UNSAFE-NAME")


def _diff(name, tmp_path):
    return _refuses(lambda: _safe_name(name), ArtifactDiffError)


def _document(name, tmp_path):
    return _refuses(lambda: _file_name(name, "candidate.package.name"), TransactionError,
                    lambda e: e.code == "TXN-DOCUMENT-MALFORMED")


def _splus_library(name, tmp_path):
    return _refuses(lambda: _flat_filename(name, "library member"), SPlusLibraryError)


ACCEPTED = {
    _ide_archive: set(ORDINARY) - NON_ASCII,
    _splus_outputs: set(ORDINARY),
    _module_selection: set(ORDINARY),
    _library_archive: set(ORDINARY) | {"a/b"},
    _program_info: set(ORDINARY),
    _graphics_inputs: set(ORDINARY) - NON_ASCII,
    # The name gains ".ir", so a trailing dot or space, or no name at all, is no longer last.
    _ir_inputs: set(ORDINARY) - NON_ASCII | {"name.", "name ", "name. ", "...", ".", "..", ""},
    _relabel: set(ORDINARY),
    _slot: set(ORDINARY),
    _diff: set(ORDINARY) | {"a/b"},
    _document: set(ORDINARY) - NON_ASCII - {".CON"},
    _splus_library: set(ORDINARY),
}


@pytest.mark.parametrize("place", list(ACCEPTED), ids=lambda place: place.__name__.lstrip("_"))
def test_each_place_refuses_exactly_what_the_rule_and_its_own_checks_refuse(place, tmp_path):
    accepted = {name for name in NAMES if not place(name, tmp_path / str(NAMES.index(name)))}
    assert accepted == ACCEPTED[place]
