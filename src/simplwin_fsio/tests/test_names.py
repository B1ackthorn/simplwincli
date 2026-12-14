import pytest

from simplwin_fsio import windows_cannot_store

DEVICE_NAMES = (
    "CON", "con", "Con.txt", "nul.tar.gz", "AUX ", "PRN  .txt", "COM1", "com9.log", "LPT1", "lpt5.dat", "COM0", "LPT0",
    "COM\u00b9", "lpt\u00b3.txt", "CONIN$", "conout$.log", "NUL:stream",
)
FORBIDDEN_CHARACTERS = ("a<b", "a>b", "a:b", 'a"b', "a/b", "a\\b", "a|b", "a?b", "a*b", "a\x00b", "a\x1fb", "a\tb")
TRAILING = ("name.", "name ", "name. ", "...")
NOT_A_NAME = (".", "..", "")
REFUSED = DEVICE_NAMES + FORBIDDEN_CHARACTERS + TRAILING + NOT_A_NAME
ORDINARY = (
    "CONSOLE.txt", "COM10", "LPT10.txt", "AUXILIARY", "NULL", "CON_1.txt", "xCON", ".CON", "COM 1", "Program.smw",
    "caf\u00e9.txt",
)
NAMES = REFUSED + ORDINARY


def test_the_fixed_list_covers_every_kind_of_name():
    assert len(set(NAMES)) == len(NAMES) >= 40


@pytest.mark.parametrize("name", REFUSED)
def test_a_name_windows_cannot_store_is_refused(name):
    assert windows_cannot_store(name)


@pytest.mark.parametrize("name", ORDINARY)
def test_a_name_that_only_looks_reserved_is_accepted(name):
    assert not windows_cannot_store(name)
