from __future__ import annotations

from simplwin_toolchain import registry as reg

_SYNTHETIC_REG = (
    "Windows Registry Editor Version 5.00\n"
    "\n"
    "[HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Vendor\\Database]\n"
    '"Version"="1.2"\n'
    "\n"
    "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Vendor\\Database]\n"
    '"Version"="1.2"\n'
    '@="Other"\n'
)


def test_parse_registry_recovers_every_section() -> None:
    parsed = reg.parse_registry(_SYNTHETIC_REG)
    assert parsed.preamble == "Windows Registry Editor Version 5.00"
    assert len(parsed.sections) == 2
    assert parsed.sections[0].key == "HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432Node\\Vendor\\Database"
    assert parsed.sections[0].header_suffix == ""
    assert parsed.sections[1].body == ('"Version"="1.2"', '@="Other"')


def test_find_all_is_case_insensitive() -> None:
    parsed = reg.parse_registry(_SYNTHETIC_REG)
    assert parsed.find_all("hkey_local_machine\\software\\vendor\\database") == (parsed.sections[1],)
    assert parsed.find("HKEY_LOCAL_MACHINE\\SOFTWARE\\Absent") is None


def test_render_round_trip_preserves_sections() -> None:
    parsed = reg.parse_registry(_SYNTHETIC_REG)
    reparsed = reg.parse_registry(parsed.render())
    assert reparsed.sections == parsed.sections
