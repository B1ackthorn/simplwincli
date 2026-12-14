import stat

from simplwin_fsio import _platform, group_other_bits


def test_group_and_other_bits_are_reported_on_posix(monkeypatch):
    monkeypatch.setattr(_platform, "is_windows", lambda: False)
    assert group_other_bits(stat.S_IFREG | 0o600) == 0
    assert group_other_bits(stat.S_IFREG | 0o640) == 0o040
    assert group_other_bits(stat.S_IFREG | 0o606) == 0o006


def test_windows_modes_never_count_as_exposed(monkeypatch):
    monkeypatch.setattr(_platform, "is_windows", lambda: True)
    assert group_other_bits(stat.S_IFREG | 0o666) == 0
