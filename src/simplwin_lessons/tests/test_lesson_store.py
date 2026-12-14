from concurrent.futures import ThreadPoolExecutor
from datetime import date
import json
import os
from pathlib import Path
import stat

import pytest

from simplwin_cli import main
from simplwin_lessons import store


@pytest.fixture
def folder(tmp_path, monkeypatch):
    path = tmp_path / "private" / "lessons"
    monkeypatch.setenv("SIMPLWIN_LESSONS_DIR", str(path))
    return path


FIELDS = ["--title", "Test indicator", "--symptom", "Indicator is dark", "--cause", "Input is low",
          "--check", "Read the test input"]


def test_cli_add_list_filter_and_show(folder, capsys):
    assert main(["lessons", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []
    assert folder.is_dir()
    assert main(["lessons", "add", *FIELDS, "--device", "Test panel", "--body", "Observe again."]) == 0
    lesson_id = capsys.readouterr().out.strip()
    assert main(["lessons", "list", "--json", "--filter", "AGAIN"]) == 0
    assert json.loads(capsys.readouterr().out) == [{
        "id": lesson_id, "title": "Test indicator", "symptom": "Indicator is dark",
        "device": "Test panel", "date": date.today().isoformat(),
    }]
    assert main(["lessons", "list", "--filter", "absent"]) == 0
    assert capsys.readouterr().out == ""
    assert main(["lessons", "list"]) == 0
    assert lesson_id in capsys.readouterr().out
    assert main(["lessons", "show", lesson_id]) == 0
    path = folder / f"{lesson_id}.md"
    assert capsys.readouterr().out == path.read_text(encoding="utf-8")
    if os.name == "posix":
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_template_import_and_round_trip(folder, tmp_path, capsys):
    template = Path(__file__).resolve().parents[3] / "docs" / "LESSON-TEMPLATE.md"
    text = template.read_text(encoding="utf-8").replace("YYYY-MM-DD", "2026-04-08")
    source = tmp_path / "import.md"
    source.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
    assert main(["lessons", "add", "--from", str(source)]) == 0
    lesson_id = capsys.readouterr().out.strip()
    assert main(["lessons", "show", lesson_id]) == 0
    assert capsys.readouterr().out == text
    assert main(["lessons", "add", "--from", str(source), "--device", "Panel"]) != 0
    assert main(["lessons", "add", "--title", "Incomplete"]) != 0
    assert len(list(folder.glob("*.md"))) == 1


@pytest.mark.parametrize(("fragment", "reason"), [
    ("PASSWORD" + "=example", "credential assignment"),
    ('"refresh_token"' + ': "example"', "credential assignment"),
    ("CRESTRON_PASS" + "=example", "credential assignment"),
    ("username" + ": example", "credential assignment"),
    ("Bearer " + "x" * 24, "authorization header"),
    ("https://" + "example:example@example.invalid", "URL credentials"),
    ("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "private key"),
    ("ghp_" + "x" * 36, "token pattern"),
    ("--password " + "example", "password argument"),
])
def test_secret_refusal_never_echoes_input(folder, capsys, fragment, reason):
    assert main(["lessons", "add", *FIELDS, "--body", fragment]) != 0
    result = capsys.readouterr()
    assert reason in result.err and fragment not in result.err and not result.out
    assert not folder.exists()


def test_edited_or_imported_secret_cannot_be_served(folder, capsys):
    assert main(["lessons", "add", *FIELDS]) == 0
    lesson_id = capsys.readouterr().out.strip()
    path = folder / f"{lesson_id}.md"
    content = path.read_text() + "\napi_key" + "=example\n"
    path.write_text(content)
    for command in (["show", lesson_id], ["list", "--json"], ["add", "--from", str(path)]):
        assert main(["lessons", *command]) != 0
        result = capsys.readouterr()
        assert "credential assignment" in result.err and "example" not in result.err and not result.out


@pytest.mark.parametrize(("field", "value", "reason"), [
    ("--title", "a" * 121, "title"),
    ("--symptom", "a" * 513, "symptom"),
    ("--device", "a" * 121, "device"),
    ("--cause", "first\nsecond", "one printable line"),
    ("--check", "\x1b[1m", "one printable line"),
    ("--body", "\n".join(["a"] * 7), "6 lines"),
    ("--body", "word" * 257, "1024"),
    ("--date", "2026-02-31", "YYYY-MM-DD"),
    ("--body", "\U0001f600" * 1024, "4096 bytes"),
])
def test_cli_bounds(folder, capsys, field, value, reason):
    assert main(["lessons", "add", *FIELDS, field, value]) != 0
    assert reason in capsys.readouterr().err
    assert not folder.exists()


@pytest.mark.parametrize("data", [b"x" * (store.MAX_BYTES + 1), b"", b"\xff", b"# Title\n- Unknown: text"])
def test_import_refuses_invalid_file(folder, tmp_path, data):
    path = tmp_path / "import.md"
    path.write_bytes(data)
    assert main(["lessons", "add", "--from", str(path)]) != 0
    assert not folder.exists()


def test_bounded_collection_with_concurrent_writers(folder, monkeypatch):
    monkeypatch.setattr(store, "MAX_LESSONS", 2)
    lesson = store.Lesson("Indicator", "Dark", "Low input", "Read input", "2026-02-01")

    def attempt(_):
        try:
            return store.add(lesson)
        except ValueError as error:
            assert "limit of 2" in str(error)
            return None

    with ThreadPoolExecutor(max_workers=3) as pool:
        ids = {key for key in pool.map(attempt, range(3)) if key}
    assert {row["id"] for row in store.list_lessons()} == ids
    assert len(ids) == 2
    (folder / ("0" * 32 + ".md")).touch()
    monkeypatch.setattr(store, "read_file", lambda path: pytest.fail("over-limit collection read a file"))
    with pytest.raises(ValueError, match="more than 2"):
        store.list_lessons()


def test_id_and_file_boundary(folder):
    for invalid in ("../outside", "a/" + "0" * 32, "C:\\outside", "0" * 33):
        with pytest.raises(ValueError, match="invalid lesson ID"):
            store.show(invalid)
    key = "1" * 32
    with pytest.raises(ValueError, match="not found"):
        store.show(key)
    (folder / "unrelated.md").write_text("unrelated")
    assert store.list_lessons() == []
    try:
        (folder / f"{key}.md").symlink_to(folder / "unrelated.md")
    except OSError:
        pytest.skip("symlink creation unavailable")
    with pytest.raises(ValueError, match="regular lesson file"):
        store.show(key)


@pytest.mark.parametrize(("platform", "data_home", "appdata", "expected"), [
    ("win32", "ignored", "LocalData", "LocalData"),
    ("win32", "ignored", "", "AppData/Local"),
    ("darwin", "ignored", "", "Library/Application Support"),
    ("linux", "local-data", "", "local-data"),
    ("linux", "", "", ".local/share"),
])
def test_platform_location(tmp_path, monkeypatch, platform, data_home, appdata, expected):
    monkeypatch.delenv("SIMPLWIN_LESSONS_DIR", raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(store.sys, "platform", platform)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / data_home) if data_home else "")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / appdata) if appdata else "")
    assert store.lessons_dir() == tmp_path / expected / "simplwin" / "lessons"
    monkeypatch.setenv("SIMPLWIN_LESSONS_DIR", str(tmp_path / "override"))
    assert store.lessons_dir() == tmp_path / "override"
