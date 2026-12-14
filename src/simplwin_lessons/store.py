from __future__ import annotations

from dataclasses import dataclass
from datetime import date as calendar_date
import os
from pathlib import Path
import re
import stat
import sys
from uuid import uuid4

from simplwin_fsio import FileLock, canonical_directory, write_atomic

MAX_BYTES = 4096
MAX_LESSONS = 256
MAX_BODY_LINES = 6
FIELD_LIMITS = {"title": 120, "symptom": 512, "cause": 512, "check": 512, "device": 120, "date": 10}
ID = re.compile(r"[0-9a-f]{32}")
SECRET_PATTERNS = (
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----", re.I)),
    ("credential assignment", re.compile(
        r"""\b(?:[\w.-]+[_-])?(?:pass(?:word|wd|phrase)?|pwd|user(?:name)?|login|"""
        r"""(?:api|access|private)[_ -]?key|(?:access|refresh|auth|api)?[_-]?token|"""
        r"""(?:client[_-]?)?secret|credentials?)s?["']?\s*[:=]\s*\S""", re.I)),
    ("password argument", re.compile(r"(?:--(?:password|passwd|passphrase)|\bpassword\s+is)\s+\S", re.I)),
    ("token argument", re.compile(r"--(?:token|api-key|access-token|client-secret)\s+\S", re.I)),
    ("authorization header", re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.I)),
    ("URL credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.I)),
    ("token pattern", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[\w-]{16,}|"
        r"xox[abposr]-[\w-]{10,}|sk-[\w-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{35}|"
        r"swm_[\w-]{6,}\.[\w-]{16,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)")),
)


def lessons_dir() -> Path:
    if override := os.environ.get("SIMPLWIN_LESSONS_DIR"):
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", ""))
        if not base.is_absolute():
            base = Path.home() / ".local" / "share"
    return base / "simplwin" / "lessons"


def _folder() -> Path:
    path = lessons_dir()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return canonical_directory(path)


def _check_secrets(text: str) -> None:
    for reason, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            raise ValueError(f"lesson refused: possible {reason}")


@dataclass(frozen=True)
class Lesson:
    title: str
    symptom: str
    cause: str
    check: str
    date: str
    device: str = ""
    body: str = ""

    def __post_init__(self) -> None:
        for name, limit in FIELD_LIMITS.items():
            value = getattr(self, name)
            if not value.strip() and name != "device":
                raise ValueError(f"missing required field: {name}")
            if len(value) > limit or (value and not value.isprintable()):
                raise ValueError(f"{name} must be one printable line of at most {limit} characters")
        if len(self.body) > 1024 or len(self.body.splitlines()) > MAX_BODY_LINES:
            raise ValueError(f"body exceeds 1024 characters or {MAX_BODY_LINES} lines")
        if any(line and not line.isprintable() for line in self.body.split("\n")):
            raise ValueError("body contains a control character")
        text = self.markdown()
        if len(text.encode("utf-8")) > MAX_BYTES:
            raise ValueError(f"lesson exceeds {MAX_BYTES} bytes")
        _check_secrets(text)
        try:
            parsed = calendar_date.fromisoformat(self.date)
        except ValueError:
            parsed = None
        if parsed is None or parsed.isoformat() != self.date:
            raise ValueError("date must be a calendar date in YYYY-MM-DD format")

    def markdown(self) -> str:
        lines = [f"# {self.title}"]
        for name in ("symptom", "cause", "check", "device", "date"):
            if value := getattr(self, name):
                lines.append(f"- {name.capitalize()}: {value}")
        if self.body:
            lines.extend(["", self.body])
        return "\n".join(lines) + "\n"

    @classmethod
    def parse(cls, text: str) -> Lesson:
        header, _, body = text.partition("\n\n")
        title, *lines = header.rstrip("\n").split("\n")
        if not title.startswith("# "):
            raise ValueError("lesson must start with a Markdown title (# Title)")
        fields = {"title": title[2:]}
        for line in lines:
            label, separator, value = line.partition(":")
            name = label.removeprefix("- ").lower()
            if not separator or not label.startswith("- ") or name not in FIELD_LIMITS or name in fields:
                raise ValueError("unknown or duplicate lesson header")
            fields[name] = value.strip()
        for name in ("symptom", "cause", "check", "date"):
            if name not in fields:
                raise ValueError(f"missing required field: {name}")
        return cls(**fields, body=body.rstrip("\n"))


def read_file(path: Path) -> Lesson:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected a regular lesson file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("expected a regular lesson file")
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"lesson exceeds {MAX_BYTES} bytes")
    try:
        text = data.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise ValueError("lesson must be UTF-8 Markdown") from None
    _check_secrets(text)
    return Lesson.parse(text)


def _entries(folder: Path) -> list[Path]:
    paths = []
    with os.scandir(folder) as entries:
        for entry in entries:
            if entry.name.endswith(".md") and ID.fullmatch(entry.name[:-3]):
                if len(paths) == MAX_LESSONS:
                    raise ValueError(f"more than {MAX_LESSONS} lessons; archive older files before listing")
                paths.append(folder / entry.name)
    return paths


def add(lesson: Lesson) -> str:
    folder = _folder()
    with FileLock(folder / ".add.lock", timeout=5):
        if len(_entries(folder)) == MAX_LESSONS:
            raise ValueError(f"limit of {MAX_LESSONS} lessons reached; archive an older file to add another")
        lesson_id = uuid4().hex
        write_atomic(folder / f"{lesson_id}.md", lesson.markdown().encode("utf-8"), expect_new=True)
    return lesson_id


def show(lesson_id: str) -> Lesson:
    if not ID.fullmatch(lesson_id):
        raise ValueError("invalid lesson ID")
    try:
        return read_file(_folder() / f"{lesson_id}.md")
    except FileNotFoundError:
        raise ValueError("lesson not found") from None


def list_lessons(query: str = "") -> list[dict[str, str]]:
    if len(query) > 512:
        raise ValueError("filter exceeds 512 characters")
    rows = []
    needle = query.casefold()
    for path in _entries(_folder()):
        try:
            lesson = read_file(path)
        except ValueError as error:
            raise ValueError(f"lesson {path.stem}: {error}") from None
        if needle in lesson.markdown().casefold():
            rows.append({"id": path.stem, "title": lesson.title, "symptom": lesson.symptom,
                         "device": lesson.device, "date": lesson.date})
    return sorted(rows, key=lambda row: (row["date"], row["id"]), reverse=True)
